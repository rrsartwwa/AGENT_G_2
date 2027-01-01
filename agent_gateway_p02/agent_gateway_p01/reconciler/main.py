"""Tenant-scoped, fenced Reconciliation Controller for PostgreSQL state hygiene.

Repairs:
- Dead outbox events whose execution is still PENDING -> FAILED + release reservation + audit.
- Expired RUNNING executions -> re-enqueue pure idempotent tools when attempts remain;
  otherwise mark FAILED + release reservation + audit.
- Terminal executions with unsettled RESERVED budget reservations -> SETTLED/RELEASED + audit.
Detects (audit-only, fail-closed):
- Unexplained drift between tasks.(budget_reserved, budget_spent) and SUM(budget_reservations).
"""
import json
import logging
import os
import signal
import time
import uuid
from contextlib import contextmanager
from decimal import Decimal

import psycopg
from prometheus_client import Counter, start_http_server

RECONCILER_ACTIONS_TOTAL = Counter(
    'agent_gateway_reconciler_actions_total',
    'Reconciler repair and audit actions',
    ['action'],
)


def start_metrics_server(port=None, addr=None):
    bind_port = int(os.getenv('METRICS_PORT', '0')) if port is None else int(port)
    if bind_port <= 0:
        return None
    bind_addr = addr if addr is not None else os.getenv('METRICS_BIND_ADDR', '0.0.0.0')
    return start_http_server(bind_port, addr=bind_addr)

logging.basicConfig(level=logging.INFO)
log = logging.getLogger('gateway.reconciler')
DB = os.environ['RECONCILER_DATABASE_URL']
RECONCILER_ID = f"{os.getenv('RECONCILER_ID', 'reconciler')}:{uuid.uuid4()}"
MAX_ATTEMPTS = max(1, int(os.getenv('MAX_ATTEMPTS', '3')))
BATCH_SIZE = max(1, int(os.getenv('RECONCILER_BATCH_SIZE', '50')))
INTERVAL_SECONDS = max(1.0, float(os.getenv('RECONCILER_INTERVAL_SECONDS', '10')))
PURE_IDEMPOTENT_TOOLS = frozenset({'system.noop', 'math.add'})
TERMINAL_STATUSES = ('SUCCEEDED', 'DENIED', 'CANCELLED', 'FAILED')
STOP = False


def stop(*_):
    global STOP
    STOP = True


@contextmanager
def tx(tenant_id):
    tenant = str(uuid.UUID(str(tenant_id)))
    with psycopg.connect(DB) as db:
        db.execute('SELECT set_config(%s,%s,true)', ('app.tenant_id', tenant))
        yield db


def list_tenants():
    with psycopg.connect(DB) as db:
        return [str(row[0]) for row in db.execute('SELECT id FROM app.list_tenant_ids()').fetchall()]


def _audit(db, tenant_id, task_id, action, metadata):
    db.execute(
        'INSERT INTO security_audit(tenant_id,task_id,action,metadata) VALUES (%s,%s,%s,%s)',
        (tenant_id, task_id, action, json.dumps({**metadata, 'reconciler_id': RECONCILER_ID})),
    )


def _enqueue(db, tenant_id, task_id, execution_id, event_type='execution.ready'):
    db.execute(
        'INSERT INTO outbox_events(tenant_id,task_id,event_type,payload) VALUES (%s,%s,%s,%s)',
        (tenant_id, task_id, event_type, json.dumps({'execution_id': str(execution_id)})),
    )


def _release_reservation(db, tenant_id, task_id, execution_id, success=False):
    row = db.execute(
        '''UPDATE budget_reservations SET status=%s
           WHERE tenant_id=%s AND execution_id=%s AND status='RESERVED'
           RETURNING amount, fencing_token''',
        ('SETTLED' if success else 'RELEASED', tenant_id, execution_id),
    ).fetchone()
    if row is None:
        return None
    amount, token = row
    db.execute(
        '''UPDATE tasks SET budget_reserved=budget_reserved-%s,
               budget_spent=budget_spent+%s, updated_at=now()
           WHERE tenant_id=%s AND id=%s''',
        (amount, amount if success else Decimal('0'), tenant_id, task_id),
    )
    return amount, token


def reconcile_dead_outbox(tenant_id):
    """Mark PENDING executions whose outbox event is dead as FAILED and release budget."""
    tenant = str(uuid.UUID(str(tenant_id)))
    repaired = 0
    with tx(tenant) as db:
        rows = db.execute(
            '''SELECT o.id, o.task_id, e.id, e.fencing_token
               FROM outbox_events o
               JOIN tool_executions e
                 ON e.tenant_id=o.tenant_id
                AND e.task_id=o.task_id
                AND e.id::text = o.payload->>'execution_id'
               WHERE o.tenant_id=%s
                 AND o.status='dead'
                 AND o.event_type='execution.ready'
                 AND e.status='PENDING'
                 AND NOT EXISTS (
                     SELECT 1 FROM outbox_events o2
                     WHERE o2.tenant_id=o.tenant_id
                       AND o2.task_id=o.task_id
                       AND o2.event_type='execution.ready'
                       AND o2.payload->>'execution_id' = o.payload->>'execution_id'
                       AND o2.status IN ('pending','publishing','published')
                 )
               ORDER BY o.created_at, o.id
               LIMIT %s
               FOR UPDATE OF e SKIP LOCKED''',
            (tenant, BATCH_SIZE),
        ).fetchall()
        for outbox_id, task_id, execution_id, current_token in rows:
            updated = db.execute(
                '''UPDATE tool_executions
                   SET status='FAILED', last_error='outbox_dead',
                       completed_at=now(), lease_owner=NULL, lease_until=NULL,
                       fencing_token=fencing_token+1
                   WHERE tenant_id=%s AND task_id=%s AND id=%s
                     AND status='PENDING' AND fencing_token=%s
                   RETURNING fencing_token''',
                (tenant, task_id, execution_id, current_token),
            ).fetchone()
            if updated is None:
                continue
            released = _release_reservation(db, tenant, task_id, execution_id, success=False)
            _audit(db, tenant, task_id, 'reconciler.outbox_dead_failed', {
                'outbox_event_id': str(outbox_id),
                'execution_id': str(execution_id),
                'fencing_token': int(updated[0]),
                'released_amount': str(released[0]) if released else None,
            })
            repaired += 1
    return repaired


def reconcile_expired_running(tenant_id):
    """Recover expired RUNNING executions with bumped fencing token."""
    tenant = str(uuid.UUID(str(tenant_id)))
    repaired = 0
    with tx(tenant) as db:
        rows = db.execute(
            '''SELECT id, task_id, tool_name, attempt_count, fencing_token
               FROM tool_executions
               WHERE tenant_id=%s AND status='RUNNING' AND lease_until < now()
               ORDER BY lease_until, id
               LIMIT %s
               FOR UPDATE SKIP LOCKED''',
            (tenant, BATCH_SIZE),
        ).fetchall()
        for execution_id, task_id, tool_name, attempts, current_token in rows:
            can_retry = tool_name in PURE_IDEMPOTENT_TOOLS and attempts < MAX_ATTEMPTS
            if can_retry:
                updated = db.execute(
                    '''UPDATE tool_executions
                       SET status='PENDING', last_error='lease_expired_recovered',
                           next_attempt_at=NULL, lease_owner=NULL, lease_until=NULL,
                           fencing_token=fencing_token+1
                       WHERE tenant_id=%s AND task_id=%s AND id=%s
                         AND status='RUNNING' AND fencing_token=%s AND lease_until < now()
                       RETURNING fencing_token''',
                    (tenant, task_id, execution_id, current_token),
                ).fetchone()
                if updated is None:
                    continue
                released = _release_reservation(db, tenant, task_id, execution_id, success=False)
                _enqueue(db, tenant, task_id, execution_id, 'execution.ready')
                _audit(db, tenant, task_id, 'reconciler.expired_lease_requeued', {
                    'execution_id': str(execution_id),
                    'tool_name': tool_name,
                    'attempt_count': int(attempts),
                    'fencing_token': int(updated[0]),
                    'released_amount': str(released[0]) if released else None,
                })
            else:
                if tool_name not in PURE_IDEMPOTENT_TOOLS:
                    reason = 'lease_expired_non_idempotent'
                    updated = db.execute(
                        '''UPDATE tool_executions
                           SET status='OUTCOME_UNKNOWN', last_error=%s,
                               lease_owner=NULL, lease_until=NULL,
                               fencing_token=fencing_token+1
                           WHERE tenant_id=%s AND task_id=%s AND id=%s
                             AND status='RUNNING' AND fencing_token=%s AND lease_until < now()
                           RETURNING fencing_token''',
                        (reason, tenant, task_id, execution_id, current_token),
                    ).fetchone()
                    if updated is None:
                        continue
                    # Keep budget_reservations frozen in RESERVED for operator resolution.
                    _audit(db, tenant, task_id, 'reconciler.expired_lease_outcome_unknown', {
                        'execution_id': str(execution_id),
                        'tool_name': tool_name,
                        'reason': reason,
                        'attempt_count': int(attempts),
                        'fencing_token': int(updated[0]),
                    })
                else:
                    reason = 'lease_expired_exhausted'
                    updated = db.execute(
                        '''UPDATE tool_executions
                           SET status='FAILED', last_error=%s,
                               completed_at=now(), lease_owner=NULL, lease_until=NULL,
                               fencing_token=fencing_token+1
                           WHERE tenant_id=%s AND task_id=%s AND id=%s
                             AND status='RUNNING' AND fencing_token=%s AND lease_until < now()
                           RETURNING fencing_token''',
                        (reason, tenant, task_id, execution_id, current_token),
                    ).fetchone()
                    if updated is None:
                        continue
                    released = _release_reservation(db, tenant, task_id, execution_id, success=False)
                    _enqueue(db, tenant, task_id, execution_id, 'execution.dead')
                    _audit(db, tenant, task_id, 'reconciler.expired_lease_failed', {
                        'execution_id': str(execution_id),
                        'tool_name': tool_name,
                        'reason': reason,
                        'attempt_count': int(attempts),
                        'fencing_token': int(updated[0]),
                        'released_amount': str(released[0]) if released else None,
                    })
            repaired += 1
    return repaired


def reconcile_orphaned_reservations(tenant_id):
    """Settle or release RESERVED rows whose execution is already terminal."""
    tenant = str(uuid.UUID(str(tenant_id)))
    repaired = 0
    with tx(tenant) as db:
        rows = db.execute(
            '''SELECT r.execution_id, e.task_id, e.status, r.amount, r.fencing_token
               FROM budget_reservations r
               JOIN tool_executions e
                 ON e.tenant_id=r.tenant_id AND e.id=r.execution_id
               WHERE r.tenant_id=%s
                 AND r.status='RESERVED'
                 AND e.status = ANY(%s)
               ORDER BY r.created_at, r.id
               LIMIT %s
               FOR UPDATE OF r SKIP LOCKED''',
            (tenant, list(TERMINAL_STATUSES), BATCH_SIZE),
        ).fetchall()
        for execution_id, task_id, exec_status, amount, token in rows:
            success = exec_status == 'SUCCEEDED'
            released = _release_reservation(db, tenant, task_id, execution_id, success=success)
            if released is None:
                continue
            _audit(db, tenant, task_id, 'reconciler.reservation_reconciled', {
                'execution_id': str(execution_id),
                'execution_status': exec_status,
                'new_reservation_status': 'SETTLED' if success else 'RELEASED',
                'amount': str(amount),
                'fencing_token': int(token),
            })
            repaired += 1
    return repaired


def detect_budget_drift(tenant_id):
    """Detect and audit tasks budget drift vs SUM(budget_reservations); never overwrites tasks."""
    tenant = str(uuid.UUID(str(tenant_id)))
    detected = 0
    with tx(tenant) as db:
        rows = db.execute(
            '''WITH sums AS (
                   SELECT e.task_id,
                          COALESCE(SUM(CASE WHEN r.status='RESERVED' THEN r.amount ELSE 0 END), 0) AS expected_reserved,
                          COALESCE(SUM(CASE WHEN r.status='SETTLED' THEN r.amount ELSE 0 END), 0) AS expected_spent
                   FROM budget_reservations r
                   JOIN tool_executions e
                     ON e.tenant_id=r.tenant_id AND e.id=r.execution_id
                   WHERE r.tenant_id=%s
                   GROUP BY e.task_id
               )
               SELECT t.id, t.budget_reserved, t.budget_spent,
                      COALESCE(s.expected_reserved, 0),
                      COALESCE(s.expected_spent, 0)
               FROM tasks t
               LEFT JOIN sums s ON s.task_id=t.id
               WHERE t.tenant_id=%s
                 AND (t.budget_reserved <> COALESCE(s.expected_reserved, 0)
                      OR t.budget_spent <> COALESCE(s.expected_spent, 0))
               ORDER BY t.created_at, t.id
               LIMIT %s''',
            (tenant, tenant, BATCH_SIZE),
        ).fetchall()
        for task_id, actual_reserved, actual_spent, expected_reserved, expected_spent in rows:
            _audit(db, tenant, task_id, 'reconciler.budget_drift_detected', {
                'actual_reserved': str(actual_reserved),
                'expected_reserved': str(expected_reserved),
                'actual_spent': str(actual_spent),
                'expected_spent': str(expected_spent),
            })
            log.warning(
                'Budget drift detected tenant=%s task=%s reserved=%s/%s spent=%s/%s',
                tenant, task_id, actual_reserved, expected_reserved, actual_spent, expected_spent,
            )
            detected += 1
    return detected


def audit_outcome_unknown(tenant_id):
    """Detect and audit OUTCOME_UNKNOWN executions without retrying or releasing budget."""
    tenant = str(uuid.UUID(str(tenant_id)))
    flagged = 0
    with tx(tenant) as db:
        rows = db.execute(
            '''SELECT id, task_id, tool_name, last_error, fencing_token
               FROM tool_executions e
               WHERE e.tenant_id=%s AND e.status='OUTCOME_UNKNOWN'
                 AND NOT EXISTS (
                     SELECT 1 FROM security_audit a
                     WHERE a.tenant_id = e.tenant_id
                       AND a.task_id = e.task_id
                       AND a.action = 'reconciler.outcome_unknown_requires_operator'
                       AND a.metadata->>'execution_id' = e.id::text
                       AND (a.metadata->>'fencing_token')::bigint = e.fencing_token
                 )
               ORDER BY e.created_at, e.id
               LIMIT %s''',
            (tenant, BATCH_SIZE),
        ).fetchall()
        for execution_id, task_id, tool_name, last_error, token in rows:
            _audit(db, tenant, task_id, 'reconciler.outcome_unknown_requires_operator', {
                'execution_id': str(execution_id),
                'tool_name': tool_name,
                'last_error': last_error,
                'fencing_token': int(token),
            })
            flagged += 1
    return flagged


def reconcile_once(tenants=None):
    summary = {
        'dead_outbox': 0,
        'expired_running': 0,
        'orphaned_reservations': 0,
        'budget_drift': 0,
        'outcome_unknown': 0,
    }
    for tenant in tenants if tenants is not None else list_tenants():
        dead = reconcile_dead_outbox(tenant)
        expired = reconcile_expired_running(tenant)
        orphaned = reconcile_orphaned_reservations(tenant)
        drift = detect_budget_drift(tenant)
        unknown = audit_outcome_unknown(tenant)
        if dead:
            RECONCILER_ACTIONS_TOTAL.labels(action='dead_outbox').inc(dead)
        if expired:
            RECONCILER_ACTIONS_TOTAL.labels(action='expired_running').inc(expired)
        if orphaned:
            RECONCILER_ACTIONS_TOTAL.labels(action='orphaned_reservation').inc(orphaned)
        if drift:
            RECONCILER_ACTIONS_TOTAL.labels(action='budget_drift').inc(drift)
        if unknown:
            RECONCILER_ACTIONS_TOTAL.labels(action='outcome_unknown').inc(unknown)
        summary['dead_outbox'] += dead
        summary['expired_running'] += expired
        summary['orphaned_reservations'] += orphaned
        summary['budget_drift'] += drift
        summary['outcome_unknown'] += unknown
    return summary


def main():
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    start_metrics_server()
    while not STOP:
        try:
            summary = reconcile_once()
            if any(summary.values()):
                log.info('Reconciliation pass summary=%s', summary)
        except Exception:
            log.exception('Reconciler loop failure')
        time.sleep(INTERVAL_SECONDS)


if __name__ == '__main__':
    main()
