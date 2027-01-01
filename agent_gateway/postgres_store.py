"""Transactional PostgreSQL persistence for the FastAPI Gateway."""
from __future__ import annotations

import hashlib
import json
import os
import uuid
from contextlib import contextmanager
from decimal import Decimal
from typing import Any, Iterator

import psycopg
from psycopg_pool import ConnectionPool
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .context_signer import canonical_args_hash, load_signing_key, sign_task_context


class StoreNotFound(Exception):
    pass


class StoreConflict(Exception):
    pass


class ToolPolicyDenied(Exception):
    pass


class AdminStoreUnavailable(Exception):
    pass


class RuntimeRoleMismatch(Exception):
    pass


EXPECTED_RUNTIME_ROLE = "gateway_runtime"
EXPECTED_ADMIN_ROLE = "gateway_admin_runtime"


CANCELLABLE_TASK_STATUSES = frozenset({"PENDING", "QUEUED", "RUNNING", "RETRY_WAIT"})
ADMISSIBLE_TASK_STATUSES = frozenset({"PENDING", "QUEUED", "RUNNING", "RETRY_WAIT"})
REFRESHABLE_EXECUTION_STATUSES = frozenset({"PENDING", "RUNNING", "RETRY_WAIT"})


class PostgresGatewayStore:
    def __init__(
        self,
        database_url: str | None,
        max_tool_calls: int,
        max_budget_usd: float,
        *,
        admin_database_url: str | None = None,
    ):
        self.database_url = database_url
        self.admin_database_url = admin_database_url
        self.max_tool_calls = max_tool_calls
        self.max_budget_usd = Decimal(str(max_budget_usd))
        min_size = max(1, int(os.getenv("GATEWAY_DB_POOL_MIN_SIZE", "1")))
        max_size = max(min_size, int(os.getenv("GATEWAY_DB_POOL_MAX_SIZE", "10")))
        timeout = max(0.5, float(os.getenv("GATEWAY_DB_POOL_TIMEOUT_SECONDS", "10.0")))
        self._pool = (
            ConnectionPool(
                conninfo=database_url,
                min_size=min_size,
                max_size=max_size,
                timeout=timeout,
                open=True,
            )
            if database_url
            else None
        )
        self._admin_pool = (
            ConnectionPool(
                conninfo=admin_database_url,
                min_size=1,
                max_size=max(2, min(4, max_size)),
                timeout=timeout,
                open=True,
            )
            if admin_database_url
            else None
        )

    def close(self) -> None:
        if self._pool is not None:
            self._pool.close()
        if self._admin_pool is not None:
            self._admin_pool.close()

    @property
    def signer_configured(self) -> bool:
        if not all(os.getenv(name) for name in (
            "TASK_CONTEXT_ISSUER",
            "TASK_CONTEXT_AUDIENCE",
        )):
            return False
        try:
            load_signing_key()
        except (OSError, RuntimeError, ValueError, json.JSONDecodeError):
            return False
        return True

    def _verify_admin_role(self) -> bool:
        if self._pool is None or self._admin_pool is None:
            return False
        try:
            with self._pool.connection() as runtime_db:
                runtime_user = runtime_db.execute("SELECT current_user").fetchone()[0]
            with self._admin_pool.connection() as admin_db:
                admin_user = admin_db.execute("SELECT current_user").fetchone()[0]
        except psycopg.Error:
            return False
        if runtime_user != EXPECTED_RUNTIME_ROLE or admin_user != EXPECTED_ADMIN_ROLE:
            return False
        return True

    def ready(self, mode: str = "all") -> bool:
        if mode == "admin":
            if self._admin_pool is None:
                return False
            try:
                with self._admin_pool.connection() as admin_db:
                    admin_user = admin_db.execute("SELECT current_user").fetchone()[0]
                    if admin_user != EXPECTED_ADMIN_ROLE:
                        return False
                    with admin_db.transaction():
                        admin_db.execute("SELECT 1 FROM tasks LIMIT 0")
            except psycopg.Error:
                return False
            return True

        if not self.signer_configured or self._pool is None:
            return False
        if mode == "runtime":
            try:
                with self._pool.connection() as db:
                    runtime_user = db.execute("SELECT current_user").fetchone()[0]
                    if runtime_user != EXPECTED_RUNTIME_ROLE:
                        return False
                    with db.transaction():
                        db.execute("SELECT 1 FROM tasks LIMIT 0")
            except psycopg.Error:
                return False
            return True

        if not self._verify_admin_role():
            return False
        try:
            with self._pool.connection() as db:
                with db.transaction():
                    db.execute("SELECT 1 FROM tasks LIMIT 0")
        except psycopg.Error:
            return False
        return True

    @contextmanager
    def transaction(self, tenant_id: str, *, admin: bool = False) -> Iterator[psycopg.Connection]:
        tenant = str(uuid.UUID(str(tenant_id)))
        if admin:
            if self._admin_pool is None:
                raise AdminStoreUnavailable("GATEWAY_ADMIN_DATABASE_URL is not configured")
            pool = self._admin_pool
        else:
            if self._pool is None:
                raise RuntimeRoleMismatch("GATEWAY_DATABASE_URL is not configured")
            pool = self._pool
        with pool.connection() as db:
            with db.transaction():
                current_user = db.execute("SELECT current_user").fetchone()[0]
                if admin:
                    if current_user != EXPECTED_ADMIN_ROLE:
                        raise AdminStoreUnavailable("Admin database pool role is misconfigured")
                elif current_user != EXPECTED_RUNTIME_ROLE:
                    raise RuntimeRoleMismatch("Runtime database pool role is misconfigured")
                db.execute("SELECT set_config(%s, %s, true)", ("app.tenant_id", tenant))
                yield db

    @staticmethod
    def _task(row: tuple[Any, ...]) -> dict[str, Any]:
        task_id, tenant_id, agent_id, name, status, used, budget_spent, budget_limit, created_at, updated_at = row
        return {
            "task_id": str(task_id),
            "tenant_id": str(tenant_id),
            "agent_id": str(agent_id),
            "name": name,
            "status": status,
            "tool_calls": used,
            "budget_usd": float(budget_spent),
            "budget_limit_usd": float(budget_limit),
            "created_at": created_at,
            "updated_at": updated_at,
        }

    @staticmethod
    def _select_task(db: psycopg.Connection, tenant_id: str, task_id: str):
        return db.execute(
            """SELECT id,tenant_id,agent_id,name,status,used_tool_calls,budget_spent,
                      budget_limit,created_at,updated_at
               FROM tasks WHERE tenant_id=%s AND id=%s""",
            (tenant_id, task_id),
        ).fetchone()

    def create_task(
        self,
        tenant_id: str,
        agent_id: str,
        name: str,
        idempotency_key: str | None,
        actor_subject: str,
    ) -> dict[str, Any]:
        tenant = str(uuid.UUID(str(tenant_id)))
        agent = str(uuid.UUID(str(agent_id)))
        task_id = str(uuid.uuid4())
        with self.transaction(tenant) as db:
            if db.execute("SELECT 1 FROM agents WHERE tenant_id=%s AND id=%s", (tenant, agent)).fetchone() is None:
                raise StoreNotFound("Agent not found")
            inserted = db.execute(
                """INSERT INTO tasks
                   (id,tenant_id,agent_id,name,status,max_tool_calls,budget_limit,create_idempotency_key)
                   VALUES (%s,%s,%s,%s,'PENDING',%s,%s,%s)
                   ON CONFLICT (tenant_id,agent_id,create_idempotency_key)
                     WHERE create_idempotency_key IS NOT NULL DO NOTHING
                   RETURNING id""",
                (task_id, tenant, agent, name, self.max_tool_calls, self.max_budget_usd, idempotency_key),
            ).fetchone()
            if inserted is None:
                existing = db.execute(
                    """SELECT id,name FROM tasks
                       WHERE tenant_id=%s AND agent_id=%s AND create_idempotency_key=%s""",
                    (tenant, agent, idempotency_key),
                ).fetchone()
                if existing is None:
                    raise StoreConflict("Task idempotency conflict")
                if existing[1] != name:
                    raise StoreConflict("Idempotency key reused with different task data")
                task_id = str(existing[0])
            else:
                db.execute(
                    "INSERT INTO security_audit(tenant_id,task_id,action,metadata) VALUES (%s,%s,%s,%s)",
                    (tenant, task_id, "task.created", json.dumps({"actor": actor_subject})),
                )
            return self._task(self._select_task(db, tenant, task_id))

    def get_task(self, tenant_id: str, task_id: str) -> dict[str, Any] | None:
        try:
            tenant = str(uuid.UUID(str(tenant_id)))
            task = str(uuid.UUID(str(task_id)))
        except ValueError:
            return None
        with self.transaction(tenant) as db:
            row = self._select_task(db, tenant, task)
            return self._task(row) if row else None

    def cancel_task(self, tenant_id: str, task_id: str, actor_subject: str, admin: bool = False):
        try:
            task_id = str(uuid.UUID(str(task_id)))
            tenant = str(uuid.UUID(str(tenant_id)))
        except ValueError:
            return None
        with self.transaction(tenant, admin=admin and self._admin_pool is not None) as db:
            current = db.execute(
                """SELECT id,tenant_id,agent_id,name,status,used_tool_calls,
                          budget_spent,budget_limit,created_at,updated_at
                   FROM tasks WHERE tenant_id=%s AND id=%s FOR UPDATE""",
                (tenant, task_id),
            ).fetchone()
            if current is None:
                return None
            current_status = current[4]
            if current_status == "CANCEL_REQUESTED":
                return self._task(current)
            if current_status not in CANCELLABLE_TASK_STATUSES:
                raise StoreConflict(f"Task status {current_status} cannot be cancelled")
            row = db.execute(
                """UPDATE tasks
                   SET status='CANCEL_REQUESTED',
                       cancel_requested_at=COALESCE(cancel_requested_at, now()),
                       updated_at=now()
                   WHERE tenant_id=%s AND id=%s
                     AND status = ANY(%s)
                   RETURNING id,tenant_id,agent_id,name,status,used_tool_calls,
                             budget_spent,budget_limit,created_at,updated_at""",
                (tenant, task_id, list(CANCELLABLE_TASK_STATUSES)),
            ).fetchone()
            if row is None:
                raise StoreConflict("Task status cannot be cancelled")
            db.execute(
                "INSERT INTO security_audit(tenant_id,task_id,action,metadata) VALUES (%s,%s,%s,%s)",
                (tenant, task_id, "task.cancel_requested", json.dumps({"actor": actor_subject, "admin": admin})),
            )
            return self._task(row)

    def audit_event(self, event_type: str, tenant_id: str, agent_id: str, task_id: str, details: dict[str, Any]) -> None:
        tenant = str(uuid.UUID(str(tenant_id)))
        task = str(uuid.UUID(str(task_id)))
        with self.transaction(tenant) as db:
            db.execute(
                "INSERT INTO security_audit(tenant_id,task_id,action,metadata) VALUES (%s,%s,%s,%s)",
                (tenant, task, event_type, json.dumps({"agent_id": agent_id, **details})),
            )

    def list_audit(
        self,
        tenant_id: str,
        *,
        after_seq: int = 0,
        limit: int = 100,
    ) -> tuple[list[dict[str, Any]], int | None]:
        try:
            tenant = str(uuid.UUID(str(tenant_id)))
        except ValueError:
            return [], None
        clamped_after = max(0, int(after_seq))
        clamped_limit = max(1, min(500, int(limit)))
        with self.transaction(tenant) as db:
            rows = db.execute(
                """SELECT id, seq_no, task_id, action, metadata, occurred_at, prev_hash, entry_hash
                   FROM security_audit
                   WHERE tenant_id=%s AND seq_no > %s
                   ORDER BY seq_no ASC
                   LIMIT %s""",
                (tenant, clamped_after, clamped_limit),
            ).fetchall()
        events = [
            {
                "event_id": str(event_id),
                "seq_no": int(seq_no),
                "tenant_id": tenant,
                "task_id": str(task_id) if task_id else None,
                "event_type": action,
                "details": metadata,
                "timestamp": occurred_at,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
            }
            for event_id, seq_no, task_id, action, metadata, occurred_at, prev_hash, entry_hash in rows
        ]
        next_cursor = events[-1]["seq_no"] if len(events) == clamped_limit else None
        return events, next_cursor

    def queue_tool_execution(
        self,
        *,
        tenant_id: str,
        agent_id: str,
        subject: str,
        permissions: list[str],
        task_id: str,
        tool: str,
        action: str,
        arguments: dict[str, Any],
        cost_usd: float,
        idempotency_key: str | None,
        trace_id: str,
        traceparent: str | None = None,
    ) -> dict[str, Any]:
        try:
            tenant = str(uuid.UUID(str(tenant_id)))
            agent = str(uuid.UUID(str(agent_id)))
            task = str(uuid.UUID(str(task_id)))
        except ValueError:
            raise StoreNotFound("Invalid tenant, agent, or task identity") from None
        if "tools:execute" not in permissions or f"tool:{tool}" not in permissions:
            raise ToolPolicyDenied("Missing tool permission")

        request_payload = {"action": action, "arguments": arguments}
        cost = cost_usd if isinstance(cost_usd, Decimal) else Decimal(str(cost_usd))
        if not cost.is_finite() or cost.is_signed() or cost < Decimal("0"):
            raise StoreConflict("Invalid negative cost")
        exp = cost.as_tuple().exponent
        if isinstance(exp, int) and exp < -6:
            raise StoreConflict("Cost precision exceeds 6 decimal places")
        canonical_v2 = json.dumps(
            {"tool": tool, "payload": request_payload, "cost_usd": f"{cost:.6f}"},
            sort_keys=True,
            separators=(",", ":"),
        )
        request_hash_v2 = "v2:" + hashlib.sha256(canonical_v2.encode()).hexdigest()
        canonical_v1 = json.dumps(
            {"tool": tool, "payload": request_payload, "cost_usd": str(cost_usd)},
            sort_keys=True,
            separators=(",", ":"),
        )
        request_hash_v1 = hashlib.sha256(canonical_v1.encode()).hexdigest()
        key = idempotency_key or str(uuid.uuid4())

        with self.transaction(tenant) as db:
            task_row = db.execute(
                """SELECT agent_id,status,cancel_requested_at,budget_limit,budget_reserved,budget_spent,
                          used_tool_calls,max_tool_calls
                   FROM tasks WHERE tenant_id=%s AND id=%s FOR UPDATE""",
                (tenant, task),
            ).fetchone()
            if task_row is None:
                raise StoreNotFound("Task not found")
            if str(task_row[0]) != agent:
                raise ToolPolicyDenied("Agent identity mismatch")
            if task_row[2] is not None or task_row[1] not in ADMISSIBLE_TASK_STATUSES:
                raise StoreConflict("Task is not accepting executions")
            existing = db.execute(
                """SELECT id,request_hash,status FROM tool_executions
                   WHERE tenant_id=%s AND task_id=%s AND idempotency_key=%s""",
                (tenant, task, key),
            ).fetchone()
            if existing:
                if existing[1] not in (request_hash_v2, request_hash_v1):
                    raise StoreConflict("Idempotency key reused with different execution data")
                return {"execution_id": str(existing[0]), "status": existing[2], "idempotent": True}

            policy = db.execute(
                "SELECT policy_version, requires_approval FROM tenant_tool_policies WHERE tenant_id=%s AND tool_name=%s AND enabled=true",
                (tenant, tool),
            ).fetchone()
            if policy is None:
                raise ToolPolicyDenied("Tool is not enabled for this tenant")
            # Pre-check call limit; authoritative atomic increment happens in Worker reserve().
            if int(task_row[6]) >= int(task_row[7]):
                raise StoreConflict("Tool call limit exceeded")
            if cost < 0 or cost > Decimal(task_row[3]) - Decimal(task_row[4]) - Decimal(task_row[5]):
                raise StoreConflict("Budget exceeded")
            if not self.signer_configured:
                raise RuntimeError("Gateway task context signer is not configured")
            policy_version, requires_approval = policy[0], bool(policy[1])
            initial_status = "AWAITING_APPROVAL" if requires_approval else "PENDING"
            execution_id = str(uuid.uuid4())
            key_id, private_key = load_signing_key()
            # Least-privilege token scope: bind only this execution's tool permission.
            # Action and arguments come from the persisted tool_executions row.
            scoped_permissions = ["tools:execute", f"tool:{tool}"]
            signed_context = sign_task_context(
                private_key,
                key_id,
                os.environ["TASK_CONTEXT_ISSUER"],
                os.environ["TASK_CONTEXT_AUDIENCE"],
                subject=subject,
                agent_id=agent,
                tenant_id=tenant,
                task_id=task,
                execution_id=execution_id,
                permissions=scoped_permissions,
                allowed_tools=[tool],
                policy_version=policy_version,
                args_hash=canonical_args_hash(request_payload),
            )
            db.execute(
                """INSERT INTO tool_executions
                   (id,tenant_id,task_id,tool_name,idempotency_key,request_hash,status,policy_version,
                    signed_task_context,request_payload,estimated_cost)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s)""",
                (execution_id, tenant, task, tool, key, request_hash_v2, initial_status, policy_version,
                 signed_context, json.dumps(request_payload), cost),
            )
            if not requires_approval:
                outbox_payload = {"execution_id": execution_id}
                if traceparent:
                    outbox_payload["traceparent"] = traceparent
                db.execute(
                    "INSERT INTO outbox_events(tenant_id,task_id,event_type,payload) VALUES (%s,%s,%s,%s::jsonb)",
                    (tenant, task, "execution.ready", json.dumps(outbox_payload)),
                )
            db.execute(
                "INSERT INTO security_audit(tenant_id,task_id,action,metadata) VALUES (%s,%s,%s,%s::jsonb)",
                (
                    tenant,
                    task,
                    "policy.allowed",
                    json.dumps({
                        "agent_id": agent,
                        "tool": tool,
                        "action": action,
                        "decision": "ALLOW",
                        "reason": "allowlisted-tool",
                        "trace_id": trace_id,
                        "actor": subject,
                    }),
                ),
            )
            db.execute(
                "INSERT INTO security_audit(tenant_id,task_id,action,metadata) VALUES (%s,%s,%s,%s::jsonb)",
                (tenant, task,
                 "gateway.execution_awaiting_approval" if requires_approval else "gateway.execution_admitted",
                 json.dumps({"tool": tool, "policy_version": policy_version, "requires_approval": requires_approval, "trace_id": trace_id, "actor": subject})),
            )
            return {"execution_id": execution_id, "status": initial_status, "idempotent": False}

    def refresh_execution_context(
        self,
        *,
        tenant_id: str,
        agent_id: str,
        subject: str,
        permissions: list[str],
        task_id: str,
        execution_id: str,
        trace_id: str,
        is_admin: bool = False,
    ) -> dict[str, Any]:
        tenant = str(uuid.UUID(str(tenant_id)))
        agent = str(uuid.UUID(str(agent_id)))
        task = str(uuid.UUID(str(task_id)))
        execution = str(uuid.UUID(str(execution_id)))
        if not self.signer_configured:
            raise RuntimeError("Gateway task context signer is not configured")

        with self.transaction(tenant) as db:
            # Lock order: task first, then tool_execution.
            task_row = db.execute(
                """SELECT agent_id, status, cancel_requested_at
                   FROM tasks
                   WHERE tenant_id = %s AND id = %s
                   FOR UPDATE""",
                (tenant, task),
            ).fetchone()
            if task_row is None:
                raise StoreNotFound("Execution not found")
            task_agent, task_status, cancelled = task_row
            if not is_admin and str(task_agent) != agent:
                raise StoreNotFound("Execution not found")
            if cancelled is not None or task_status not in ADMISSIBLE_TASK_STATUSES:
                raise StoreConflict("Task is cancelled or closed")

            exec_row = db.execute(
                """SELECT status, tool_name, policy_version, request_payload
                   FROM tool_executions
                   WHERE tenant_id = %s AND task_id = %s AND id = %s
                   FOR UPDATE""",
                (tenant, task, execution),
            ).fetchone()
            if exec_row is None:
                raise StoreNotFound("Execution not found")
            exec_status, tool_name, exec_policy_version, request_payload = exec_row
            if exec_status not in REFRESHABLE_EXECUTION_STATUSES:
                raise StoreConflict("Execution is already terminal")

            policy = db.execute(
                """SELECT policy_version, enabled FROM tenant_tool_policies
                   WHERE tenant_id = %s AND tool_name = %s""",
                (tenant, tool_name),
            ).fetchone()
            if policy is None or policy[1] is not True or policy[0] != exec_policy_version:
                raise ToolPolicyDenied("Tool policy revoked or changed")
            if not is_admin and (
                "tools:execute" not in permissions or f"tool:{tool_name}" not in permissions
            ):
                raise ToolPolicyDenied("Caller lacks permission to refresh context for this tool")

            key_id, private_key = load_signing_key()
            signed_context = sign_task_context(
                private_key,
                key_id,
                os.environ["TASK_CONTEXT_ISSUER"],
                os.environ["TASK_CONTEXT_AUDIENCE"],
                subject=subject,
                agent_id=str(task_agent),
                tenant_id=tenant,
                task_id=task,
                execution_id=execution,
                permissions=["tools:execute", f"tool:{tool_name}"],
                allowed_tools=[tool_name],
                policy_version=exec_policy_version,
                args_hash=canonical_args_hash(request_payload),
            )
            db.execute(
                """UPDATE tool_executions SET signed_task_context = %s
                   WHERE tenant_id = %s AND task_id = %s AND id = %s""",
                (signed_context, tenant, task, execution),
            )
            db.execute(
                "INSERT INTO security_audit(tenant_id,task_id,action,metadata) VALUES (%s,%s,%s,%s::jsonb)",
                (
                    tenant,
                    task,
                    "gateway.execution_context_refreshed",
                    json.dumps({
                        "execution_id": execution,
                        "tool": tool_name,
                        "key_id": key_id,
                        "policy_version": exec_policy_version,
                        "trace_id": trace_id,
                        "actor": subject,
                    }),
                ),
            )
            return {
                "execution_id": execution,
                "status": exec_status,
                "key_id": key_id,
                "refreshed": True,
            }

    def resolve_outcome_unknown(
        self,
        *,
        tenant_id: str,
        task_id: str,
        execution_id: str,
        outcome: str,
        result: dict[str, Any] | None,
        reason: str | None,
        actor: str,
        trace_id: str,
    ) -> dict[str, Any]:
        tenant = str(uuid.UUID(str(tenant_id)))
        task = str(uuid.UUID(str(task_id)))
        execution = str(uuid.UUID(str(execution_id)))
        if outcome not in ("SUCCEEDED", "FAILED"):
            raise ValueError("Invalid resolution outcome")
        success = outcome == "SUCCEEDED"
        with self.transaction(tenant, admin=True) as db:
            # Explicit lock order: task row first, then tool_execution row.
            task_exists = db.execute(
                """SELECT 1 FROM tasks
                   WHERE tenant_id = %s AND id = %s
                   FOR UPDATE""",
                (tenant, task),
            ).fetchone()
            if task_exists is None:
                raise StoreNotFound("Execution not found")
            row = db.execute(
                """SELECT status, tool_name, fencing_token
                   FROM tool_executions
                   WHERE tenant_id = %s AND task_id = %s AND id = %s
                   FOR UPDATE""",
                (tenant, task, execution),
            ).fetchone()
            if row is None:
                raise StoreNotFound("Execution not found")
            exec_status, tool_name, token = row
            if exec_status != "OUTCOME_UNKNOWN":
                raise StoreConflict(f"Execution status is {exec_status}, expected OUTCOME_UNKNOWN")

            db.execute(
                """UPDATE tool_executions
                   SET status = %s, completed_at = now(), result = %s::jsonb,
                       last_error = %s, fencing_token = fencing_token + 1
                   WHERE tenant_id = %s AND task_id = %s AND id = %s
                     AND status = 'OUTCOME_UNKNOWN'""",
                (
                    outcome,
                    json.dumps(result) if result is not None else None,
                    reason,
                    tenant,
                    task,
                    execution,
                ),
            )
            res = db.execute(
                """UPDATE budget_reservations SET status = %s
                   WHERE tenant_id = %s AND execution_id = %s AND status = 'RESERVED'
                   RETURNING amount""",
                ("SETTLED" if success else "RELEASED", tenant, execution),
            ).fetchone()
            if res is not None:
                amount = res[0]
                db.execute(
                    """UPDATE tasks
                       SET budget_reserved = budget_reserved - %s,
                           budget_spent = budget_spent + %s,
                           updated_at = now()
                       WHERE tenant_id = %s AND id = %s""",
                    (amount, amount if success else Decimal("0"), tenant, task),
                )
            db.execute(
                "INSERT INTO security_audit(tenant_id,task_id,action,metadata) VALUES (%s,%s,%s,%s::jsonb)",
                (
                    tenant,
                    task,
                    "admin.outcome_unknown_resolved",
                    json.dumps({
                        "execution_id": execution,
                        "tool": tool_name,
                        "outcome": outcome,
                        "reason": reason,
                        "previous_fencing_token": int(token),
                        "reservation_amount": str(res[0]) if res else None,
                        "actor": actor,
                        "trace_id": trace_id,
                    }),
                ),
            )
            return {
                "execution_id": execution,
                "status": outcome,
                "reservation_status": ("SETTLED" if success else "RELEASED") if res else None,
            }

    def get_execution(self, tenant_id: str, task_id: str, execution_id: str) -> dict[str, Any] | None:
        try:
            tenant = str(uuid.UUID(str(tenant_id)))
            task = str(uuid.UUID(str(task_id)))
            execution = str(uuid.UUID(str(execution_id)))
        except ValueError:
            return None
        with self.transaction(tenant) as db:
            row = db.execute(
                """SELECT e.id,e.tool_name,e.status,e.result,e.created_at,e.completed_at,t.agent_id
                   FROM tool_executions e JOIN tasks t ON t.tenant_id=e.tenant_id AND t.id=e.task_id
                   WHERE e.tenant_id=%s AND e.task_id=%s AND e.id=%s""",
                (tenant, task, execution),
            ).fetchone()
        if row is None:
            return None
        return {"execution_id": str(row[0]), "tool": row[1], "status": row[2], "result": row[3],
                "created_at": row[4], "completed_at": row[5], "agent_id": str(row[6])}
