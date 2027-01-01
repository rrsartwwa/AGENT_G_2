"""RLS integration suite with seeded two-tenant fixtures and fail-closed assertions."""
import os
import pathlib
import uuid
import pytest
import psycopg

RUNTIME = os.getenv('RLS_TEST_DSN')
ADMIN = os.getenv('RLS_ADMIN_DSN')
pytestmark = pytest.mark.skipif(not RUNTIME or not ADMIN, reason='Set RLS_TEST_DSN and RLS_ADMIN_DSN')

@pytest.fixture
def seeded():
    a, b = uuid.uuid4(), uuid.uuid4()
    agent_a, agent_b = uuid.uuid4(), uuid.uuid4()
    task_a, task_b = uuid.uuid4(), uuid.uuid4()
    with psycopg.connect(ADMIN) as admin:
        admin.execute('INSERT INTO tenants(id,name) VALUES (%s,%s),(%s,%s)',(a,'A',b,'B'))
        admin.execute('INSERT INTO agents(id,tenant_id,name) VALUES (%s,%s,%s),(%s,%s,%s)',(agent_a,a,'A',agent_b,b,'B'))
        admin.execute('INSERT INTO tasks(id,tenant_id,agent_id,max_tool_calls,budget_limit) VALUES (%s,%s,%s,2,10),(%s,%s,%s,2,10)',(task_a,a,agent_a,task_b,b,agent_b))
        admin.execute('INSERT INTO tenant_tool_policies(tenant_id,tool_name,policy_version,enabled) VALUES (%s,%s,%s,true),(%s,%s,%s,true)',(a,'system.noop','p0',b,'system.noop','p0'))
        admin.commit()  # visible to independent runtime connection
        try:
            yield a,b,task_a,task_b
        finally:
            admin.execute('DELETE FROM tenant_tool_policies WHERE tenant_id IN (%s,%s)',(a,b))
            admin.execute('DELETE FROM tasks WHERE tenant_id IN (%s,%s)',(a,b))
            admin.execute('DELETE FROM agents WHERE tenant_id IN (%s,%s)',(a,b))
            admin.execute('DELETE FROM tenants WHERE id IN (%s,%s)',(a,b))
            admin.commit()

@pytest.fixture
def runtime():
    with psycopg.connect(RUNTIME) as db:
        row = db.execute('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user').fetchone()
        assert row == (False,False)
        assert not db.execute("SELECT pg_get_userbyid(relowner)=current_user FROM pg_class WHERE oid='tasks'::regclass").fetchone()[0]
        yield db
        db.rollback()

def set_tenant(db, tid):
    db.execute('SELECT set_config(%s,%s,true)',('app.tenant_id',str(tid)))

def test_cross_tenant_select(seeded,runtime):
    a,b,task_a,task_b=seeded
    set_tenant(runtime,a)
    assert runtime.execute('SELECT id FROM tasks WHERE id=%s',(task_a,)).fetchone()
    assert runtime.execute('SELECT id FROM tasks WHERE id=%s',(task_b,)).fetchone() is None
    set_tenant(runtime,b)
    assert runtime.execute('SELECT id FROM tasks WHERE id=%s',(task_a,)).fetchone() is None
    assert runtime.execute('SELECT id FROM tasks WHERE id=%s',(task_b,)).fetchone()

def test_tool_policy_isolated_by_tenant(seeded,runtime):
    a,b,_,_=seeded
    set_tenant(runtime,a)
    assert runtime.execute('SELECT tool_name FROM tenant_tool_policies WHERE tenant_id=%s',(a,)).fetchone()==('system.noop',)
    assert runtime.execute('SELECT tool_name FROM tenant_tool_policies WHERE tenant_id=%s',(b,)).fetchone() is None
    set_tenant(runtime,b)
    assert runtime.execute('SELECT enabled FROM tenant_tool_policies WHERE tenant_id=%s',(b,)).fetchone()==(True,)

def test_cross_tenant_update_no_effect(seeded,runtime):
    a,b,_,task_b=seeded
    set_tenant(runtime,a)
    assert runtime.execute("UPDATE tasks SET status='CANCEL_REQUESTED' WHERE id=%s RETURNING id",(task_b,)).fetchone() is None
    set_tenant(runtime,b)
    assert runtime.execute('SELECT status FROM tasks WHERE id=%s',(task_b,)).fetchone()[0]=='PENDING'

def test_cross_tenant_insert_denied(seeded,runtime):
    a,b,_,task_b=seeded
    set_tenant(runtime,a)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        runtime.execute('INSERT INTO outbox_events(tenant_id,task_id,event_type) VALUES (%s,%s,%s)',(b,task_b,'forbidden'))

def test_missing_context_denies_read(seeded,runtime):
    runtime.execute('RESET app.tenant_id')
    assert runtime.execute('SELECT count(*) FROM tasks').fetchone()[0]==0

def test_missing_context_denies_insert(seeded,runtime):
    a,_,task_a,_=seeded
    runtime.execute('RESET app.tenant_id')
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        runtime.execute('INSERT INTO outbox_events(tenant_id,task_id,event_type) VALUES (%s,%s,%s)',(a,task_a,'no-context'))

def test_rls_enabled_for_all_tables(runtime):
    names=['agents','tasks','tool_executions','execution_attempts','budget_reservations','outbox_events','security_audit','tenant_tool_policies']
    rows=runtime.execute('SELECT relname,relrowsecurity,relforcerowsecurity FROM pg_class WHERE relname=ANY(%s)',(names,)).fetchall()
    assert len(rows)==len(names)
    assert all(enabled and forced for _,enabled,forced in rows)

def test_runtime_role_has_no_delete_privilege(runtime):
    assert runtime.execute("SELECT has_table_privilege(current_user,'tasks','DELETE')").fetchone()[0] is False

def delete_as_test_role(task_id, tenant_id=None):
    with psycopg.connect(ADMIN) as db:
        db.execute('SET LOCAL ROLE gateway_delete_test')
        if tenant_id is not None:
            set_tenant(db,tenant_id)
        return db.execute('DELETE FROM tasks WHERE id=%s',(task_id,)).rowcount

def task_exists_as_admin(task_id):
    with psycopg.connect(ADMIN) as db:
        return db.execute('SELECT 1 FROM tasks WHERE id=%s',(task_id,)).fetchone() is not None

def test_delete_test_role_is_subject_to_rls(runtime):
    superuser,bypass,owner,delete_grant=runtime.execute('''
        SELECT r.rolsuper,r.rolbypassrls,
               pg_get_userbyid(c.relowner)='gateway_delete_test',
               has_table_privilege('gateway_delete_test','tasks','DELETE')
        FROM pg_roles r CROSS JOIN pg_class c
        WHERE r.rolname='gateway_delete_test' AND c.oid='tasks'::regclass
    ''').fetchone()
    assert (superuser,bypass,owner,delete_grant)==(False,False,False,True)

def test_rls_delete_cross_tenant_returns_zero_and_preserves_task(seeded):
    tenant_a,_,_,task_b=seeded

    assert delete_as_test_role(task_b,tenant_a)==0
    assert task_exists_as_admin(task_b)

def test_rls_delete_without_tenant_context_returns_zero(seeded):
    _,_,_,task_b=seeded

    assert delete_as_test_role(task_b)==0
    assert task_exists_as_admin(task_b)

def test_rls_delete_own_tenant_succeeds(seeded):
    tenant_a,_,task_a,_=seeded

    assert delete_as_test_role(task_a,tenant_a)==1
    assert not task_exists_as_admin(task_a)


def test_reconciler_role_is_least_privilege_and_subject_to_rls(seeded,runtime):
    tenant_a,tenant_b,task_a,task_b=seeded
    reconciler_dsn=os.getenv('RECONCILER_DATABASE_URL')
    if not reconciler_dsn:
        pytest.skip('Set RECONCILER_DATABASE_URL')
    with psycopg.connect(reconciler_dsn) as db:
        superuser,bypass,owner,can_delete=db.execute('''
            SELECT r.rolsuper,r.rolbypassrls,
                   pg_get_userbyid(c.relowner)=current_user,
                   has_table_privilege(current_user,'tasks','DELETE')
            FROM pg_roles r CROSS JOIN pg_class c
            WHERE r.rolname=current_user AND c.oid='tasks'::regclass
        ''').fetchone()
        assert (superuser,bypass,owner,can_delete)==(False,False,False,False)
        assert db.execute('SELECT count(*) FROM tasks').fetchone()[0]==0
        set_tenant(db,tenant_a)
        assert db.execute('SELECT id FROM tasks WHERE id=%s',(task_a,)).fetchone() is not None
        assert db.execute('SELECT id FROM tasks WHERE id=%s',(task_b,)).fetchone() is None


def test_reconciler_role_bootstrap_is_idempotent(seeded):
    candidates=[
        pathlib.Path('/app/docker/006_reconciler_role.sql'),
        pathlib.Path(__file__).resolve().parents[1]/'docker'/'006_reconciler_role.sql',
    ]
    sql_path=next((p for p in candidates if p.is_file()),None)
    if sql_path is None:
        pytest.skip('006_reconciler_role.sql not present')
    bootstrap_sql=sql_path.read_text()
    with psycopg.connect(ADMIN) as admin:
        admin.execute(bootstrap_sql)
        admin.execute(bootstrap_sql)
        row=admin.execute('''
            SELECT rolsuper,rolbypassrls,has_table_privilege('reconciler_runtime','tasks','DELETE')
            FROM pg_roles WHERE rolname='reconciler_runtime'
        ''').fetchone()
        assert row==(False,False,False)
