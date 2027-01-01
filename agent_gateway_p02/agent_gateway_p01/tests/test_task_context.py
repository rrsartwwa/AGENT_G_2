import uuid

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from context_helper import TEST_KEY_ID, TEST_PRIVATE_KEY, create_context
from worker.task_context import ExpiredTaskContext, InvalidTaskContext, TaskContextConfigurationError, verify_task_context


def ids():
    return [str(uuid.uuid4()) for _ in range(3)]


def test_valid_signed_context_is_accepted():
    tenant, task, execution = ids()
    token = create_context(tenant, task, execution)

    claims = verify_task_context(token, tenant, task, execution)

    assert claims['allowed_tools'] == ['system.noop']
    assert claims['jti']


@pytest.mark.parametrize('changed_claim', ['tenant_id', 'task_id', 'execution_id'])
def test_context_bound_to_envelope_identity(changed_claim):
    tenant, task, execution = ids()
    token = create_context(tenant, task, execution)
    expected = {'tenant_id': tenant, 'task_id': task, 'execution_id': execution}
    expected[changed_claim] = str(uuid.uuid4())

    with pytest.raises(InvalidTaskContext):
        verify_task_context(token, expected['tenant_id'], expected['task_id'], expected['execution_id'])


def test_expired_context_is_rejected():
    tenant, task, execution = ids()
    token = create_context(tenant, task, execution, now=1)

    with pytest.raises(ExpiredTaskContext):
        verify_task_context(token, tenant, task, execution)


@pytest.mark.parametrize('claim', ['issuer', 'audience'])
def test_wrong_issuer_or_audience_is_rejected(claim):
    tenant, task, execution = ids()
    overrides = {'issuer': 'untrusted-issuer', 'audience': 'other-service'}
    token = create_context(tenant, task, execution, **{claim: overrides[claim]})

    with pytest.raises(InvalidTaskContext):
        verify_task_context(token, tenant, task, execution)


def test_future_issued_context_is_rejected():
    import time

    tenant, task, execution = ids()
    token = create_context(tenant, task, execution, now=int(time.time()) + 60)

    with pytest.raises(InvalidTaskContext):
        verify_task_context(token, tenant, task, execution)


def test_unknown_key_id_is_rejected():
    tenant, task, execution = ids()
    token = create_context(tenant, task, execution, kid='unknown-key')

    with pytest.raises(InvalidTaskContext, match='Unknown task context key id'):
        verify_task_context(token, tenant, task, execution)


def test_wrong_signature_is_rejected():
    tenant, task, execution = ids()
    token = create_context(tenant, task, execution)
    claims = jwt.decode(token, options={'verify_signature': False})
    other_key = Ed25519PrivateKey.generate()
    tampered = jwt.encode(claims, other_key, algorithm='EdDSA', headers={'kid': TEST_KEY_ID})

    with pytest.raises(InvalidTaskContext):
        verify_task_context(tampered, tenant, task, execution)


def test_non_eddsa_algorithm_is_rejected():
    tenant, task, execution = ids()
    claims = jwt.decode(create_context(tenant, task, execution), options={'verify_signature': False})
    token = jwt.encode(claims, 'test-only-not-a-signing-key-with-at-least-32-bytes', algorithm='HS256', headers={'kid': TEST_KEY_ID})

    with pytest.raises(InvalidTaskContext, match='Unsupported task context algorithm'):
        verify_task_context(token, tenant, task, execution)


def test_missing_public_key_configuration_is_operational_error(monkeypatch):
    tenant, task, execution = ids()
    token = create_context(tenant, task, execution)
    monkeypatch.delenv('TASK_CONTEXT_PUBLIC_KEYS_JSON')

    with pytest.raises(TaskContextConfigurationError):
        verify_task_context(token, tenant, task, execution)


def test_file_backed_keyring_zero_downtime_rotation(monkeypatch, tmp_path):
    from agent_gateway.context_signer import load_signing_key, sign_task_context
    from scripts import rotate_task_context_keys as rot

    signing_file = tmp_path / 'signing_keyring.json'
    public_file = tmp_path / 'public_keyring.json'
    rot.main(['init', '--signing-file', str(signing_file), '--public-file', str(public_file), '--kid', 'k1'])

    monkeypatch.delenv('TASK_CONTEXT_PUBLIC_KEYS_JSON', raising=False)
    monkeypatch.delenv('TASK_CONTEXT_PRIVATE_KEY_PEM', raising=False)
    monkeypatch.delenv('TASK_CONTEXT_KEY_ID', raising=False)
    monkeypatch.setenv('TASK_CONTEXT_SIGNING_KEYRING_FILE', str(signing_file))
    monkeypatch.setenv('TASK_CONTEXT_PUBLIC_KEYS_FILE', str(public_file))
    monkeypatch.setenv('TASK_CONTEXT_ISSUER', 'rot-issuer')
    monkeypatch.setenv('TASK_CONTEXT_AUDIENCE', 'rot-audience')

    tenant, task, execution = ids()
    agent = str(uuid.uuid4())
    kid1, priv1 = load_signing_key()
    assert kid1 == 'k1'
    tok1 = sign_task_context(
        priv1, kid1, 'rot-issuer', 'rot-audience',
        subject='u1', agent_id=agent, tenant_id=tenant, task_id=task, execution_id=execution,
        permissions=['tools:execute', 'tool:system.noop'], allowed_tools=['system.noop'], policy_version='p0',
    )
    assert verify_task_context(tok1, tenant, task, execution)['jti']

    # Stage k2 and activate it -> k1 still verifies during overlap, k2 triggers reload and verifies.
    rot.main(['stage', '--signing-file', str(signing_file), '--public-file', str(public_file), '--kid', 'k2'])
    rot.main(['activate', '--signing-file', str(signing_file), '--kid', 'k2'])
    kid2, priv2 = load_signing_key()
    assert kid2 == 'k2'
    tok2 = sign_task_context(
        priv2, kid2, 'rot-issuer', 'rot-audience',
        subject='u1', agent_id=agent, tenant_id=tenant, task_id=task, execution_id=execution,
        permissions=['tools:execute', 'tool:system.noop'], allowed_tools=['system.noop'], policy_version='p0',
    )
    assert verify_task_context(tok1, tenant, task, execution)['jti']
    assert verify_task_context(tok2, tenant, task, execution)['jti']

    # Retire k1 -> k1 fails closed, k2 keeps working.
    rot.main(['retire', '--signing-file', str(signing_file), '--public-file', str(public_file), '--kid', 'k1'])
    with pytest.raises(InvalidTaskContext, match='Unknown task context key id'):
        verify_task_context(tok1, tenant, task, execution)
    assert verify_task_context(tok2, tenant, task, execution)['jti']