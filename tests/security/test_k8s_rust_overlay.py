"""Security hardening tests for deploy/k8s/overlays/kind-rust/ overlay."""
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO_ROOT = next(
    (
        p
        for p in (Path('/app'), Path(__file__).resolve().parents[2])
        if (p / 'deploy' / 'k8s' / 'overlays' / 'kind-rust').is_dir()
    ),
    Path('.'),
)
OVERLAY_DIR = REPO_ROOT / 'deploy' / 'k8s' / 'overlays' / 'kind-rust'

FORBIDDEN_STRINGS = (
    'BEGIN PRIVATE KEY',
    'BEGIN RSA PRIVATE KEY',
    'BEGIN EC PRIVATE KEY',
    'dev_only_password',
    'local_admin_only',
    'local_gateway_secret_change_me',
)

APP_DEPLOYMENTS = {'gateway', 'gateway-admin', 'publisher', 'worker', 'reconciler'}
EXPECTED_DEPLOYMENTS = APP_DEPLOYMENTS | {'postgres', 'redis'}
SENSITIVE_ENV_SUBSTRINGS = ('PASSWORD', 'SECRET', 'DATABASE_URL', 'REDIS_URL', 'PRIVATE_KEY')


@pytest.fixture(scope='module')
def rendered_yaml():
    if shutil.which('kubectl') is None:
        pytest.skip('kubectl is not installed in this environment')
    proc = subprocess.run(
        ['kubectl', 'kustomize', str(OVERLAY_DIR)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f'kubectl kustomize failed: {proc.stderr}'
    assert proc.stdout.strip(), 'kubectl kustomize produced empty output'
    return proc.stdout


@pytest.fixture(scope='module')
def rendered_docs(rendered_yaml):
    return [doc for doc in yaml.safe_load_all(rendered_yaml) if doc]


def test_no_raw_secrets_or_external_secrets_in_rendered_output(rendered_yaml, rendered_docs):
    for forbidden in FORBIDDEN_STRINGS:
        assert forbidden not in rendered_yaml, (
            f'Forbidden secret string {forbidden!r} found in rendered kind-rust overlay'
        )
    assert not [d for d in rendered_docs if d.get('kind') == 'Secret'], (
        'Raw Secret manifests must not be rendered by kind-rust overlay'
    )
    assert not [d for d in rendered_docs if d.get('kind') == 'ExternalSecret'], (
        'ExternalSecret manifests must be stripped by kind-rust overlay'
    )

    for dep in (d for d in rendered_docs if d.get('kind') == 'Deployment'):
        name = dep['metadata']['name']
        for container in dep['spec']['template']['spec']['containers']:
            for env_var in container.get('env') or []:
                env_name = env_var.get('name', '').upper()
                if any(token in env_name for token in SENSITIVE_ENV_SUBSTRINGS):
                    assert 'value' not in env_var, (
                        f'Deployment {name} sets sensitive env {env_name} as literal value'
                    )
                    assert 'valueFrom' in env_var, (
                        f'Deployment {name} sensitive env {env_name} must use valueFrom'
                    )


def test_gateway_uses_rust_image_and_local_nodeport(rendered_docs):
    deps = {d['metadata']['name']: d for d in rendered_docs if d.get('kind') == 'Deployment'}
    gateway = deps['gateway']
    assert gateway['spec']['replicas'] == 1
    container = gateway['spec']['template']['spec']['containers'][0]
    assert container['image'] == 'agent_gateway_p01-gateway-rust:latest'
    assert container['imagePullPolicy'] == 'IfNotPresent'

    services = {s['metadata']['name']: s for s in rendered_docs if s.get('kind') == 'Service'}
    gw_svc = services['gateway']
    assert gw_svc['spec']['type'] == 'NodePort'
    assert gw_svc['spec']['ports'][0]['nodePort'] == 30080


def test_namespace_enforces_restricted_pod_security(rendered_docs):
    namespaces = [d for d in rendered_docs if d.get('kind') == 'Namespace']
    assert len(namespaces) == 1
    labels = namespaces[0]['metadata']['labels']
    assert labels['pod-security.kubernetes.io/enforce'] == 'restricted'
    assert labels['pod-security.kubernetes.io/audit'] == 'restricted'
    assert labels['pod-security.kubernetes.io/warn'] == 'restricted'


def test_service_accounts_disable_token_automount(rendered_docs):
    sas = [d for d in rendered_docs if d.get('kind') == 'ServiceAccount']
    names = {sa['metadata']['name'] for sa in sas}
    assert {'gateway-sa', 'gateway-admin-sa', 'publisher-sa', 'worker-sa', 'reconciler-sa'}.issubset(names)
    for sa in sas:
        assert sa.get('automountServiceAccountToken') is False


def test_all_deployments_are_strictly_hardened(rendered_docs):
    deps = [d for d in rendered_docs if d.get('kind') == 'Deployment']
    names = {d['metadata']['name'] for d in deps}
    assert names == EXPECTED_DEPLOYMENTS

    for dep in deps:
        name = dep['metadata']['name']
        assert dep['spec']['replicas'] == 1
        pod_spec = dep['spec']['template']['spec']
        assert pod_spec.get('automountServiceAccountToken') is False, (
            f'{name} must disable automountServiceAccountToken'
        )
        pod_sc = pod_spec['securityContext']
        assert pod_sc['runAsNonRoot'] is True, f'{name} must runAsNonRoot'
        assert pod_sc['runAsUser'] > 0, f'{name} must use non-zero UID'
        if name in APP_DEPLOYMENTS:
            assert pod_sc['runAsUser'] >= 10000, f'{name} app UID must be >= 10000'
        if name == 'gateway':
            assert pod_sc['runAsUser'] == 10001
            assert pod_sc['runAsGroup'] == 10001
            assert pod_sc['fsGroup'] == 10001
        assert pod_sc['seccompProfile']['type'] == 'RuntimeDefault', (
            f'{name} must use seccomp RuntimeDefault'
        )

        for container in pod_spec['containers']:
            assert container['imagePullPolicy'] == 'IfNotPresent'
            sc = container['securityContext']
            assert sc['allowPrivilegeEscalation'] is False
            assert sc['readOnlyRootFilesystem'] is True
            assert sc['capabilities']['drop'] == ['ALL']
            resources = container['resources']
            assert 'cpu' in resources['requests'] and 'memory' in resources['requests']
            assert 'cpu' in resources['limits'] and 'memory' in resources['limits']


def test_default_deny_all_network_policy_present(rendered_docs):
    netpols = [d for d in rendered_docs if d.get('kind') == 'NetworkPolicy']
    default_deny = [n for n in netpols if n['metadata']['name'] == 'default-deny-all']
    assert len(default_deny) == 1
    assert default_deny[0]['spec']['podSelector'] == {}
    assert set(default_deny[0]['spec']['policyTypes']) == {'Ingress', 'Egress'}
