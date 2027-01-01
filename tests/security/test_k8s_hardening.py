"""Gate 5 tests: static security hardening checks for deploy/k8s/base/ manifests."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO_ROOT = next(
    (p for p in (Path('/app'), Path(__file__).resolve().parents[2]) if (p / 'deploy' / 'k8s' / 'base').is_dir()),
    Path('.'),
)
K8S_BASE = REPO_ROOT / 'deploy' / 'k8s' / 'base'
PROD_TEMPLATE_DIR = REPO_ROOT / 'deploy' / 'k8s' / 'overlays' / 'prod-template'
IMMUTABLE_IMAGE_RE = re.compile(r'^[^:@]+@sha256:[0-9a-f]{64}$')

FORBIDDEN_STRINGS = (
    'BEGIN PRIVATE KEY',
    'BEGIN RSA PRIVATE KEY',
    'BEGIN EC PRIVATE KEY',
    'dev_only_password',
    'local_admin_only',
)


def _load_all_docs():
    docs = []
    for path in sorted(K8S_BASE.glob('*.yaml')):
        text = path.read_text(encoding='utf-8')
        for forbidden in FORBIDDEN_STRINGS:
            assert forbidden not in text, f'Forbidden secret string {forbidden!r} found in {path.name}'
        for doc in yaml.safe_load_all(text):
            if doc:
                docs.append((path.name, doc))
    return docs


def test_kustomization_includes_all_manifests():
    kustomization = yaml.safe_load((K8S_BASE / 'kustomization.yaml').read_text(encoding='utf-8'))
    listed = set(kustomization['resources'])
    actual = {p.name for p in K8S_BASE.glob('*.yaml') if p.name != 'kustomization.yaml'}
    assert listed == actual


def test_namespace_enforces_restricted_pod_security():
    docs = [d for _, d in _load_all_docs() if d.get('kind') == 'Namespace']
    assert len(docs) == 1
    labels = docs[0]['metadata']['labels']
    assert labels['pod-security.kubernetes.io/enforce'] == 'restricted'
    assert labels['pod-security.kubernetes.io/audit'] == 'restricted'
    assert labels['pod-security.kubernetes.io/warn'] == 'restricted'


def test_service_accounts_disable_token_automount():
    sas = [d for _, d in _load_all_docs() if d.get('kind') == 'ServiceAccount']
    names = {sa['metadata']['name'] for sa in sas}
    assert {
        'gateway-sa',
        'gateway-admin-sa',
        'publisher-sa',
        'worker-sa',
        'reconciler-sa',
        'audit-exporter-sa',
    }.issubset(names)
    for sa in sas:
        assert sa.get('automountServiceAccountToken') is False


def test_deployments_are_strictly_hardened():
    deps = [d for _, d in _load_all_docs() if d.get('kind') == 'Deployment']
    assert {d['metadata']['name'] for d in deps} == {
        'gateway',
        'gateway-admin',
        'publisher',
        'worker',
        'reconciler',
    }
    for dep in deps:
        pod_spec = dep['spec']['template']['spec']
        assert pod_spec.get('automountServiceAccountToken') is False
        pod_sc = pod_spec['securityContext']
        assert pod_sc['runAsNonRoot'] is True
        assert pod_sc['runAsUser'] >= 10000
        assert pod_sc['seccompProfile']['type'] == 'RuntimeDefault'

        for container in pod_spec['containers']:
            sc = container['securityContext']
            assert sc['allowPrivilegeEscalation'] is False
            assert sc['readOnlyRootFilesystem'] is True
            assert sc['capabilities']['drop'] == ['ALL']
            resources = container['resources']
            assert 'cpu' in resources['requests'] and 'memory' in resources['requests']
            assert 'cpu' in resources['limits'] and 'memory' in resources['limits']


def test_network_policies_default_deny_and_external_secrets_only():
    docs = [d for _, d in _load_all_docs()]
    assert not [d for d in docs if d.get('kind') == 'Secret'], 'Raw Secret manifests must not be committed'

    netpols = [d for d in docs if d.get('kind') == 'NetworkPolicy']
    default_deny = [n for n in netpols if n['metadata']['name'] == 'default-deny-all']
    assert len(default_deny) == 1
    assert default_deny[0]['spec']['podSelector'] == {}
    assert set(default_deny[0]['spec']['policyTypes']) == {'Ingress', 'Egress'}

    ext_secrets = {d['metadata']['name'] for d in docs if d.get('kind') == 'ExternalSecret'}
    assert {
        'gateway-db-secret',
        'gateway-admin-db-secret',
        'gateway-task-context-signing-keyring',
        'worker-db-secret',
        'worker-task-context-public-keys',
        'publisher-db-secret',
        'reconciler-db-secret',
        'audit-exporter-secret',
    }.issubset(ext_secrets)


def test_audit_exporter_cronjob_is_strictly_hardened():
    cronjobs = [d for _, d in _load_all_docs() if d.get('kind') == 'CronJob']
    assert len(cronjobs) == 1
    cj = cronjobs[0]
    assert cj['metadata']['name'] == 'audit-exporter'
    assert cj['spec']['concurrencyPolicy'] == 'Forbid'
    pod_spec = cj['spec']['jobTemplate']['spec']['template']['spec']
    assert pod_spec['serviceAccountName'] == 'audit-exporter-sa'
    assert pod_spec['automountServiceAccountToken'] is False
    pod_sc = pod_spec['securityContext']
    assert pod_sc['runAsNonRoot'] is True
    assert pod_sc['runAsUser'] >= 10000
    assert pod_sc['seccompProfile']['type'] == 'RuntimeDefault'
    container = pod_spec['containers'][0]
    sc = container['securityContext']
    assert sc['allowPrivilegeEscalation'] is False
    assert sc['readOnlyRootFilesystem'] is True
    assert sc['capabilities']['drop'] == ['ALL']


def test_network_policy_egress_rules_have_explicit_to_selectors():
    required_private_excepts = {
        '10.0.0.0/8',
        '172.16.0.0/12',
        '192.168.0.0/16',
        '169.254.0.0/16',
    }
    netpols = [d for _, d in _load_all_docs() if d.get('kind') == 'NetworkPolicy']
    scoped = [n for n in netpols if n['metadata']['name'] != 'default-deny-all']
    assert {n['metadata']['name'] for n in scoped} == {
        'gateway-netpol',
        'gateway-admin-netpol',
        'publisher-netpol',
        'worker-netpol',
        'reconciler-netpol',
        'audit-exporter-netpol',
    }
    for np in scoped:
        name = np['metadata']['name']
        egress_rules = np['spec'].get('egress') or []
        assert egress_rules, f'{name} must define explicit egress rules'
        for idx, rule in enumerate(egress_rules):
            targets = rule.get('to')
            assert isinstance(targets, list) and targets, (
                f'{name} egress[{idx}] must include non-empty to: selectors'
            )
            for target in targets:
                ip_block = target.get('ipBlock')
                if ip_block and ip_block.get('cidr') == '0.0.0.0/0':
                    excepts = set(ip_block.get('except') or [])
                    assert required_private_excepts.issubset(excepts), (
                        f'{name} egress[{idx}] 0.0.0.0/0 ipBlock must exclude {sorted(required_private_excepts)}'
                    )


def test_prod_template_pins_all_images_by_immutable_sha256_digest():
    if shutil.which('kubectl') is None:
        pytest.skip('kubectl is not installed in this environment')
    proc = subprocess.run(
        ['kubectl', 'kustomize', str(PROD_TEMPLATE_DIR)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f'kubectl kustomize prod-template failed: {proc.stderr}'
    docs = [doc for doc in yaml.safe_load_all(proc.stdout) if doc]
    deps = {d['metadata']['name']: d for d in docs if d.get('kind') == 'Deployment'}
    assert set(deps) == {'gateway', 'gateway-admin', 'publisher', 'worker', 'reconciler'}
    cronjobs = {d['metadata']['name']: d for d in docs if d.get('kind') == 'CronJob'}
    assert set(cronjobs) == {'audit-exporter'}
    for name, cj in cronjobs.items():
        for container in cj['spec']['jobTemplate']['spec']['template']['spec']['containers']:
            image = container['image']
            assert 'replace-me' not in image, f'{name} image must not use replace-me: {image}'
            assert ':latest' not in image, f'{name} image must not use :latest: {image}'
            assert IMMUTABLE_IMAGE_RE.match(image), (
                f'{name} image must be pinned by @sha256:<64-hex>: {image}'
            )
    for name, dep in deps.items():
        for container in dep['spec']['template']['spec']['containers']:
            image = container['image']
            assert 'replace-me' not in image, f'{name} image must not use replace-me: {image}'
            assert ':latest' not in image, f'{name} image must not use :latest: {image}'
            assert IMMUTABLE_IMAGE_RE.match(image), (
                f'{name} image must be pinned by @sha256:<64-hex>: {image}'
            )
        if name in {'publisher', 'worker'}:
            envs = {
                e['name']: e.get('value')
                for e in dep['spec']['template']['spec']['containers'][0].get('env') or []
            }
            assert envs.get('REDIS_REQUIRE_TLS') == '1', f'{name} must enforce REDIS_REQUIRE_TLS=1'


def test_python_lockfiles_contain_sha256_hashes():
    lockfiles = [
        REPO_ROOT / 'requirements-gateway.lock.txt',
        REPO_ROOT / 'agent_gateway_p02' / 'agent_gateway_p01' / 'requirements-worker.lock.txt',
    ]
    for lockfile in lockfiles:
        if not lockfile.is_file():
            pytest.skip(f'Lockfile not copied into container context: {lockfile}')
        text = lockfile.read_text(encoding='utf-8')
        assert '--hash=sha256:' in text, f'{lockfile.name} must contain SHA-256 hashes'
        pkg_blocks = []
        current = None
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith('#'):
                continue
            if '==' in stripped and not stripped.startswith('--hash='):
                current = [stripped]
                pkg_blocks.append(current)
            elif current is not None:
                current.append(stripped)
        assert pkg_blocks, f'{lockfile.name} contains no pinned packages'
        for block in pkg_blocks:
            joined = ' '.join(block)
            assert '--hash=sha256:' in joined, f'Missing --hash=sha256: for package {block[0]} in {lockfile.name}'


def test_vault_eso_overlay_replaces_placeholder_secret_store():
    if shutil.which('kubectl') is None:
        pytest.skip('kubectl is not installed in this environment')
    overlay_dir = REPO_ROOT / 'deploy' / 'k8s' / 'overlays' / 'vault-eso'
    proc = subprocess.run(
        ['kubectl', 'kustomize', str(overlay_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f'kubectl kustomize vault-eso failed: {proc.stderr}'
    assert 'replace-me-cluster-secret-store' not in proc.stdout
    docs = [doc for doc in yaml.safe_load_all(proc.stdout) if doc]
    stores = [d for d in docs if d.get('kind') == 'ClusterSecretStore']
    assert len(stores) == 1
    assert stores[0]['metadata']['name'] == 'vault-backend'
    ext_secrets = [d for d in docs if d.get('kind') == 'ExternalSecret']
    assert len(ext_secrets) >= 7
    for es in ext_secrets:
        assert es['spec']['secretStoreRef']['name'] == 'vault-backend'
        assert es['spec']['secretStoreRef']['kind'] == 'ClusterSecretStore'


def test_base_gateway_and_admin_are_physically_isolated():
    docs = [d for _, d in _load_all_docs()]
    gw = next(d for d in docs if d.get('kind') == 'Deployment' and d['metadata']['name'] == 'gateway')
    gw_container = gw['spec']['template']['spec']['containers'][0]
    gw_envs = {e['name']: e for e in gw_container['env']}
    assert 'GATEWAY_DATABASE_URL' in gw_envs
    assert 'GATEWAY_ADMIN_DATABASE_URL' not in gw_envs
    assert gw_envs['JWT_AUDIENCE']['value'] == 'agent-gateway-api'
    assert {p['containerPort'] for p in gw_container['ports']} == {8000, 9090}
    gw_volumes = {v['name']: v for v in gw['spec']['template']['spec']['volumes']}
    assert gw_volumes['signing-keyring']['secret']['defaultMode'] == 0o440

    admin = next(
        d for d in docs if d.get('kind') == 'Deployment' and d['metadata']['name'] == 'gateway-admin'
    )
    assert admin['spec']['template']['spec']['serviceAccountName'] == 'gateway-admin-sa'
    admin_container = admin['spec']['template']['spec']['containers'][0]
    admin_envs = {e['name']: e for e in admin_container['env']}
    assert 'GATEWAY_ADMIN_DATABASE_URL' in admin_envs
    assert 'GATEWAY_DATABASE_URL' not in admin_envs
    assert admin_envs['GATEWAY_ADMIN_DATABASE_URL']['valueFrom']['secretKeyRef'] == {
        'name': 'gateway-admin-db-secret',
        'key': 'admin_database_url',
    }
    assert admin_envs['JWT_AUDIENCE']['value'] == 'agent-gateway-admin-api'
    assert {p['containerPort'] for p in admin_container['ports']} == {8000, 9090}
    admin_volumes = {v['name'] for v in admin['spec']['template']['spec']['volumes']}
    assert 'signing-keyring' not in admin_volumes

    gw_es = next(
        d for d in docs
        if d.get('kind') == 'ExternalSecret' and d['metadata']['name'] == 'gateway-db-secret'
    )
    assert {item['secretKey'] for item in gw_es['spec']['data']} == {'database_url'}
    admin_es = next(
        d for d in docs
        if d.get('kind') == 'ExternalSecret' and d['metadata']['name'] == 'gateway-admin-db-secret'
    )
    assert {item['secretKey'] for item in admin_es['spec']['data']} == {'admin_database_url'}

    admin_np = next(
        d for d in docs
        if d.get('kind') == 'NetworkPolicy' and d['metadata']['name'] == 'gateway-admin-netpol'
    )
    ingress_map = {}
    for rule in admin_np['spec']['ingress']:
        ns = rule['from'][0]['namespaceSelector']['matchLabels']['kubernetes.io/metadata.name']
        ports = {p['port'] for p in rule['ports']}
        ingress_map[ns] = ports
    assert ingress_map == {'ops-admin': {8000}, 'monitoring': {9090}}
    for rule in admin_np['spec']['egress']:
        for target in rule['to']:
            assert 'ipBlock' not in target, 'gateway-admin must not have wildcard 0.0.0.0/0 egress'

    cj = next(d for d in docs if d.get('kind') == 'CronJob' and d['metadata']['name'] == 'audit-exporter')
    cj_container = cj['spec']['jobTemplate']['spec']['template']['spec']['containers'][0]
    assert '--ensure-bucket' not in (cj_container.get('args') or [])
    cj_envs = {e['name']: e.get('value') for e in cj_container.get('env') or []}
    assert cj_envs.get('AUDIT_WORM_ENSURE_BUCKET') is None
