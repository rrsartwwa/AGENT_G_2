#!/usr/bin/env bash
set -euo pipefail

NS="${NAMESPACE:-agent-gateway}"
TMPDIR_KEYS="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_KEYS"' EXIT

echo "[bootstrap] Generating ephemeral Ed25519 task-context keyring..."
docker run --rm \
  -v "$TMPDIR_KEYS:/out" \
  --entrypoint python \
  agent_gateway_p01-gateway:latest \
  -c "
import json
from agent_gateway.context_signer import generate_ed25519_keypair
priv, pub = generate_ed25519_keypair()
kid = 'kind-local-k1'
open('/out/signing_keyring.json', 'w').write(json.dumps({'active_kid': kid, 'keys': {kid: priv}}))
open('/out/public_keyring.json', 'w').write(json.dumps({'keys': {kid: pub}}))
"

kubectl apply -f deploy/k8s/base/namespace.yaml

kubectl create secret generic postgres-local-secret \
  -n "$NS" \
  --from-literal=postgres_password='local_admin_only' \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl create secret generic gateway-db-secret \
  -n "$NS" \
  --from-literal=database_url='postgresql://gateway_runtime:dev_only_password@postgres:5432/gateway' \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl create secret generic gateway-task-context-signing-keyring \
  -n "$NS" \
  --from-file=signing_keyring.json="$TMPDIR_KEYS/signing_keyring.json" \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl create secret generic worker-db-secret \
  -n "$NS" \
  --from-literal=database_url='postgresql://worker_runtime:worker_dev_only_password@postgres:5432/gateway' \
  --from-literal=redis_url='redis://redis:6379/0' \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl create secret generic worker-task-context-public-keys \
  -n "$NS" \
  --from-file=public_keyring.json="$TMPDIR_KEYS/public_keyring.json" \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl create secret generic publisher-db-secret \
  -n "$NS" \
  --from-literal=database_url='postgresql://publisher_runtime:publisher_dev_only_password@postgres:5432/gateway' \
  --from-literal=redis_url='redis://redis:6379/0' \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl create secret generic reconciler-db-secret \
  -n "$NS" \
  --from-literal=database_url='postgresql://reconciler_runtime:reconciler_dev_only_password@postgres:5432/gateway' \
  --dry-run=client -o yaml | kubectl apply -f -

echo "[bootstrap] Ephemeral local secrets applied to namespace '$NS'."
