# Agent Gateway — Zamknięcie Gate 1–5 (2026-12-26)

**Status:** Wszystkie 5 lokalnie weryfikowalnych Gate'ów zaimplementowane i zakomitowane jako osobne, atomowe commity (bez `git push`).  
**Decyzja wdrożeniowa:** **`PRODUCTION NO-GO`** (pozostaje weryfikacja na realnym klastrze: Gate 6 — rzeczywisty IdP/Secret Manager, testy obciążeniowe, backup/restore i DR).

## Zrealizowane Gate'y

| Gate | Commit | Zakres |
|---|---|---|
| **P0.4 baseline** | `aadd622` | Publisher/Worker fencing, `LeaseHeartbeat`, `reconciler/main.py`, `reconciler-role-init`, audyt 4 ryzyk (`70 passed`) |
| **Gate 1** | `9524068` | Asymetryczny OIDC/JWKS (`JWT_JWKS_FILE`/`JWT_JWKS_URL`, `RS256`/`ES256`/`EdDSA`, wymuszone odświeżenie przy nieznanym `kid`, HS256 tylko w dev/test), file-backed Ed25519 keyring + CLI rotacji `rotate_task_context_keys.py`, `POST /tasks/{task_id}/executions/{execution_id}/refresh-context` (`76 passed`) |
| **Gate 2** | `d48f9df` | Handler `external.webhook` z SSRF guardem/allowlistą hostów, nagłówkami `Idempotency-Key` + `X-Fencing-Token`, obsługą `409` (`StaleExecutionLease`) i `5xx`/timeout (`OUTCOME_UNKNOWN` + zamrożone `RESERVED`), audit-only w Reconcilerze oraz `POST /admin/tasks/{task_id}/executions/{execution_id}/resolve` (`77 passed`) |
| **Gate 3** | `317592b` | Nowa migracja `migrations/006_up.sql` / `006_down.sql` (bez zmian w `001`–`005`): trigger blokujący `UPDATE`/`DELETE` na `security_audit`, per-tenant SHA-256 hash-chain (`seq_no`, `prev_hash`, `entry_hash`), tabela `audit_export_checkpoints`, rola `audit_exporter_runtime`, weryfikator i eksporter JSONL (`80 passed`) |
| **Gate 4** | `8b8eaf4` | Instrumentacja `prometheus-client` + `opentelemetry-api` (metryki 1:1 z `prometheus-alerts.yaml`, niska kardynalność bez PII/sekretów), endpoint `GET /metrics`, propagacja W3C `traceparent` przez Gateway → Outbox → Redis Streams → Worker oraz `promtool check rules` / `test rules` (`82 passed`, `promtool`: `SUCCESS`) |
| **Gate 5** | *(bieżący commit)* | Hardened Kustomize base w `deploy/k8s/base/` (Pod Security `restricted`, osobne `ServiceAccount` z `automountServiceAccountToken: false`, non-root `10001`, `readOnlyRootFilesystem: true`, `drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, `default-deny-all` + per-komponent `NetworkPolicy`, `PDB`, szablony `ExternalSecret` bez surowych sekretów) oraz statyczne testy bezpieczeństwa `tests/security/test_k8s_hardening.py` |

## Pozostałe wymagania przed Production GO (Gate 6)
1. Rzeczywisty klaster Kubernetes + CI/CD pipeline + zatwierdzone obrazy podpisane digestem.
2. Produkcyjny dostawca OIDC/JWKS, Secret Manager / `ClusterSecretStore` oraz zautomatyzowana rotacja kluczy Ed25519 i poświadczeń DB.
3. Podłączenie zatwierdzonego backendu OTLP (zamiana eksporterów `debug` w przykładowym `otel-collector.yaml`), SLO i routingu alertów.
4. Testy obciążeniowe, chaos/failover, backup/restore oraz ćwiczenia Disaster Recovery (DR).
5. Walidacja `kubectl kustomize deploy/k8s/base` / `kubeconform` przeciw docelowej wersji klastra.
