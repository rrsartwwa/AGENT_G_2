# Raport z audytu architektury i bezpieczeństwa — Agent Gateway

> **Decyzja wdrożeniowa:** **`STAGING / PRE-PROD READY`** *(zweryfikowany w GitHub Actions 5/5 PASS na `main` @ `3ab345e`, w tym 6 niezależnych binarek distroless Rust, kolejka operatorska `ops-ui`, per-replica rate limiter, `args_hash`, współdzielony `agent-redis-resp`, profile K8s `base/` oraz alerty PromQL zweryfikowane przez `promtool`; **`PRODUCTION NO-GO`** do czasu domknięcia Cloud/Prod Hand-off Checklist dla Etapu R10 w sekcji 4)*
> **Data aktualizacji:** `2026-12-31` (`main` @ `3ab345e`, tag `gateway-r9-k8s-base-and-alerts`; osobna gałąź testbedu `feat/sandbox-testbed` @ `ab2eef2` nie jest scalana do `main`)
> **Dokumenty referencyjne:** [AGENTS.md](../../AGENTS.md), [threat-model.md](../security/threat-model.md), [dr-and-load-report.md](../operations/dr-and-load-report.md)

---

## 1. Streszczenie wykonawcze

W ramach sekwencji utwardzania `feat/pre-prod-hardening` (WIP = 1, 9 osobnych commitów) **domknięto wszystkie 6 blokerów P0** na poziomie kodu, manifestów Kubernetes oraz lokalnych odpowiedników self-hosted (`Redis 7 TLS/ACL`, `MinIO S3 Object Lock`, `Dex OIDC`, `HashiCorp Vault KV v2`), a także **4 priorytetowe ryzyka P1** (`P1-01`, `P1-02`, `P1-03`, `P1-05`).

### Historia commitów na `feat/pre-prod-hardening` (nad `eb75a75`)

| Commit | Zakres |
| --- | --- |
| `0b7d09a` | **`P0-03`**: pinning IP przeciw DNS rebinding w `external.webhook` (`_PinnedHTTPConnection`/`_PinnedHTTPSConnection` + TLS SNI, zero drugiego `getaddrinfo`) + jawne selektory `to:` w 4 `NetworkPolicy` |
| `7784ca0` | **`P0-05`**: Redis 7 TLS + ACL (`default off`, `publisher` vs `worker`), `prod-template` `@sha256:`, hash-locked `requirements-*.lock.txt` (`--require-hashes`) + `pip-audit` clean |
| `02a367d` | **`P0-02`**: usunięcie `debug` exportera z `otel-collector.yaml` → mTLS OTLP, OTel SDK/OTLP/HTTP (Python + Rust), `/metrics` na porcie `9090` w usługach tła, ciągłość `traceparent` E2E |
| `b81cd10` | **`P0-04`**: `audit_exporter` runtime/CLI, `Dockerfile.audit-exporter`, K8s `CronJob`/SA/`NetworkPolicy`/`ExternalSecret`, live **MinIO S3 Object Lock (`COMPLIANCE`)** + detekcja *tail truncation* i *history rewrite* |
| `f0666a9` | **`P0-01`**: `https://` + blokada `3xx` dla `JWT_JWKS_URL`, obowiązkowe `iss`/`aud` w HS256 (Python + Rust), overlay `vault-eso` (`ClusterSecretStore`), live **Dex `v2.41.1`** + **Vault `1.18`** + rotacja Ed25519 bez przestoju |
| `80bbc82` | **`P1-01`**: dedykowana rola `gateway_admin_runtime` (`010_gateway_admin_role.sql`) dla `/admin/.../resolve`, `REVOKE` nadmiarowych `UPDATE` z `gateway_runtime` |
| `a357980` | **`P1-02`**: deduplikacja alertów `reconciler.outcome_unknown_requires_operator` po `(execution_id, fencing_token)` |
| `6500e29` | **`P1-03`**: `psycopg_pool.ConnectionPool` w FastAPI `PostgresGatewayStore` (+2,97× RPS na `POST /tasks`, transakcyjny reset `SET LOCAL app.tenant_id`) |
| `9d73318` | **`P1-05`**: pełny schemat `GET /audit` + kursorowa paginacja `after_seq`/`limit` (`ORDER BY seq_no ASC`) w Pythonie i Ruście |

### Aktualizacja R4 — Opcja A+ (`6c94750`) oraz fizyczny split Rust `runtime` / `admin` (`d6630cb`)

- **Opcja A+ (`3f68da6`..`6c94750`, tag `gateway-r3-option-a-plus-merge-ready`):**
  - Allowlista maszyny stanów (`PENDING`, `QUEUED`, `RUNNING`, `RETRY_WAIT`) obejmująca `OUTCOME_UNKNOWN` i `TIMED_OUT` w Pythonie, Ruście i `store.py`; utwardzenie `reschedule_due` w Workerze (sprawdzenie statusu zadania + `next_attempt_at <= now()` + podbicie `fencing_token`).
  - Atomowy audyt `policy.allowed` wewnątrz transakcji `queue_tool_execution` + *fail-closed* `503` dla `policy.denied`.
  - Walidacja regex nazw `tool`/`action`, zawężenie `permissions` w `AGW-Task+JWT` do `["tools:execute", "tool:{tool}"]`, wstępny check `used_tool_calls >= max_tool_calls`.
  - Trójstanowa flaga `--ensure-bucket` + `verify_worm_bucket()` w `audit_exporter` (`ObjectLockEnabled`, `versioning`, opcjonalna retencja `COMPLIANCE`).
- **Commit 0 (`b1220ce`) + Fizyczny split Rust (`d6630cb`, gałąź `feat/rust-gateway-admin-split`):**
  - Ścisła weryfikacja `current_user`, `session_user`, braku `rolsuper`/`rolbypassrls` oraz braku członkostwa w roli przeciwnej; kanoniczna kolejność blokad `tasks` → `tool_executions` (usunięte wszystkie `FOR UPDATE OF e, t`).
  - Wzajemnie wykluczające się feature flagi Cargo (`runtime` vs `admin`, `compile_error!` przy obu) oraz dwie osobne binarki distroless (`agent-gateway` + `agent-gateway-admin`, `Dockerfile.gateway-rust` + `Dockerfile.gateway-admin-rust`), osobny listener `/metrics` na `:9090` w obu binarkach, niewymienne audience JWT (`agent-gateway-api` vs `agent-gateway-admin-api`), wycięte moduły `context_signer`/`policy` z binarki `admin`.
  - Idempotentny grant `docker/011_gateway_admin_cancel_grant.sql` (`UPDATE (status, cancel_requested_at, updated_at) ON tasks TO gateway_admin_runtime`) oraz bezpośrednia terminalizacja `PENDING`/`QUEUED` → `CANCELLED` dla zadań bez aktywnych wykonań.
  - Fizyczna separacja w K8s (`gateway-admin-sa`, `gateway-admin-db-secret`, `gateway-admin-netpol`: `ops-admin:8000`, `monitoring:9090`, bez `ingress-system` i bez `0.0.0.0/0` egress; `gateway-db-secret` bez `admin_database_url`; `signing-keyring` `defaultMode: 0440` wyłącznie w `gateway`).
  - **Zweryfikowane lokalnie (`PASS`):** `cargo clippy --offline --all-targets -- -D warnings` + `cargo test --offline` dla `--features runtime` (`16 passed`) i `--features admin` (`9 passed`), `MUTUAL_EXCLUSION_OK`, `kubectl kustomize` na 5 overlayach (`ALL_5_OVERLAYS_OK`), `011` 2× idempotentnie na PG16 (`GRANT_011_IDEMPOTENT_OK`), live PG16 `r2_postgres_e2e` (`1.81s`) + `r3_admin_e2e` (`0.36s`), Docker Compose `pytest` (`122 passed, 15 skipped`) oraz pełny smoke test na **`kind` + Cilium `1.16.5`** (`7/7 Running` pod PSA `restricted`, `OPS_ADMIN_E2E_OK`, `MONITORING_NETPOL_OK`, `INGRESS_NETPOL_OK`, `RUNTIME_TO_ADMIN_BLOCKED_OK`, `ADMIN_EGRESS_BLOCKED_OK`, `DB_VERIFY|CANCELLED|0.000000`).

### Aktualizacja R5 — Pełny Cargo Workspace (6 binarek Rust), HitL, `ops-ui` oraz B1 (`4401d19..8680881`)

- **B1 (`4401d19`, P1 security hardening):** bounded OTLP `mpsc` + CA cert + Python `shutdown()`, JWKS singleflight + limit 1 MiB / 64 klucze / odrzucanie duplikatów `kid` + stale-cache grace, `cost_usd` na `Decimal` (skala `<= 6`, odrzucanie `NaN`/`Inf`/`-0`) + kanoniczny hash `v2:` (dual-read).
- **B2 (`8b9db2c`, Human-in-the-Loop):** migracja `migrations/008_up.sql`/`008_down.sql` (`tenant_tool_policies.requires_approval`, `tool_executions.{approved_by, approved_at, approval_reason}`), idempotentny grant `docker/012_gateway_admin_hitl_grant.sql`, stan `AWAITING_APPROVAL` bez wpisu w `outbox_events` oraz endpointy `POST /admin/tasks/{id}/executions/{id}/approve` i `/reject` (z `409 Conflict` przy powtórzeniu).
- **B3 (`6fa9ae0`, stały Operator UI `ops-ui/`):** zero-dependency serwer stdlib w izolowanym namespace `ops-admin` (`deploy/k8s/ops-ui/`), PSA `restricted`, strict CSP bez `unsafe-inline`, blokada przekierowań `3xx`, brak sekretów w obrazie i manifestach (`tests/security/test_ops_ui.py`).
- **C1–C4 (`04aa7f8..8680881`, tag `gateway-r5-full-rust-workspace-verified`):** pełna konsolidacja usług tła w jednym Rust Cargo workspace (`agent-gateway/Cargo.toml`, **zero nowych zewnętrznych crate'ów**, 100% offline build, 6 distroless binarek `nonroot` `USER 10001:10001`):
  - `agent-gateway` (`runtime`), `agent-gateway-admin` (`admin`), `agent-publisher` (`Dockerfile.publisher-rust`), `agent-reconciler` (`Dockerfile.reconciler-rust`), `agent-audit-exporter` (`Dockerfile.audit-exporter-rust`), `agent-worker` (`Dockerfile.worker-rust`).
  - Zweryfikowane live E2E przeciwko PG16 + Redis 7 pod rolami least-privilege (`gateway_runtime`, `gateway_admin_runtime`, `publisher_runtime`, `reconciler_runtime`, `audit_exporter_runtime`, `worker_runtime`).
- **Osobna gałąź testbedu (nie scalana do `main`):** `feat/sandbox-testbed` @ `ab2eef2` (tag `gateway-r5-sandbox-testbed-verified`) zawiera izolowany Compose sandbox 100% Rust (5 usług Rust = ~12,5 MiB RAM łącznie), 4 tory E2E, Playwright E2E, 1-klik Test UI oraz statycznie zwalidowany overlay 32 GB Intel (`NOT RUN` runtime na x86_64).

### Aktualizacja R6–R9 — Konsolidacja CI, Kolejka `ops-ui`, Utwardzanie P1, Rate Limiter, `args_hash`, `agent-redis-resp`, K8s `base/` i PromQL (`b38597c..3ab345e`)

| Etap | PR / Commit źródłowy | Merge commit (`main`) | Opublikowany tag (`origin` + lokalnie) | Zakres dostarczony i zweryfikowany |
| --- | --- | --- | --- | --- |
| **R6** | PR #1 (`2c4aac4`) | `b38597c` | `gateway-r6-ci-main-consolidated` | Deterministyczny workflow `.github/workflows/ci-rust-workspace.yml` (`rustc 1.98.1`, `Swatinem/rust-cache`, `fmt`/`clippy`/`test`, test `compile_error!` dla `runtime,admin`, live PG16 + Redis 7 z `RLS_TEST_DSN` + 6/6 live Rust E2E + 6 overlayów `kubectl kustomize`). |
| **R7** | PR #2 (`d9c6030`) | `e2cfae2` | `gateway-r7-ops-queue-hardened` | Kolejka decyzji `GET /admin/executions` (RLS, `created_at ASC`, `400` na błędne query, sanityzacja UTF-8 `last_error`) + tabela **Pending Decisions Queue** w `ops-ui` (wyłącznie DOM API, strict CSP); migracja `009_up.sql`/`009_down.sql` + **`P1-04`** (wyścigowo bezpieczny hash `create_task` → `409 Conflict`); **`P1-07`** (`JWT_JWKS_ALLOWED_HOSTS` + `redirect::Policy::none()`); dynamiczne `tenant_tool_policies` fail-closed z bezwzględnym pierwszeństwem twardej denylisty. |
| **R8** | PR #3 (`4cfccb1`) | `77a7f2e` | `gateway-r8-rate-limit-args-hash-resp2` | Per-replica bounded rate limiter w `agent-gateway` (`runtime`, czysty `std`, LRU/TTL przy `RATE_LIMIT_MAX_ENTRIES=10000`, `429` + `Retry-After >= 1`, `agent_gateway_rate_limited_total` bez etykiet wysokiej kardynalności); `AGW-Task+JWT` `args_hash` (`v2:<sha256_hex>` na `request_payload`, `REQUIRE_ARGS_HASH` dual-read w `agent-worker`); współdzielony crate `crates/agent-redis-resp` (~840 LOC duplikacji usunięte z `publisher`/`worker`, zero nowych zewnętrznych zależności w `Cargo.lock`). |
| **R9** | PR #4 (`41f6d0b`) | `3ab345e` | `gateway-r9-k8s-base-and-alerts` | Profil zasobów distroless Rust w `deploy/k8s/base/{deployments,cronjobs}.yaml` (`requests: 25m / 16Mi`, `limits: 64Mi–128Mi`, `RATE_LIMIT_*` wyłącznie w `gateway`, `REQUIRE_ARGS_HASH` wyłącznie w `worker`); `pdb.yaml` wyłącznie dla 4 deploymentów z `replicas: 2` (bez `reconciler=1`); 4 nowe alerty PromQL oparte o `sum(increase(...[15m])) > 0` (`AgentGatewayOutcomeUnknown`, `AgentGatewayBudgetDrift`, `AgentGatewayOutboxDead`, `AgentGatewayRateLimited`) + deterministyczne testy *firing* / *auto-clear* w `prometheus-alerts.test.yaml`. |

---

## 2. Status blokerów P0 oraz wybranych ryzyk P1

| ID | Status | Dowód weryfikacji |
| --- | --- | --- |
| **P0-01** | **CLOSED (STAGING / PRE-PROD)** | `test_jwks_url_rejects_plaintext_http_by_default`, `test_hs256_requires_issuer_and_audience`, Rust `auth::tests`, `test_vault_eso_overlay_replaces_placeholder_secret_store`, live Dex + Vault KV v2 rotation (`PASS`) |
| **P0-02** | **CLOSED (STAGING / PRE-PROD)** | `test_otel_collector_config_has_no_debug_exporter_and_requires_tls`, `test_traceparent_continuity_gateway_publisher_worker`, `test_background_services_expose_prometheus_metrics_endpoint`, Rust `telemetry::tests`, `pip-audit` clean (`PASS`) |
| **P0-03** | **CLOSED (STAGING / PRE-PROD)** | `test_webhook_dns_rebinding_uses_pinned_ip_without_second_lookup`, `test_pinned_https_connection_uses_sni_hostname_on_pinned_ip`, `test_network_policy_egress_rules_have_explicit_to_selectors` (`PASS`) |
| **P0-04** | **CLOSED (STAGING / PRE-PROD)** | `Dockerfile.audit-exporter`, `CronJob/audit-exporter`, live MinIO S3 Object Lock `COMPLIANCE` (`HTTP 400 InvalidRequest: Object is WORM protected`), detekcja *tail truncation* i *history rewrite* (`PASS`) |
| **P0-05** | **CLOSED (STAGING / PRE-PROD)** | Live Redis 7 TLS + ACL (`tests-redis-tls`: `8 passed`), `test_prod_template_pins_all_images_by_immutable_sha256_digest`, `test_python_lockfiles_contain_sha256_hashes`, `pip-audit` clean (`PASS`) |
| **P0-06** | **CLOSED** | `cancel_task` guard `409` (`FOR UPDATE`) + *fail-closed* `audit_event` (sanityzowany `503`), regresja `r2_postgres_e2e` (`PASS`) |
| **P1-01** | **CLOSED** | `test_p1_01_gateway_runtime_revoked_admin_resolve_grants` + live `r2_postgres_e2e` z `GATEWAY_ADMIN_DATABASE_URL` (`PASS`) |
| **P1-02** | **CLOSED** | `test_p1_02_reconciler_deduplicates_outcome_unknown_alerts` (`1` → `0`, brak duplikatów w `security_audit`, `PASS`) |
| **P1-03** | **CLOSED** | `test_p1_03_postgres_store_uses_connection_pool` (reuse PID, `app.tenant_id` reset do `NULL`, `POST /tasks` FastAPI `189,75 → 563,26 RPS`, `PASS`) |
| **P1-04** | **CLOSED (R7)** | Migracja `009_up.sql` (`tasks.create_request_hash`) + wyścigowo bezpieczne `ON CONFLICT DO NOTHING` → `SELECT` → `409 Conflict` przy niezgodności hasha (`r2_postgres_e2e` + `store::memory::tests`, `PASS`) |
| **P1-05** | **CLOSED** | `test_p1_05_audit_pagination_and_full_schema` + Rust `list_audit_page` (`PASS`, pełny parytet JSON `GET /audit`) |
| **P1-06** | **CLOSED (R4 / R8)** | Zawężenie `permissions` w `AGW-Task+JWT` do `["tools:execute", "tool:{tool}"]` (R4) + kryptograficzne wiązanie `args_hash` `v2:SHA-256` z przełącznikiem `REQUIRE_ARGS_HASH` (R8, `worker_e2e` + `task_context::tests`, `PASS`) |
| **P1-07** | **CLOSED (R7)** | `JWT_JWKS_ALLOWED_HOSTS` z normalizacją `Url::host_str()` + `reqwest::redirect::Policy::none()` (`auth::tests`, `PASS`) |

### Nadal otwarte ryzyka średnie / backlog po R9
- **`P1-08`** (`Decimal` + `used_tool_calls < max_tool_calls` w Python admission — w warstwie Rust już domknięte), **`P1-10`** (atomowość `execute_tool` + `RETURNING id` w Python `cancel_task`), **`P1-11`** (backfill `006_up.sql` na niepustej DB), **`P2-01..P2-09`** (w tym brak RLS na katalogowej tabeli `tenants`).
- **Zamrożony backlog opcjonalny (po R9):** lokalny benchmark `k6` (2-fazowy profil + dowód `429`/izolacji), `ToolHandler` + per-host circuit breaker w `agent-worker` (3-stanowy `std`, `CB_MAX_HOSTS=1000`, fail-fast `RETRY_WAIT` w stanie `Open` przy zachowaniu `OUTCOME_UNKNOWN` dla wysłanych żądań `external.webhook`).

---

## 3. Wynik bramki końcowej (stan R9 — `main` @ `3ab345e`)

```text
Zakres: Konsolidacja serii R6–R9 na main @ 3ab345e (tagi R6–R9 opublikowane na origin)
Kontrole bezpieczeństwa: PASS (migracje 001–009 i role 002–012 spójne; brak sekretów w Git; 100% --offline Cargo build na rustc 1.98.1 bez nowych zależności; Trivy security-scan PASS)
Testy (GitHub Actions PR #4 + post-merge CI main run 53014260033): 5/5 PASS
  - Python pytest -q -rs (tests/security + p0_tests): 138 passed, 5 skipped, 0 failed (14/14 test_rls.py, test_ops_ui.py, test_p1_hygiene.py, test_k8s_hardening.py, test_k8s_rust_overlay.py; 5 skipped wyłącznie dla profili WORM, Dex/Vault i Redis TLS)
  - Rust cargo fmt --check, mutual-exclusion compile_error! (runtime,admin), clippy -D warnings, unit tests (wszystkie 7 crate'ów w tym agent-redis-resp): PASS
  - 6/6 live Rust E2E na PG16 + Redis 7 (zero cichych pominięć): r2_postgres_e2e, r3_admin_e2e, publisher_e2e, reconciler_e2e, audit_exporter_e2e, worker_e2e — każdy 1 passed
  - Validate Agent Gateway Observability: promtool check rules (9 reguł) + promtool test rules (firing + 15m auto-clear) + otelcol-contrib validate + Trivy security-scan: PASS
  - Validate Kubernetes Kustomize overlays (6/6 overlayów main: base, ops-ui, kind-local, kind-rust, prod-template, vault-eso): PASS
  NOT RUN w CI: zewnętrzne profile WORM/Dex/Vault/Redis-TLS (zweryfikowane wcześniej lokalnie w Docker Compose) oraz długotrwały k6 na klastrze docelowym
Wynik: STAGING / PRE-PROD READY (PRODUCTION NO-GO do czasu wykonania Etapu R10 z sekcji 4)
```

---

## 4. Cloud / Prod Hand-off Checklist — Etap R10 (wymagane przed `PRODUCTION GO`)

1. **Zarządzany IdP OIDC/JWKS + Secret Manager/KMS/HSM:** podpiąć produkcyjnego dostawcę OIDC po `https://` z jawną allowlistą `JWT_JWKS_ALLOWED_HOSTS` (osobne audience `runtime` vs `admin`), zastąpić deweloperski Vault w `vault-eso` produkcyjnym backendem KMS/Vault HA (`ClusterSecretStore`) z automatyczną rotacją kluczy Ed25519 i ról DB.
2. **Zarządzany Redis 7 z TLS (`rediss://`) i ACL:** używać wyłącznie `rediss://` z rozdzielonymi ACL (`publisher` vs `worker`, zero `REDIS_REQUIRE_TLS=0` poza `kind-local`) i zaliczyć `tests/security/test_redis_tls_acl.py` na środowisku docelowym.
3. **Zewnętrzny S3 Object Lock WORM (`COMPLIANCE`):** uruchomić `CronJob/audit-exporter` przeciwko produkcyjnemu bucketowi S3 Object Lock z niezależnym IAM i zaliczyć `tests/security/test_audit_worm.py`.
4. **Sieć i telemetria produkcyjna:** zweryfikować default-deny `NetworkPolicy` na docelowym CNI (np. Cilium), uruchomić OTel Collector z mTLS bez `debug`, podpiąć Prometheus scrape `:9090` i skalibrować progi alertów (w tym `AgentGatewayRateLimited`) wobec zatwierdzonych SLO.
5. **CI/CD Supply Chain i rollout `args_hash`:** budować obrazy release z generowaniem SBOM, podpisem Cosign, skanem Trivy i przypięciem wszystkich 6 obrazów po niezmiennym digestcie `@sha256:` w `prod-template`; po pełnym wdrożeniu przełączyć `REQUIRE_ARGS_HASH="true"` w `worker` (domknięcie rolloutu *dual-read*).
6. **PostgreSQL 16 HA/PITR i długotrwałe obciążenie `k6`:** PostgreSQL multi-AZ z ciągłą archiwizacją WAL (PITR), zweryfikowanym RPO/RTO oraz długotrwałym testem obciążeniowym `k6` weryfikującym limity `16Mi` / `64Mi–128Mi` i potrzebę globalnego rate limitera w Redis względem limitu *per-replica*.
