# Agent Gateway — Rust/Axum Workspace (R1–R6)

Implementacja pełnego stosu Agent Gateway w jednym **Rust Cargo workspace** (`agent-gateway/Cargo.toml`) w architekturze **6 niezależnych binarek distroless non-root (`USER 10001:10001`)**:
- `agent-gateway` (`--no-default-features --features runtime`, `Dockerfile.gateway-rust`) — publiczny runtime API (`:8000`) + dedykowane metryki (`:9090`), wyłącznie rola DB `gateway_runtime` i klucz podpisujący `AGW-Task+JWT` (`defaultMode: 0440`), **zero kodu i tras `/admin/*`**.
- `agent-gateway-admin` (`--no-default-features --features admin`, `Dockerfile.gateway-admin-rust`) — izolowany API operatorski (`:8000`, `JWT_AUDIENCE=agent-gateway-admin-api`, `/cancel`, `/resolve`, HitL `/approve` i `/reject`) + dedykowane metryki (`:9090`), wyłącznie rola DB `gateway_admin_runtime`, **zero modułu `context_signer` i zero sekretu runtime**.
- `agent-publisher` (`crates/agent-publisher`, `Dockerfile.publisher-rust`) — leased outbox PG16 (`FOR UPDATE SKIP LOCKED`) → Redis Streams (`redis://` / `rediss://` TLS) + `:9090/metrics`.
- `agent-reconciler` (`crates/agent-reconciler`, `Dockerfile.reconciler-rust`) — higiena wygasłych lease'ów, martwych outboxów, osieroconych rezerwacji, `Decimal` budget drift i deduplikacja `OUTCOME_UNKNOWN` + `:9090/metrics`.
- `agent-audit-exporter` (`crates/agent-audit-exporter`, `Dockerfile.audit-exporter-rust`) — weryfikacja łańcucha SHA-256 `security_audit` + eksport JSONL / S3 WORM SigV4 (`COMPLIANCE`, trójstanowe `--ensure-bucket`).
- `agent-worker` (`crates/agent-worker`, `Dockerfile.worker-rust`) — Redis Streams (`XREADGROUP`/`XAUTOCLAIM`/`XACK`), weryfikacja `AGW-Task+JWT` EdDSA kluczem publicznym, kanoniczne blokowanie `tasks → tool_executions`, budżet `Decimal`, DNS-pinned `external.webhook` z blokadą `3xx` + `:9090/metrics`.

> **Status:** `STAGING / PRE-PROD READY` (stan R5 `8680881`, tag `gateway-r5-full-rust-workspace-verified`; osobna gałąź izolowanego testbedu `feat/sandbox-testbed` @ `ab2eef2` nie jest scalana do `main`). Nie stanowi kwalifikacji produkcyjnej (**`PRODUCTION NO-GO`** do czasu domknięcia Cloud/Prod Hand-off Checklist w [thesis-audit-report.md](../docs/architecture/thesis-audit-report.md)).

## Architektura (R1–R3)

- **R1 — Rdzeń HTTP, auth, polityka i podpisywanie kontekstu:**
  - `src/main.rs` — serwer Axum z JSON logging (`tracing-subscriber`) i graceful shutdown (`SIGINT`/`SIGTERM`).
  - `src/config.rs` — konfiguracja z env (fail-fast przy niepoprawnych liczbach lub braku `JWT_ISSUER`/`JWT_AUDIENCE` w trybie JWKS).
  - `src/auth.rs` — walidacja bearer JWT: tryb JWKS (`JWT_JWKS_FILE` lub `JWT_JWKS_URL` z cache TTL, odświeżaniem po zmianie `mtime`/nieznanym `kid` i allowlistą algorytmów `RS256`, `ES256`, `EdDSA`) oraz opcjonalny fallback `HS256` (`JWT_SECRET`, wyłączany przez `JWT_ALLOW_HS256=false`).
  - `src/context_signer.rs` — podpisywanie krótkotrwałych tokenów `AGW-Task+JWT` (Ed25519 / `EdDSA`, `ttl <= 900s`) z pliku keyring (`TASK_CONTEXT_SIGNING_KEYRING_FILE`, hot-reload po `mtime`) lub par zmiennych `TASK_CONTEXT_KEY_ID` / `TASK_CONTEXT_PRIVATE_KEY_PEM` (wspiera `\n`-escaped PEM).
  - `src/policy.rs` — silnik polityki narzędzi `default-deny` (jawna denylist: `kubernetes.delete`, `secrets.read`, `production.deploy`; wymagane uprawnienie `tool:<name>`; allowlista: `repository.read`, `repository.create_pr`, `math.add`, `external.webhook`).
  - `src/telemetry.rs` — propagacja/generowanie W3C `traceparent` + `x-trace-id`, rejestry Prometheus: `agent_gateway_requests_total{status_class}` oraz `agent_gateway_request_duration_seconds` (bez PII i etykiet o wysokiej kardynalności; `/metrics` nie inkrementuje własnego licznika żądań).
  - `src/models.rs` — typy DTO (`Task`, `TaskStatus`, `Identity`, `CreateTaskRequest`, `ToolExecutionRequest`, `ResolveExecutionRequest`, `AuditEvent`).
- **R2 — Persystencja PostgreSQL 16 (RLS) i kontrakt E2E:**
  - `src/store/mod.rs` — abstrakcja `StoreBackend` (`Memory` / `Postgres`).
  - `src/store/memory.rs` — magazyn in-memory (testy jednostkowe / tryb bez bazy, gdy `GATEWAY_REQUIRE_PERSISTENCE != 1`).
  - `src/store/postgres.rs` — persystentny store `sqlx` z ustawianiem `app.tenant_id` per transakcja (`set_config(..., true)` pod RLS), idempotencją `POST /tasks` i `POST /tasks/{task_id}/tools/execute` (z `request_hash` SHA-256), kontrolą limitu wywołań i budżetu (`budget_reserved + budget_spent`), zapisem do `tool_executions`, `outbox_events` (`execution.ready` z `traceparent`) oraz `security_audit`, odświeżaniem kontekstu (`refresh-context`) i rozwiązywaniem `OUTCOME_UNKNOWN` (`admin/.../resolve`).
  - Testy: `tests/r1_gateway.rs`, `tests/r2_postgres_e2e.rs`.
- **R3 — Obraz distroless non-root i profil Compose `rust`:**
  - `Dockerfile.gateway-rust` — build wieloetapowy:
    - Stage `builder`: `rust:1-slim-bookworm`, `CARGO_PROFILE_RELEASE_STRIP=symbols cargo build --release --locked --bin agent-gateway`.
    - Stage runtime: `gcr.io/distroless/cc-debian12:nonroot`, binarka `/usr/local/bin/agent-gateway`, `USER 10001:10001`, `ENV BIND_ADDR=0.0.0.0:8000`, `EXPOSE 8000`.
  - Profil `rust` w `agent_gateway_p02/agent_gateway_p01/docker-compose.yml`:
    - Usługa `gateway-rust` mapuje `127.0.0.1:8001:8000` (obok FastAPI `gateway` na `127.0.0.1:8000:8000`).
    - Hardening: `user: '10001:10001'`, `read_only: true`, `tmpfs: ['/tmp']`, `security_opt: ['no-new-privileges:true']`.
    - `GATEWAY_REQUIRE_PERSISTENCE: '1'`, zależność od `postgres` (`service_healthy`) i `reconciler-role-init` (`service_completed_successfully`).

## Endpointy HTTP (`src/http.rs`)

| Metoda | Ścieżka | Autoryzacja | Opis |
| :--- | :--- | :--- | :--- |
| `GET` | `/health/live` | publiczny | Liveness (`{"status":"ok"}`) |
| `GET` | `/health/ready` | publiczny | Readiness (auth, persistence, signer, DB `SELECT 1 FROM tasks LIMIT 0`) |
| `GET` | `/metrics` | publiczny | Ekspozycja Prometheus text format (`agent_gateway_requests_total`, `agent_gateway_request_duration_seconds`) |
| `POST` | `/tasks` | Bearer JWT | Utworzenie zadania (`agent_id` musi zgadzać się z tokenem) |
| `GET` | `/tasks/{task_id}` | Bearer JWT | Pobranie zadania w zakresie `tenant_id` |
| `POST` | `/tasks/{task_id}/cancel` | Bearer JWT | Żądanie anulowania zadania |
| `POST` | `/admin/tasks/{task_id}/cancel` | Bearer JWT (`gateway.admin`) | Administracyjne anulowanie zadania |
| `POST` | `/tasks/{task_id}/tools/execute` | Bearer JWT (`tools:execute`, `tool:<name>`) | Autoryzacja polityką i zapis wykonania + `outbox_events` |
| `GET` | `/tasks/{task_id}/executions/{execution_id}` | Bearer JWT | Pobranie stanu wykonania |
| `POST` | `/tasks/{task_id}/executions/{execution_id}/refresh-context` | Bearer JWT | Odświeżenie `AGW-Task+JWT` dla nie-terminalnego wykonania |
| `POST` | `/admin/tasks/{task_id}/executions/{execution_id}/resolve` | Bearer JWT (`gateway.admin`) | Rozstrzygnięcie `OUTCOME_UNKNOWN` (`SUCCEEDED` / `FAILED`) |
| `POST` | `/admin/tasks/{task_id}/executions/{execution_id}/approve` | Bearer JWT (`gateway.admin`) | Akceptacja HitL (`AWAITING_APPROVAL` → `PENDING` + atomowy zapis `outbox_events`) |
| `POST` | `/admin/tasks/{task_id}/executions/{execution_id}/reject` | Bearer JWT (`gateway.admin`) | Odrzucenie HitL (`AWAITING_APPROVAL` → `DENIED` + audyt) |
| `GET` | `/audit` | Bearer JWT (`gateway.audit.read`) | Odczyt zdarzeń `security_audit` tenanta |

## Konfiguracja (zmienne środowiskowe)

- Serwer i baza: `BIND_ADDR` (domyślnie `0.0.0.0:8000`), `GATEWAY_DATABASE_URL`, `GATEWAY_REQUIRE_PERSISTENCE` (`1` wymusza PostgreSQL).
- Auth JWT: `JWT_JWKS_FILE` lub `JWT_JWKS_URL`, `JWT_ISSUER`, `JWT_AUDIENCE`, `JWT_JWKS_CACHE_TTL_SECONDS` (300), `JWT_JWKS_REFRESH_COOLDOWN_SECONDS` (5), `JWT_JWKS_TIMEOUT_SECONDS` (5), oraz fallback `JWT_SECRET` + `JWT_ALLOW_HS256` (domyślnie `false` — włączane wyłącznie jawnym `true`/`1` w środowisku dev/test).
- Task Context Signer (Ed25519): `TASK_CONTEXT_SIGNING_KEYRING_FILE` lub `TASK_CONTEXT_KEY_ID` + `TASK_CONTEXT_PRIVATE_KEY_PEM`, `TASK_CONTEXT_ISSUER`, `TASK_CONTEXT_AUDIENCE`.
- Limity: `AGENT_MAX_TOOL_CALLS` (50), `AGENT_MAX_BUDGET_USD` (2.0).
- **Rate limiting per-replica (R8, wyłącznie `agent-gateway` `runtime`):**
  - `RATE_LIMIT_RPS` (domyślnie `100`), `RATE_LIMIT_BURST` (domyślnie `200`), `RATE_LIMIT_MAX_ENTRIES` (domyślnie `10000`) — walidowane fail-closed przy starcie (odrzucane `<= 0`, `NaN`, `Inf`).
  - Limit jest egzekwowany **per-replica** w pamięci procesu (token-bucket per `(tenant_id, agent_id)` w oparciu o `std::time::Instant` z ograniczoną pojemnością i ewokacją TTL/LRU przeciw OOM), **po weryfikacji JWT** i **przed zapytaniami do PostgreSQL**; nie obejmuje `/health/live`, `/health/ready`, `/metrics` ani binarki `admin`. Przekroczenie zwraca `429 Too Many Requests` z nagłówkiem `Retry-After` (`>= 1`) i inkrementuje metrykę `agent_gateway_rate_limited_total` (bez etykiet `tenant_id`/`agent_id`). W klastrze wieloreplikowym łączny limit wynosi w przybliżeniu `N × RATE_LIMIT_RPS`.
- **Wiązanie `args_hash` w `AGW-Task+JWT` (R8):** `agent-gateway` podpisuje kanoniczny `args_hash` (`v2:<sha256_hex>` na całym `request_payload`) w `queue_tool_execution` i `refresh_execution_context`. `agent-worker` zawsze weryfikuje obecny `args_hash` (niezgodność → `DENIED` + `worker.context_denied`), a brakujący claim kontroluje przełącznik `REQUIRE_ARGS_HASH` (domyślnie `false` dla bezprzestojowego rolloutu dual-read).
- **Współdzielony klient RESP2/TLS/ACL (R8):** `crates/agent-redis-resp` konsoliduje logikę protokołu RESP2, `rediss://` TLS i ACL dla `agent-publisher` oraz `agent-worker`.

## Uruchomienie lokalne

### Cargo

```bash
export JWT_SECRET='replace-with-at-least-32-byte-random-secret'
export JWT_ISSUER='agent-gateway-local'
export JWT_AUDIENCE='agent-gateway-api'
export AGENT_MAX_TOOL_CALLS='50'
export AGENT_MAX_BUDGET_USD='2.0'

cargo run --manifest-path agent-gateway/Cargo.toml
```

### Docker Compose (profil `rust`)

```bash
docker compose -f agent_gateway_p02/agent_gateway_p01/docker-compose.yml --profile rust config --quiet
docker compose -f agent_gateway_p02/agent_gateway_p01/docker-compose.yml --profile rust build gateway-rust

# Przekaż tymczasową parę kluczy Ed25519 przez środowisko (nie zapisuj kluczy w repozytorium!)
docker compose -f agent_gateway_p02/agent_gateway_p01/docker-compose.yml --profile rust up -d \
  postgres redis reconciler-role-init gateway gateway-rust

# Sprzątanie
docker compose -f agent_gateway_p02/agent_gateway_p01/docker-compose.yml --profile rust down
```

## Zmierzony benchmark lokalny (Faza 2: FastAPI vs Rust distroless)

Środowisko pomiarowe: lokalny Docker Desktop `29.9.3`, architektura `arm64`, efemeryczny klucz Ed25519 wygenerowany wyłącznie w pamięci procesu oraz jawny dev/test `JWT_ALLOW_HS256=true`. Pełne wyniki i zrzuty DR: [dr-and-load-report.md](../docs/operations/dr-and-load-report.md).

> **Uwaga środowiskowa:** Podczas weryfikacji host port `:8000` był zajęty przez niepowiązany, wcześniej uruchomiony kontener `legal_backend` (`lexportal-p-main-backend`). Nie został on zatrzymany; usługę FastAPI `gateway` sprawdzono tymczasowo na `127.0.0.1:18000` przez override poza repozytorium, a `gateway-rust` na docelowym `127.0.0.1:8001`. Test obciążeniowy (`tests/load/load_test.py`) kierował ruch po wewnętrznej sieci Compose (`http://gateway:8000` vs `http://gateway-rust:8000`).

### Polecenia startowe i liczba workerów (`docker inspect`)

| Usługa | Polecenie startowe | Użytkownik | Liczba workerów / runtime |
| :--- | :--- | :--- | :--- |
| FastAPI `gateway` | `uvicorn agent_gateway.main:app --host 0.0.0.0 --port 8000` (`Entrypoint=null`) | `10001:10001` | **1 proces Uvicorn** (brak `--workers`); pula wątków `anyio` dla synchronicznych `def` (`6 -> 25` PIDs pod obciążeniem) |
| Rust `gateway-rust` | `/usr/local/bin/agent-gateway` (`Cmd=null`) | `10001:10001` | **1 binarka distroless** (wielowątkowy runtime Tokio, `9-10` wątków OS, pula `sqlx::PgPool`) |

### Rozmiar obrazów po przebudowie (Faza 2, `arm64`)

| Obraz | Image ID | Rozmiar (CLI) | Rozmiar (bajty) | Arch |
| :--- | :--- | ---: | ---: | :--- |
| `agent_gateway_p01-gateway:latest` (FastAPI / `python:3.12-slim`) | `a9ef9c6dc75f` | `334MB` | `334 363 271` | `arm64` |
| `agent_gateway_p01-gateway-rust:latest` (Rust / `distroless:nonroot`) | `f2b3a6ebf039` | `58.5MB` | `58 530 180` | `arm64` |

Redukcja rozmiaru obrazu: **5.71× mniejszy** (**−82.50%**). Pozostałe przebudowane obrazy: `worker` (`272MB` / `272 255 748 B`), `publisher` (`272MB` / `272 153 249 B`), `reconciler` (`272MB` / `272 184 375 B`), `tests` (`352MB` / `351 498 449 B`).

### Pamięć RAM i CPU: jednolity pomiar `idle -> load -> post-load` (ten sam kontener, `RestartCount=0`)

| Etap | FastAPI `gateway` (`MEM` / `PIDS` / `CPU`) | Rust `gateway-rust` (`MEM` / `PIDS` / `CPU`) | Stosunek (FastAPI / Rust) |
| :--- | :--- | :--- | :--- |
| Fresh idle (po healthcheck) | `91.19MiB` / `6` / — | `1.609MiB` / `10` / — | **56.67× mniej** (`-98.24%`) |
| Settled idle (5s po probe, przed obciążeniem) | `92.93MiB` / `6` / `0.19%` | `1.617MiB` / `9` / `0.03%` | **57.47× mniej** (`-98.26%`) |
| Post-load (bezpośrednio po `load_test.py`) | `96.51MiB` / `25` / `0.17%` | `3.719MiB` / `10` / `0.00%` | **25.95× mniej** (`-96.15%`) |

*(Dla kontekstu na etapie post-load: `postgres` `71.35MiB` / `11 PIDs`, `redis` `15.34MiB` / `6 PIDs`; na etapie settled idle: `postgres` `58.67MiB` / `7 PIDs`, `redis` `15.33MiB` / `6 PIDs`.)*

**Wyjaśnienie wcześniejszej anomalii `127.6MiB` (idle R3) vs `57.84MiB` (post-load w pierwszym teście):** Tamte dwa pomiary pochodziły z dwóch osobnych uruchomień kontenerów Compose. W `cgroup v2` polecenie `docker stats` liczy `memory.current - inactive_file`, więc **wlicza `active_file` page cache** (w bieżącym przebiegu `38.41 MiB` idle -> `38.43 MiB` post-load), ale **pomija `inactive_file`** (`14.43 MiB`). Rzeczywisty stos anonimowy procesu FastAPI (`RssAnon` w `/proc/1/status`) pozostał stabilny i monotonicznie rósł pod obciążeniem (`51.80 MiB` -> `54.48 MiB`, **+2.68 MiB**), natomiast przesuwanie zimnych stron bibliotek Pythona między `active_file` a `inactive_file` tłumaczy pozorny spadek między osobnymi uruchomieniami.

### Podsumowanie przepustowości i opóźnień (`load_test.py`, `0.00%` błędów)

| Scenariusz | Reqs / conc | FastAPI RPS (`p50` / `p95` / `p99` ms) | Rust RPS (`p50` / `p95` / `p99` ms) | Stosunek RPS |
| :--- | :--- | :--- | :--- | ---: |
| `GET /health/ready` | `400` / `20` | `334.72` (`56.45` / `93.27` / `119.07`) | `990.09` (`15.91` / `45.60` / `71.46`) | **2.96×** |
| `GET /metrics` | `400` / `20` | `801.46` (`17.91` / `54.60` / `88.52`) | `950.43` (`15.24` / `48.87` / `66.97`) | **1.19×** |
| `GET /tasks/{id}` | `400` / `20` | `317.12` (`55.89` / `100.34` / `150.81`) | `885.88` (`17.41` / `48.46` / `80.91`) | **2.79×** |
| `GET /audit` | `400` / `20` | `328.23` (`58.55` / `84.86` / `97.19`) | `766.41` (`18.07` / `65.56` / `96.45`) | **2.33×** |
| `POST /tasks` | `200` / `10` | `189.75` (`42.49` / `110.36` / `132.58`) | `681.95` (`10.87` / `34.68` / `42.38`) | **3.59×** |

### Weryfikacja endpointów (pre-load probe)

| Usługa | `/health/live` | `/health/ready` | `/metrics` | Próbka metryki |
| :--- | :--- | :--- | :--- | :--- |
| FastAPI `gateway` (`127.0.0.1:18000`) | HTTP `200` | HTTP `200` | HTTP `200` | `agent_gateway_requests_total{status_class="2xx"} 3.0` |
| Rust `gateway-rust` (`127.0.0.1:8001`) | HTTP `200` | HTTP `200` | HTTP `200` | `agent_gateway_requests_total{status_class="2xx"} 4` |

Oba serwisy zwróciły również poprawny nagłówek `x-trace-id` oraz metrykę `agent_gateway_request_duration_seconds`.

> **Uwaga:** Wyniki nie stanowią kwalifikacji produkcyjnej (`PRODUCTION NO-GO`); patrz [thesis-audit-report.md](../docs/architecture/thesis-audit-report.md).

## Testy (R4 — rozdzielone feature flagi `runtime` i `admin`)

```bash
cargo fmt --manifest-path agent-gateway/Cargo.toml -- --check
cargo clippy --manifest-path agent-gateway/Cargo.toml --offline --no-default-features --features runtime --all-targets -- -D warnings
cargo test --manifest-path agent-gateway/Cargo.toml --offline --no-default-features --features runtime
cargo clippy --manifest-path agent-gateway/Cargo.toml --offline --no-default-features --features admin --all-targets -- -D warnings
cargo test --manifest-path agent-gateway/Cargo.toml --offline --no-default-features --features admin
```

Zweryfikowane lokalnie na `feat/rust-gateway-admin-split` (`d6630cb`):
- `--features runtime`: `16 passed; 0 failed` (`lib: 11`, `r1_gateway: 4`, `r2_postgres_e2e: 1` live na PG16 `1.81s`)
- `--features admin`: `9 passed; 0 failed` (`lib: 8`, `r3_admin_e2e: 1` live na PG16 `0.36s`)
- `--features runtime,admin`: odrzucone na etapie kompilacji (`compile_error!`)
- Smoke test `kind` + Cilium `1.16.5` (`7/7 Running` pod PSA `restricted`): `OPS_ADMIN_E2E_OK`, `MONITORING_NETPOL_OK`, `INGRESS_NETPOL_OK`, `RUNTIME_TO_ADMIN_BLOCKED_OK`, `ADMIN_EGRESS_BLOCKED_OK`, `DB_VERIFY|CANCELLED|0.000000`
