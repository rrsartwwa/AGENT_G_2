# Raport z testów obciążeniowych oraz ćwiczenia DR (backup/restore) — Agent Gateway

> **Status decyzji wdrożeniowej: `STAGING / PRE-PROD READY`** *(lokalnie na MacBook M1, `PRODUCTION NO-GO` do czasu wykonania Cloud/Prod Hand-off Checklist)*
> Wszystkie pomiary poniżej wykonano lokalnie w Docker Compose (`arm64`, Docker Desktop `29.9.3`) na syntetycznych danych z efemerycznym kluczem Ed25519 oraz jawnym dev/test `JWT_ALLOW_HS256=true`. Raport nie zastępuje długotrwałych testów produkcyjnych (`k6` — `NOT RUN`) ani zatwierdzonych SLO/RPO/RTO.

- **Data finalnego pomiaru (Etap 7):** `2026-12-27` (gałąź `feat/pre-prod-hardening`, po wdrożeniu `P0-03`, `P0-05`, `P0-02`, `P0-04`, `P0-01` oraz `P1-01`/`P1-02`/`P1-03`/`P1-05`)
- **Baza danych / kolejka:** PostgreSQL `16.16` (`postgres:16-alpine`), Redis `7` (`redis:7-alpine`)
- **Generator obciążenia:** [load_test.py](file:///Users/rrs/Documents/AGENTS/plan-main/tests/load/load_test.py) w obrazie `agent_gateway_p01-tests:latest` w sieci wewnętrznej `agent_gateway_p01_default`
- **Skrypt `k6`:** [k6_gateway.js](file:///Users/rrs/Documents/AGENTS/plan-main/tests/load/k6_gateway.js) — **NOT RUN** (brak binarki `k6` na hoście)
- **Skrypt DR:** [dr_backup_restore_drill.sh](file:///Users/rrs/Documents/AGENTS/plan-main/scripts/dr_backup_restore_drill.sh)
- **Izolacja portów hosta:** Port `:8000` był zajęty przez niezwiązany kontener `legal_backend` (pozostawiony nietknięty; również `magister-lab-*` nietknięte). FastAPI wystawiono przez tymczasowy override na `127.0.0.1:18000`, `gateway-rust` na `127.0.0.1:8001`. Ruch obciążeniowy szedł bezpośrednio po sieci Compose (`http://gateway:8000` oraz `http://gateway-rust:8000`).

---

## 1. Podsumowanie wykonawcze

| Obszar | Wynik | Najważniejszy fakt pomiarowy |
| --- | --- | --- |
| Test obciążeniowy FastAPI (`psycopg_pool`) vs Rust (`load_test.py`) | **PASS (lokalny)** | `0,00%` błędów we wszystkich 10 przebiegach; po dodaniu `psycopg_pool` (`P1-03`) FastAPI przyspieszył **1,42×–2,97×**, a Rust nadal prowadzi na wszystkich ścieżkach (**1,18×–2,09×** RPS) |
| Test obciążeniowy `k6` (`k6_gateway.js`) | **NOT RUN** | Brak binarki `k6` na hoście |
| Ćwiczenie DR `pg_dump` / `pg_restore` (PG `16.16`) | **PASS (lokalny)** | Zrzut `103 525 B` (`197 ms`), odtworzenie `602 ms` (lokalne RTO na próbce ~425 rekordów), pełny drill `1 563 ms` |
| Zgodność liczby wierszy (10 tabel `public`) | **PASS** | Identyczne liczniki (`security_audit=425`, `tasks=414`, `tenants=3`, `agents=3`, `tenant_tool_policies=3`, `tool_executions=2`, `budget_reservations=2`, `outbox_events=2`) |
| Łańcuch SHA-256 `security_audit` po restore | **PASS** | `AUDIT_CHAIN_OK tenants=2 rows=425` |
| Triggery niezmienności (`UPDATE`/`DELETE`/`TRUNCATE`) po restore | **PASS** | `IMMUTABILITY_OK update_blocked=t delete_blocked=t truncate_blocked=t existing_audit_id=e4cd0cdb-3342-4b7d-b099-61a608824d1e` |
| Testy automatyczne (Python + Rust + live profile) | **PASS** | Python `129/129` unikalnych testów PASS (`114 passed, 15 skipped` w standard Compose + dedykowane live profile: Redis TLS/ACL `8/8`, MinIO WORM, Dex+Vault, host K8s/OTel); Rust `14/14` + live PG16 `r2_postgres_e2e` (`1.61s`) |
| Werdykt | **`STAGING / PRE-PROD READY`** | `PRODUCTION NO-GO` do czasu wykonania Cloud/Prod Hand-off Checklist w [thesis-audit-report.md](file:///Users/rrs/Documents/AGENTS/plan-main/docs/architecture/thesis-audit-report.md) |

---

## 2. Rozmiary obrazów (`docker image inspect`, `arm64`)

| Obraz | Rozmiar [B] | Rozmiar [MB] | Uwagi |
| --- | ---: | ---: | --- |
| `agent_gateway_p01-gateway:latest` | `350 364 635` | `350,4` | Python 3.12-slim + OTel SDK + `psycopg_pool`, `--require-hashes` |
| `agent_gateway_p01-gateway-rust:latest` | **`58 631 460`** | **`58,6`** | `gcr.io/distroless/cc-debian12:nonroot`, **5,98× mniejszy (−83,27%)** |
| `agent_gateway_p01-audit-exporter:latest` | `288 391 281` | `288,4` | `--require-hashes`, CLI `--once --worm` |
| `agent_gateway_p01-worker:latest` | `288 500 112` | `288,5` | `--require-hashes`, OTel + Redis TLS |
| `agent_gateway_p01-publisher:latest` | `288 325 265` | `288,3` | `--require-hashes`, OTel + Redis TLS |
| `agent_gateway_p01-reconciler:latest` | `288 326 711` | `288,3` | `--require-hashes`, deduplikacja `OUTCOME_UNKNOWN` |

---

## 3. Wyniki testów obciążeniowych (Etap 7 — pełny parytet `GET /audit` `P1-05` + `psycopg_pool` `P1-03`)

- **Konfiguracja:** odczyty `400` żądań / współbieżność `20` / warmup `20`; zapis `POST /tasks` `200` żądań / współbieżność `10` / warmup `5`.
- **Pule DB:** FastAPI `psycopg_pool.ConnectionPool` (`min_size=1`, `max_size=10`, transakcyjne `SET LOCAL app.tenant_id`); Rust `sqlx::PgPool` (`max_connections=5`).

### 3.1. Porównanie FastAPI (z `psycopg_pool`) vs Rust/Axum

| Target | Scenariusz | Reqs | Conc | RPS | p50 [ms] | p95 [ms] | p99 [ms] | Err% |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `fastapi` | `GET /health/ready` | 400 | 20 | 475,14 | 34,85 | 93,48 | 146,99 | 0,00% |
| `fastapi` | `GET /metrics` | 400 | 20 | 803,85 | 18,01 | 61,70 | 95,60 | 0,00% |
| `fastapi` | `GET /tasks/{id}` | 400 | 20 | 779,23 | 22,24 | 50,42 | 76,69 | 0,00% |
| `fastapi` | `GET /audit` | 400 | 20 | 660,39 | 27,06 | 55,89 | 74,50 | 0,00% |
| `fastapi` | `POST /tasks` | 200 | 10 | 563,26 | 16,84 | 24,96 | 27,67 | 0,00% |
| `rust` | `GET /health/ready` | 400 | 20 | **990,93** | **16,00** | **46,22** | **64,47** | 0,00% |
| `rust` | `GET /metrics` | 400 | 20 | **988,53** | **15,44** | **45,19** | **60,33** | 0,00% |
| `rust` | `GET /tasks/{id}` | 400 | 20 | **916,25** | **16,92** | 52,50 | 75,94 | 0,00% |
| `rust` | `GET /audit` | 400 | 20 | **793,72** | **16,94** | 56,80 | 97,72 | 0,00% |
| `rust` | `POST /tasks` | 200 | 10 | **836,38** | **9,38** | 25,95 | 31,01 | 0,00% |

### 3.2. Wpływ wprowadzenia `psycopg_pool` (`P1-03`) w FastAPI (vs baseline `eb75a75`)

| Scenariusz | FastAPI bez puli (`eb75a75`) | FastAPI z `psycopg_pool` (Etap 7) | Przyspieszenie | Stosunek Rust / FastAPI (po `P1-03`) |
| --- | ---: | ---: | ---: | ---: |
| `GET /health/ready` | `334,72 RPS` (`p50=56,45 ms`) | **`475,14 RPS`** (`p50=34,85 ms`) | **1,42×** | **2,09×** |
| `GET /metrics` | `801,46 RPS` (`p50=17,91 ms`) | **`803,85 RPS`** (`p50=18,01 ms`) | `1,00×` | `1,23×` *(sufit `httpx`)* |
| `GET /tasks/{id}` | `317,12 RPS` (`p50=55,89 ms`) | **`779,23 RPS`** (`p50=22,24 ms`) | **2,46×** | `1,18×` |
| `GET /audit` | `328,23 RPS` (`p50=58,55 ms`) | **`660,39 RPS`** (`p50=27,06 ms`) | **2,01×** | `1,20×` *(pełny parytet `P1-05`)* |
| `POST /tasks` | `189,75 RPS` (`p50=42,49 ms`) | **`563,26 RPS`** (`p50=16,84 ms`) | **2,97×** | **1,48×** |

---

## 4. Zużycie pamięci RAM (`docker stats --no-stream`, ten sam kontener, `RestartCount=0`)

| Etap | FastAPI `gateway` (`MEM` / `PIDS` / `CPU`) | Rust `gateway-rust` (`MEM` / `PIDS` / `CPU`) | `postgres` (`MEM` / `PIDS`) | `redis` (`MEM` / `PIDS`) | Redukcja RAM (Rust vs FastAPI) |
| --- | --- | --- | --- | --- | --- |
| **Settled idle** | `58,91 MiB` / `14` / `0,25%` | **`1,625 MiB`** / `9` / `0,00%` | `30,53 MiB` / `10` | `9,648 MiB` / `6` | **36,25× mniej (−97,24%)** |
| **Post-load** | `62,06 MiB` / `33` / `0,17%` | **`3,793 MiB`** / `11` / `0,00%` | `67,45 MiB` / `23` | `9,645 MiB` / `6` | **16,36× mniej (−93,89%)** |

---

## 5. Ćwiczenie DR (`scripts/dr_backup_restore_drill.sh`, PG `16.16`)

| Metryka | Zmierzona wartość |
| --- | ---: |
| `dump_bytes` | `103 525 B` |
| `dump_duration_ms` | **`197 ms`** |
| `restore_duration_ms` | **`602 ms`** |
| `total_drill_duration_ms` | **`1 563 ms`** |
| `row_counts_match` | **`true`** (10/10 tabel `public`) |
| `audit_chain_verified` | **`true`** (`AUDIT_CHAIN_OK tenants=2 rows=425`) |
| `immutability_triggers_verified` | **`true`** (`update_blocked=t delete_blocked=t truncate_blocked=t`) |
| `DR_DRILL_SUMMARY` | **`PASS`** |

> **Zastrzeżenie metodologiczne RTO:** Zmierzone `602 ms` na bazie `103 525 B` (`425` wpisów audytu) potwierdza poprawność procedury odtworzenia, zachowanie łańcucha SHA-256 oraz blokad niezmienności — **nie stanowi estymaty produkcyjnego RTO** dla wolumenów wielogigabajtowych i archiwizacji WAL/PITR.

---

## 6. Higiena po teście

- Stos Docker Compose zatrzymany i usunięty (`agent_gateway_p01` kontenery i sieci: brak); tymczasowy override `/tmp/compose-bench-override.yml` usunięty.
- Niezwiązane kontenery `legal_backend` (`:8000`) i `magister-lab-*` pozostały nietknięte.
