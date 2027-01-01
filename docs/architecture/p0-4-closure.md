# Agent Gateway P0.4 — Zamknięcie etapu i raport weryfikacji

**Data:** 2026-12-26  
**Zakres:** `agent_gateway_p02/agent_gateway_p01/` (P0.4.1–P0.4.4)  
**Status etapu:** `LOCAL INTEGRATION-TESTED` (PostgreSQL 16 + Redis 7 w Docker Compose)  
**Decyzja wdrożeniowa:** **`PRODUCTION NO-GO`**

## 1. Zakres zrealizowany w P0.4

### P0.4.1 — Outbox Publisher (`publisher/main.py`)
- Unikalna tożsamość procesu: `PUBLISHER_ID` otrzymuje zawsze losowy sufiks UUID (`{prefix}:{uuid4}`), co eliminuje kolizje `lease_owner` przy statycznej konfiguracji replik w Compose.
- Poprawione parsowanie `payload` (`dict` z `jsonb` lub `str`) podczas publikacji zdarzeń `dead` do DLQ.
- Rola `publisher_runtime` (`docker/005_publisher_role.sql`) zachowana bez rozszerzania uprawnień; usunięto zbędne `RECONCILER_DATABASE_URL` z serwisu `publisher`.
- Duplikaty po awarii między `XADD` a finalizacją DB są neutralizowane przez idempotency i fencing w PostgreSQL.

### P0.4.2 — Fencing Workera w ścieżce błędu i adopcja budżetu (`worker/main.py`)
- Unikalna tożsamość procesu: `CONSUMER` otrzymuje zawsze sufiks `{prefix}:{uuid4}`.
- `record_failure(fields, error, worker_id=..., fencing_token=...)` wymaga jawnego tokenu z bieżącego przejęcia i weryfikuje wynik `UPDATE ... RETURNING id` z warunkami `lease_owner`, `fencing_token` i `lease_until > now()`. Stary Worker nie może zmienić statusu, budżetu, audytu ani outboxa.
- `reserve()` obsługuje bezpieczną adopcję istniejącej rezerwacji `RESERVED` z niższym `fencing_token` bez podwójnego obciążania `tasks.used_tool_calls` i `tasks.budget_reserved`.
- `release()` wymaga zgodnego `status='RESERVED'` oraz `fencing_token`.

### P0.4.3 — 3-fazowe transakcje Workera, `LeaseHeartbeat` i higiena PEL (`worker/main.py`)
- `process()` rozbito na 3 krótkie fazy:
  1. **Tx 1 (PostgreSQL):** claim, weryfikacja kontekstu/polityki/argumentów oraz rezerwacja lub adopcja budżetu.
  2. **Faza 2 (bez otwartej transakcji PG):** wykonanie narzędzia pod nadzorem wątku `LeaseHeartbeat` (`renew_execution_lease()`); utrata lease ustawia `lease_lost` i przerywa commit z `StaleExecutionLease`.
  3. **Tx 3 (PostgreSQL):** warunkowa finalizacja i rozliczenie budżetu po `owner + fencing_token + lease_until > now()`.
- `_process_entries()` nie wykonuje `REDIS.xack()` przy `'lease-conflict'`.
- `process()` zwraca `'waiting'` dla `status == 'RETRY_WAIT'` oraz `'terminal'` dla stanów terminalnych, dzięki czemu przestarzałe wpisy PEL są bezpiecznie `XACK`-owane i nie wyciekają.

### P0.4.4 — Reconciliation Controller (`reconciler/main.py`, `docker/006_reconciler_role.sql`)
- Osobny serwis i moduł `reconciler/main.py` z dedykowaną rolą least-privilege `reconciler_runtime` (RLS wymuszone, brak `SUPERUSER`, brak `BYPASSRLS`, brak `DELETE`).
- Idempotentny bootstrap roli w `docker/006_reconciler_role.sql` (`DO $$ ... IF NOT EXISTS ... $$`) uruchamiany przed startem `reconciler` i `tests` przez one-shot serwis `reconciler-role-init` w `docker-compose.yml` (działa również na istniejących wolumenach PG).
- Zaimplementowane procedury:
  - `reconcile_dead_outbox()`: oznacza `PENDING` bez aktywnego/opublikowanego outbox eventu (`NOT EXISTS` dla `pending`/`publishing`/`published`) jako `FAILED` (`outbox_dead`), zwalnia rezerwację i zapisuje audit.
  - `reconcile_expired_running()`: dla czystych narzędzi (`system.noop`, `math.add`) przy `attempt_count < MAX_ATTEMPTS` podbija `fencing_token`, cofa do `PENDING`, zwalnia starą rezerwację i re-enqueue'uje; w przeciwnym razie `FAILED` + `execution.dead` + zwolnienie rezerwacji + audit.
  - `reconcile_orphaned_reservations()`: automatycznie rozlicza/zwalnia rezerwacje `RESERVED` dla terminalnych wykonań.
  - `detect_budget_drift()`: wykrywa i audytuje (`reconciler.budget_drift_detected`) rozbieżności `tasks.(budget_reserved, budget_spent)` względem `SUM(budget_reservations)`, bez automatycznego nadpisywania `tasks`.

## 2. Celowany audyt 4 ryzyk (2026-12-26)

| Punkt | Werdykt | Rozstrzygnięcie |
|---|---|---|
| 1. `006_reconciler_role.sql` na istniejącym wolumenie PG | `CONFIRMED` -> `FIXED` | Idempotentny blok `DO $$ ... IF NOT EXISTS` + serwis `reconciler-role-init` + `test_reconciler_role_bootstrap_is_idempotent` |
| 2. Rozjazd `release()` vs `detect_budget_drift()` | `MITIGATED` | `detect_budget_drift()` nie sprawdza `used_tool_calls`; dodano test regresyjny `test_retry_release_does_not_trigger_budget_drift` |
| 3. Wyciek PEL po `lease-conflict` | `CONFIRMED` -> `FIXED` | Zwracanie `'waiting'` dla `RETRY_WAIT` w `process()`; dodano `test_pel_clears_on_retry_wait_and_after_reconciler_reenqueue_completion` |
| 4. Race condition w `reconcile_dead_outbox()` | `MITIGATED` | Atomowy zapis w `postgres_store.py` + `NOT EXISTS` + `FOR UPDATE OF e SKIP LOCKED` + `fencing_token` CAS; dodano `test_reconcile_dead_outbox_ignores_fresh_or_active_outbox` |

## 3. Dowody weryfikacji

- **Kompilacja i walidacja statyczna:** `python3 -m py_compile` (`PY_COMPILE_OK`), walidacja placeholderów SQL (`SQL_PLACEHOLDERS_OK`), `docker compose config --quiet` (exit 0), `bash -n staging-rollback-test.sh` (exit 0).
- **Build obrazów (`publisher`, `worker`, `gateway`, `reconciler`):** **PASS** (4/4, 18.8s).
- **Pełna integracja (`--profile test run --build --rm tests`):** **PASS** — **70 passed, 0 failed, 1 warning** w `4.30s` (PostgreSQL 16 + Redis 7, `reconciler-role-init`, `tests/security`, `test_e2e.py`, `test_rls.py`).
  - Pierwszy przebieg dał `68 passed, 2 failed` przez 2 błędy w nowych testach (`test_e2e.py`: odczyt `security_audit`/`outbox_events` przez `worker_runtime` zamiast `RLS_ADMIN_DSN` oraz przekroczenie `CHECK` na `budget_limit` przy wstrzykiwaniu driftu); po poprawce `70 passed`.
- **Dependency audit (`pip-audit` jako UID `10001`, `HOME=/tmp`):** **PASS** — `No known vulnerabilities found` (exit 0).
- **Migracje `001`–`005`:** nie modyfikowano (`NOT RUN`).
- **Higiena sekretów:** brak kluczy prywatnych i plików `.env` w `agent_gateway_p02/agent_gateway_p01/`.
- **Znane ostrzeżenie (nieblokujące P0.4):** `StarletteDeprecationWarning` (`httpx` / `httpx2` w `fastapi.testclient`).

## 4. Decyzja produkcyjna: `PRODUCTION NO-GO`

P0.4 pozostaje lokalnym scaffoldem integracyjnym. Przed dopuszczeniem do produkcji wymagane są niezależne release gates:

1. Produkcyjny IdP oraz zarządzana rotacja kluczy JWT i Ed25519 (Signed Task Context).
2. Zewnętrzne handlery biznesowe z kontraktem idempotency/fencing dla efektów ubocznych (obecnie tylko `system.noop` i `math.add`).
3. Immutable audit store i kontrolowany eksport zdarzeń audytowych.
4. Rzeczywista instrumentacja OpenTelemetry, Prometheus, SLO i routing alertów.
5. Hardening Kubernetes (RBAC, NetworkPolicy, SecurityContext, zarządzanie sekretami).
6. Testy obciążeniowe, backup/restore oraz ćwiczenia Disaster Recovery (DR).
