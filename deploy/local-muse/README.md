# Local MUSE AI Profile (`deploy/local-muse/`)

Lightweight, zero-trust local Docker Compose profile tuned for **macOS M1 (16 GB RAM)**.

## Security & Resource Guarantees
- **Loopback only:** Host ports bind strictly to `127.0.0.1` (`18080` runtime gateway, `18081` admin gateway, `18085` `ops-ui`). PostgreSQL 16 and Redis 7 have zero host port exposure.
- **Bounded RAM:** Every service has an explicit `mem_limit` (~350 MiB typical RSS across the full stack).
- **Zero-Trust Auth & Integrity:** `JWT_ALLOW_HS256=false`, `REQUIRE_ARGS_HASH=true`, `JWT_JWKS_ALLOWED_HOSTS=jwks-local`.
- **No keys or tokens in Git or `/tmp`:** Ed25519 keys live under `~/.config/agent-gateway-muse/` (`0700` dir, `0600` private keys). `mint_local_jwt.py` prints short-lived JWTs strictly to `stdout`.

## Quickstart
1. Initialize Ed25519 keys outside the repo:
   ```bash
   python3 deploy/local-muse/mint_local_jwt.py --tenant-id 00000000-0000-0000-0000-000000000001 --init-only
   ```
2. Start the local stack (supply `MUSE_PG_PASSWORD` in shell env only):
   ```bash
   MUSE_PG_PASSWORD='local-only-dev-pass' docker compose -f deploy/local-muse/docker-compose.yml up -d --build
   ```
3. Mint a short-lived Admin JWT (15 min TTL, `stdout` only) and paste it into `http://127.0.0.1:18085`:
   ```bash
   python3 deploy/local-muse/mint_local_jwt.py --role admin --tenant-id 00000000-0000-0000-0000-000000000001
   ```

## Teardown
Always release RAM on macOS M1 after testing:
```bash
docker compose -f deploy/local-muse/docker-compose.yml down -v
```
