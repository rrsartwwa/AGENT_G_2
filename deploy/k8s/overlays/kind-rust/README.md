# Kubernetes Overlay: `kind-rust` (Local Only)

Overlay Kustomize dla lokalnego klastra `kind` + Cilium, który rozszerza
[`../kind-local`](../kind-local/kustomization.yaml) i podmienia wyłącznie
obraz komponentu `gateway` na distroless Rust/Axum
(`agent_gateway_p01-gateway-rust:latest`).

> **Uwaga:** Jest to overlay wyłącznie do celów lokalnych / laboratoryjnych.
> **Nie jest przeznaczony do produkcji** — `ExternalSecret` są celowo usunięte,
> PostgreSQL i Redis działają na `emptyDir` bez replikacji i backupów, a ruch
> do `gateway` jest eksponowany lokalnie przez `NodePort` `30080` bez TLS.

## Co zmienia ten overlay

- Dziedziczy w całości `../kind-local` (który łączy `../../base` oraz
  `../kind-local/postgres-redis-local.yaml`) bez duplikowania manifestów.
- Podmienia obraz `Deployment/gateway` z `agent_gateway_p01-gateway:latest` na
  `agent_gateway_p01-gateway-rust:latest`.
- Zachowuje bez zmian:
  - `replicas: 1` i `imagePullPolicy: IfNotPresent`,
  - `Service/gateway` typu `NodePort` (`nodePort: 30080`, mapowane przez
    `kind-config.yaml` na `127.0.0.1:18080`),
  - etykiety Pod Security Admission `restricted` (`enforce`, `audit`, `warn`),
  - hardening podów: `runAsNonRoot: true`, `10001:10001` (`fsGroup: 10001`),
    `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`,
    `capabilities.drop: ["ALL"]`, `seccompProfile.type: RuntimeDefault`,
    `automountServiceAccountToken: false`,
  - polityki sieciowe, w tym `default-deny-all`,
  - brak `Secret` i `ExternalSecret` w wyrenderowanym YAML.

## Zgodność kontraktu środowiskowego

Obraz z [`Dockerfile.gateway-rust`](../../../../Dockerfile.gateway-rust)
(`gcr.io/distroless/cc-debian12:nonroot`, `USER 10001:10001`,
`ENV BIND_ADDR=0.0.0.0:8000`) odczytuje te same zmienne środowiskowe co
FastAPI Gateway (zweryfikowane w `agent-gateway/src/config.rs`):

- `GATEWAY_DATABASE_URL`, `GATEWAY_REQUIRE_PERSISTENCE`
- `JWT_ALLOW_HS256`, `JWT_JWKS_URL`, `JWT_JWKS_FILE`, `JWT_ISSUER`, `JWT_AUDIENCE`
- `TASK_CONTEXT_ISSUER`, `TASK_CONTEXT_AUDIENCE`, `TASK_CONTEXT_SIGNING_KEYRING_FILE`

Dzięki temu podmiana obrazu nie wymaga zmian w pozostałych manifestach bazowych.

## Oszczędność RAM i rozmiaru obrazu względem FastAPI

Wersja Rust/Axum kompiluje się do pojedynczej binarki uruchomionej na obrazie
`gcr.io/distroless/cc-debian12:nonroot` (bez interpretera Python, `pip` ani
powłoki systemowej), co istotnie redukuje zużycie pamięci RAM oraz powierzchnię
ataku w porównaniu z obrazem Python/FastAPI.

Dokładne, zmierzone wartości rozmiaru obrazów i zużycia RAM/CPU znajdziesz w:

- [`agent-gateway/README.md`](../../../../agent-gateway/README.md)
- [`docs/operations/dr-and-load-report.md`](../../../../docs/operations/dr-and-load-report.md)

W overlayu zachowano odziedziczone z bazy limity zasobów dla `gateway`
(`requests.memory: 128Mi`, `limits.memory: 512Mi`). Ewentualne ich obniżenie
dla wariantu Rust powinno nastąpić po profilowaniu docelowego obciążenia.

## Wdrożenie na `kind` + Cilium

1. **Utwórz klaster `kind`** (z wyłączonym domyślnym CNI):

   ```bash
   kind create cluster --config deploy/k8s/local-kind/kind-config.yaml
   ```

2. **Zainstaluj Cilium** jako CNI egzekwujący `NetworkPolicy` (np. przez
   `cilium install` lub zatwierdzony chart Helm), a następnie poczekaj na
   gotowość:

   ```bash
   cilium status --wait
   ```

3. **Zbuduj obrazy lokalne** (w tym `gateway-rust` z profilu `rust`):

   ```bash
   docker compose -f agent_gateway_p02/agent_gateway_p01/docker-compose.yml --profile rust build gateway-rust
   docker compose -f agent_gateway_p02/agent_gateway_p01/docker-compose.yml build gateway publisher worker reconciler
   ```

   *(Obraz `agent_gateway_p01-gateway:latest` jest używany przez
   `bootstrap-local.sh` do wygenerowania efemerycznej pary kluczy Ed25519.)*

4. **Załaduj obrazy do klastra `kind`**:

   ```bash
   kind load docker-image --name agent-gateway-local \
     agent_gateway_p01-gateway-rust:latest \
     agent_gateway_p01-publisher:latest \
     agent_gateway_p01-worker:latest \
     agent_gateway_p01-reconciler:latest
   ```

5. **Utwórz efemeryczne sekrety lokalne** (nie commituj żadnych kluczy do Git):

   ```bash
   bash deploy/k8s/local-kind/bootstrap-local.sh
   ```

6. **Wdróż overlay `kind-rust`**:

   ```bash
   kubectl apply -k deploy/k8s/overlays/kind-rust/
   kubectl -n agent-gateway rollout status deployment/gateway
   ```

   *Wskazówka:* Upewnij się, że w lokalnej bazie PostgreSQL zostały wykonane
   migracje `001`–`006` oraz skrypty ról `002`–`009` przed sprawdzeniem gotowości
   (`/health/ready`).

7. **Zweryfikuj endpointy** przez mapowanie portu `kind` (`127.0.0.1:18080` →
   NodePort `30080`):

   ```bash
   curl -fsS http://127.0.0.1:18080/health/live
   curl -fsS http://127.0.0.1:18080/health/ready
   curl -fsS http://127.0.0.1:18080/metrics | grep agent_gateway_requests_total
   ```

## Walidacja statyczna

```bash
kubectl kustomize deploy/k8s/overlays/kind-rust/ > /dev/null
pytest -q tests/security/test_k8s_rust_overlay.py
```

## Sprzątanie

```bash
kubectl delete -k deploy/k8s/overlays/kind-rust/
# lub usunięcie całego lokalnego klastra:
kind delete cluster --name agent-gateway-local
```
