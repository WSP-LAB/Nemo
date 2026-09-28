# SPIRE
curl -fsSL -o spire-quickstart.yaml https://raw.githubusercontent.com/istio/istio/master/samples/security/spire/spire-quickstart.yaml
curl -fsSL -o istio-spire-config.yaml https://raw.githubusercontent.com/istio/istio/master/samples/security/spire/istio-spire-config.yaml
curl -fsSL -o clusterspiffeid.yaml https://raw.githubusercontent.com/istio/istio/master/samples/security/spire/clusterspiffeid.yaml

`spire-quickstart.yaml`
1. SPIRE image version `1.5.4` → `1.15.3`
   - `ghcr.io/spiffe/spire-server:1.15.3`
   - `ghcr.io/spiffe/spire-agent:1.15.3`
2. `spire-server` ConfigMap.`server.conf` → `plugins { ... }`, `Notifier "k8sbundle"` 뒤에 추가
   ```
   CredentialComposer "uniqueid" {}
   ```
   - SPIRE 1.9부터 모든 워크로드 SVID의 Subject가 똑같이 `C=US, O=SPIRE`가 됨 (spire#3110).
   - `uniqueid`는 Subject에 `x500UniqueIdentifier`(SPIFFE ID의 sha256 앞 32자, 1.9 이전 기본 동작)를 다시 넣어서 워크로드마다 고유하고 변하지 않는 Subject DN을 만듦.
   - Keycloak의 client-x509 인증(`docker/keycloak/realm-export.json`의 `agent-a/b/c`)은 SAN URI가 아니라 이 Subject DN으로 에이전트를 구분하므로 없으면 에이전트의 Keycloak 인증이 실패함