# prerequisites
## istioctl - latest release
ISTIO_VER=$(curl -fsSL https://api.github.com/repos/istio/istio/releases/latest | grep -oP '"tag_name":\s*"\K[^"]+')
curl -fsSL -o istio.tar.gz "https://github.com/istio/istio/releases/download/${ISTIO_VER}/istio-${ISTIO_VER}-linux-amd64.tar.gz"
tar xzf istio.tar.gz
cp "istio-${ISTIO_VER}/bin/istioctl" bin/
chmod +x bin/istioctl
rm -rf istio.tar.gz


# NEMO - mTLS 

## 1. SPIRE 설치
```bash
kubectl apply -f spire-quickstart.yaml
```

## 2. Istio를 SPIRE CA 통합으로 설치
> istioctl가 기본 5분(--readiness-timeout) 동안 istio-ingressgateway가 Ready 되길 기다리는데, ClusterSPIFFEID(3번)를 적용하기 전까진 SPIRE가 ingressgateway에 SVID를 발급 안 해서 구조적으로 Ready가 될 수 없음 — 그래서 여기서 "멈춘 것처럼" 보임. --readiness-timeout을 짧게 줘서 빨리 넘어가고, 밑에서 직접 확인.
```bash
istioctl install -f istio-spire-config.yaml -y --readiness-timeout=10s
# 확인: istiod는 1/1, istio-ingressgateway는 아직 0/1이어야 정상 (3번 하기 전)
kubectl get pods -n istio-system
```

## 3. ClusterSPIFFEID 적용 + ingressgateway를 SPIRE 관리 대상으로 라벨링
```bash
kubectl apply -f clusterspiffeid.yaml
kubectl patch deployment istio-ingressgateway -n istio-system -p '{"spec":{"template":{"metadata":{"labels":{"spiffe.io/spire-managed-identity": "true"}}}}}'

# 확인: istio-ingressgateway가 새 파드로 재생성되며 1/1 Ready로 넘어가는지 확인
kubectl get pods -n istio-system -w

# (1/1 되면 Ctrl+C로 감시 종료. 로그에서도 SDS "not authorized" 경고가 더 이상 안 나오는지 확인하려면:)
kubectl logs -n istio-system -l app=istio-ingressgateway --all-containers --tail=30
```

## 4. default 네임스페이스에 istio 사이드카 자동 주입 활성화 + 테스트 워크로드
```bash
kubectl label namespace default istio-injection=enabled --overwrite
```

## 5. agent-a/b/c에 실제로 사이드카 주입하기
```bash
# 4번의 라벨링은 "새로 생성되는" 파드부터 적용됨 — 지금 떠 있는 agent-a/b/c(+postgres/redis)는 그대로 사이드카 없이 돌고 있으므로, 재시작해서 사이드카를 실제로 주입시켜야 함.
kubectl rollout restart deployment/agent-a deployment/agent-b deployment/agent-c
kubectl rollout restart deployment/agent-a-redis deployment/agent-b-redis deployment/agent-c-redis statefulset/agent-a-postgres statefulset/agent-b-postgres statefulset/agent-c-postgres statefulset/agent-c-appdb

# 확인: 각 agent 파드가 1/1 -> 2/2로 바뀌는지 (langgraph-api + istio-proxy)
kubectl get pods -n default -w
```

## 6. Keycloak(인가 서버) 배포
> `keycloak.yaml`이 SPIRE 라벨(`spiffe.io/spire-managed-identity`), Istio 사이드카 템플릿(`sidecar,spire`), `PeerAuthentication`(STRICT), `EnvoyFilter`(XFCC에 인증서 포함)를 씀. 사이드카 없이 뜨면 client-x509 인증(에이전트 인증서의 Subject DN 매칭)이 동작하지 않음. 자세한 이유는 `docker/keycloak/keycloak.yaml` 상단 주석 참고.
```bash
# 레포 루트에서
cd docker/keycloak

# ConfigMap 2개 — Deployment가 둘 다 마운트함 (keycloak-conf가 없으면 파드가 안 뜸)
#   keycloak-realm: realm "agents" (client agent-a/b/c, tool:*/data:* scope) — 시작 시 import
#   keycloak-conf:  spi-x509cert-lookup-provider=envoy (XFCC 헤더에서 클라이언트 인증서를 읽음)
# --dry-run ... | apply 형태라 파일을 고친 뒤 다시 실행해도 됨
kubectl create configmap keycloak-realm --from-file=realm-export.json --dry-run=client -o yaml | kubectl apply -f -
kubectl create configmap keycloak-conf --from-file=keycloak.conf --dry-run=client -o yaml | kubectl apply -f -

kubectl apply -f keycloak.yaml

# 확인: keycloak 파드가 2/2 Ready (keycloak + istio-proxy).
# readinessProbe가 /realms/agents를 호출하므로 Ready = realm import 완료. start-dev라 30초~1분 걸림.
kubectl get pods -l app=keycloak -w

# realm/ConfigMap을 고쳤다면: ConfigMap 갱신 후 재시작 (import는 시작할 때만 일어남)
kubectl rollout restart deployment/keycloak
```

에이전트는 `http://keycloak:8080/realms/agents`로 접속함 (`NEMO_OAUTH_ISSUER`). 앱에서는 평문 HTTP지만 실제 연결은 양쪽 사이드카 사이의 mTLS.

