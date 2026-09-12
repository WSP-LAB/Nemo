# kind
ARCH=amd64
curl -fsSL -o bin/kind "https://kind.sigs.k8s.io/dl/v0.27.0/kind-linux-${ARCH}"
chmod +x bin/kind

# kubectl - latest stable
KVER=$(curl -fsSL https://dl.k8s.io/release/stable.txt)
curl -fsSL -o bin/kubectl "https://dl.k8s.io/release/${KVER}/bin/linux/${ARCH}/kubectl"
chmod +x bin/kubectl

# istioctl - latest release
ISTIO_VER=$(curl -fsSL https://api.github.com/repos/istio/istio/releases/latest | grep -oP '"tag_name":\s*"\K[^"]+')
curl -fsSL -o istio.tar.gz "https://github.com/istio/istio/releases/download/${ISTIO_VER}/istio-${ISTIO_VER}-linux-amd64.tar.gz"
tar xzf istio.tar.gz
cp "istio-${ISTIO_VER}/bin/istioctl" bin/
chmod +x bin/istioctl
rm -rf istio.tar.gz

# helm
HELM_VER=$(curl -fsSL https://api.github.com/repos/helm/helm/releases/latest | grep -oP '"tag_name":\s*"\K[^"]+')
curl -fsSL -o helm.tar.gz "https://get.helm.sh/helm-${HELM_VER}-linux-amd64.tar.gz"
tar xzf helm.tar.gz
cp linux-amd64/helm bin/
chmod +x bin/helm
rm -rf helm.tar.gz linux-amd64

# kind로 cluster 띄우기
```
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: agent-mesh
nodes:
  - role: control-plane
    extraPortMappings:
      - containerPort: 80
        hostPort: 8180
        protocol: TCP
      - containerPort: 443
        hostPort: 8543
        protocol: TCP
  - role: worker
```
kind create cluster --config kind-config.yaml
kubectl get nodes -o wide && kubectl get pods -A

# SPIRE 설치하기
curl -fsSL -o spire-quickstart.yaml https://raw.githubusercontent.com/istio/istio/master/samples/security/spire/spire-quickstart.yaml
curl -fsSL -o istio-spire-config.yaml https://raw.githubusercontent.com/istio/istio/master/samples/security/spire/istio-spire-config.yaml
curl -fsSL -o clusterspiffeid.yaml https://raw.githubusercontent.com/istio/istio/master/samples/security/spire/clusterspiffeid.yaml
curl -fsSL -o sleep-spire.yaml https://raw.githubusercontent.com/istio/istio/master/samples/security/spire/sleep-spire.yaml

kubectl apply -f spire-quickstart.yaml 2>&1

# Istio를 SPIRE CA 통합으로 설치
istioctl install -f istio-spire-config.yaml -y 2>&1

# ClusterSPIFFEID를 아직 적용

kubectl apply -f clusterspiffeid.yaml 2>&1
kubectl patch deployment istio-ingressgateway -n istio-system -p '{"spec":{"template":{"metadata":{"labels":{"spiffe.io/spire-managed-identity": "true"}}}}}' 2>&1

# sleep-spire 워크로드 배포
kubectl label namespace default istio-injection=enabled --overwrite 2>&1
kubectl apply -f sleep-spire.yaml 2>&1