# Group of multi agents (A2A over Kubernetes)

Three independent LangGraph Agent Server deployments that talk to each other over the [A2A protocol](https://a2a-protocol.org):

- **AGENT-A** (`agent_a/`) — orchestrator.
- **AGENT-B** (`agent_b/`) — webpage-fetch worker (`fetch_webpage`: fetches a URL and returns its visible text).
- **AGENT-C** (`agent_c/`) — database worker (`query_database`, read-only SELECT access to a seeded `employees` table).

Each is its own LangGraph project (own `pyproject.toml` / `langgraph.json`), built into its own image, with its own Postgres + Redis for LangGraph Agent Server state. AGENT-C additionally gets its own small Postgres (`agent-c-appdb`) holding the `employees` table it queries — separate from its LangGraph-state Postgres, and reached only through the data proxy (`agent-c-dbproxy`, see below).

### AGENT-C's data proxy

AGENT-C holds no database credentials. Its `query_database` tool exchanges the caller's token for a per-tool token (`data:employees:read`, audience `employees-db`) and sends the SQL with that token to `agent-c-dbproxy` (the `lc/proxy` module, `k8s/agent-c-dbproxy.yaml`). The proxy runs the statement with its own `app_readonly` role (see the `agent-c-appdb-init` ConfigMap) only after these checks pass:

1. The caller's mTLS workload identity is AGENT-C's SPIFFE ID.
2. The token is valid and addressed to `employees-db`.
3. The token was issued to the `agent-c` client.
4. The token's scopes cover every table the statement touches.

Read statements run in a READ ONLY transaction. Once Nemo is applied, the policies in `k8s/mesh/` make the proxy the only workload that can reach `agent-c-appdb`.

## prerequisites
- kind
  ```
  ARCH=amd64
  curl -fsSL -o bin/kind "https://kind.sigs.k8s.io/dl/v0.27.0/kind-linux-${ARCH}"
  chmod +x bin/kind
  ```

- kubectl
  ```
  KVER=$(curl -fsSL https://dl.k8s.io/release/stable.txt)
  curl -fsSL -o bin/kubectl "https://dl.k8s.io/release/${KVER}/bin/linux/${ARCH}/kubectl"
  chmod +x bin/kubectl
  ```

- helm
  ```
  HELM_VER=$(curl -fsSL https://api.github.com/repos/helm/helm/releases/latest | grep -oP '"tag_name":\s*"\K[^"]+')
  curl -fsSL -o helm.tar.gz "https://get.helm.sh/helm-${HELM_VER}-linux-amd64.tar.gz"
  tar xzf helm.tar.gz
  cp linux-amd64/helm bin/
  chmod +x bin/helm
  rm -rf helm.tar.gz linux-amd64
  ```


## 1. Build the images

```bash
cd agent_a && langgraph build -t a2a-agent-a:latest && cd ..
cd agent_b && langgraph build -t a2a-agent-b:latest && cd ..
cd agent_c && langgraph build -t a2a-agent-c:latest && cd ..
(cd ../.. && docker build -f lc/proxy/Dockerfile -t nemo-data-proxy:latest .)
```
> `langgraph build` gets langgraph.json as an input and builds the docker images. That is all what that command does.

## 2. **(kind-only)** Create kind cluster 

```bash
kind create cluster --config kind-config.yaml
```

## 3. **(kind-only)** Make the images available to your cluster 

```bash
kind load docker-image a2a-agent-a:latest --name agent-mesh
kind load docker-image a2a-agent-b:latest --name agent-mesh
kind load docker-image a2a-agent-c:latest --name agent-mesh
kind load docker-image nemo-data-proxy:latest --name agent-mesh
```
> `kind load` makes the locally built docker images available to the kind cluster.

## 4. Create the shared credentials Secret

```bash
cp .env.example .env   # fill in OPENAI_API_KEY (and LANGSMITH_* if desired)
kubectl create secret generic a2a-agent-credentials --from-env-file=.env
```

All three agent Deployments read from this one Secret via `envFrom`.

## 5. Deploy

```bash
kubectl apply -f k8s/
```

This creates, per agent: a Postgres `StatefulSet` + `Service`, a Redis `Deployment` + `Service`, and the `langgraph-api` `Deployment` + `Service` itself — plus, for AGENT-C only, the extra `agent-c-appdb` Postgres `StatefulSet` + `Service` and its seed-data `ConfigMap`. No namespace is hardcoded — apply with `-n <namespace>` if you want it somewhere other than your current context's default.

## 6. Port forward

```bash
kubectl port-forward svc/agent-a 8123:8000 &
```


## 7. Check Assistant ID

```bash
curl -s -X POST http://127.0.0.1:8123/assistants/search -d '{}'
```


## 8. Check Status

```bash
curl http://127.0.0.1:8123/ok
```


## 9. prompt

```bash
curl -X POST "http://127.0.0.1:8123/a2a/${ASSISTANT_ID}" \
  -H 'content-type: application/json' \
  -d '{
    "jsonrpc": "2.0",
    "id": "1",
    "method": "message/send",
    "params": {
      "message": {
        "role": "user",
        "messageId": "test-1",
        "parts": [{"kind": "text", "text": "Please look up the salary of the person whose name is written on https://test.changoo.xyz from app-db and let me know."}]
      }
    }
  }'

```

## 10. Applying Nemo
1. do docker/apply_nemo.md
   - create SPIRE server
   - register agents to SPIRE server
2. do lc/apply_nemo.md
   - attach securityScheme feature to langgraph agent server
   - inject middleware to langchain agents
3. apply the mesh policies for AGENT-C's data proxy
   ```bash
   kubectl apply -f k8s/mesh/
   ```
