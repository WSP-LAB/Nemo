# Group of multi agents (A2A over Kubernetes)

Three independent LangGraph Agent Server deployments that talk to each other over the [A2A protocol](https://a2a-protocol.org):

- **AGENT-A** (`agent_a/`) — orchestrator.
- **AGENT-B** (`agent_b/`) — webpage-fetch worker (`fetch_webpage`: fetches a URL and returns its visible text).
- **AGENT-C** (`agent_c/`) — database worker (`query_database`, read-only SELECT access to a seeded `employees` table).

Each is its own LangGraph project (own `pyproject.toml` / `langgraph.json`), built into its own image, with its own Postgres + Redis for LangGraph Agent Server state. AGENT-C additionally gets its own small Postgres (`agent-c-appdb`) holding the `employees` table it queries — separate from its LangGraph-state Postgres, and accessed through a dedicated `app_readonly` role that only has `SELECT` (see `k8s/agent-c.yaml`'s `agent-c-appdb-init` ConfigMap).

## 1. Build the images

```bash
cd agent_a && langgraph build -t a2a-agent-a:latest && cd ..
cd agent_b && langgraph build -t a2a-agent-b:latest && cd ..
cd agent_c && langgraph build -t a2a-agent-c:latest && cd ..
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
2. do nemo/apply_nemo.md
   - attach securityScheme feature to langgraph agent server
   - inject middleware to langchain agents
