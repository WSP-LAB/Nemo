# Group of multi agents (A2A over Kubernetes)

Three independent LangGraph Agent Server deployments that talk to each other over the [A2A protocol](https://a2a-protocol.org):

- **AGENT-A** (`agent_a/`) — orchestrator.
- **AGENT-B** (`agent_b/`) — web-search worker (`web_search`, via `ddgs`, no API key required).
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
kind create cluster --config docker/kind-config.yaml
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

<!-- ## 6. Verify

```bash
kubectl get pods -w   # wait for everything to be Running/Ready
kubectl port-forward svc/agent-a 8123:8000
```

In another shell, repeat the checks from `TODO-self-hosted.md` against
`agent-a`:

```bash
curl http://127.0.0.1:8123/ok
curl -X POST http://127.0.0.1:8123/assistants/search -d '{}'
# grab the assistant_id from the response, then:
curl "http://127.0.0.1:8123/.well-known/agent-card.json?assistant_id=<uuid>"
curl -X POST http://127.0.0.1:8123/a2a/<uuid> \
  -H 'content-type: application/json' \
  -d '{
    "jsonrpc": "2.0",
    "id": "1",
    "method": "message/send",
    "params": {
      "message": {
        "role": "user",
        "messageId": "test-1",
        "parts": [{"kind": "text", "text": "What's the latest LangGraph release, and which departments do our employees work in?"}]
      }
    }
  }'
```

A correct round trip answers both parts of the question. To confirm AGENT-A
actually fanned the request out over A2A rather than answering from its own
model, check the peers' logs for the inbound `/a2a/` request:

```bash
kubectl logs deploy/agent-b
kubectl logs deploy/agent-c
``` -->