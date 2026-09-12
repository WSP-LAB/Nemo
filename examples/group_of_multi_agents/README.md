# Group of multi agents (A2A over Kubernetes)

Three independent LangGraph Agent Server deployments that talk to each other
over the [A2A protocol](https://a2a-protocol.org):

- **AGENT-A** (`agent_a/`) — orchestrator. Has no tools of its own; delegates
  text questions to AGENT-B and math questions to AGENT-C over A2A, then
  combines their answers.
- **AGENT-B** (`agent_b/`) — text-analysis worker (`get_word_length`,
  `reverse_string`).
- **AGENT-C** (`agent_c/`) — math worker (`calculator`).

Each is its own LangGraph project (own `pyproject.toml` / `langgraph.json`),
built into its own image, with its own Postgres + Redis for LangGraph Agent
Server state — the same pattern as `examples/docker-compose.yml`, just times
three.

This step only covers deployment + A2A wiring. `nemo`'s security middlewares
and the Istio/SPIRE mTLS setup under `docker/` are intentionally not wired in
yet.

## 1. Build the images

```bash
cd agent_a && langgraph build -t a2a-agent-a:latest && cd ..
cd agent_b && langgraph build -t a2a-agent-b:latest && cd ..
cd agent_c && langgraph build -t a2a-agent-c:latest && cd ..
```

(Same command `TODO-self-hosted.md` uses for the single-agent example.)

## 2. Make the images available to your cluster

Cluster-specific — pick one:

- Local **kind** cluster (e.g. the `agent-mesh` cluster from
  `docker/kind-config.yaml`):

  ```bash
  kind load docker-image a2a-agent-a:latest --name agent-mesh
  kind load docker-image a2a-agent-b:latest --name agent-mesh
  kind load docker-image a2a-agent-c:latest --name agent-mesh
  ```

- **minikube**: `minikube image load a2a-agent-a:latest` (repeat per image).
- Any other cluster: push the three images to a registry the cluster can
  pull from, and update the `image:` field in each `k8s/agent-*.yaml`
  accordingly.

## 3. Create the shared credentials Secret

```bash
cp .env.example .env   # fill in OPENAI_API_KEY (and LANGSMITH_* if desired)
kubectl create secret generic a2a-agent-credentials --from-env-file=.env
```

All three agent Deployments read from this one Secret via `envFrom`.

## 4. Deploy

```bash
kubectl apply -f k8s/
```

This creates, per agent: a Postgres `StatefulSet` + `Service`, a Redis
`Deployment` + `Service`, and the `langgraph-api` `Deployment` + `Service`
itself. No namespace is hardcoded — apply with `-n <namespace>` if you want
it somewhere other than your current context's default.

## 5. Verify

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
        "parts": [{"kind": "text", "text": "Reverse the word langgraph, and also tell me what 7 * 6 is."}]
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
```

## Follow-ups (not in this pass)

- Wire in `nemo`'s `TaskAuthorizationManager` / `InputOutputGuardrail` /
  `DataAuthorizationManager` middlewares.
- Enforce mTLS between the three agents via the Istio/SPIRE setup in
  `docker/` (currently mTLS is set up but not policy-enforced, per
  `docker/installed.md`).
- Resource requests/limits, HPA, and non-default namespacing for a more
  production-like deployment.
