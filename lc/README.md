# Nemo Middlewares

Security middleware stack for the LangChain web agent, registered in
[`middlewares/__init__.py`](middlewares/__init__.py):

```python
middlewares = [
    TaskAuthorizationManager(),
    InputOutputGuardrail(),
    DataAuthorizationManager(),
]
```

## Middleware order (by hook)

`create_agent`/`AgentExecutor` compiles each middleware's hooks into its own
graph node. Within a hook type, nodes run in a fixed order derived from
registration order:

- `before_agent` / `before_model`: registration order (first registered runs first)
- `after_model` / `after_agent`: **reverse** registration order (last registered runs first)
- `wrap_tool_call`: first registered is the **outermost** layer, wrapping every
  middleware registered after it

```mermaid
flowchart TD
    BA["TaskAuthorizationManager\nbefore_agent\n(issue task_token)"] --> BM["InputOutputGuardrail\nbefore_model\n(check input)"]
    BM --> MODEL[["model"]]
    MODEL --> AM["InputOutputGuardrail\nafter_model\n(check output)"]
    AM --> T1["TaskAuthorizationManager\nwrap_tool_call\n(check task_token scope)"]
    T1 --> T2["DataAuthorizationManager\nwrap_tool_call\n(issue data_token)"]
```

## Hook-by-hook breakdown

| Order | Hook | Middleware | Responsibility |
|---|---|---|---|
| 1 | `before_agent` | `TaskAuthorizationManager` | Infer minimum scopes for the task and issue a `task_token` |
| 2 | `before_model` | `InputOutputGuardrail` | Detect/redact PII, block on prompt injection or poisoning triggers in the input |
| 3 | *(model call)* | — | LLM generates the next message / tool calls |
| 4 | `after_model` | `InputOutputGuardrail` | Detect/redact PII, block on prompt injection or poisoning in the output |
| 5 | `wrap_tool_call` | `TaskAuthorizationManager` | Verify the tool call is within the scopes granted by `task_token` |
| 6 | `wrap_tool_call` | `DataAuthorizationManager` | Look up the data policy for the tool call and issue a `data_token` |
| 7 | *(tool execution)* | — | The wrapped tool actually runs |

# A2A endpoint security

[`a2a/`](a2a/) secures the A2A endpoints of LangGraph Agent Server
without replacing them; the server keeps running the A2A protocol (tasks,
streaming, interrupts).

- [`a2a/app.py`](a2a/app.py) is registered as the server's custom HTTP
  app, so the card middleware in [`a2a/agent_card.py`](a2a/agent_card.py) sits in front
  of the built-in `/a2a` routes.
- [`a2a/auth.py`](a2a/auth.py) is registered as the server's auth handler
  (`@auth.authenticate`, `@auth.on`).

```json
"http": {"app": "./src/agent/app.py:app"},
"auth": {"path": "./src/agent/auth.py:auth"}
```

with `src/agent/app.py` containing `from lc.a2a.app import app`.

| Where | What |
|---|---|
| Every agent card response (`/.well-known/agent-card.json`, `/a2a/{id}/.well-known/agent-card.json`, `GET /a2a/{id}`, `GetExtendedAgentCard`) | Adds `securitySchemes`/`securityRequirements` in the A2A v1.0 format (OAuth2 token from the realm, mTLS and an `API-Key` header, all required), declares the extended card (`capabilities.extendedAgentCard`) |
| Public card (the GET URLs above) | Open to anyone |
| Extended card (`GetExtendedAgentCard`) | Requires a token; for now the same card as the public one |
| `POST /a2a/{id}` and native routes (`/runs`, `/threads`, ...) | Bearer token and `API-Key` header checked by `a2a/auth.py` (`@auth.authenticate`; the API key check is a placeholder that accepts any key); only public agent card GETs are let through without a token |

Configuration is read from the `NEMO_OAUTH_*` variables, see
[`oauth/settings.py`](oauth/settings.py). Tests: `python -m unittest discover -s tests -t .`
from the repository root.

# Data access proxy

[`proxy/`](proxy/) sits in front of a data server (B-2). A tool sends its
request with the per-tool access token (B-1); the proxy verifies the token with
the shared verifier [`oauth/verifier.py`](oauth/verifier.py) (C) and only then
reaches the data server with its own credentials. The first backend is a
Postgres gateway, [`proxy/postgres.py`](proxy/postgres.py).

| Layer | Check | Failure |
|---|---|---|
| Workload (certificate) | `URI=` SPIFFE ID in the sidecar's `X-Forwarded-Client-Cert` is a configured caller | 403 |
| Token (OAuth) | Signature, issuer, expiry, audience = the proxy's resource server | 401 |
| Binding | Token `azp` is the OAuth client bound to that workload | 403 |
| Scope | Token covers `data:<table>:read`, or `data:<table>:write` if the statement modifies data, for every table ([`proxy/sql_policy.py`](proxy/sql_policy.py)) | 403 |
| Statement | One query or DML statement; no DDL, COPY, SET, table functions | 400 |
| Database | Proxy's own role, READ ONLY transaction for reads, statement timeout | 400 |

The proxy executes the statement re-rendered from its parse tree, so the
database runs exactly what was authorized. Configuration comes from the
`NEMO_PROXY_*` variables, see [`proxy/settings.py`](proxy/settings.py). Image:
`docker build -f lc/proxy/Dockerfile -t nemo-data-proxy:latest .` from the
repository root.
