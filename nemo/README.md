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

[`a2a/`](a2a/) secures the A2A endpoints of LangGraph Agent Server without
replacing them. [`server/app.py`](server/app.py) is registered as the server's
custom HTTP app, so its middleware sits in front of the built-in `/a2a` routes;
the server keeps running the A2A protocol (tasks, streaming, interrupts).

```json
"http": {"app": "./src/agent/app.py:app"},
"auth": {"path": "./src/agent/auth.py:auth"}
```

with `src/agent/app.py` containing `from nemo.server.app import app`.

| Where | What |
|---|---|
| Every agent card response (`/.well-known/agent-card.json`, `/a2a/{id}/.well-known/agent-card.json`, `GET /a2a/{id}`, `GetExtendedAgentCard`) | Adds `securitySchemes`/`security` (OAuth2 token from the realm, plus mTLS when `NEMO_A2A_MTLS_REQUIRED=1`), declares the extended card (`supportsAuthenticatedExtendedCard`, `capabilities.extendedAgentCard`), marks required extensions, signs the card (`NEMO_A2A_SIGNING_KEY`) |
| Public card (the GET URLs above) | Open to anyone; `public_card_filter` trims it (e.g. `strip_skill_metadata`) while keeping the security schemes |
| Extended card (`GetExtendedAgentCard`) | Requires a token; gets `extended_card_overrides` and is never filtered |
| `POST /a2a/{id}` | Checks body size, Bearer token (same verifier as `server/auth.py`), method allowlist, `A2A-Version`, required extensions and an optional `authorize(claims, method, assistant_id)` hook before the server sees the call |
| Native routes (`/runs`, `/threads`, ...) | Still guarded by `server/auth.py`; only public agent card GETs are let through without a token |

Configuration is read from `NEMO_A2A_*` variables, documented in
[`server/app.py`](server/app.py); per-agent card settings are passed as
`config_from_env(public_card_filter=..., extended_card_overrides=...)`. Tests: `python -m unittest discover -s tests -t .`
from the repository root.
