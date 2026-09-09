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
