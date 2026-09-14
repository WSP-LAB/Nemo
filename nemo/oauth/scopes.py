"""Scope naming convention shared by the middlewares, the tools and Keycloak.

    tool:<tool_name>            the agent may call this tool
    data:<resource>:<action>    the tool may access this resource this way

Examples: ``tool:query_database``, ``data:employees:read``.
"""


def tool_scope(tool_name: str) -> str:
    return f"tool:{tool_name}"


def data_scope(resource: str, action: str) -> str:
    return f"data:{resource}:{action}"
