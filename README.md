# Safe Agent Framework


- docker/
  - enable certificates per agent pod on k8s (istio(envoy) + spire)
  - enable mTLS between agents and agent <-> keycloak authorization server

- nemo/
  - 3 middlewares
    - TaskAuthorizationManager
      - User delegates authority to langchain agent (authority scope is determined by the minimal tool set decision model)
    - DataAuthorizationManager
      - Agent delegates authority to tools (authority scope is determined by policy of policy_manager)
    - InjectionPoisoningGuardrail
      - Filter/Redact agent's input/output

- examples/
  - agent examples that utilizes mTLS and middlewares
  - there are 3 types that we can consider
    - single agent, one langchain agent
    - multi agent, one langchain agent
    - multi agent, multiple langchain agent
      - In this type, we should consider communication between agents over A2A. To end this, we need to utilize A2A features of langgraph.

- simulation/
  - Automatic Testing Framework on examples with mTLS and middlewares
  - We will cover this later