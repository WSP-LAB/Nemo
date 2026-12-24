<div align="center">

# NEMO

### LangChain 기반 AI 에이전트 보안 내재화 프레임워크

AI 에이전트 시스템에 권한 관리 · 입출력 검증 · 워크로드 인증을 통합

![LangChain](https://img.shields.io/badge/LangChain-1C3C3C?style=flat-square)
![LangGraph](https://img.shields.io/badge/LangGraph-1C3C3C?style=flat-square)
![Kubernetes](https://img.shields.io/badge/Kubernetes-326CE5?style=flat-square&logo=kubernetes&logoColor=white)
![License](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)
![Status](https://img.shields.io/badge/Status-Early%20Development-orange?style=flat-square)

[프로젝트 소개](#프로젝트-소개) · [주요 기능](#주요-기능) · [아키텍처](#아키텍처) · [시작하기](#시작하기) · [문서](#문서)

</div>

---

## 프로젝트 소개

NEMO는 AI 에이전트의 비인가 행위와 민감 데이터 유출을 방지하기 위한 **LangChain 기반 오픈소스 프레임워크**입니다. 개발자가 에이전트 시스템에 보안 기능을 통합하고 확장할 수 있도록, 애플리케이션 미들웨어와 인증 인프라를 함께 제공합니다.

도구 실행 권한과 데이터 접근 권한을 구분해 관리하며, SPIRE · Istio · Keycloak을 통해 워크로드 신원과 통신 인증을 구성합니다. LangGraph 기반 멀티 에이전트 예제에서는 각 구성요소의 동작과 상호작용을 확인할 수 있습니다.

> 현재는 초기 개발 단계입니다. 기능과 적용 절차는 저장소의 구현 및 개별 문서를 기준으로 확인해 주세요. 자동 시뮬레이션 및 테스트 프레임워크는 향후 계획입니다.

## 주요 기능

| 보안 영역 | 구성요소 | 역할 |
| :--- | :--- | :--- |
| 도구 실행 권한 | `TaskAuthorizationManager` | 작업에 필요한 최소 도구 범위를 추론하고, `task_token`의 범위에 따라 도구 호출을 검증 |
| 데이터 접근 제어 | `DataAuthorizationManager` | 도구별 데이터 정책을 조회하고 접근용 `data_token` 발급 |
| 입출력 검증 | `InputOutputGuardrail` | 개인정보 탐지·마스킹 및 프롬프트 인젝션·포이즈닝 검사 |
| 워크로드 인증 | SPIRE + Istio / Envoy | SPIFFE 기반 워크로드 신원과 서비스 간 mTLS 구성 |
| 인증·인가 인프라 | Keycloak | OAuth 토큰 발급 및 에이전트 권한 관리 |
| 에이전트 간 통신 | A2A + LangGraph | 에이전트 카드의 보안 정보 제공 및 엔드포인트 인증 |
| 데이터 서버 보호 | Data access proxy | 워크로드 신원, 토큰, 스코프, SQL 정책을 검증한 후 데이터베이스 접근 |

## 아키텍처

```mermaid
flowchart TB
    User[사용자 요청] --> AgentA[Agent A · 오케스트레이터]
    AgentA -->|A2A| AgentB[Agent B · 웹페이지 조회]
    AgentA -->|A2A| AgentC[Agent C · 데이터베이스 조회]
    AgentC -->|도구별 접근 토큰| Proxy[Data access proxy]
    Proxy --> DB[(애플리케이션 DB)]

    subgraph Middleware[LangChain 보안 미들웨어]
        Task[TaskAuthorizationManager]
        Guard[InputOutputGuardrail]
        Data[DataAuthorizationManager]
    end

    Middleware -. 적용 .-> AgentA
    Middleware -. 적용 .-> AgentB
    Middleware -. 적용 .-> AgentC
    Keycloak[Keycloak · OAuth 인증·인가] -. 토큰 발급 .-> Middleware
    Identity[SPIRE + Istio · 워크로드 신원 및 mTLS] -. 통신 보호 .-> AgentA
    Identity -. 통신 보호 .-> AgentB
    Identity -. 통신 보호 .-> AgentC
```

### 요청 처리 흐름

1. **작업 권한 설정** — 요청에 필요한 최소 도구 범위를 추론하고 작업 토큰을 발급합니다.
2. **입력 검사** — 모델 호출 전에 입력의 개인정보와 인젝션·포이즈닝 징후를 검사합니다.
3. **출력 검사** — 모델 응답에 입출력 가드레일을 적용합니다.
4. **도구 호출 검증** — 호출하려는 도구가 작업 토큰의 허용 범위에 포함되는지 확인합니다.
5. **데이터 권한 적용** — 도구별 데이터 정책에 따라 접근 토큰을 발급합니다. 데이터 프록시를 사용하는 예제는 추가 검증을 거쳐 쿼리를 실행합니다.

훅 실행 순서와 각 구성요소의 상세 동작은 [미들웨어 문서](lc/README.md)를 참고하세요.

## 시작하기

현재 저장소는 Kubernetes 기반 예제와 보안 구성 적용 절차를 제공합니다. Docker, Kubernetes 환경, `kubectl`, `helm`, `istioctl`이 필요하며, 로컬 예제는 kind를 사용합니다. 에이전트 실행에는 모델 API 키 등 예제에서 안내하는 환경 설정이 필요합니다.

### 1. 멀티 에이전트 예제 배포

[멀티 에이전트 실행 가이드](examples/group_of_multi_agents/README.md)에 따라 이미지를 빌드하고 클러스터에 배포합니다.

| 에이전트 | 역할 | 주요 동작 |
| :--- | :--- | :--- |
| Agent A | 오케스트레이터 | 다른 에이전트에 작업 위임 |
| Agent B | 웹 작업자 | URL의 웹페이지를 조회하고 텍스트 반환 |
| Agent C | 데이터 작업자 | 데이터 프록시를 통해 예제 `employees` 테이블 조회 |

### 2. 인증 인프라 적용

[인프라 적용 가이드](docker/apply_nemo.md)에 따라 SPIRE, Istio, Keycloak을 구성하고 에이전트 워크로드에 적용합니다.

### 3. 에이전트에 NEMO 연결

[LangChain 적용 가이드](lc/apply_nemo.md)에 따라 미들웨어와 A2A 인증을 연결합니다. 데이터 프록시의 네트워크 정책은 예제 가이드의 **Applying Nemo** 절차를 따릅니다.

> A2A 인증의 API 키 검사는 현재 임의의 키를 허용하는 플레이스홀더입니다. 인증 구성의 현재 범위는 [A2A 보안 문서](lc/README.md#a2a-endpoint-security)에서 확인할 수 있습니다.

## 저장소 구성

```text
.
├── docker/                     # SPIRE · Istio · Keycloak 인프라 설정
├── lc/
│   ├── middlewares/            # 작업 권한 · 입출력 검증 · 데이터 권한
│   ├── a2a/                    # A2A 인증 및 에이전트 카드 보안
│   ├── oauth/                  # OAuth 토큰 처리 및 검증
│   ├── proxy/                  # 데이터 접근 프록시 및 SQL 정책
│   └── models/                 # 보안 정책 · 토큰 · 검증 결과 모델
└── examples/
    ├── mutli_agents/           # 멀티 에이전트 예제
    └── group_of_multi_agents/  # 독립 LangGraph 서버 간 A2A 예제
```

## 문서

| 문서 | 내용 |
| :--- | :--- |
| [미들웨어 및 보안 구성](lc/README.md) | 훅 실행 순서, A2A 엔드포인트 보안, 데이터 프록시 |
| [LangChain 적용](lc/apply_nemo.md) | 에이전트에 NEMO 보안 기능 연결 |
| [인프라 적용](docker/apply_nemo.md) | SPIRE · Istio · Keycloak 배포 |
| [멀티 에이전트 예제](examples/group_of_multi_agents/README.md) | 이미지 빌드부터 배포 및 요청 실행까지 |

## 개발 방향

- 단일 에이전트와 멀티 에이전트 환경의 보안 기능 통합 및 확장
- 독립 LangGraph 에이전트 간 A2A 통신과 권한 관리
- 예제 환경의 mTLS 및 미들웨어 동작을 검증하는 자동 시뮬레이션·테스트 프레임워크 구축

## 라이선스

이 프로젝트는 [GNU Affero General Public License v3.0](LICENSE)을 따릅니다.
