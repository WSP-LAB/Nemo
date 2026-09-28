# Server Agent — 1~4단계는 Client 와 같고 5단계에서 자격증명을 검증한다
"""Server Agent.

다음 순서를 그대로 따른다.

    1단계  SPIRE Server 에 노드 등록 요청 (로컬 확인 먼저)
    2단계  등록 완료 메시지를 받으면 spire-agent 재기동 (웹훅)
    3단계  워크로드 등록 요청 (로컬 확인 먼저)
    4단계  등록 완료 메시지를 받으면 envoy 재기동 (웹훅). mTLS 가 여기서 선다
    5단계  **client 가 가지고 온 인증정보를 확인하고 모두 성공하면 성공 메시지 반환**

1~4단계는 Client Agent 와 완전히 같다. `enrollment.py` 에 있다.
이 파일에 있는 것은 5단계, 즉 받은 자격증명을 검증하는 부분이다.

── 5단계에서 무엇을 확인하나 ───────────────────────────────────────
세 겹을 확인한다. **셋은 서로 다른 것을 본다.**

    1차 mTLS         연결한 워크로드가 누구인가      사이드카가 이미 확인했다
    2차 Access Token 이 요청이 어떤 권한을 갖는가    require_policies 가 확인
    3차 API Key      사전 등록된 상대가 맞는가       API Key 서버가 확인

1차는 이 코드가 하지 않는다. 요청이 여기까지 왔다는 사실 자체가 inbound
사이드카에서 상대 SPIFFE ID 가 확인됐다는 뜻이다. 그래서 이 파일에는
인증서를 다루는 코드가 한 줄도 없다.

**셋이 모두 성공해야** 성공 메시지를 돌려준다. 하나라도 실패하면 그 자리에서
끊는다. 어느 것이 실패했는지는 응답에서 구분하지 않는다. 구분해 주면
호출자가 응답만 보고 무엇이 모자란지 탐색할 수 있게 된다.

── 업무 로직이 없는 이유 ───────────────────────────────────────────
이 에이전트가 하는 "일" 은 **자격 증명을 확인하는 것 자체**다. 따로 계산이나
변환을 하지 않는다.

예제에 그럴듯한 업무 로직을 넣으면 그것이 눈에 먼저 들어와서, 정작 봐야 할
세 겹의 확인이 배경으로 밀린다. 그래서 응답에 무엇을 어떻게 통과했는지만 담는다.

실제 서비스에서는 아래 `_verification()` 이 돌려주는 자리에 진짜 업무 결과가
들어간다. 그 앞의 세 겹은 그대로 둔다.

── 자기 사이드카도 자기가 정한다 ───────────────────────────────────
받는 쪽 사이드카를 mTLS 로 띄울지 평문으로 띄울지는 **자기 Agent Card 가
무엇을 광고하는가** 로 정한다.

카드와 실제 설정이 어긋나면 둘 중 하나가 된다.

    카드는 평문, 실제는 mTLS   호출자가 카드대로 준비했는데 붙지 못한다
    카드는 mTLS, 실제는 평문   아무나 붙을 수 있다. 광고가 거짓이 된다

그래서 카드를 만드는 쪽이 사이드카 구성도 정하게 두었다.

── 기동할 때 하는 일 ───────────────────────────────────────────────
1~4단계를 마친 뒤 자기 Agent Card 를 카드 서버에 올린다. 그래야 Client 가
그 카드를 보고 이 에이전트를 찾을 수 있다. 실패해도 서비스는 뜬다.
그 경우 Client 는 well-known 카드로 폴백한다.
"""

from __future__ import annotations

import logging
import os
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, Optional

import requests
from flask import Flask, current_app, jsonify, request

sys.path.insert(0, str(Path(__file__).resolve().parent))

from spire_vault_sdk import SdkConfig, SpireVaultClient, SpireVaultError

import enrollment                                                    # noqa: E402
from a2a_auth import (                                               # noqa: E402
    attach_verifier, caller_identity, caller_policies, caller_role,
    load_config, require_policies, with_vault_role,
)
from agent_card import AgentCard, SKILL_ID, build_demo_card          # noqa: E402

LOGGER = logging.getLogger("server-agent")

# 호출자가 API Key 를 실어 보내는 헤더 이름.
# Agent Card 의 securitySchemes.apiKey.name 과 같아야 한다.
# 카드에 적힌 이름과 서버가 읽는 이름이 다르면 호출자는 이유를 알 수 없다.
API_KEY_HEADER = "API-Key"

# Task 요청에 요구하는 policy. 카드의 security scope 와 짝을 이룬다.
REQUIRED_TASK_POLICY = "a2a-task"


# ══════════════════════════════════════════════════════════════════
# Task 처리 — 이 에이전트가 실제로 하는 일
# ══════════════════════════════════════════════════════════════════

def _verification(agent_name: str, *, mtls_enforced: bool,
                  api_key_enforced: bool = True,
                  token_enforced: bool = True) -> Dict[str, Any]:
    """무엇을 어떻게 확인했는지 정리한다.

    이 함수가 불렸다는 것은 **확인해야 할 것을 모두 통과했다**는 뜻이다.
    하나라도 실패하면 위에서 이미 끊긴다.

    값에 호출자가 준 것을 그대로 담지 않는다. 전부 이쪽이 확인한 결과다.
        caller    JWT-SVID 의 SPIFFE ID (Vault 가 확인)
        agent     Vault 가 로그인 시점에 기록한 role 이름 (위조 불가)
        policies  그 토큰이 실제로 가진 권한

    ── mtls_enforced 가 필요한 이유 ────────────────────────────
    **하지 않은 확인을 했다고 보고하면 안 된다.**

    사이드카를 평문으로 띄우면 상대 인증서를 아예 받지 않는다. 그런데도
    mtls 항목을 넣어 돌려주면, 그 응답을 믿는 쪽은 **1차 인증이 있었다고
    착각한다.** 보고가 실제보다 강해 보이는 것은 없는 것보다 나쁘다.

    caller_identity() 가 인증서가 아니라 **토큰**에서 온다는 점도 그래서
    중요하다. 평문이어도 값이 나오기 때문에, 그것만 보고 판단하면 틀린다.
    """
    layers = {}
    if mtls_enforced:
        layers["mtls"] = {
            "확인한 것": "상대 워크로드의 인증서(SPIFFE ID)",
            "확인한 곳": "inbound 사이드카 (Envoy)",
            "결과": caller_identity(),
        }
    if token_enforced:
        layers["access_token"] = {
            "확인한 것": "토큰 유효성과 %s 정책 보유" % REQUIRED_TASK_POLICY,
            "확인한 곳": "Vault lookup-self",
            "결과": caller_policies(),
        }
    if api_key_enforced:
        layers["api_key"] = {
            "확인한 것": "사전 등록된 상대인지",
            "확인한 곳": "API Key 서버",
            "결과": agent_name,
        }

    skipped = []
    if not mtls_enforced:
        skipped.append("사이드카가 평문이라 mTLS 확인 없음")
    if not token_enforced:
        skipped.append("카드가 Access Token 을 요구하지 않음")
    if not api_key_enforced:
        skipped.append("카드가 API Key 를 요구하지 않음")
    note = " (%s)" % " · ".join(skipped) if skipped else ""
    return {
        "layers": layers,
        "mtls_enforced": mtls_enforced,
        "summary": "%d겹 통과%s · caller=%s · policies=%s" % (
            len(layers), note, agent_name, ",".join(caller_policies())
        ),
    }


# ══════════════════════════════════════════════════════════════════
# 3차 확인 — API Key 검증
# ══════════════════════════════════════════════════════════════════

class ApiKeyChecker:
    """받은 API Key 가 유효한지 API Key 서버에 물어본다.

    이 서버는 키를 직접 들고 있지 않다. 검증을 위임한다. 그래야 키를
    폐기했을 때 모든 수신 에이전트에 즉시 반영된다. 각자 사본을 들고 있으면
    폐기가 전파되지 않는다.

    검증을 요청할 때도 **자기 토큰이 필요하다.** 아무나 검증 API 를 두드리며
    키를 대입해 볼 수 있으면 안 되기 때문이다.
    """

    def __init__(self, vault_client: SpireVaultClient, *, base_url: str,
                 expected_spiffe_id: str):
        self._client = vault_client
        self._base_url = base_url.rstrip("/")
        self._expected_spiffe_id = expected_spiffe_id

    def verify(self, *, agent: str, api_key: str) -> bool:
        """유효하면 True. 서버에 닿지 못하거나 오류면 False.

        **확인할 수 없으면 통과시키지 않는다(fail closed).**
        검증 서버 장애를 통과 사유로 삼으면, 그 장애가 곧 우회 경로가 된다.
        """
        try:
            response = self._client.request(
                "POST", self._base_url + "/api-keys/verify",
                expected_spiffe_id=self._expected_spiffe_id,
                required_policies=("a2a-verify",),
                json={"agent": agent, "key": api_key},
            )
        except (SpireVaultError, requests.RequestException) as exc:
            LOGGER.error("API Key 검증 호출 실패: %s", exc)
            return False

        if response.status_code != 200:
            LOGGER.warning("API Key 서버가 HTTP %s 를 돌려줬다", response.status_code)
            return False
        return bool(response.json().get("valid"))


# ══════════════════════════════════════════════════════════════════
# A2A JSON-RPC
# ══════════════════════════════════════════════════════════════════

def _rpc_error(request_id: Any, code: int, message: str, http_status: int):
    """JSON-RPC 오류 응답.

    HTTP 상태 코드와 JSON-RPC 오류 코드를 함께 쓴다. 둘은 층이 다르다.
    전송 계층의 실패는 HTTP 로, 메서드 처리의 실패는 JSON-RPC 로 표현한다.
    오류 메시지에 내부 정보를 넣지 않는다.
    """
    return jsonify({
        "jsonrpc": "2.0", "id": request_id,
        "error": {"code": code, "message": message},
    }), http_status


def _extract_text(params: Dict[str, Any]) -> Optional[str]:
    """A2A message 에서 텍스트 부분만 이어 붙인다.

    message.parts 는 여러 종류(text, file, data)가 섞일 수 있다.
    이 예제는 text 만 처리한다.
    """
    message = params.get("message") or {}
    parts = message.get("parts") or []
    texts = [p.get("text", "") for p in parts
             if isinstance(p, dict) and p.get("kind") == "text"]
    joined = "\n".join(t for t in texts if t)
    return joined or None


def create_app(*, config: Optional[SdkConfig] = None, verifier=None,
               api_key_checker: Optional[ApiKeyChecker] = None,
               mtls_enforced: Optional[bool] = None,
               api_key_enforced: Optional[bool] = None,
               token_enforced: Optional[bool] = None) -> Flask:
    """앱 팩토리.

    verifier 와 api_key_checker 를 주입할 수 있게 열어 둔 이유는 테스트다.
    둘 다 대역으로 바꾸면 SPIRE 도 Vault 도 없이 5단계 경로를 확인할 수 있다.
    """
    app = Flask(__name__)
    loaded = config or load_config()

    # 2차 확인기. 받은 Bearer 토큰을 Vault lookup-self 로 검증한다.
    attach_verifier(app, config=loaded, verifier=verifier)

    if api_key_checker is None:
        # 3차 확인을 위해 이 서버도 자기 신원으로 Vault 에 로그인한다.
        checker_config = with_vault_role(
            loaded, os.environ.get("A2A_VAULT_ROLE", "a2a-server")
        )
        api_key_checker = ApiKeyChecker(
            SpireVaultClient(checker_config),
            base_url=os.environ.get("A2A_APIKEY_SERVER", "http://a2a-apikey-server:7200"),
            expected_spiffe_id=os.environ.get(
                "A2A_SPIFFE_ID", "spiffe://example.org/server-agent"
            ),
        )
    app.config["API_KEY_CHECKER"] = api_key_checker

    # 이 서버의 inbound 사이드카가 실제로 인증서를 요구하는가.
    # 자기 카드가 광고하는 값과 같아야 하고, 그 카드가 사이드카 구성을 정한다.
    # 응답에 "무엇을 확인했는지" 를 사실대로 담기 위해 알고 있어야 한다.
    if mtls_enforced is None:
        mtls_enforced = os.environ.get("A2A_MTLS_ENFORCED", "1") == "1"
    app.config["MTLS_ENFORCED"] = mtls_enforced

    # 자기 카드가 API Key 를 요구한다고 광고하는가.
    #
    # **광고하지 않는 것을 강제하면 안 된다.** 호출자는 카드를 보고 준비하므로,
    # 카드에 없는 것을 요구하면 카드대로 준비한 상대가 401 을 받는다.
    # 반대로 광고했는데 확인하지 않으면 그 광고가 거짓이 된다.
    #
    # 그래서 강제 여부도 카드에서 끌어온다. 카드가 유일한 기준이다.
    if api_key_enforced is None:
        api_key_enforced = os.environ.get("A2A_APIKEY_ENFORCED", "1") == "1"
    app.config["APIKEY_ENFORCED"] = api_key_enforced

    # 자기 카드가 Access Token 을 요구한다고 광고하는가.
    #
    # 요구하지 않는데 확인하면 카드대로 준비한 호출자가 401 을 받는다.
    # 요구한다고 해 놓고 확인하지 않으면 그 광고가 거짓이 된다.
    #
    # **토큰이 없으면 호출자를 가리킬 이름도 없다.** caller_role() 은 Vault 가
    # 로그인 시점에 기록한 값이라, 토큰이 없으면 빈 값이 된다. 그래서
    # API Key 확인은 토큰이 있을 때만 성립한다(카드 검증에서 함께 막는다).
    if token_enforced is None:
        token_enforced = os.environ.get("A2A_TOKEN_ENFORCED", "1") == "1"
    app.config["TOKEN_ENFORCED"] = token_enforced

    # 이 에이전트가 광고하는 주소. **호출자 쪽 사이드카 주소**다.
    # 여기에 이 프로세스 주소를 적으면 사이드카를 건너뛰게 되어 mTLS 가 빠진다.
    app.config["ENDPOINT_URL"] = os.environ.get(
        "A2A_ENDPOINT_URL", "http://a2a-client-envoy:8080/a2a"
    )

    @app.get("/healthz")
    def healthz():
        # 인증도 Vault 호출도 없다. 오케스트레이터와 사이드카만 본다.
        # 인증을 걸면 Vault 장애가 곧 헬스체크 실패로 번진다.
        return jsonify({"status": "ok"})

    @app.get("/.well-known/agent-card.json")
    def well_known_card():
        """자기 Agent Card 를 직접 내준다.

        카드 서버가 죽었거나 아직 등록되지 않았을 때 호출자가 여기로 물어본다.
        A2A 규격이 정한 위치라 다른 구현과도 맞는다.

        Vault 토큰을 요구하지 않는다. 카드에는 비밀값이 없고 이 엔드포인트는
        사이드카 뒤에 있어 mTLS 를 통과한 상대만 닿기 때문이다.
        """
        return jsonify(build_demo_card(endpoint_url=app.config["ENDPOINT_URL"]).to_dict())

    def a2a_endpoint():
        """5단계. client 가 가져온 자격증명을 확인하고 Task 를 처리한다.

        이 줄에 도달했다는 것은 이미 둘이 끝났다는 뜻이다.
            1차 mTLS 통과              (사이드카)
            2차 토큰 유효 + a2a-task   (require_policies)
        남은 것은 3차 API Key 다.
        """
        body = request.get_json(silent=True) or {}
        request_id = body.get("id")

        # ── 형식 확인 ───────────────────────────────────────────
        if body.get("jsonrpc") != "2.0":
            return _rpc_error(request_id, -32600, "invalid request", 400)
        if body.get("method") != "message/send":
            # 이 예제는 message/send 하나만 구현했다.
            return _rpc_error(request_id, -32601, "method not found", 404)

        # 어떤 에이전트인지는 **토큰에 기록된 role 이름**으로 정한다.
        # 호출자가 헤더로 자기 이름을 주장하게 하면 위조할 수 있다.
        # role 이름은 Vault 가 로그인 시점에 기록한 값이라 바꿀 수 없다.
        agent_name = caller_role()

        # ── 3차 확인: API Key ───────────────────────────────────
        # 자기 카드가 요구한다고 광고했을 때만 확인한다.
        # 광고하지 않은 것을 요구하면 카드대로 준비한 호출자가 401 을 받는다.
        if current_app.config["APIKEY_ENFORCED"]:
            api_key = request.headers.get(API_KEY_HEADER, "").strip()
            if not api_key:
                LOGGER.warning("%s 헤더가 없다 caller=%s",
                               API_KEY_HEADER, caller_identity())
                return _rpc_error(request_id, -32001, "unauthorized", 401)

            if not current_app.config["API_KEY_CHECKER"].verify(
                    agent=agent_name, api_key=api_key):
                LOGGER.warning("API Key 거부 agent=%s", agent_name)
                return _rpc_error(request_id, -32001, "unauthorized", 403)

        # ── 세 겹이 모두 통과했다 ───────────────────────────────
        params = body.get("params") or {}
        # 메시지 본문은 이 예제의 판단에 쓰이지 않는다. A2A 규격이 요구하는
        # 형태를 지키는지만 확인한다. 형태가 틀리면 그것도 알려 줘야 한다.
        if not _extract_text(params):
            return _rpc_error(request_id, -32602, "message must contain a text part", 400)

        skill = (params.get("metadata") or {}).get("skill", SKILL_ID)
        if skill != SKILL_ID:
            return _rpc_error(request_id, -32602, "unknown skill", 400)

        result = _verification(
            agent_name,
            mtls_enforced=current_app.config["MTLS_ENFORCED"],
            api_key_enforced=current_app.config["APIKEY_ENFORCED"],
            token_enforced=current_app.config["TOKEN_ENFORCED"])
        LOGGER.info("5단계 인증 %d겹 모두 통과. caller=%s agent=%s policies=%s",
                    len(result["layers"]), caller_identity(), agent_name,
                    caller_policies())

        # 세 겹을 모두 통과했으므로 성공 메시지를 돌려준다.
        return jsonify({
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "id": str(uuid.uuid4()),
                "status": {"state": "completed"},
                "message": "요구한 자격 증명을 모두 확인했습니다",
                "artifacts": [{
                    "artifactId": str(uuid.uuid4()),
                    "name": "verification",
                    "parts": [
                        {"kind": "text", "text": result["summary"]},
                        {"kind": "data", "data": result["layers"]},
                    ],
                }],
            },
        })

    # 2차 확인(Access Token)은 **카드가 요구할 때만** 건다.
    # 데코레이터는 등록 시점에 붙으므로, 여기서 감쌀지 말지를 정한다.
    # 요청마다 분기하지 않는 이유는 그 편이 "무엇이 걸려 있는가" 를
    # 라우트만 보고 알 수 있어서다.
    endpoint = a2a_endpoint
    if token_enforced:
        endpoint = require_policies(REQUIRED_TASK_POLICY)(endpoint)
    app.post("/a2a")(endpoint)

    return app


# ══════════════════════════════════════════════════════════════════
# 기동
# ══════════════════════════════════════════════════════════════════

def publish_own_card(config: SdkConfig, *, card_server: str, endpoint_url: str,
                     expected_spiffe_id: str) -> bool:
    """자기 Agent Card 를 카드 서버에 올린다.

    등록 절차를 따로 돌리지 않아도 카드 서버가 항상 최신이 되게 하려는 것이다.
    에이전트가 뜰 때마다 올리므로 주소나 스킬이 바뀌어도 저절로 반영된다.

    쓰는 권한은 a2a-publish 다. 아무 카드나 등록할 수 있는 관리 권한이 아니다.
    카드 서버는 이 경로로 들어온 카드의 이름을 **처음 올린 주체**에게 묶어 두고,
    그 뒤로는 같은 주체만 갱신하게 한다.

    실패해도 예외를 올리지 않는다. 카드 서버가 아직 안 떴다고 해서
    이 에이전트가 Task 를 못 받을 이유는 없다.
    """
    card = build_demo_card(endpoint_url=endpoint_url).to_dict()
    try:
        response = SpireVaultClient(config).request(
            "POST", card_server.rstrip("/") + "/agent-cards/self",
            expected_spiffe_id=expected_spiffe_id,
            required_policies=("a2a-publish",),
            json=card,
        )
    except (SpireVaultError, requests.RequestException) as exc:
        LOGGER.warning("자기 카드 등록 실패(무시하고 계속한다): %s", exc)
        return False

    if response.status_code != 201:
        LOGGER.warning("자기 카드 등록이 거부됐다 (HTTP %s)", response.status_code)
        return False
    LOGGER.info("자기 카드 등록 완료 name=%s url=%s", card["name"], card["url"])
    return True


def main() -> int:
    """1~4단계를 밟은 뒤 5단계 서버를 띄운다."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")

    # 사이드카를 mTLS 로 띄웠는지. 아래에서 자기 카드를 보고 정한다.
    # 건너뛰는 경로에서는 환경변수를 따른다(기본 mTLS).
    sidecar_mtls = os.environ.get("A2A_MTLS_ENFORCED", "1") == "1"
    card_needs_apikey = os.environ.get("A2A_APIKEY_ENFORCED", "1") == "1"
    card_needs_token = os.environ.get("A2A_TOKEN_ENFORCED", "1") == "1"

    vault_role = os.environ.get("A2A_VAULT_ROLE", "a2a-server")
    spiffe_id = os.environ.get("A2A_SPIFFE_ID", "spiffe://example.org/server-agent")
    config = with_vault_role(load_config(), vault_role)

    # ── 1~4단계 ─────────────────────────────────────────────────
    # Client 와 완전히 같은 절차다. 이미 되어 있으면 로컬 확인에서 건너뛴다.
    if os.environ.get("A2A_SKIP_ENROLLMENT") == "1":
        LOGGER.info("A2A_SKIP_ENROLLMENT=1 이므로 1~4단계를 건너뛴다")
    else:
        try:
            # A2A_WORKLOADS 는 이름 목록일 수도, 값을 직접 담은 JSON 일 수도 있다.
            # 값을 직접 주면 선언되지 않은 워크로드도 등록된다.
            result = enrollment.run_enrollment(
                config,
                node_key=os.environ.get("A2A_NODE", "server"),
                workloads=enrollment.parse_workload_specs(os.environ.get(
                    "A2A_WORKLOADS", "server-agent,server-envoy")),
                node_alias=os.environ.get("A2A_NODE_ALIAS") or None,
                expected_spiffe_id=spiffe_id,
                # 사이드카는 아래에서 자기 카드를 보고 띄운다.
                restart_envoy=False,
            )
            LOGGER.info("1~4단계 완료: 노드=%s 워크로드=%s Vault=%s",
                        result["node"], result["workloads"], result["vault"])

            # 자기 카드가 광고하는 대로 자기 사이드카를 띄운다.
            # 카드를 만드는 쪽이 실제 설정도 맞춰야 둘이 어긋나지 않는다.
            card = build_demo_card(endpoint_url=os.environ.get(
                "A2A_ENDPOINT_URL", "http://a2a-client-envoy:8080/a2a")).to_dict()
            required = AgentCard.required_scheme_names(card)
            needs_mtls = "mtls" in required
            sidecar_mtls = needs_mtls
            # 카드가 광고하는 것만 강제한다.
            card_needs_apikey = "apiKey" in required
            card_needs_token = "oauth2" in required
            LOGGER.info("자기 카드가 요구하는 것: %s", ", ".join(required))
            LOGGER.info("자기 카드가 광고하는 mTLS: %s",
                        "요구함" if needs_mtls else "요구 안 함")
            enrollment.configure_sidecar(
                endpoints=enrollment.Endpoints.from_env(),
                mtls=needs_mtls,
                sidecar_url=os.environ.get("A2A_SIDECAR_URL") or None,
            )
        except enrollment.EnrollmentError as exc:
            # 신원이 없으면 뒤의 Vault 로그인과 카드 등록이 전부 실패한다.
            # 여기서 끊고 원인을 남기는 편이 낫다.
            LOGGER.error("1~4단계 실패: %s", exc)
            return 1

    # ── 5단계 준비 ──────────────────────────────────────────────
    # 사이드카를 어떻게 띄웠는지 그대로 넘긴다. 응답에 하지 않은 확인을
    # 했다고 적지 않기 위해서다.
    app = create_app(config=config, mtls_enforced=sidecar_mtls,
                     api_key_enforced=card_needs_apikey,
                     token_enforced=card_needs_token)

    card_server = os.environ.get("A2A_CARD_SERVER", "")
    if card_server:
        publish_own_card(config, card_server=card_server,
                         endpoint_url=app.config["ENDPOINT_URL"],
                         expected_spiffe_id=spiffe_id)

    # 바인딩 주소가 중요하다. 이 에이전트는 inbound 사이드카만 접근해야 한다.
    # 호스트 포트로 공개하면 사이드카를 우회한 평문 접근이 가능해져
    # 1차 인증이 무력화된다.
    # 운영에서는 이 함수 대신 gunicorn 등 WSGI 서버로 create_app() 을 실행한다.
    app.run(host=os.environ.get("A2A_BIND", "127.0.0.1"),
            port=int(os.environ.get("A2A_PORT", "5000")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
