# Client Agent — 1~5단계를 순서대로 밟아 Server Agent 에 접속한다
"""Client Agent.

다음 순서를 그대로 따른다.

    1단계  SPIRE Server 에 노드 등록 요청
           **서버를 부르기 전에 로컬에서 먼저 확인한다.**
           이미 등록돼 있으면 기존 등록 정보를 그대로 쓴다
    2단계  등록 완료 메시지를 받으면 spire-agent 재기동 (웹훅)
    3단계  envoy·client agent 등 워크로드 등록 요청
           역시 로컬 확인이 먼저다
    4단계  등록 완료 메시지를 받으면 envoy 재기동 (웹훅). mTLS 가 여기서 선다
    5단계  Agent Card 서버에서 카드를 조회하고, 그 정보를 바탕으로
           단계별 인증정보를 획득해 Server Agent 에 접속

1~4단계는 Server Agent 와 **완전히 같다.** `enrollment.py` 에 있다.
이 파일에 있는 것은 5단계다.

── 5단계에서 자격증명을 얻는 순서 ──────────────────────────────────
카드를 먼저 보는 이유가 있다. **무엇이 필요한지는 상대가 정한다.**
주소를 코드에 박아 두고 자격증명부터 준비하면, 상대의 인증 방식이 바뀔
때마다 이 코드를 고쳐야 한다.

    (1) Agent Card 조회      상대의 url 과 securitySchemes 를 받는다
    (2) 카드 해석            security 를 읽어 무엇을 준비할지 정한다
    (3) 사이드카 기동        **카드가 정한 구성으로 한 번만 띄운다**
    (4) Access Token         JWT-SVID 로 Vault 에 로그인해 받는다
    (5) API Key              없으면 API Key 서버에서 자기 몫을 받는다
    (6) 전송                 (mTLS) + Bearer + API-Key

── 왜 카드를 먼저 읽나 ─────────────────────────────────────────────
**무엇이 필요한지는 상대가 정한다.** 카드를 읽기 전에 사이드카를 띄우면
두 가지 중 하나가 된다.

    mTLS 로 띄운다   카드가 요구하지 않는 상대에게도 늘 mTLS 로 붙는다
    평문으로 띄운다  카드를 읽고 나서 다시 띄워야 한다

그래서 **카드를 먼저 읽고 정한 구성으로 한 번만 띄운다.**
카드 서버는 사이드카를 거치지 않는 평문 HTTP 라 이 순서가 가능하다.

mTLS 자체는 여전히 이 코드가 다루지 않는다. 사이드카가 X.509-SVID 로
처리하고, 이 코드는 **어느 구성으로 띄울지만** 고른다.
이 코드가 직접 문자열로 만지는 자격증명은 API Key 하나뿐이다.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import requests

# 같은 폴더의 모듈을 이름으로 import 한다.
sys.path.insert(0, str(Path(__file__).resolve().parent))

# ── 이 파일이 쓰는 spire-vault-sdk 요소 ────────────────────────────────
#   SdkConfig         설정 파일을 읽어 검증된 객체로 만든다
#   SpireVaultClient  인증의 핵심. JWT-SVID 취득 → Vault 로그인 → 토큰 캐시 →
#                     Authorization 헤더 부착까지 한 번에 처리한다
#   SpireVaultError   라이브러리의 모든 예외의 상위 타입
# ──────────────────────────────────────────────────────────────────
from spire_vault_sdk import SdkConfig, SpireVaultClient, SpireVaultError

import enrollment                                          # noqa: E402
from a2a_auth import load_config, with_vault_role          # noqa: E402
from agent_card import AgentCard, SKILL_ID, SKILL_TAGS     # noqa: E402

LOGGER = logging.getLogger("client-agent")

# Vault token 이 TTL 만료나 폐기로 무효가 되면 상대는 401/403 을 돌려준다.
# 이때만 한 번 재발급하고 재시도한다. 그 외 상태 코드는 재시도하지 않는다.
REFRESH_STATUS_CODES = (401, 403)


class A2AError(RuntimeError):
    """5단계가 실패했을 때 애플리케이션 코드가 처리하는 오류.

    라이브러리 예외와 네트워크 예외를 이 하나로 바꿔서
    호출부가 내부 예외 계층을 몰라도 되게 한다.
    """


class ClientAgent:
    """5단계를 담당한다. 카드를 찾고 자격증명을 갖춰 Task 를 보낸다."""

    def __init__(
        self,
        config: SdkConfig,
        *,
        card_server: str,
        apikey_server: str,
        expected_spiffe_id: str,
        fallback_card_url: str = "",
        api_key: str = "",
        client: Optional[SpireVaultClient] = None,
    ):
        # Agent Card 서버 주소. 상대가 누구인지 여기서 알아낸다.
        self._card_server = card_server.rstrip("/")

        # API Key 서버 주소. 키가 없거나 거부되면 자기 몫을 받아 온다.
        self._apikey_server = apikey_server.rstrip("/")

        # 레지스트리에서 카드를 못 찾았을 때 상대에게 직접 물어볼 주소.
        # 보통 자기 사이드카 주소를 넣는다. 그래야 mTLS 를 지난다.
        self._fallback_card_url = fallback_card_url.rstrip("/")

        # 내가 받을 것으로 기대하는 신원. 라이브러리가 발급된 JWT-SVID 의
        # spiffe_id 와 비교해 다르면 Vault 로그인 전에 실패시킨다.
        self._expected_spiffe_id = expected_spiffe_id

        # 이 코드가 직접 들고 다니는 유일한 비밀값이다.
        self._api_key = api_key

        # SpireVaultClient 는 프로세스당 하나만 만들어 재사용한다.
        # 토큰 캐시가 이 인스턴스 안에 있기 때문이다.
        self._client = client or SpireVaultClient(config)

    # ── 5-(1) 카드 조회 ─────────────────────────────────────────

    def find_agent_card(self, *, skill: str, tag: Optional[str] = None,
                        allow_fallback: bool = True) -> Optional[Dict[str, Any]]:
        """Agent Card 서버에서 상대를 찾는다.

        돌려받는 카드에 url 과 securitySchemes 가 들어 있다.
        **상대 주소를 코드에 박지 않고 여기서 얻는 것**이 요점이다.

        이 조회에도 토큰이 필요하다(a2a-discover). 누가 어떤 에이전트를
        찾고 있는지도 통제 대상이기 때문이다.

        ── allow_fallback ──────────────────────────────────────
        카드 서버는 사이드카를 거치지 않는 평문 HTTP 라 **사이드카가 뜨기
        전에도 조회할 수 있다.** 그래서 카드를 먼저 읽고 사이드카 구성을
        정할 수 있다.

        반면 well-known 폴백은 상대에게 직접 묻는 것이라 사이드카를 지난다.
        사이드카를 아직 안 띄운 시점에는 쓸 수 없으므로, 그때는
        allow_fallback=False 로 부르고 None 을 받아 따로 처리한다.
        """
        params = {"skill": skill}
        if tag:
            params["tag"] = tag

        try:
            response = self._send("GET", self._card_server + "/agent-cards",
                                  required_policies=("a2a-discover",), params=params)
            cards: List[Dict[str, Any]] = (
                response.json().get("cards") if response.status_code == 200 else None
            ) or []
        except A2AError as exc:
            # 서버에 닿지 못한 것과 카드가 없는 것을 같게 다룬다.
            # 어느 쪽이든 다음 수단은 상대에게 직접 물어보는 것이기 때문이다.
            LOGGER.warning("카드 서버 조회 실패: %s", exc)
            cards = []

        if not cards:
            if not allow_fallback:
                # 사이드카가 아직 없어서 상대에게 직접 물어볼 수 없다.
                # 부른 쪽이 사이드카를 띄운 뒤 다시 시도한다.
                return None
            fallback = self._fetch_well_known_card()
            if fallback is not None:
                LOGGER.warning("카드 서버에 카드가 없어 상대의 well-known 카드를 쓴다")
                return fallback
            raise A2AError("카드를 찾지 못했다 skill=%s tag=%s" % (skill, tag))

        if len(cards) > 1:
            # 실제 서비스라면 버전·평판·비용 같은 기준으로 골라야 한다.
            # 아무거나 고르면 안 되는 지점이다.
            LOGGER.warning("카드가 %d개 나왔다. 첫 번째를 쓴다", len(cards))
        return cards[0]

    def _fetch_well_known_card(self) -> Optional[Dict[str, Any]]:
        """상대에게 카드를 직접 물어본다.

        카드 서버가 죽었거나 상대가 아직 카드를 올리지 않았을 때 쓴다.
        A2A 규격이 정한 위치라 다른 구현과도 맞는다.

        이 호출도 사이드카를 지나므로 **mTLS 는 그대로 적용된다.**
        카드 서버를 건너뛰는 것이지 인증을 건너뛰는 것이 아니다.
        다만 "누가 이 주소를 알려 줬는가" 라는 보증은 사라지므로 폴백으로만 쓴다.
        """
        if not self._fallback_card_url:
            return None
        url = self._fallback_card_url + "/.well-known/agent-card.json"
        try:
            # 토큰을 붙이지 않는다. 카드에는 비밀값이 없고,
            # 이 경로는 사이드카를 지나 이미 상대가 좁혀져 있다.
            response = self._client.http.request("GET", url, timeout=10)
        except requests.RequestException as exc:
            LOGGER.warning("well-known 카드 조회 실패: %s", exc)
            return None
        if response.status_code != 200:
            LOGGER.warning("well-known 카드가 HTTP %s 를 돌려줬다", response.status_code)
            return None
        return response.json()

    # ── 5-(4) API Key 획득 ──────────────────────────────────────

    def obtain_api_key(self, *, force: bool = False) -> str:
        """자기 몫의 API Key 를 받아 온다.

        요청 본문에 에이전트 이름을 넣지 않는다. API Key 서버가 **토큰에
        기록된 role 이름**으로 대상을 정하기 때문이다. 그래서 이 경로로는
        남의 키를 만들 수 없다. 쓰는 권한도 관리 권한이 아니라 a2a-selfservice 다.
        """
        if self._api_key and not force:
            return self._api_key
        if not self._apikey_server:
            raise A2AError("API Key 가 없고 발급 주소도 모른다")

        response = self._send("POST", self._apikey_server + "/api-keys/self",
                              required_policies=("a2a-selfservice",), json={})
        if response.status_code != 201:
            raise A2AError("API Key 자기 발급 실패 (HTTP %s)" % response.status_code)
        self._api_key = response.json()["api_key"]
        LOGGER.info("5단계 API Key 를 새로 받았다 (자기 몫)")
        return self._api_key

    # ── 5-(5) 전송 ──────────────────────────────────────────────

    def send_task(self, card: Dict[str, Any], *, text: str,
                  skill: str = SKILL_ID) -> Dict[str, Any]:
        """카드가 시킨 방식대로 자격증명을 갖춰 Task 를 보낸다.

        카드의 security 를 읽어 무엇을 붙일지 정한다. 카드에 apiKey 가 없으면
        API Key 헤더를 붙이지 않는다. "일단 다 붙이고 본다" 는 방식은
        필요 없는 비밀값을 상대에게 노출한다.
        """
        required = AgentCard.required_scheme_names(card)
        LOGGER.info("5단계 카드 해석: name=%s url=%s 요구=%s",
                    card.get("name"), card.get("url"), required)

        # 카드가 oauth2 를 요구할 때만 토큰을 붙인다.
        # 요구하지 않는데 붙이면 필요 없는 자격 증명을 상대에게 넘기게 된다.
        needs_token = "oauth2" in required

        headers: Dict[str, str] = {}
        header_name = ""
        if "apiKey" in required:
            # 헤더 이름도 카드에 적힌 것을 쓴다. 우리가 정하는 값이 아니다.
            header_name = (card.get("securitySchemes", {})
                               .get("apiKey", {})
                               .get("name", "API-Key"))
            headers[header_name] = self.obtain_api_key()

        # A2A 요청 본문. JSON-RPC 2.0 형식이다.
        # id 는 요청과 응답을 짝지어 주는 값이라 매번 새로 만든다.
        payload = {
            "jsonrpc": "2.0",
            "id": str(uuid.uuid4()),
            "method": "message/send",
            "params": {
                "message": {"role": "user", "parts": [{"kind": "text", "text": text}]},
                "metadata": {"skill": skill},
            },
        }

        # Bearer 토큰은 라이브러리가 붙이고, mTLS 는 사이드카가 감싼다.
        # 이 코드가 하는 일은 본문과 API Key 뿐이다.
        response = self._deliver(card["url"], payload, headers, needs_token)

        # 토큰 재발급으로도 풀리지 않은 403 이면 API Key 쪽이 원인일 수 있다.
        # 키를 새로 받아 딱 한 번 더 시도한다. 무한 재시도는 하지 않는다.
        if response.status_code == 403 and header_name:
            LOGGER.warning("403 이 계속된다. API Key 를 새로 받아 한 번만 다시 시도한다")
            headers[header_name] = self.obtain_api_key(force=True)
            response = self._deliver(card["url"], payload, headers, needs_token)

        if response.status_code == 503:
            # 사이드카가 상대와 mTLS 를 세우지 못했다는 뜻이다.
            raise A2AError(
                "사이드카가 상대에 닿지 못했다 (HTTP 503). "
                "4단계 envoy 재기동이 실제로 됐는지, 상대 사이드카가 SVID 를 "
                "받았는지 확인한다"
            )
        if response.status_code != 200:
            raise A2AError("Task 요청 실패 (HTTP %s)" % response.status_code)

        body = response.json()
        if "error" in body:
            # JSON-RPC 오류는 HTTP 200 으로 올 수도 있다. 본문을 꼭 확인해야 한다.
            raise A2AError("상대가 오류를 돌려줬다: %s" % body["error"].get("message"))
        return body.get("result") or {}

    # ── 내부 ────────────────────────────────────────────────────

    def _deliver(self, url: str, payload: Dict[str, Any],
                 headers: Dict[str, str], needs_token: bool):
        """Task 를 보낸다. 토큰을 붙일지는 카드가 정한다.

        토큰이 필요 없는 경우에는 SpireVaultClient 를 거치지 않고 그대로 보낸다.
        그 경로는 Vault 로그인을 하고 Authorization 을 붙이는 일을 하는데,
        카드가 요구하지 않았다면 그럴 이유가 없다.

        **사이드카는 어느 쪽이든 그대로 지난다.** 토큰은 2차 인증이고
        mTLS 는 사이드카가 담당하는 1차 인증이라 서로 무관하다.
        """
        if needs_token:
            return self._send("POST", url, required_policies=("a2a-task",),
                              json=payload, headers=headers)

        LOGGER.info("5단계 카드가 oauth2 를 요구하지 않아 토큰 없이 보낸다")
        try:
            return self._client.http.request(
                "POST", url, json=payload, headers=headers, timeout=30)
        except requests.RequestException as exc:
            raise A2AError("상대에 닿지 못했다: %s" % exc) from exc

    def _send(self, method: str, url: str, *, required_policies, **kwargs):
        """토큰 발급·부착·재시도를 담당한다.

        SpireVaultClient.request() 한 번을 부르면 안에서 이 순서가 돈다.
            캐시된 Vault token 이 유효하면 그대로 사용
            아니면 Workload API 에서 JWT-SVID 취득
            Vault 에 JWT 로그인 → Access Token 수령   ← 5-(3) 이 여기다
            lookup-self 로 required_policies 확인
            Authorization: Bearer 를 붙여 전송

        인증 실패(401/403)는 토큰이 만료·폐기됐을 수 있으므로 캐시를 비우고
        딱 한 번 재시도한다. 무한 재시도는 role/policy 설정이 잘못된 상황에서
        Vault 에 인증 실패 부하를 그대로 전가하므로 하지 않는다.
        """
        response = self._request_once(method, url, required_policies, **kwargs)
        if response.status_code in REFRESH_STATUS_CODES:
            LOGGER.warning("%s %s 가 HTTP %s 로 거부됐다. 토큰을 한 번 재발급한다",
                           method, url, response.status_code)
            self._client.clear_cached_token()
            response = self._request_once(method, url, required_policies, **kwargs)
        return response

    def _request_once(self, method: str, url: str, required_policies, **kwargs):
        try:
            return self._client.request(
                method, url,
                expected_spiffe_id=self._expected_spiffe_id,
                required_policies=tuple(required_policies),
                **kwargs,
            )
        except SpireVaultError as exc:
            # SVID 발급 실패, Vault 로그인 거부, policy 부족이 모두 여기로 온다.
            # 오류 문자열에 토큰 값은 들어가지 않는다(SecretValue 가 마스킹한다).
            raise A2AError("워크로드 인증 실패: %s" % exc) from exc
        except requests.RequestException as exc:
            # 인증은 됐지만 상대에 닿지 못한 경우(사이드카 미기동, 네트워크 등)
            raise A2AError("상대에 닿지 못했다: %s" % exc) from exc


# ══════════════════════════════════════════════════════════════════
# 명령행 진입점
# ══════════════════════════════════════════════════════════════════

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="A2A Client Agent (1~5단계)")
    parser.add_argument("--config", default=os.environ.get("SDK_CONFIG", "sdk-config.yaml"))

    # ── 1~4단계에 필요한 값 ──────────────────────────────────────
    parser.add_argument("--node", default=os.environ.get("A2A_NODE", "client"),
                        help="이 앱이 도는 노드 이름 (services.yaml 기준)")
    parser.add_argument("--workloads",
                        default=os.environ.get("A2A_WORKLOADS", "client-agent,client-envoy"),
                        help="이 노드에서 등록할 워크로드. 앱과 사이드카를 함께 넣는다. "
                             "이름 목록이거나, 값을 직접 담은 JSON 배열")
    parser.add_argument("--node-alias",
                        default=os.environ.get("A2A_NODE_ALIAS", ""),
                        help="노드 별칭을 직접 지정한다. 비우면 서버가 services.yaml 에서 읽는다")
    parser.add_argument("--skip-sidecar-config", action="store_true",
                        default=os.environ.get("A2A_SKIP_SIDECAR_CONFIG") == "1",
                        help="카드를 보고 사이드카를 다시 띄우는 단계를 건너뛴다")
    parser.add_argument("--skip-enrollment", action="store_true",
                        default=os.environ.get("A2A_SKIP_ENROLLMENT") == "1",
                        help="1~4단계를 건너뛴다 (이미 세워 둔 환경에서 5단계만 볼 때)")

    # ── 5단계에 필요한 값 ────────────────────────────────────────
    parser.add_argument("--card-server",
                        default=os.environ.get("A2A_CARD_SERVER", ""))
    parser.add_argument("--apikey-server",
                        default=os.environ.get("A2A_APIKEY_SERVER", ""))
    parser.add_argument("--fallback-card-url",
                        default=os.environ.get("A2A_FALLBACK_CARD_URL", ""),
                        help="카드 서버에 카드가 없을 때 직접 물어볼 주소")
    # 이 앱이 받을 것으로 기대하는 신원.
    # SPIRE Entry 의 SPIFFE ID 이자 Vault role 의 bound_subject 와 같아야 한다.
    parser.add_argument("--spiffe-id",
                        default=os.environ.get("A2A_SPIFFE_ID",
                                               "spiffe://example.org/client-agent"))
    parser.add_argument("--vault-role", default=os.environ.get("A2A_VAULT_ROLE", "a2a-client"))
    parser.add_argument("--skill", default=SKILL_ID)
    parser.add_argument("--tag", default=SKILL_TAGS[0])
    # 메시지 본문은 상대의 판단에 쓰이지 않는다. A2A 규격이 message 를
    # 요구하므로 형태를 갖추기 위해 넣는다.
    parser.add_argument("--text", default="자격 증명 확인을 요청합니다",
                        help="Task 메시지 본문")
    return parser


def main(argv: Optional[Iterable[str]] = None) -> int:
    """1~5단계를 순서대로 실행한다. 성공하면 0, 실패하면 1."""
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")

    try:
        # 설정을 읽고 이 앱이 쓸 Vault role 로 바꾼 사본을 만든다.
        # 같은 신원이라도 role 이 다르면 받는 권한이 다르다.
        config = with_vault_role(load_config(args.config), args.vault_role)

        # ── 1~4단계 ─────────────────────────────────────────────
        if args.skip_enrollment:
            LOGGER.info("--skip-enrollment 이므로 1~4단계를 건너뛴다")
        else:
            # --workloads 는 이름 목록일 수도, 값을 직접 담은 JSON 일 수도 있다.
            # 값을 직접 주면 선언되지 않은 워크로드도 등록된다.
            result = enrollment.run_enrollment(
                config,
                node_key=args.node,
                workloads=enrollment.parse_workload_specs(args.workloads),
                node_alias=args.node_alias or None,
                expected_spiffe_id=args.spiffe_id,
                # 사이드카는 4단계에서 건드리지 않는다. 상대 카드를 읽고 나서
                # 5단계에서 구성을 골라 띄운다.
                restart_envoy=False,
            )
            LOGGER.info("1~4단계 완료: 노드=%s 워크로드=%s Vault=%s",
                        result["node"], result["workloads"], result["vault"])

        # ── 5단계 ───────────────────────────────────────────────
        agent = ClientAgent(
            config,
            card_server=args.card_server,
            apikey_server=args.apikey_server,
            expected_spiffe_id=args.spiffe_id,
            fallback_card_url=args.fallback_card_url,
        )

        text = args.text
        LOGGER.info("5단계 시작. Task 메시지 %d바이트", len(text))

        # (1) 카드를 **사이드카보다 먼저** 읽는다.
        #     카드 서버는 평문 HTTP 라 사이드카 없이도 닿는다.
        card = agent.find_agent_card(skill=args.skill, tag=args.tag,
                                     allow_fallback=False)

        if args.skip_sidecar_config:
            # 사이드카를 이미 세워 둔 환경에서 5단계만 볼 때.
            if card is None:
                card = agent.find_agent_card(skill=args.skill, tag=args.tag)
        else:
            endpoints = enrollment.Endpoints.from_env()
            if card is None:
                # 카드 서버에 없다. 상대에게 직접 물어봐야 하는데 그 경로는
                # 사이드카를 지난다. **무엇이 필요한지 모르므로 mTLS 로 띄운다.**
                # 모를 때는 안전한 쪽으로 기울인다.
                LOGGER.warning("5단계 카드 서버에 카드가 없다. mTLS 로 띄우고 상대에게 직접 묻는다")
                enrollment.configure_sidecar(
                    endpoints=endpoints, mtls=True,
                    sidecar_url=args.fallback_card_url or None)
                card = agent.find_agent_card(skill=args.skill, tag=args.tag)
            else:
                # (2)(3) 카드가 정한 구성으로 사이드카를 **한 번만** 띄운다.
                needs_mtls = "mtls" in AgentCard.required_scheme_names(card)
                LOGGER.info("5단계 카드가 요구하는 mTLS: %s",
                            "필요" if needs_mtls else "불필요")
                enrollment.configure_sidecar(
                    endpoints=endpoints, mtls=needs_mtls,
                    sidecar_url=args.fallback_card_url or None)

        # (4)(5)(6)
        result = agent.send_task(card, text=text, skill=args.skill)

        LOGGER.info("5단계 완료: task=%s state=%s",
                    result.get("id"), (result.get("status") or {}).get("state"))
        for artifact in result.get("artifacts") or []:
            for part in artifact.get("parts") or []:
                if part.get("kind") == "text":
                    LOGGER.info("       %s", part.get("text"))
                elif part.get("kind") == "data":
                    LOGGER.info("       %s", json.dumps(part.get("data"), ensure_ascii=False))
        return 0

    except (A2AError, enrollment.EnrollmentError, SpireVaultError) as exc:
        # 여기까지 온 오류는 이미 사람이 읽을 수 있는 문장이다.
        LOGGER.error("%s", exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
