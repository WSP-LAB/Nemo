"""Who else is out there: the agent list, from Kubernetes rather than from code.

An agent used to learn its peers from environment variables baked into its
Deployment (``AGENT_B_URL``), which means adding an agent edits the ones that
already exist. Here the cluster answers instead: every Service carrying

    a2a.nemo/agent: "true"

is an agent, and its name and port say where to reach it. Adding an agent is
then only adding that agent.

── Why the cluster and not a registry of our own ───────────────────────
A registry that accepts uploads has to answer for everything it was told: is
this name already taken, is the URL really this publisher's, is the entry still
alive. Kubernetes already answers all three — a Service name is unique by
construction, its address is not something a workload can claim for itself, and
readiness takes dead pods out of its endpoints. Nothing here is believed on a
peer's say-so, so none of those questions have to be re-asked.

What this does *not* give is search: labels select, they do not match "an agent
that can summarise a PDF". That is what the index built on top of this is for
(see the registry service), and what the scope descriptions in lc.a2a.policy
exist to feed.

── Reading the list ────────────────────────────────────────────────────
In-cluster this calls the API server with the pod's own ServiceAccount token,
which needs

    rules:
      - apiGroups: [""]
        resources: ["services"]
        verbs: ["get", "list"]

bound to that ServiceAccount (see k8s/rbac-discovery.yaml). Without the binding
the call fails with 403 and this falls back, rather than taking the cluster
down with it.

Outside a cluster — ``langgraph dev``, a test — set

    A2A_PEERS=http://localhost:8124,http://localhost:8125

which is also the fallback when the API server cannot be reached. Discovery
failing should cost an agent its peers, not its startup.
"""

from __future__ import annotations

import json
import logging
import os
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

LOGGER = logging.getLogger("lc.a2a.discovery")

# The label that makes a Service an agent, and the port the A2A endpoint is on.
AGENT_LABEL = os.environ.get("A2A_AGENT_LABEL", "a2a.nemo/agent=true")
AGENT_PORT = int(os.environ.get("A2A_AGENT_PORT", "8000"))

# Where the kubelet puts the pod's ServiceAccount credentials.
_SA_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")
_TOKEN = _SA_DIR / "token"
_CA = _SA_DIR / "ca.crt"
_NAMESPACE = _SA_DIR / "namespace"

_TTL = float(os.environ.get("A2A_PEERS_TTL_SECONDS", "60"))
_cache: tuple[float, tuple["Peer", ...]] | None = None


@dataclass(frozen=True)
class Peer:
    """One agent, as the cluster describes it. Nothing here comes from the peer."""

    name: str
    base_url: str
    namespace: str = "default"

    @property
    def spiffe_id(self) -> str:
        """The identity its sidecar should present, derived the way SPIRE does.

        ClusterSPIFFEID templates this from the pod's ServiceAccount, and the
        agents' ServiceAccounts are named after the agents, so this is what a
        card fetched from ``base_url`` has to have come from. Checking it is
        what keeps a reachable-but-wrong workload from being taken for a peer.
        """
        domain = os.environ.get("A2A_TRUST_DOMAIN", "example.org")
        return f"spiffe://{domain}/ns/{self.namespace}/sa/{self.name}"


class DiscoveryError(RuntimeError):
    """The cluster could not be asked. Callers fall back rather than fail."""


def _self_namespace() -> str:
    try:
        return _NAMESPACE.read_text(encoding="utf-8").strip() or "default"
    except OSError:
        return os.environ.get("A2A_NAMESPACE", "default")


def _api_get(path: str) -> dict:
    """GET one path on the API server, as this pod."""
    host = os.environ.get("KUBERNETES_SERVICE_HOST")
    port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
    if not host:
        raise DiscoveryError("not running in a cluster (KUBERNETES_SERVICE_HOST unset)")
    try:
        token = _TOKEN.read_text(encoding="utf-8").strip()
    except OSError as error:
        raise DiscoveryError(f"no ServiceAccount token: {error}") from error

    request = urllib.request.Request(
        f"https://{host}:{port}{path}",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    context = ssl.create_default_context(cafile=str(_CA)) if _CA.is_file() else None
    try:
        with urllib.request.urlopen(request, timeout=10, context=context) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as error:
        if error.code == 403:
            raise DiscoveryError(
                "the API server refused to list services. Bind a Role with "
                "services: get,list to this agent's ServiceAccount "
                "(k8s/rbac-discovery.yaml)."
            ) from error
        raise DiscoveryError(f"API server returned HTTP {error.code}") from error
    except (urllib.error.URLError, OSError, json.JSONDecodeError) as error:
        raise DiscoveryError(f"could not reach the API server: {error}") from error


def _from_env() -> tuple[Peer, ...]:
    """The explicit list, for local runs and for when the cluster cannot answer."""
    raw = os.environ.get("A2A_PEERS", "")
    peers = []
    for item in raw.split(","):
        url = item.strip().rstrip("/")
        if not url:
            continue
        # The last path-free segment of the host is the agent's name in-cluster;
        # for localhost URLs there is nothing to read, so the port stands in.
        host = url.split("//", 1)[-1].split("/", 1)[0]
        name = host.split(":")[0]
        if name in ("localhost", "127.0.0.1"):
            name = f"peer-{host.split(':')[-1]}"
        peers.append(Peer(name=name, base_url=url, namespace=_self_namespace()))
    return tuple(peers)


def peers(*, exclude_self: bool = True, refresh: bool = False) -> tuple[Peer, ...]:
    """Every agent the cluster knows about, this one left out.

    Cached for ``A2A_PEERS_TTL_SECONDS`` (60 by default): the set of agents
    changes when something is deployed, not between requests, and asking the
    API server on every call would put it on the critical path of each message.
    """
    global _cache
    now = time.time()
    if _cache and not refresh and now - _cache[0] < _TTL:
        return _cache[1]

    namespace = _self_namespace()
    try:
        found = _api_get(
            f"/api/v1/namespaces/{namespace}/services?labelSelector={AGENT_LABEL}"
        )
        listed = []
        for item in found.get("items", []):
            name = (item.get("metadata") or {}).get("name")
            if not name:
                continue
            listed.append(Peer(name=name,
                               base_url=f"http://{name}:{AGENT_PORT}",
                               namespace=namespace))
        result = tuple(listed)
        if not result:
            LOGGER.warning(
                "no Service carries %s in namespace %s; is the label set?",
                AGENT_LABEL, namespace,
            )
    except DiscoveryError as error:
        result = _from_env()
        LOGGER.warning("falling back to A2A_PEERS (%d peer(s)): %s", len(result), error)

    if exclude_self:
        myself = os.environ.get("NEMO_OAUTH_CLIENT_ID") or os.environ.get("A2A_SELF")
        if myself:
            result = tuple(peer for peer in result if peer.name != myself)

    _cache = (now, result)
    LOGGER.info("discovered %d peer(s): %s",
                len(result), ", ".join(peer.name for peer in result) or "none")
    return result


def peer_named(name: str) -> Peer | None:
    return next((peer for peer in peers() if peer.name == name), None)


def allowed_spiffe_ids(of: Iterable[Peer] | None = None) -> frozenset[str]:
    """Identities a card may be accepted from.

    Discovery says where to look; this says whose answer counts. A card read
    from an address the cluster gave is still a peer's own text, so the point
    is not that the card is trustworthy but that it came from the workload the
    cluster named — and that is what the sidecar can confirm.
    """
    return frozenset(peer.spiffe_id for peer in (of if of is not None else peers()))
