"""The LLM director — reads the graph after a phase and decides what to do next.

This is the "brain" loop-control: instead of blindly following a fixed order, the
director looks at the accumulated state (features, roles, access, endpoints,
params) and produces the next action + focus areas. The deterministic phase
sequence stays; the director decides *within* it (continue / focus / stop).
"""
from __future__ import annotations

from gateway.client import OpenRouterClient
from gateway.config import GatewayConfig

from .store import GraphStore

_DIRECTOR_PROMPT = """You are the director of an autonomous web-application penetration-testing \
agent. The mapping and recon phases have just completed. Here is what the agent knows about the \
target.

Given this state, produce the next-step plan:
1. Assess the attack surface: what are the highest-value areas to investigate — the \
features/endpoints most likely to yield vulnerabilities, given their access level and the data they \
handle?
2. Decide whether to continue (move to threat modeling) or stop (nothing worth pursuing).

Return JSON only:
{
  "action": "continue" or "stop",
  "focus": ["high-priority area 1", "high-priority area 2"],
  "reason": "one-line justification"
}
"""


class Director:
    def __init__(self) -> None:
        self.store = GraphStore()
        self.cfg = GatewayConfig.from_env()
        self.client = OpenRouterClient(self.cfg)
        self.model = self.cfg.model

    # ---------------------------------------------------------------- summary --
    def _summarize(self) -> str:
        lines: list[str] = []
        apps = self.store.query("MATCH (a:App) RETURN a.description AS d, a.url AS u")
        if apps:
            lines.append(f"App: {apps[0]['d']} ({apps[0]['u']})")

        roles = [r["id"] for r in self.store.query("MATCH (r:Role) RETURN r.id AS id ORDER BY id")]
        lines.append(f"Roles: {', '.join(roles)}")

        feats = self.store.query(
            "MATCH (f:Feature) WHERE f.parent IS NULL "
            "OPTIONAL MATCH (f)-[:ACCESSIBLE_WITH]->(r:Role) "
            "RETURN f.name AS name, collect(DISTINCT r.id) AS access ORDER BY name"
        )
        lines.append("\nFeatures (access):")
        for f in feats:
            lines.append(f"- {f['name']}  [{'/'.join(f['access']) or '?'}]")

        eps = self.store.query(
            "MATCH (e:Endpoint) OPTIONAL MATCH (e)-[:HAS_PARAM]->(p:Parameter) "
            "RETURN e.method AS m, e.path AS path, e.status AS st, collect(DISTINCT p.name) AS params "
            "ORDER BY e.method, e.path"
        )
        lines.append(f"\nEndpoints ({len(eps)}; showing write/protected ones):")
        for e in eps:
            if e["m"] in ("POST", "PUT", "DELETE") or e["st"] in (401, 403):
                p = ",".join(e["params"]) or "-"
                lines.append(f"- {e['m']} {e['path']}  status={e['st']}  params={p}")

        techs = [t["name"] for t in self.store.query("MATCH (t:Technology) RETURN t.name AS name")]
        if techs:
            lines.append(f"\nTechnologies: {', '.join(techs)}")
        return "\n".join(lines)

    # ----------------------------------------------------------------- decide --
    def decide(self) -> dict:
        summary = self._summarize()
        try:
            result = self.client.complete(
                [{"role": "system", "content": _DIRECTOR_PROMPT},
                 {"role": "user", "content": summary}],
                model=self.model,
                temperature=0,
                response_format={"type": "json_object"},
            )
            return result.json()
        except Exception as exc:  # noqa: BLE001 — best effort
            return {"action": "continue", "focus": [], "reason": f"director failed: {exc}"}

    def close(self) -> None:
        self.store.close()
