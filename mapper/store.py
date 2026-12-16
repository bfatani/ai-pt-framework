"""Minimal Neo4j graph store over the HTTP API (no driver dependency).

The map is a persistent, always-running graph: later phases (recon, threat-model,
exploit) read and write the same store. Values from the target are passed as
Cypher parameters — never string-interpolated — because target output is
untrusted data.
"""
from __future__ import annotations

import os
from pathlib import Path

import httpx

_ENV_PATH = Path(__file__).resolve().parent.parent / ".env"


def _load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        os.environ.setdefault(key.strip(), val.strip().strip('"').strip("'"))


_load_dotenv(_ENV_PATH)


class GraphStore:
    def __init__(self, base: str = "http://127.0.0.1:7474") -> None:
        self.base = base.rstrip("/")
        self.user = os.environ.get("NEO4J_USERNAME", "neo4j")
        self.password = os.environ.get("NEO4J_PASSWORD", "neo4j")
        self._client = httpx.Client(timeout=60.0)

    def run(self, statement: str, params: dict | None = None) -> dict:
        r = self._client.post(
            f"{self.base}/db/neo4j/tx/commit",
            auth=(self.user, self.password),
            json={"statements": [{"statement": statement, "parameters": params or {}}]},
        )
        r.raise_for_status()
        return r.json()

    def query(self, statement: str, params: dict | None = None) -> list[dict]:
        data = self.run(statement, params)
        results = data.get("results") or []
        if not results:
            return []
        cols = results[0].get("columns", [])
        return [dict(zip(cols, row["row"])) for row in results[0].get("data", [])]

    def map_summary(self) -> str:
        """Return the FULL map — features, entities, relationships, endpoints —
        as a text summary any agent can read."""
        lines: list[str] = []

        apps = self.query("MATCH (a:App) RETURN a.description AS d, a.auth AS auth, a.jwt_alg AS alg")
        if apps:
            a = apps[0]
            lines.append(f"App: {a['d']}")
            if a["auth"]:
                lines.append(f"Auth: {a['auth']}" + (f" (alg={a['alg']})" if a["alg"] else ""))

        roles = [r["id"] for r in self.query("MATCH (r:Role) RETURN r.id AS id ORDER BY id")]
        lines.append(f"Roles: {', '.join(roles)}")

        feats = self.query(
            "MATCH (f:Feature) WHERE f.parent IS NULL "
            "OPTIONAL MATCH (f)-[:ACCESSIBLE_WITH]->(r:Role) "
            "RETURN f.name AS name, f.id AS id, collect(DISTINCT r.id) AS access ORDER BY name"
        )
        lines.append(f"\nFeatures ({len(feats)}):")
        for f in feats:
            acc = "/".join(f["access"]) or "?"
            lines.append(f"- {f['name']}  [access: {acc}]")
            for sub in self.query("MATCH (c:Feature {parent: $pid}) RETURN c.name AS n ORDER BY n", {"pid": f["id"]}):
                lines.append(f"    - {sub['n']}")

        ents = [e["name"] for e in self.query("MATCH (en:Entity) RETURN en.name AS name ORDER BY name")]
        lines.append(f"\nEntities ({len(ents)}): {', '.join(ents)}")

        rw = self.query("MATCH (f:Feature)-[:READS_WRITES]->(en:Entity) RETURN f.name AS f, en.name AS e ORDER BY f, e")
        if rw:
            lines.append("\nFeature -> Entity (READS_WRITES):")
            for r in rw:
                lines.append(f"- {r['f']} -> {r['e']}")

        fl = self.query("MATCH (f:Feature)-[:FLOWS_TO]->(g:Feature) RETURN f.name AS f, g.name AS g ORDER BY f, g")
        if fl:
            lines.append("\nFlows (FLOWS_TO):")
            for r in fl:
                lines.append(f"- {r['f']} -> {r['g']}")

        rows = self.query(
            "MATCH (e:Endpoint) "
            "OPTIONAL MATCH (e)-[:HAS_PARAM]->(p:Parameter) "
            "OPTIONAL MATCH (e)-[:ACCESSIBLE_WITH]->(r:Role) "
            "RETURN e.method AS m, e.path AS path, e.status AS st, e.sensitive AS sensitive, "
            "e.accepts_file AS accepts_file, "
            "collect(DISTINCT p.name) AS params, collect(DISTINCT r.id) AS access ORDER BY e.method, e.path"
        )
        lines.append(f"\nEndpoints ({len(rows)}):")
        for e in rows:
            p = ",".join(e["params"]) or "-"
            acc = "/".join(e["access"]) or "?"
            sens = " [SECRET]" if e["sensitive"] else ""
            up = " [FILE-UPLOAD]" if e["accepts_file"] else ""
            lines.append(f"- {e['m']} {e['path']}  status={e['st']}  params={p}  access={acc}{sens}{up}")
        return "\n".join(lines)

    def close(self) -> None:
        self._client.close()
