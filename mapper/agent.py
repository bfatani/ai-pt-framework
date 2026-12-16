"""The mapping agent: observe the target, think like a pentester, store the map.

This is the seed layer of the persistent "pentester brain" graph. Later phases
(recon, threat-model, exploit) read and extend the same Neo4j store.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from urllib.parse import urljoin, urlparse

from gateway.client import OpenRouterClient
from gateway.config import GatewayConfig

from .observe import Observer, _norm_path
from .prompt import SYSTEM, CRITIQUE, render_observations, render_critique
from .store import GraphStore

# Edge vocabulary is whitelisted: the LLM's output is untrusted data, never a
# query fragment.
_EDGE_TYPES = {"CONTAINS", "FLOWS_TO", "RELATES_TO", "EXPOSES", "READS_WRITES"}

# A feature that navigates to more than this many others is a nav menu / hub
# (homepage links to every section), not a user flow — drop its NAVIGATES_TO edges.
_NAV_HUB_LIMIT = 12

# Common action-prefix words stripped before slugging, so "View basket" and
# "Manage addresses" canonicalise to "basket" / "addresses" regardless of the
# verb the LLM happened to pick.
_FILLER_RE = re.compile(
    r"^(?:view|manage|access|use|configure|set|update|edit|the|a|an|my|your|own)\s+", re.I
)


def _slug(name: str) -> str:
    s = _FILLER_RE.sub("", (name or "").strip())
    s = re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")
    return s or "unnamed"


def _norm_ep_path(p: str) -> str:
    return (p or "").lower().replace("{id}", "").rstrip("/")


_SCHEMA_PATH = Path(__file__).resolve().parent / "schema.cypher"


class MappingAgent:
    def __init__(
        self,
        base_url: str,
        *,
        max_pages: int = 15,
        use_vision: bool | None = None,
        credentials: list[dict] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.max_pages = max_pages
        self.credentials = credentials or []
        self.store = GraphStore()
        self.cfg = GatewayConfig.from_env()
        self.client = OpenRouterClient(self.cfg)
        self.vision_model = os.environ.get("OPENROUTER_VISION_MODEL") or None
        self.use_vision = use_vision if use_vision is not None else bool(self.vision_model)
        self.model = self.vision_model if self.use_vision else self.cfg.model

    # ------------------------------------------------------------- observe --
    def _observe(self) -> dict:
        return Observer(
            self.base_url,
            self.max_pages,
            capture_screenshots=self.use_vision,
            credentials=self.credentials,
        ).observe()

    # --------------------------------------------------------------- think --
    def _build_messages(self, obs: dict) -> list[dict]:
        content: list[dict] = [{"type": "text", "text": render_observations(obs)}]
        if self.use_vision:
            for p in obs.get("pages", [])[:4]:
                if p.get("screenshot"):
                    content.append({
                        "type": "image_url",
                        "image_url": {"url": f"data:image/jpeg;base64,{p['screenshot']}"},
                    })
        return [{"role": "system", "content": SYSTEM}, {"role": "user", "content": content}]

    def _complete_json(self, messages: list[dict]) -> dict:
        # retry on malformed/truncated JSON — a transient generation glitch shouldn't
        # kill the whole mapping pass.
        last_exc: Exception | None = None
        for _ in range(3):
            result = self.client.complete(
                messages,
                model=self.model,
                temperature=0,
                response_format={"type": "json_object"},
            )
            try:
                return result.json()
            except ValueError as e:  # includes json.JSONDecodeError
                last_exc = e
        raise last_exc  # type: ignore[misc]

    def _think(self, obs: dict) -> dict:
        # pass 1: build the map
        m = self._coerce(self._complete_json(self._build_messages(obs)))
        # pass 2: critique & complete — recover what the first pass missed
        try:
            crit = self._complete_json([
                {"role": "system", "content": CRITIQUE},
                {"role": "user", "content": render_critique(m, obs)},
            ])
            self._merge(m, self._coerce(crit))
        except Exception:
            pass  # critique is best-effort
        m = self._ground(m, obs)  # drop features/entities not backed by observation
        m = self._canonicalize(m)
        return self._compute_access(m, obs)

    @staticmethod
    def _coerce(m) -> dict:
        """Drop malformed entries — the LLM occasionally returns a list of strings
        instead of objects, which would otherwise crash downstream processing."""
        if not isinstance(m, dict):
            return {"features": [], "entities": [], "relations": []}
        for key in ("features", "entities", "relations", "add_features", "add_entities", "add_relations"):
            if isinstance(m.get(key), list):
                m[key] = [x for x in m[key] if isinstance(x, dict)]
            elif key in m and m[key] is None:
                m[key] = []
        return m

    def _canonicalize(self, m: dict) -> dict:
        """Deterministic re-id + merge, so the output is stable given the raw LLM response.

        Sub-features are re-id'd as ``{parent}.{slug(name)}`` and entities as
        ``{slug(name)}``, with a light action-verb strip — so "View basket" and
        "Manage addresses" become the same node across runs regardless of wording.
        Duplicates merge their evidence; relations are remapped to the new ids.
        """
        id_map: dict[str, str] = {}

        features, seen = [], {}
        for f in m.get("features", []):
            old = f.get("id")
            parent = f.get("parent")
            new = f"{parent}.{_slug(f.get('name', ''))}" if parent else (old or _slug(f.get("name", "")))
            id_map[old] = new
            f = dict(f)
            f["id"] = new
            if new not in seen:
                seen[new] = f
                features.append(f)
            else:
                ev = seen[new].setdefault("evidence", [])
                for x in f.get("evidence") or []:
                    if x not in ev:
                        ev.append(x)

        entities, seen_e = [], {}
        for e in m.get("entities", []):
            old = e.get("id")
            new = _slug(e.get("name", ""))
            id_map[old] = new
            e = dict(e)
            e["id"] = new
            if new not in seen_e:
                seen_e[new] = e
                entities.append(e)
            else:
                ev = seen_e[new].setdefault("evidence", [])
                for x in e.get("evidence") or []:
                    if x not in ev:
                        ev.append(x)

        # remap parent + relations through the id changes
        for f in features:
            if f.get("parent"):
                f["parent"] = id_map.get(f["parent"], f["parent"])

        relations, seen_r = [], set()
        for r in m.get("relations", []):
            fr = id_map.get(r.get("from"), r.get("from"))
            to = id_map.get(r.get("to"), r.get("to"))
            key = (fr, to, r.get("type"))
            if not fr or not to or not r.get("type") or key in seen_r:
                continue
            seen_r.add(key)
            r = dict(r)
            r["from"], r["to"] = fr, to
            relations.append(r)

        m["features"] = sorted(features, key=lambda f: f["id"])
        m["entities"] = sorted(entities, key=lambda e: e["id"])
        m["relations"] = sorted(relations, key=lambda r: (r["from"], r["to"], r["type"]))
        return m

    def _merge(self, m: dict, crit: dict) -> None:
        feat_ids = {f.get("id") for f in m.get("features", [])}
        ent_ids = {e.get("id") for e in m.get("entities", [])}
        for f in crit.get("add_features", []) or []:
            if f.get("id") and f["id"] not in feat_ids:
                m.setdefault("features", []).append(f)
                feat_ids.add(f["id"])
        for e in crit.get("add_entities", []) or []:
            if e.get("id") and e["id"] not in ent_ids:
                m.setdefault("entities", []).append(e)
                ent_ids.add(e["id"])
        for r in crit.get("add_relations", []) or []:
            m.setdefault("relations", []).append(r)

    def _observation_anchors(self, obs: dict) -> set[str]:
        """The deterministic evidence spine: every observed endpoint path, page route,
        and LINKED page route. Links are observations too — the model cites a linked
        page (e.g. /personal/mobile/prepaid/...) as evidence even when the crawl
        hasn't yet visited it, so they must count as anchors or real features get
        dropped as "hallucinated"."""
        anchors: set[str] = set()
        for e in obs.get("endpoints", []):
            p = (e.get("path") or "").lower().replace("{id}", "").rstrip("/")
            if p and p != "/":
                anchors.add(p)
        for pg in obs.get("pages", []):
            u = urlparse(pg.get("url", ""))
            for part in (u.path, u.fragment):
                p = part.lower().rstrip("/")
                if p and p != "/":
                    anchors.add(p)
            for l in pg.get("links", []):
                p = urlparse(l).path.lower().rstrip("/")
                if p and p != "/":
                    anchors.add(p)
            for nav in pg.get("nav_links", []):
                m = re.search(r"->\s*(\S+)\s*$", nav)
                if m:
                    p = urlparse(m.group(1)).path.lower().rstrip("/")
                    if p and p != "/":
                        anchors.add(p)
        return anchors

    def _ground(self, m: dict, obs: dict) -> dict:
        """Drop sub-features and entities whose evidence doesn't trace to the observation.

        Top-level categories are structural (kept); leaves must cite a real observed
        endpoint or page, otherwise they're hallucinated and dropped.
        """
        anchors = self._observation_anchors(obs)

        def grounded(evidence) -> bool:
            for s in evidence or []:
                s = str(s).lower()
                for frag in re.findall(r"[/#][a-zA-Z0-9._${}:/-]+", s):
                    frag = frag.replace("{id}", "").rstrip("/")
                    if len(frag) < 3:
                        continue
                    if any(frag in a or a in frag for a in anchors):
                        return True
            return False

        keep_feats = [
            f for f in m.get("features", [])
            if not f.get("parent") or grounded(f.get("evidence"))
        ]
        keep_ents = [e for e in m.get("entities", []) if grounded(e.get("evidence"))]
        keep_ids = {f["id"] for f in keep_feats} | {e["id"] for e in keep_ents}

        m["features"] = keep_feats
        m["entities"] = keep_ents
        m["relations"] = [
            r for r in m.get("relations", [])
            if r.get("from") in keep_ids and r.get("to") in keep_ids
        ]
        return m

    def _compute_access(self, m: dict, obs: dict) -> dict:
        """Deterministically tag each feature with the SET of roles that can reach it.

        A role can reach an endpoint when it gets a 2xx/3xx there. `anonymous` is
        probed with no auth; every credentialed role is probed with its own
        credentials. N roles are supported — not just two.
        """
        def norm(p: str) -> str:
            return (p or "").lower().replace("{id}", "").rstrip("/")

        def reachable(status) -> bool:
            """Not 401/403 (and not a connection failure) = the role reached the handler."""
            return status is not None and status not in (401, 403)

        # (method, path) -> set of roles that can access it; plus a path-level union
        # for evidence that cites a path without a method.
        ep_roles: dict[tuple[str, str], set[str]] = {}
        path_roles: dict[str, set[str]] = {}
        for e in obs.get("endpoints", []):
            p = norm(e.get("path"))
            if not p:
                continue
            method = (e.get("method") or "GET").upper()
            acc = set()
            if reachable(e.get("no_auth")):
                acc.add("anonymous")
            for role, status in (e.get("roles") or {}).items():
                if reachable(status):
                    acc.add(role)
            ep_roles[(method, p)] = acc
            path_roles.setdefault(p, set()).update(acc)

        for f in m.get("features", []):
            if not f.get("parent"):
                continue
            acc: set[str] = set()
            for ev in f.get("evidence") or []:
                evs = str(ev)
                mm = re.match(r"\b(GET|POST|PUT|DELETE|PATCH|HEAD)\b", evs, re.I)
                method = mm.group(1).upper() if mm else None
                for frag in re.findall(r"[/#][a-zA-Z0-9._${}:/-]+", evs):
                    p = norm(frag)
                    if method:
                        acc |= ep_roles.get((method, p), set())
                    else:
                        acc |= path_roles.get(p, set())
            f["access"] = sorted(acc) if acc else ["anonymous"]

        # top-level categories: union of children's access
        for top in m.get("features", []):
            if top.get("parent"):
                continue
            acc: set[str] = set()
            for k in m.get("features", []):
                if k.get("parent") == top.get("id"):
                    acc.update(k.get("access", []))
            top["access"] = sorted(acc) if acc else ["anonymous"]
        return m

    # ------------------------------------------------------------ structure --
    def _apply_schema(self) -> None:
        if not _SCHEMA_PATH.exists():
            return
        text = _SCHEMA_PATH.read_text(encoding="utf-8")
        lines = [ln for ln in text.splitlines() if not ln.strip().startswith("//")]
        for stmt in "\n".join(lines).split(";"):
            s = stmt.strip()
            if s:
                try:
                    self.store.run(s)
                except Exception:
                    pass  # constraint already exists etc. — non-fatal

    def _store_map(self, map_json: dict, obs: dict) -> None:
        self._apply_schema()
        self.store.run("MATCH (n) DETACH DELETE n")  # fresh seed layer per run

        url = obs["base_url"]
        self.store.run(
            "MERGE (a:App {id: $id}) SET a.url = $url, a.description = $desc",
            {"id": url, "url": url, "desc": map_json.get("app", "")},
        )

        for f in map_json.get("features", []):
            self.store.run(
                "MERGE (n:Feature {id: $id}) SET n.name = $name, n.description = $desc, "
                "n.parent = $parent, n.evidence = $evidence",
                {
                    "id": f.get("id"),
                    "name": f.get("name", f.get("id", "")),
                    "desc": f.get("description", ""),
                    "parent": f.get("parent"),
                    "evidence": f.get("evidence") or [],
                },
            )

        for e in map_json.get("entities", []):
            self.store.run(
                "MERGE (n:Entity {id: $id}) SET n.name = $name, n.evidence = $evidence",
                {"id": e.get("id"), "name": e.get("name", e.get("id", "")), "evidence": e.get("evidence") or []},
            )

        # parent/child CONTAINS edges (from the feature.parent field)
        for f in map_json.get("features", []):
            if f.get("parent"):
                self.store.run(
                    "MATCH (p:Feature {id: $parent}), (c:Feature {id: $child}) "
                    "MERGE (p)-[:CONTAINS]->(c)",
                    {"parent": f["parent"], "child": f.get("id")},
                )

        # explicit relations from the LLM (whitelisted types only)
        for r in map_json.get("relations", []):
            typ = (r.get("type") or "").upper()
            if typ not in _EDGE_TYPES:
                continue
            self.store.run(
                f"MATCH (a {{id: $a}}), (b {{id: $b}}) MERGE (a)-[rel:{typ}]->(b) "
                "SET rel.note = $note",
                {"a": r.get("from"), "b": r.get("to"), "note": r.get("note") or ""},
            )

        # roles + access control (deterministic): Feature -[:ACCESSIBLE_WITH]-> Role
        for role in obs.get("roles", ["anonymous"]):
            self.store.run("MERGE (r:Role {id: $id}) SET r.name = $name", {"id": role, "name": role})
        for f in map_json.get("features", []):
            for role in f.get("access") or []:
                self.store.run(
                    "MATCH (feat:Feature {id: $fid}), (r:Role {id: $rid}) "
                    "MERGE (feat)-[:ACCESSIBLE_WITH]->(r)",
                    {"fid": f.get("id"), "rid": role},
                )

        # Endpoint nodes (the deterministic spine) + endpoint-level access +
        # Feature -[:EXPOSES]-> Endpoint (feature implemented by its endpoint).
        def _reachable(status) -> bool:
            return status is not None and status not in (401, 403)

        seed_host = urlparse(obs.get("base_url") or self.base_url).netloc
        self.store.run("MERGE (h:Host {id: $id}) SET h.name = $id", {"id": seed_host})
        endpoint_ids: dict[tuple[str, str], str] = {}
        for e in obs.get("endpoints", []):
            method = (e.get("method") or "GET").upper()
            path = e.get("path", "")
            host = e.get("host") or seed_host
            # include the host in the id only for non-seed hosts (avoid id collisions)
            eid = f"{method} {path}" if host == seed_host else f"{method} {path} [{host}]"
            self.store.run(
                "MERGE (ep:Endpoint {id: $id}) SET ep.method = $method, ep.path = $path, ep.host = $host, "
                "ep.name = $method + ' ' + $path",
                {"id": eid, "method": method, "path": path, "host": host},
            )
            # every distinct origin becomes a Host node; non-seed hosts get a CALLS
            # edge from the seed (frontend -> backend), and each endpoint is linked to
            # the host that actually serves it via EXPOSES.
            self.store.run("MERGE (h:Host {id: $host}) SET h.name = $host", {"host": host})
            if host != seed_host:
                self.store.run(
                    "MATCH (a:Host {id: $seed}), (b:Host {id: $host}) MERGE (a)-[:CALLS]->(b)",
                    {"seed": seed_host, "host": host},
                )
            self.store.run(
                "MATCH (h:Host {id: $host}), (ep:Endpoint {id: $eid}) MERGE (h)-[:EXPOSES]->(ep)",
                {"host": host, "eid": eid},
            )
            if _reachable(e.get("no_auth")):
                self.store.run(
                    "MATCH (ep:Endpoint {id: $eid}), (r:Role {id: 'anonymous'}) "
                    "MERGE (ep)-[:ACCESSIBLE_WITH]->(r)", {"eid": eid},
                )
            for role, status in (e.get("roles") or {}).items():
                if _reachable(status):
                    self.store.run(
                        "MATCH (ep:Endpoint {id: $eid}), (r:Role {id: $rid}) "
                        "MERGE (ep)-[:ACCESSIBLE_WITH]->(r)", {"eid": eid, "rid": role},
                    )
            if host == seed_host:
                endpoint_ids[(method, _norm_ep_path(path))] = eid

        # only *leaf* features (no children) get EXPOSES edges — a parent's
        # relationship to an endpoint is implied through its children via CONTAINS.
        # Dedup: each endpoint is exposed by its BEST-matching feature(s) (longest
        # evidence fragment wins), so a broad feature doesn't grab hundreds of
        # loosely-related endpoints, and one endpoint isn't claimed by 17 features.
        parent_ids = {f.get("parent") for f in map_json.get("features", []) if f.get("parent")}
        cand: dict[str, list[tuple[str, int]]] = {}  # endpoint_id -> [(feature_id, quality)]
        for f in map_json.get("features", []):
            if f.get("id") in parent_ids:
                continue
            for ev in f.get("evidence") or []:
                evs = str(ev)
                mm = re.match(r"\b(GET|POST|PUT|DELETE|PATCH|HEAD)\b", evs, re.I)
                method = mm.group(1).upper() if mm else None
                for frag in re.findall(r"[/#][a-zA-Z0-9._${}:/-]+", evs):
                    p = _norm_ep_path(frag)
                    if not p or p == "/":
                        continue
                    eid = endpoint_ids.get((method, p)) if method else None
                    if eid is None:
                        for (_, p2), e2 in endpoint_ids.items():
                            if p2 == p:
                                eid = e2
                                break
                    if eid:
                        cand.setdefault(eid, []).append((f.get("id"), len(frag)))
        # keep the top 2 most-specific features per endpoint
        for eid, feats in cand.items():
            top = sorted(set(feats), key=lambda x: -x[1])[:2]
            for fid, _ in top:
                self.store.run(
                    "MATCH (f:Feature {id: $fid}), (ep:Endpoint {id: $eid}) "
                    "MERGE (f)-[:EXPOSES]->(ep)",
                    {"fid": fid, "eid": eid},
                )

    def _store_form_params(self, obs: dict) -> None:
        """Persist form <input> fields as deterministic, verified parameters on
        their endpoint. Form inputs are real params the crawler saw — not LLM guesses."""
        from urllib.parse import urlparse
        for page in obs.get("pages", []):
            for form in page.get("forms", []):
                method = (form.get("method") or "GET").upper()
                action = urlparse(form.get("action", "")).path or "/"
                inputs = form.get("inputs") or []
                if not inputs:
                    continue
                eid = f"{method} {action}"
                self.store.run(
                    "MERGE (e:Endpoint {id: $id}) SET e.method = $m, e.path = $p, e.name = $m + ' ' + $p",
                    {"id": eid, "m": method, "p": action},
                )
                loc = "body" if method in ("POST", "PUT", "PATCH") else "query"
                for name in inputs:
                    pid = f"{eid}::{name}"
                    self.store.run(
                        "MERGE (p:Parameter {id: $id}) SET p.name = $name, p.location = $loc, p.verified = true "
                        "WITH p MATCH (e:Endpoint {id: $eid}) MERGE (e)-[:HAS_PARAM]->(p)",
                        {"id": pid, "name": name, "loc": loc, "eid": eid},
                    )

    def _store_flows(self, map_json: dict, obs: dict) -> None:
        """Deterministic flow edges — the "click → go to → backend call" spine.

        - Feature -[:NAVIGATES_TO]-> Feature : a page links to another page.
        - Feature -[:TRIGGERS]-> Endpoint    : a page's form/fetch calls that backend.

        A page/action URL is mapped to its owning feature via the feature's evidence
        path fragments (the same bridge _ground/EXPOSES use). Longest fragment wins."""
        features = map_json.get("features", [])
        if not features:
            return
        seed_host = urlparse(obs.get("base_url") or self.base_url).netloc

        def feat_for(path: str | None) -> str | None:
            if not path:
                return None
            path = path.lower().replace("{id}", "").rstrip("/")
            best, best_len = None, 0
            for f in features:
                for ev in f.get("evidence") or []:
                    for frag in re.findall(r"[/#][a-zA-Z0-9._${}:/-]+", str(ev).lower()):
                        frag = frag.replace("{id}", "").rstrip("/")
                        if len(frag) < 3:
                            continue
                        if frag in path or path in frag:
                            if len(frag) > best_len:
                                best, best_len = f["id"], len(frag)
            return best

        # (method, path, host) -> endpoint id, from the stored endpoints
        ep_id: dict[tuple[str, str, str], str] = {}
        for e in obs.get("endpoints", []):
            m = (e.get("method") or "GET").upper()
            p = e.get("path") or ""
            h = e.get("host") or seed_host
            ep_id[(m, p, h)] = f"{m} {p}" if h == seed_host else f"{m} {p} [{h}]"

        nav: set[tuple[str, str]] = set()
        trig: set[tuple[str, str, str, str]] = set()  # (feature, endpoint_id, method, source)

        for pg in obs.get("pages", []):
            src = feat_for(urlparse(pg.get("url", "")).path)

            # NAVIGATES_TO — a link on this page points at another feature's page.
            for u in pg.get("links", []):
                dst = feat_for(urlparse(u).path)
                if src and dst and src != dst:
                    nav.add((src, dst))

            # TRIGGERS — forms (login/register/password-reset POST) + JS backend calls
            # (fetch/axios + api-base config like window.base_api_url).
            for f in pg.get("forms", []):
                am = (f.get("method") or "GET").upper()
                a = f.get("action", "")
                ah = urlparse(a).netloc or pg.get("host") or seed_host
                ap = _norm_path(urlparse(a).path)
                if not ap:
                    continue
                eid = ep_id.get((am, ap, ah)) or ep_id.get((am, ap, seed_host))
                if src and eid:
                    trig.add((src, eid, am, "form"))
            for source, am, u in pg.get("backend_calls", []):
                am = am.upper()
                if urlparse(u).netloc:
                    ah, ap = urlparse(u).netloc, _norm_path(urlparse(u).path)
                else:
                    resolved = urljoin(pg.get("url", ""), u)
                    ah = urlparse(resolved).netloc or pg.get("host") or seed_host
                    ap = _norm_path(urlparse(resolved).path)
                if not ap:
                    continue
                eid = ep_id.get((am, ap, ah)) or ep_id.get((am, ap, seed_host))
                # The caller feature: a JS HTTP call (`http.get/post`, `$.ajax`, …)
                # maps to the *endpoint's* owning feature — an SPA makes every call
                # from one shell page, so the page feature is useless there. Form/
                # fetch/api_base calls map to the *page's* feature.
                feat = feat_for(ap) if source == "js" else src
                if feat and eid:
                    trig.add((feat, eid, am, source))

        # drop hub nodes — a feature that navigates to everything (homepage/nav menu)
        # isn't a meaningful flow; keep only flows from discriminating sources.
        outdeg: dict[str, int] = {}
        for s, _ in nav:
            outdeg[s] = outdeg.get(s, 0) + 1
        nav = {(s, d) for (s, d) in nav if outdeg[s] <= _NAV_HUB_LIMIT}

        for src, dst in nav:
            self.store.run(
                "MATCH (a:Feature {id: $a}), (b:Feature {id: $b}) MERGE (a)-[:NAVIGATES_TO]->(b)",
                {"a": src, "b": dst},
            )
        for src, eid, am, note in trig:
            self.store.run(
                "MATCH (a:Feature {id: $a}), (e:Endpoint {id: $e}) "
                "MERGE (a)-[:TRIGGERS {method: $m, source: $note}]->(e)",
                {"a": src, "e": eid, "m": am, "note": note},
            )

    def _store_api_bases(self, obs: dict) -> None:
        """Store api-base config (window.base_api_url = 'https://api.x.com/apis/api') as
        base paths on the Host node, so recon can enumerate the API wordlist under them.
        The base is a PREFIX, not an endpoint — it 404s when probed directly, so we
        persist it here instead of as a (fake) endpoint."""
        base_paths: dict[str, set[str]] = {}
        for pg in obs.get("pages", []):
            for source, _method, url in pg.get("backend_calls", []):
                if source != "api_base":
                    continue
                uh = urlparse(url).netloc
                bp = urlparse(url).path.rstrip("/")
                if uh and bp:
                    base_paths.setdefault(uh, set()).add(bp)
        for h, bps in base_paths.items():
            self.store.run(
                "MERGE (hh:Host {id: $h}) SET hh.name = $h, hh.base_paths = $bps",
                {"h": h, "bps": sorted(bps)},
            )

    # ------------------------------------------------------------------ run --
    def run(self) -> dict:
        obs = self._observe()
        map_json = self._think(obs)
        self._store_map(map_json, obs)
        self._store_form_params(obs)
        self._store_flows(map_json, obs)
        self._store_api_bases(obs)
        self.store.close()
        return {"map": map_json, "observations": obs}
