"""Recon phase: enrich the mapping graph's endpoints with parameters, response
details, and technologies.

Reads the map (Endpoint / Feature / Role nodes), probes each endpoint with its
actual method and the roles that can reach it, and writes the results back into
the SAME Neo4j store — Parameter nodes, enriched Endpoint properties, and
Technology nodes. This is the "broad shallow recon" that precedes threat-modeling.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import uuid
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, urljoin, urlparse

import httpx

from gateway.client import OpenRouterClient
from gateway.config import GatewayConfig

from .extract import extract_js_endpoints, extract_js_query_params, extract_script_srcs, extract_js_full_urls, extract_js_fetch_calls, extract_js_api_bases
from .hosts import in_scope, registered_scope
from .store import GraphStore

# A browser User-Agent — some sites (Queue-it / basic bot filters) serve an
# interstitial or challenge page to requests without one, which silently empties
# the query-param extraction.
_UA_HEADERS = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"}

# header -> (regex, name, category)
_TECH_HEADERS = [
    ("server", r"nginx/([\d.]+)", "nginx", "server"),
    ("server", r"nginx", "nginx", "server"),
    ("server", r"apache/([\d.]+)", "Apache", "server"),
    ("server", r"apache", "Apache", "server"),
    ("server", r"express", "Express", "framework"),
    ("x-powered-by", r"express", "Express", "framework"),
    ("x-powered-by", r"php/([\d.]+)", "PHP", "server"),
    ("x-powered-by", r"asp\.net", "ASP.NET", "framework"),
    ("x-powered-by", r"flask", "Flask", "framework"),
    ("x-powered-by", r"django", "Django", "framework"),
]

# content markers over the rendered HTML/JS (framework fingerprints)
_CONTENT_MARKERS = [
    (r"ng-version|@angular|app-root", "Angular", "framework"),
    (r"data-reactroot|__REACT_DEVTOOLS_GLOBAL_HOOK__", "React", "framework"),
    (r"__NEXT_DATA__", "Next.js", "framework"),
    (r"__NUXT__", "Nuxt.js", "framework"),
    (r"csrfmiddlewaretoken", "Django", "framework"),
    (r"wp-content|wp-includes", "WordPress", "cms"),
    (r"__VIEWSTATE|__RequestVerificationToken", "ASP.NET", "framework"),
    (r"jquery", "jQuery", "library"),
    (r"bootstrap", "Bootstrap", "library"),
    (r"socket\.io", "Socket.IO", "library"),
]

# Generic hidden/utility paths a pentester probes for server-side-only endpoints:
# API specs, metrics/health, actuator, config/secrets, file serving, admin, logs,
# encryption keys. Framework-agnostic — nothing target-specific.
_SENSITIVE_PATHS = [
    # API docs / specs
    "/api-docs", "/swagger-ui.html", "/swagger.json", "/swagger", "/openapi.json",
    "/openapi.yaml", "/v3/api-docs", "/redoc",
    # health / metrics / status
    "/health", "/healthz", "/status", "/metrics", "/stats", "/info", "/version",
    # Spring Boot actuator (common across Spring apps)
    "/actuator", "/actuator/health", "/actuator/env", "/actuator/mappings",
    "/actuator/beans", "/actuator/configprops", "/actuator/heapdump", "/actuator/loggers",
    # config / secrets
    "/.env", "/.git/config", "/.git/HEAD", "/config", "/config.json",
    # file serving / uploads / backups
    "/ftp", "/uploads", "/files", "/download", "/backup", "/backups",
    # admin / debug
    "/admin", "/administrator", "/debug", "/console", "/internal", "/phpinfo.php",
    # logs
    "/logs", "/log", "/access.log", "/error.log", "/debug.log", "/support/logs",
    # keys / crypto / discovery
    "/encryptionkeys", "/keys", "/.ssh", "/.well-known",
    # robots / sitemap
    "/robots.txt", "/sitemap.xml",
    # graphql
    "/graphql", "/graphiql",
    # H2 console / database tooling / internal endpoints
    "/h2-console", "/console", "/internal/metrics", "/internal/status",
    "/internal/config", "/internal/health",
    # backups / dumps (also probed under robots-disallowed dirs via _SECRET_FILENAMES)
    "/backup/db.sql", "/backup/backup.sql", "/backup/dump.sql", "/backup/database.sql",
    "/db.sql", "/database.sql", "/dump.sql", "/backup.sql",
]

# Common REST resource/route names — enumerated under a discovered API base path
# (e.g. https://api.x.com/apis/api + "/users", "/login", "/orders", ...). Generic,
# framework-agnostic, and the standard counter to a server-rendered app that only
# leaks its API base URL (not its routes) to the browser.
_API_WORDLIST = [
    "users", "user", "me", "login", "signin", "register", "signup", "auth",
    "oauth", "token", "tokens", "refresh", "logout", "session", "sessions",
    "profile", "account", "accounts", "customers", "customer", "orders", "order",
    "cart", "checkout", "payment", "payments", "billing", "products", "product",
    "items", "item", "categories", "category", "catalog", "search", "query",
    "settings", "config", "configuration", "admin", "administrator", "roles",
    "role", "permissions", "permission", "otp", "verify", "verification",
    "password", "reset", "forgot", "change-password", "email", "sms", "phone",
    "address", "addresses", "subscriptions", "subscription", "plans", "plan",
    "offers", "offer", "promotions", "promotion", "balance", "recharge", "topup",
    "bill", "bills", "invoice", "invoices", "transactions", "transaction",
    "history", "notifications", "notification", "messages", "message", "upload",
    "files", "file", "export", "import", "report", "reports", "stats", "status",
    "health", "version", "info", "api", "rest", "graphql", "v1", "v2",
]

# Root-level HTML routes a pentester probes for server-rendered apps — generic and
# framework-agnostic (search, redirect, product detail, profile, preview, ...).
_HTML_ROUTES = [
    "search", "redirect", "product", "profile", "account", "login", "register",
    "logout", "cart", "checkout", "order", "upload", "download", "export",
    "import", "report", "preview", "about", "contact", "terms", "privacy",
    "help", "faq", "settings", "review", "comment", "message", "inbox",
    "notifications", "reset-password", "forgot-password",
]

# common secret/dump filenames under a directory (backup/, internal/, ...)
_SECRET_FILENAMES = [
    "db.sql", "backup.sql", "dump.sql", "database.sql", "data.sql", "users.sql",
    ".env", "config.json", "metrics", "status", "config", "health", "info",
]

# Framework API specs — machine-readable route maps listing endpoints + params that
# are NOT reachable by crawling/wordlist. Parsed (not merely probed) by _spec_probe.
_SPEC_PATHS = [
    "/openapi.json",            # FastAPI / generic OpenAPI 3
    "/swagger/v1/swagger.json", # ASP.NET Swashbuckle (versioned path)
    "/v3/api-docs",             # Spring Boot springdoc-openapi
    "/actuator/mappings",       # Spring Boot actuator
]

# Self-describing-JSON response keys: an endpoint may echo its own accepted params.
_SELF_DESCRIBING_KEYS = ("accepts", "parameters", "params", "args", "fields", "query_params")


def _norm_ids(path: str) -> str:
    """Normalize concrete numeric path segments back to the {id} template:
    /api/orders/1 -> /api/orders/{id}, /a/1/b/2 -> /a/{id}/b/{id}."""
    return re.sub(r"/\d+(?=/|$)", "/{id}", path)


def _split_base(base: str) -> tuple[str, str]:
    """Split an API base string into (host, base_path). base_path has no slashes
    ('' if none). Handles full URL, `//proto-relative`, a bare hostname, and a /path."""
    if "://" in base:
        u = urlparse(base)
        return u.netloc, u.path.strip("/")
    if base.startswith("//"):
        u = urlparse("http:" + base)
        return u.netloc, u.path.strip("/")
    if base.startswith("/"):
        return "", base.strip("/")
    if "." in base and "/" not in base:
        return base.split(":")[0], ""
    return "", ""


# A 400 whose body says a path/argument type didn't convert = a guessed string path
# that actually hit a {id} template (e.g. GET /api/products/categories -> Spring tries
# to parse "categories" as a Long). Not a distinct endpoint.
_TYPE_MISMATCH_RE = re.compile(
    r"(?i)(type\s*mismatch|failed to convert|number\s*format|cannot\s+(?:parse|convert|deserialize)"
    r"|invalid\s+(?:type|argument)|argument\s+type\s+mismatch)"
)

# GraphQL: one POST endpoint, operations live in the schema. Introspection reveals
# query/mutation/subscription roots + their fields + args.
_GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/v1/graphql", "/graphql/"]
_GRAPHQL_INTROSPECTION = (
    "{ __schema { queryType { name fields { name args { name } } } "
    "mutationType { name fields { name args { name } } } "
    "subscriptionType { name fields { name args { name } } } } }"
)

_LLM_NEXT_PROMPT = """You are a discovery agent for an authorized web-app penetration test.
Suggest API endpoints to probe next — never assert an endpoint exists; the agent probes
each and keeps only routes that actually respond.

Given the app's name and what has already been discovered, do two steps:
1. Infer the DOMAIN: what does this app do?
2. Enumerate the business entities (resource collections) that domain tracks. Cover
   these dimensions, naming the SPECIFIC entities for THIS app's domain (not generic
   placeholders): people/roles, assets, operations/transactions, finance, operational
   records/logs, configuration.

Return JSON only: {"next_actions": [{"path": "/api/...", "method": "GET"}, ...]}"""

# Secret-material patterns: keys (public+private), JWTs, hashes, credentials.
# Value patterns — high-precision, safe to match on ANY content (HTML included).
#
# Client-side keys are NOT secrets and are deliberately excluded:
#   * AIza…  — Google Maps/API client key, shipped in the frontend by design.
#   * pk_live_… — Stripe *publishable* key, public by definition.
#   * -----BEGIN PUBLIC KEY----- — a public key is public.
#   * a bare `api_key = …` in client config (e.g. window.apigee_bm_x_api_key).
# These belong to an "exposed client config" finding, not the secret scanner.
_SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), "private key"),
    (re.compile(r"sk-or-v1-[a-zA-Z0-9]+"), "API key"),
    (re.compile(r"\bsk_live_[0-9A-Za-z]{10,}\b"), "Stripe secret key"),
    (re.compile(r"\brk_live_[0-9A-Za-z]{10,}\b"), "Stripe restricted key"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS access key"),
    # JWT — three dot-separated base64url segments. A site-wide token (bot-management
    # token, session JWT) appears on many pages; _secret_scan dedups by value so it
    # is flagged once, not once per page.
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "JWT"),
    # hardcoded credentials — real secret names only, with \b so `secret` doesn't match
    # inside `some_secret`. `api_key` is dropped: a bare api_key in client config is
    # public (e.g. window.apigee_bm_x_api_key), not a leaked secret.
    (re.compile(r"(?i)\b(password|passwd|secret|access[_-]?token|private[_-]?key|client[_-]?secret)\b\s*[:=]\s*['\"]?[^\s'\",;{}]{4,}"), "credential"),
]

# A JWT is a *secret* only in an auth context. Bot-management / anti-bot tokens
# (bmToken, botToken, Akamai/PerimeterX/DataDome/Queue-it challenge tokens) are
# public and dynamic — NOT leaked credentials — so a JWT assigned to such an
# identifier is skipped.
_BOT_TOKEN_RE = re.compile(
    r"(?i)\b(bm|bot|botman|captcha|queue|challenge|akamai|datadome|perimeterx|px|incap|cloudflare)\w*\s*[:=]\s*['\"`]?$"
)

# Hash patterns — only meaningful on JSON/API responses and secret-file dumps, NOT on
# rendered HTML (which is full of cache-busting hex strings that aren't secrets).
_SECRET_HASH_PATTERNS = [
    (re.compile(r"\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}"), "bcrypt hash"),
    (re.compile(r"\b[a-fA-F0-9]{32}\b"), "MD5 hash"),
    (re.compile(r"\b[a-fA-F0-9]{40}\b"), "SHA1 hash"),
]

# endpoints that accept a file upload (multipart), by path keyword — generic
_UPLOAD_PATH_RE = re.compile(r"(?i)(file|upload|image|photo|memor|complaint|avatar|attachment|profile/image)")

_BODY_PARAM_PROMPT = """You are inferring the request body parameters of API endpoints for a web app.

Given a list of POST/PUT/PATCH endpoints (method + path), infer the likely body
parameter names for each. These are the JSON fields the client sends in the
request body. Base your inference on the endpoint path (resource names, verbs)
— do not invent endpoints, and mark uncertain guesses.

Return JSON only, this shape:
{ "endpoints": [ {"path": "/rest/user/login", "params": ["email", "password"]} ] }"""


class ReconAgent:
    def __init__(self, base_url: str, credentials: list[dict] | None = None,
                 max_workers: int = 8) -> None:
        self.base_url = base_url.rstrip("/")
        self._scheme = urlparse(self.base_url).scheme or "http"
        self._seed_host = urlparse(self.base_url).netloc
        self.credentials = credentials or []
        self.store = GraphStore()
        self.cfg = GatewayConfig.from_env()
        self.client = OpenRouterClient(self.cfg)
        self.model = self.cfg.model
        # parallel within a step only — requests inside one step are independent of
        # each other, but steps themselves stay ordered (hard barrier between steps).
        self.max_workers = max_workers
        self._probe_timeout = 8.0

    # --------------------------------------------------------------- probing --
    def _probe(self, method: str, path: str, headers=None, cookies=None, body: dict | None = None,
               host: str | None = None) -> dict:
        # probe against the endpoint's OWN host — a cross-origin backend (api.x.com)
        # must not be probed through the seed host (which would 404 and drop it).
        if host and host != self._seed_host:
            base = f"{self._scheme}://{host}"
        else:
            base = self.base_url
        url = base + path.replace("{id}", "1")
        headers = {**_UA_HEADERS, **(headers or {})}
        try:
            with httpx.Client(follow_redirects=True, timeout=self._probe_timeout, headers=headers, cookies=cookies) as c:
                if method in ("POST", "PUT", "PATCH"):
                    r = c.request(method, url, json={} if body is None else body)
                else:
                    r = c.request(method, url)
                return {
                    "status": r.status_code,
                    "content_type": r.headers.get("content-type", ""),
                    "size": len(r.content),
                    "sample": r.text[:300],
                    "hash": hashlib.sha256(r.content).hexdigest(),
                    "headers": dict(r.headers),
                }
        except Exception:
            return {"status": None, "content_type": "", "size": 0, "sample": "", "hash": "", "headers": {}}

    @staticmethod
    def _is_real(status, content_type: str) -> bool:
        """A route is real if it returns data/protection/bad-request (not the SPA
        catch-all). 500+HTML and 404/405 are false positives."""
        if status in (200, 201, 204, 301, 302, 401, 403, 400):
            return True
        if status == 500 and "json" in (content_type or ""):
            return True  # real route whose handler errored
        return False

    # --------------------------------------------------------------- params ---
    def _path_params(self, path: str) -> list[str]:
        return re.findall(r"\{(\w+)\}", path)

    def _map_context(self, post_eps: list[dict]) -> dict[str, dict]:
        """Read the map: for each write endpoint, its feature + the entities it
        reads/writes (via EXPOSES + READS_WRITES). This is what makes param
        inference map-aware instead of guessing from the path."""
        rows = self.store.query(
            "MATCH (f:Feature)-[:EXPOSES]->(e:Endpoint) "
            "OPTIONAL MATCH (f)-[:READS_WRITES]->(en:Entity) "
            "RETURN e.method+' '+e.path AS ep, collect(DISTINCT f.name) AS features, "
            "collect(DISTINCT en.name) AS entities"
        )
        ctx: dict[str, dict] = {}
        for r in rows:
            ctx[r["ep"]] = {"features": r["features"], "entities": r["entities"]}
        return ctx

    def _infer_body_params(self, post_eps: list[dict]) -> dict[str, list[str]]:
        if not post_eps:
            return {}
        ctx = self._map_context(post_eps)
        lines = []
        for e in post_eps:
            c = ctx.get(f"{e['method']} {e['path']}", {})
            feat = "/".join(c.get("features") or []) or "?"
            ents = ", ".join(c.get("entities") or []) or "?"
            lines.append(f"- {e['method']} {e['path']}  [feature: {feat}; touches: {ents}]")
        listing = "\n".join(lines)
        try:
            result = self.client.complete(
                [
                    {"role": "system", "content": _BODY_PARAM_PROMPT},
                    {"role": "user", "content": listing},
                ],
                model=self.model,
                temperature=0,
                response_format={"type": "json_object"},
            )
            data = result.json()
            out = {}
            for e in data.get("endpoints", []):
                if e.get("path") and e.get("params"):
                    out[e["path"]] = e["params"]
            return out
        except Exception:
            return {}

    def _verify_body_params(self, post_eps: list[dict], body: dict[str, list[str]]) -> int:
        """Probe each write endpoint with its inferred params (dummy values). If the
        response changes from the empty-body probe, the params are confirmed real —
        the endpoint reacts to them. Marks them `verified`."""
        n = 0
        for ep in post_eps:
            params = body.get(ep["path"], [])
            if not params:
                continue
            base = self._probe(ep["method"], ep["path"])
            with_body = self._probe(ep["method"], ep["path"], body={p: "x" for p in params})
            if base["status"] != with_body["status"] or base["hash"] != with_body["hash"]:
                for p in params:
                    pid = f"{ep['method']} {ep['path']}::{p}"
                    self.store.run("MATCH (p:Parameter {id: $id}) SET p.verified = true", {"id": pid})
                    n += 1
        return n

    # --------------------------------------------------------- fingerprinting --
    def _fingerprint(self, header_samples: list[dict]) -> list[dict]:
        techs: dict[str, dict] = {}

        def _add(name, cat, version=None):
            if name not in techs:
                techs[name] = {"id": name.lower().replace(" ", "_"), "name": name,
                               "category": cat, "version": version}
            elif version and not techs[name]["version"]:
                techs[name]["version"] = version

        for headers in header_samples:
            for hdr, rx, name, cat in _TECH_HEADERS:
                v = (headers.get(hdr) or "").lower()
                if v:
                    m = re.search(rx, v)
                    if m:
                        _add(name, cat, m.group(1) if m.groups() else None)

        # content markers (from the rendered base page — frameworks show up in HTML/JS)
        try:
            html = httpx.get(self.base_url + "/", timeout=15.0).text
        except Exception:
            html = ""
        for rx, name, cat in _CONTENT_MARKERS:
            if re.search(rx, html, re.I):
                _add(name, cat)

        return list(techs.values())

    # ------------------------------------------------------------ discovery --
    def _method_expansion(self, endpoints: set) -> set:
        """Method expansion: for GET /api/{resource} add the full CRUD; for every
        other GET path (non-namespace, e.g. /file-upload, /dataerasure) also try
        POST — many writes/uploads are POST-only and the JS only shows the path.
        Recall-oriented — the verification pass filters methods that don't exist."""
        out = set(endpoints)
        for method, path in list(endpoints):
            if method != "GET":
                continue
            if path.startswith("/api/"):
                if "{id}" in path:
                    # POST-only writes live on {id} subresources too (e.g.
                    # /api/users/{id}/role, /api/products/{id}/reviews) — probe them.
                    out.update({("POST", path), ("PUT", path), ("DELETE", path)})
                else:
                    sub = path + "/{id}"
                    out.add(("POST", path))
                    out.update({("GET", sub), ("PUT", sub), ("DELETE", sub)})
            # non-/api/ paths are pages, not REST resources — don't invent a POST
            # for them (that's how /web/en/... got a fake POST). POST endpoints are
            # captured by forms and by JS fetch(..., {method:'POST'}).
        return out

    def _discover(self) -> set[tuple[str, str]]:
        """Discover endpoints with the advanced JS extractor + method expansion,
        and collect query-parameter names from JS `?key=value` strings."""
        self.query_params: dict[str, set[str]] = {}
        found: set[tuple[str, str]] = set()
        try:
            html = httpx.get(self.base_url + "/", timeout=20.0, follow_redirects=True, headers=_UA_HEADERS).text
        except Exception:
            return found
        self.query_params.update(extract_js_query_params(html))
        # NOTE: don't run extract_js_endpoints() on the raw HTML — the generic
        # namespace regex matches HTML closing tags (`</h1>` -> `/h1`) as paths.
        # Endpoints come from the <script src> JS files below, and from the map.
        for src in extract_script_srcs(html, self.base_url):
            src_path = urlparse(src).path
            try:
                js = httpx.get(src, timeout=20.0, follow_redirects=True, headers=_UA_HEADERS).text
                found.update(extract_js_endpoints(js))
                self.query_params.update(extract_js_query_params(js))
                # record the script file itself only if it leaks a secret (so the
                # secret scanner catches it) — not every JS asset is an endpoint.
                if src_path and any(rx.search(js) for rx, _ in _SECRET_PATTERNS):
                    found.add(("GET", src_path))
            except Exception:
                pass
        found = self._wordlist_probe(found)  # map-guided: feature/entity names
        found = self._resource_probe(found)  # derive collections from found paths
        found = self._html_route_probe(found)  # generic root-level HTML routes
        found = self._sensitive_path_probe(found)  # generic hidden/utility paths
        found = self._spec_probe(found)  # parse OpenAPI/Swagger/actuator route maps
        found = self._robots_probe(found)  # robots.txt-advertised + secret files
        found = self._graphql_probe(found)  # GraphQL introspection (operations/args)
        found = self._llm_next_probe(found)  # LLM domain-guessing for the unhinted tier
        found = self._method_expansion(found)  # expand every discovered GET to CRUD
        # normalize concrete numeric ids back to {id} (e.g. /api/orders/1 -> /api/orders/{id})
        found = {(m, _norm_ids(p)) for (m, p) in found}
        # dedup case-insensitively: if both /api/Search and /api/search were found,
        # keep only the lowercase spelling (case variants are duplicates).
        _lower = {(m, p.lower()) for (m, p) in found}
        found = {(m, p) for (m, p) in found if p == p.lower() or (m, p.lower()) not in found}
        # remember the frontend's relative paths, so _probe_api_hosts can re-probe
        # them against a detected API host (SPAs reference /api/... relative to a
        # baseURL on a different origin — the seed host returns the SPA shell for
        # them, so they'd otherwise be dropped).
        self._seed_paths = set(found)
        return found

    def _write_query_params(self) -> int:
        """Write query params (from JS ?key=value) as Parameter nodes on their endpoint.
        Matches by path, or by suffix — a relative /plans/categories is the same
        endpoint as /api/plans/categories (the base-path-prefixed API-host form)."""
        n = 0
        for path, names in getattr(self, "query_params", {}).items():
            np = re.sub(r"\$\{[^}]*\}", "{id}", path).lower().rstrip("/")
            if not np:
                continue
            for ep in self.store.query(
                "MATCH (e:Endpoint) WHERE toLower(e.path) = $np OR toLower(e.path) ENDS WITH $np "
                "RETURN e.id AS id", {"np": np}
            ):
                for name in names:
                    pid = f"{ep['id']}::{name}"
                    self.store.run(
                        "MERGE (p:Parameter {id: $id}) SET p.name = $name, p.location = 'query', p.inferred = true "
                        "WITH p MATCH (e:Endpoint {id: $eid}) MERGE (e)-[:HAS_PARAM]->(p)",
                        {"id": pid, "name": name, "eid": ep["id"]},
                    )
                    n += 1
        return n

    def _secret_scan(self) -> int:
        """Flag endpoints whose response (or served files) leaks secret material.
        Hash patterns (MD5/SHA1/bcrypt) are only applied to JSON/API responses —
        rendered HTML/JS/CSS is full of cache-busting hex strings that aren't secrets.
        Findings are deduped by (type, matched value): a site-wide token embedded on
        every page is one secret, not N secrets."""
        # reset stale flags from a previous run, so endpoints that no longer match
        # (e.g. after the patterns were tightened) stop looking sensitive.
        self.store.run("MATCH (e:Endpoint) SET e.sensitive = false, e.sensitive_type = null")
        eps = self.store.query("MATCH (e:Endpoint) RETURN e.id AS id, e.path AS p")

        def _fetch(e):
            url = self.base_url + e["p"].replace("{id}", "1")
            bodies: list[tuple[str, str]] = []
            try:
                r = httpx.get(url, timeout=self._probe_timeout, follow_redirects=True)
                bodies.append((r.text, r.headers.get("content-type", "")))
                # directory listings (file-serving routes) — also scan the linked files
                if any(pfx in e["p"].lower() for pfx in ("/ftp", "/encryptionkeys", "/support/logs", "/uploads")):
                    for f in re.findall(r'href=["\']([^"\']+)["\']', bodies[0][0]):
                        fu = urljoin(self.base_url, f)
                        r2 = httpx.get(fu, timeout=self._probe_timeout, follow_redirects=True)
                        bodies.append((r2.text, r2.headers.get("content-type", "")))
            except Exception:
                pass
            return e, bodies

        # fetch all bodies in parallel (independent), then match + dedup sequentially.
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            fetched = list(pool.map(_fetch, eps))

        n = 0
        seen_values: set[tuple[str, str]] = set()  # (type, matched value) already reported
        for e, bodies in fetched:
            found = []
            for body, ct in bodies:
                for rx, name in _SECRET_PATTERNS:
                    for m in rx.finditer(body):
                        if name == "JWT":
                            # skip public bot-management tokens (bmToken etc.) — dynamic
                            # and public, not a leaked credential.
                            if _BOT_TOKEN_RE.search(body[max(0, m.start() - 40):m.start()]):
                                continue
                        if (name, m.group(0)) not in seen_values:
                            seen_values.add((name, m.group(0)))
                            found.append(name)
                if "json" in ct:  # hash patterns only on JSON/API responses, not HTML/JS/CSS
                    for rx, name in _SECRET_HASH_PATTERNS:
                        for m in rx.finditer(body):
                            if (name, m.group(0)) not in seen_values:
                                seen_values.add((name, m.group(0)))
                                found.append(name)
            if found:
                self.store.run(
                    "MATCH (e:Endpoint {id: $id}) SET e.sensitive = true, e.sensitive_type = $type",
                    {"id": e["id"], "type": ",".join(dict.fromkeys(found))},
                )
                n += 1
        return n

    def _reflect_scan(self) -> int:
        """Reflection detection — the deterministic input→sink probe.

        For each endpoint parameter (query/path/body), send a unique canary and check
        whether it is reflected back in the response. A reflected parameter is a
        reflected-XSS / injection / open-redirect sink: mark it and link
        Parameter -[:REFLECTED_IN]-> Endpoint (with the context it came back in)."""
        canary = "mxx" + uuid.uuid4().hex[:8]
        n = 0
        rows = self.store.query(
            "MATCH (e:Endpoint)-[:HAS_PARAM]->(p:Parameter) "
            "WHERE p.location IN ['query','path','body'] "
            "RETURN e.id AS eid, e.method AS m, e.path AS path, e.host AS host, "
            "p.name AS pname, p.location AS loc"
        )
        seed_host = urlparse(self.base_url).netloc

        def _probe_one(r):
            host = r["host"] or seed_host
            base = self.base_url if host == seed_host else f"{self._scheme}://{host}"
            path = r["path"].replace("{id}", canary)
            method = (r["m"] or "GET").upper()
            try:
                if r["loc"] == "query":
                    sep = "&" if "?" in path else "?"
                    url = base + path + sep + quote(r["pname"]) + "=" + canary
                    resp = httpx.get(url, headers=_UA_HEADERS, timeout=self._probe_timeout, follow_redirects=False)
                elif r["loc"] == "body" and method in ("POST", "PUT", "PATCH"):
                    resp = httpx.request(method, base + path, json={r["pname"]: canary},
                                         headers=_UA_HEADERS, timeout=self._probe_timeout, follow_redirects=False)
                elif r["loc"] == "path":
                    resp = httpx.get(base + path, headers=_UA_HEADERS, timeout=self._probe_timeout, follow_redirects=False)
                else:
                    return None
                return r, resp
            except Exception:
                return None

        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            results = [x for x in pool.map(_probe_one, rows) if x is not None]

        n = 0
        for r, resp in results:
            reflected, ctx = False, ""
            if canary in (resp.headers.get("location") or ""):
                reflected, ctx = True, "header"          # open redirect / header injection
            elif canary in resp.text:
                reflected = True
                i = resp.text.find(canary)
                window = resp.text[max(0, i - 300):i]
                if "<script" in window and "</script>" not in window.split(canary)[0]:
                    ctx = "script"
                elif re.search(r'[\w-]+\s*=\s*["\'][^"\']*$', window):
                    ctx = "attribute"
                elif resp.text[i + len(canary):i + len(canary) + 1] in ('"', "'"):
                    ctx = "json"
                else:
                    ctx = "html"
            if reflected:
                self.store.run(
                    "MATCH (e:Endpoint {id: $eid})-[:HAS_PARAM]->(p:Parameter {name: $pname, location: $loc}) "
                    "SET p.reflected = true, p.reflection_context = $ctx "
                    "MERGE (p)-[:REFLECTED_IN]->(e)",
                    {"eid": r["eid"], "pname": r["pname"], "loc": r["loc"], "ctx": ctx},
                )
                n += 1
        return n

    def _store_stored(self) -> int:
        """Infer storage sinks from the data model: a write endpoint (POST/PUT/PATCH)
        TRIGGERed by a feature that READS_WRITES an entity → that endpoint writes the
        entity, so its parameters are 'stored in' it. Parameter -[:STORED_IN]-> Entity."""
        n = 0
        rows = self.store.query(
            "MATCH (f:Feature)-[:TRIGGERS]->(e:Endpoint)-[:HAS_PARAM]->(p:Parameter) "
            "MATCH (f)-[:READS_WRITES]->(en:Entity) "
            "WHERE toUpper(e.method) IN ['POST','PUT','PATCH'] "
            "RETURN DISTINCT e.id AS eid, p.name AS pname, p.location AS loc, en.id AS ent"
        )
        for r in rows:
            self.store.run(
                "MATCH (e:Endpoint {id: $eid})-[:HAS_PARAM]->(p:Parameter {name: $pname, location: $loc}), "
                "(en:Entity {id: $ent}) "
                "MERGE (p)-[:STORED_IN]->(en)",
                {"eid": r["eid"], "pname": r["pname"], "loc": r["loc"], "ent": r["ent"]},
            )
            n += 1
        return n

    def _record_auth(self) -> None:
        """Record the auth mechanism (JWT alg / cookie / basic) on the App node."""
        for cred in self.credentials:
            auth = (cred.get("headers") or {}).get("Authorization", "")
            if auth.startswith("Bearer "):
                token = auth[7:]
                if token.startswith("eyJ"):
                    alg = "?"
                    try:
                        hdr = json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "==").decode())
                        alg = hdr.get("alg", "?")
                    except Exception:
                        pass
                    self.store.run("MATCH (a:App) SET a.auth = 'jwt', a.jwt_alg = $alg", {"alg": alg})
                else:
                    self.store.run("MATCH (a:App) SET a.auth = 'bearer-opaque'")
            elif auth.startswith("Basic "):
                self.store.run("MATCH (a:App) SET a.auth = 'basic'")
            elif cred.get("cookies"):
                self.store.run("MATCH (a:App) SET a.auth = 'cookie-session'")

    def _mark_upload_endpoints(self) -> int:
        """Mark endpoints that accept a file upload (multipart) — by path keyword —
        and attach a `file` parameter, so the threat-model knows an upload exists."""
        n = 0
        for r in self.store.query("MATCH (e:Endpoint) RETURN e.id AS id, e.method AS m, e.path AS p"):
            if r["m"] not in ("POST", "PUT"):
                continue
            if not _UPLOAD_PATH_RE.search(r["p"]):
                continue
            self.store.run("MATCH (e:Endpoint {id: $id}) SET e.accepts_file = true", {"id": r["id"]})
            pid = f"{r['id']}::file"
            self.store.run(
                "MERGE (p:Parameter {id: $id}) SET p.name = 'file', p.location = 'body', p.type = 'file', p.inferred = true "
                "WITH p MATCH (e:Endpoint {id: $eid}) MERGE (e)-[:HAS_PARAM]->(p)",
                {"id": pid, "eid": r["id"]},
            )
            n += 1
        return n

    def _sensitive_path_probe(self, found: set) -> set:
        """Probe generic hidden/utility paths (metrics, ftp, api-docs, actuator,
        encryptionkeys, logs, ...) — recovers server-side-only endpoints the
        frontend JS can't reveal."""
        out = set(found)
        for path in _SENSITIVE_PATHS:
            try:
                st = httpx.get(self.base_url + path, timeout=15, follow_redirects=True).status_code
            except Exception:
                continue
            if st in (200, 201, 204, 301, 302, 401, 403, 400):
                out.add(("GET", path))
        return out

    def _wordlist_probe(self, found: set) -> set:
        """Probe /api/{name} and /rest/{name} for the map's feature/entity names —
        recovers endpoints the JS can't reveal. Only keeps confirmed routes."""
        names: set[str] = set()
        for r in self.store.query("MATCH (n) WHERE n:Feature OR n:Entity RETURN n.name AS name"):
            names.add(r["name"])
        out = set(found)
        for name in names:
            slug = re.sub(r"[^a-zA-Z0-9]+", "", name)
            # probe original case AND lowercase + singular/plural — the map's names
            # are title-case ("Vehicle") but routes are usually lowercase ("/api/vehicles").
            cands = {slug, slug.lower(), slug.lower() + "s"}
            if slug.lower().endswith("s"):
                cands.add(slug.lower()[:-1])
            for ns in ("/api/", "/rest/"):
                for c in cands:
                    candidate = ns + c
                    try:
                        st = httpx.get(self.base_url + candidate, timeout=15, follow_redirects=True).status_code
                    except Exception:
                        continue
                    if st in (200, 201, 204, 301, 302, 401, 403, 400):
                        out.add(("GET", candidate))
        return out

    def _robots_disallowed(self) -> set[str]:
        """Parse /robots.txt `Disallow:` entries — servers often advertise hidden
        admin/backup/internal paths there. Return the disallowed paths."""
        paths: set[str] = set()
        try:
            txt = httpx.get(self.base_url + "/robots.txt", timeout=15, follow_redirects=True).text
        except Exception:
            return paths
        for line in txt.splitlines():
            line = line.strip()
            if line.lower().startswith("disallow:"):
                p = line.split(":", 1)[1].strip()
                if p and p != "/":
                    paths.add(p)
        return paths

    def _html_route_probe(self, found: set) -> set:
        """Probe generic root-level HTML routes (server-rendered pages the JS never
        references), plus their `/{id}` sub-resource. Recovers reflected-XSS,
        open-redirect and detail-page sinks like `/search`, `/redirect`, `/product/{id}`."""
        out = set(found)
        for route in _HTML_ROUTES:
            p = "/" + route
            st = st2 = None
            try:
                st = httpx.get(self.base_url + p, timeout=15, follow_redirects=True).status_code
            except Exception:
                pass
            if st in (200, 201, 204, 301, 302, 401, 403, 400):
                out.add(("GET", p))
            # detail-page form: /product -> 404 but /product/1 -> 200
            try:
                st2 = httpx.get(self.base_url + p + "/1", timeout=15, follow_redirects=True).status_code
            except Exception:
                pass
            if st2 in (200, 201, 204, 401, 403, 400) and st2 != st:
                out.add(("GET", p + "/{id}"))
        return out

    def _robots_probe(self, found: set) -> set:
        """Probe /robots.txt-disallowed paths (servers advertise hidden admin/backup/
        internal areas there), plus common secret files under directory-like paths."""
        out = set(found)
        for d in self._robots_disallowed():
            st = None
            try:
                st = httpx.get(self.base_url + d, timeout=15, follow_redirects=True).status_code
            except Exception:
                pass
            if st in (200, 201, 204, 301, 302, 401, 403, 400):
                out.add(("GET", d))
            # directory-like disallowed path -> probe common secret/dump files under it
            if not re.search(r"\.[a-zA-Z0-9]{1,5}$", d):
                for fn in _SECRET_FILENAMES:
                    try:
                        st = httpx.get(self.base_url + d.rstrip("/") + "/" + fn,
                                       timeout=15, follow_redirects=True).status_code
                    except Exception:
                        continue
                    if st in (200, 201, 204, 301, 302, 401, 403, 400):
                        out.add(("GET", d.rstrip("/") + "/" + fn))
        return out

    def _spec_probe(self, found: set) -> set:
        """Fetch and parse framework API specs (OpenAPI/Swagger/actuator) — recovers
        the endpoints + params listed only in the machine-readable route map, not
        reachable by crawling/wordlist/JS."""
        out = set(found)
        for url in _SPEC_PATHS:
            try:
                resp = httpx.get(self.base_url + url, timeout=15, follow_redirects=True)
                if resp.status_code != 200:
                    continue
                spec = resp.json()
            except Exception:
                continue
            if "paths" in spec:
                self._parse_openapi(spec, out)
            elif "contexts" in spec:
                self._parse_actuator_mappings(spec, out)
        return out

    def _parse_openapi(self, spec: dict, out: set) -> None:
        """OpenAPI 3.x / Swagger 2.x: `paths` -> {method: operation}. Extracts method,
        path (normalized `{param}` -> `{id}`) and query params."""
        for path, methods in spec.get("paths", {}).items():
            if not isinstance(methods, dict):
                continue
            norm = re.sub(r"\{[^}]*\}", "{id}", path).rstrip("/") or "/"
            shared = methods.get("parameters") or []
            for method, op in methods.items():
                if method in ("parameters", "servers", "summary", "description", "$ref"):
                    continue
                m = method.upper()
                if m not in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
                    continue
                if not isinstance(op, dict):
                    continue
                out.add((m, norm))
                for p in list(shared) + list(op.get("parameters") or []):
                    if isinstance(p, dict) and p.get("name") and p.get("in") == "query":
                        self.query_params.setdefault(norm, set()).add(p["name"])

    def _parse_actuator_mappings(self, spec: dict, out: set) -> None:
        """Spring Boot /actuator/mappings: walk for `requestMappingConditions` dicts and
        extract each (methods[], patterns[]). Skips error/catch-all routes."""

        def _walk(node):
            if isinstance(node, list):
                for item in node:
                    _walk(item)
            elif isinstance(node, dict):
                cond = node.get("requestMappingConditions")
                if isinstance(cond, dict):
                    for method in cond.get("methods") or []:
                        for pattern in cond.get("patterns") or []:
                            if pattern in ("/error", "/**") or "*" in pattern:
                                continue
                            norm = re.sub(r"\{[^}]*\}", "{id}", pattern).rstrip("/") or "/"
                            out.add((method.upper(), norm))
                for v in node.values():
                    _walk(v)

        for ctx in spec.get("contexts", {}).values():
            _walk(ctx)

    def _resource_probe(self, found: set) -> set:
        """Generic resource discovery — no hardcoded resource names. From every path
        already found, derive the resource collection name (e.g. /api/products/search
        -> products) and probe its collection root, so the app's own vocabulary drives
        discovery. `_method_expansion` (run last) turns each root into full CRUD."""
        out = set(found)
        namespaces = {"api", "rest", "b2b", "graphql", "v1", "v2", "v3", "v4", "v5"}
        resources: set[str] = set()
        for _method, path in found:
            segs = [s for s in path.split("/") if s]
            i = 0
            while i < len(segs) and segs[i].lower() in namespaces:
                i += 1
            if i < len(segs) and "{" not in segs[i] and re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", segs[i]):
                resources.add(segs[i])
        for res in resources:
            for ns in ("/api/", "/rest/"):
                cands = {ns + res}
                cands.add(ns + (res[:-1] if res.endswith("s") else res + "s"))
                for cand in cands:
                    try:
                        st = httpx.get(self.base_url + cand, timeout=15, follow_redirects=True).status_code
                    except Exception:
                        continue
                    if st in (200, 201, 204, 301, 302, 401, 403, 400):
                        out.add(("GET", cand))
        return out

    @staticmethod
    def _parse_self_describing(body: str) -> dict | None:
        """If a JSON response describes its own endpoint (path/method/accepts), return
        {path, method, params}. Generic — recognises several param-list key names."""
        if not body:
            return None
        try:
            data = json.loads(body)
        except (json.JSONDecodeError, TypeError):
            return None
        if not isinstance(data, dict) or "path" not in data:
            return None
        params = None
        for key in _SELF_DESCRIBING_KEYS:
            v = data.get(key)
            if isinstance(v, list):
                params = [str(x) for x in v]
                break
        return {"path": data.get("path"), "method": data.get("method"), "params": params}

    def _app_name(self) -> str:
        """Best-effort app name: the home <title>/<h1> first (fresh), else the map."""
        try:
            html = httpx.get(self.base_url + "/", timeout=10, follow_redirects=True).text
            m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
            if not m:
                m = re.search(r"<h1[^>]*>(.*?)</h1>", html, re.I | re.S)
            if m:
                name = re.sub(r"<[^>]+>", "", m.group(1)).strip()
                if name:
                    return name[:60]
        except Exception:
            pass
        for r in self.store.query("MATCH (a:App) RETURN a.description AS d LIMIT 1"):
            if r.get("d"):
                return r["d"].split("—")[0].split(" - ")[0].strip()[:60]
        return "unknown"

    def _llm_next_probe(self, found: set) -> set:
        """LLM domain-guessing (from the previous discovery agent): infer the app's
        domain from its name, enumerate its resource collections, and probe the
        suggestions. Generic — the model reasons per app; nothing is hardcoded."""
        out = set(found)
        summary = {
            "app_name": self._app_name(),
            "resources_found": sorted({p for (_m, p) in found if "{id}" not in p})[:120],
        }
        try:
            result = self.client.complete(
                [{"role": "system", "content": _LLM_NEXT_PROMPT},
                 {"role": "user", "content": json.dumps(summary)}],
                model=self.model, temperature=0, response_format={"type": "json_object"},
            )
            data = result.json()
        except Exception:
            return out
        for a in (data.get("next_actions") or [])[:60]:
            if not isinstance(a, dict):
                continue
            method = str(a.get("method", "GET")).upper()
            path = str(a.get("path", ""))
            if method not in ("GET", "POST") or not path.startswith("/"):
                continue
            # strip query string + normalise case: API paths are conventionally
            # lowercase, and case variants otherwise show up as duplicate endpoints.
            path = path.split("?", 1)[0].lower()
            try:
                if method == "POST":
                    st = httpx.post(self.base_url + path.replace("{id}", "1"),
                                    json={}, timeout=15, follow_redirects=True).status_code
                else:
                    st = httpx.get(self.base_url + path.replace("{id}", "1"),
                                   timeout=15, follow_redirects=True).status_code
            except Exception:
                continue
            if st in (200, 201, 204, 301, 302, 401, 403, 400):
                out.add((method, path))
        return out

    # ------------------------------------------------------------ multi-origin --
    def _in_scope(self, host: str) -> bool:
        return in_scope(self.base_url, host)

    def _detect_api_hosts(self) -> dict[str, set[str]]:
        """Map of in-scope API host -> set of base paths (e.g. proxy.salammobile.sa -> {'api'}).
        A host can be mounted under several base paths (/api/v1 and /api/v2)."""
        bases: dict[str, set[str]] = {}
        seed = urlparse(self.base_url).netloc
        seed_host = seed.split(":")[0].lower()
        scope = registered_scope(seed_host)

        def _add(h: str, p: str) -> None:
            if h and h != seed and self._in_scope(h):
                bases.setdefault(h, set()).add(p)

        try:
            html = httpx.get(self.base_url + "/", timeout=15, follow_redirects=True).text
        except Exception:
            return bases
        for src in extract_script_srcs(html, self.base_url):
            try:
                js = httpx.get(src, timeout=15, follow_redirects=True).text
            except Exception:
                continue
            # Only api-base config keys (baseURL/API_URL/base_api_url = "https://api.x.com")
            # signal the target's OWN backend. Full-URL scans and bare-hostname regexes
            # also match third-party `<script src>` assets (analytics/celebrus), so we
            # deliberately don't use them here — the observer already classifies own
            # hosts (config/fetch/form) and this must agree with it.
            for base in extract_js_api_bases(js):
                _add(*_split_base(base))
        return bases

    def _discover_on(self, base: str) -> set[tuple[str, str]]:
        """Light discovery against a *different* origin (an API host): fetch its `/`
        and JS, parse its spec. Doesn't run the full wordlist/resource probes."""
        found: set[tuple[str, str]] = set()
        try:
            html = httpx.get(base + "/", timeout=15, follow_redirects=True).text
        except Exception:
            return found
        found.update(extract_js_endpoints(html))
        for src in extract_script_srcs(html, base):
            try:
                js = httpx.get(src, timeout=15, follow_redirects=True).text
                found.update(extract_js_endpoints(js))
            except Exception:
                pass
        for url in _SPEC_PATHS:
            try:
                resp = httpx.get(base + url, timeout=15, follow_redirects=True)
                if resp.status_code == 200:
                    spec = resp.json()
                    if "paths" in spec:
                        self._parse_openapi(spec, found)
            except Exception:
                continue
        return self._method_expansion(found)

    def _cross_origin_endpoints(self) -> dict[str, set[tuple[str, str]]]:
        """Cross-origin (method, path) pairs the frontend JS calls, keyed by host —
        e.g. fetch('http://api.test.com/api/login', {method:'POST'}) -> {api.test.com: {(POST, /api/login)}}."""
        out: dict[str, set[tuple[str, str]]] = {}
        seed = urlparse(self.base_url).netloc
        try:
            html = httpx.get(self.base_url + "/", timeout=15, follow_redirects=True).text
        except Exception:
            return out
        for src in extract_script_srcs(html, self.base_url):
            try:
                js = httpx.get(src, timeout=15, follow_redirects=True).text
            except Exception:
                continue
            for method, url in extract_js_fetch_calls(js):
                u = urlparse(url)
                h = u.netloc
                if h and h != seed and self._in_scope(h):
                    out.setdefault(h, set()).add((method, u.path or "/"))
        return out

    def _probe_api_hosts(self) -> tuple[int, int]:
        """Record discovered cross-origin API hosts as Host nodes + a CALLS edge from
        the seed host, then discover and VERIFY each host's endpoints (its own spec/JS,
        the cross-origin routes the frontend calls, and the seed's relative paths under
        each base path). Also extracts path/body params. Returns (endpoints, params)."""
        n = 0
        np_added = 0
        seed_host = urlparse(self.base_url).netloc
        cross = self._cross_origin_endpoints()
        api_post_eps: list[dict] = []  # API-host write endpoints, for body-param inference
        self.store.run("MERGE (h:Host {id: $id}) SET h.name = $id", {"id": seed_host})
        # safety net: register every host already recorded on endpoints as a Host node
        # (mapping may have found hosts — form actions, JS full URLs — that recon's
        # homepage JS scan didn't re-detect).
        for row in self.store.query("MATCH (e:Endpoint) WHERE e.host IS NOT NULL RETURN DISTINCT e.host AS h"):
            h = row["h"]
            self.store.run("MERGE (hh:Host {id: $id}) SET hh.name = $id", {"id": h})
            if h != seed_host:
                self.store.run(
                    "MATCH (a:Host {id: $seed}), (b:Host {id: $h}) MERGE (a)-[:CALLS]->(b)",
                    {"seed": seed_host, "h": h},
                )
        api_hosts = self._detect_api_hosts()
        # merge base paths stored by mapping (Host.base_paths) — the api-base config
        # lives on a deep page's inline JS, which the homepage-only _detect_api_hosts
        # never sees (e.g. window.base_api_url = 'https://api.mobily.com.sa/apis/api').
        for row in self.store.query(
            "MATCH (h:Host) WHERE h.base_paths IS NOT NULL RETURN h.id AS h, h.base_paths AS bps"
        ):
            for bp in row["bps"] or []:
                api_hosts.setdefault(row["h"], set()).add(bp.lstrip("/"))

        for host, base_paths in api_hosts.items():
            self.store.run("MERGE (h:Host {id: $id}) SET h.name = $id", {"id": host})
            self.store.run(
                "MATCH (a:Host {id: $seed}), (b:Host {id: $h}) MERGE (a)-[:CALLS]->(b)",
                {"seed": seed_host, "h": host},
            )
            base = host if host.startswith("http") else f"{self._scheme}://{host}"
            found = set(self._discover_on(base))
            found |= cross.get(host, set())  # exact routes the frontend calls
            # relative paths → re-probe under each of this host's base paths
            # (e.g. /otp/verify + base "api" -> /api/otp/verify; also the bare host)
            for base_path in base_paths:
                bp = ("/" + base_path) if base_path else ""
                for method, path in getattr(self, "_seed_paths", set()):
                    p = path
                    if bp and not path.startswith(bp + "/"):
                        p = bp + "/" + path.lstrip("/")
                    found.add((method, p))
                # API wordlist enumeration under the base — surfaces backend routes
                # the frontend never calls (server-side endpoints).
                for word in _API_WORDLIST:
                    found.add(("GET", bp + "/" + word))
            def _probe_route(mp):
                method, path = mp
                path = _norm_ids(path)  # /api/orders/1 -> /api/orders/{id}
                url = base.rstrip("/") + path.replace("{id}", "1")
                try:
                    if method in ("POST", "PUT", "PATCH"):
                        resp = httpx.request(method, url, json={}, timeout=self._probe_timeout, follow_redirects=True)
                    else:
                        resp = httpx.request(method, url, timeout=self._probe_timeout, follow_redirects=True)
                    if resp.status_code in (404, 405):
                        return None  # dead route on this host
                    return method, path, resp
                except Exception:
                    return None

            with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
                probed = [x for x in pool.map(_probe_route, found) if x is not None]

            for method, path, resp in probed:
                eid = f"{method} {path} [{host}]"
                ct = resp.headers.get("content-type", "")
                sample = resp.text[:300]
                self.store.run(
                    "MERGE (e:Endpoint {id: $id}) SET e.method = $m, e.path = $p, e.host = $h, "
                    "e.name = $m + ' ' + $p, e.status = $st, e.content_type = $ct, e.response_sample = $sm",
                    {"id": eid, "m": method, "p": path, "h": host,
                     "st": resp.status_code, "ct": ct, "sm": sample},
                )
                self.store.run(
                    "MATCH (h:Host {id: $h}), (e:Endpoint {id: $eid}) MERGE (h)-[:EXPOSES]->(e)",
                    {"h": host, "eid": eid},
                )
                # self-describing JSON params on this host's endpoints
                sd = self._parse_self_describing(sample)
                if sd and sd.get("params"):
                    loc = "body" if method in ("POST", "PUT", "PATCH") else "query"
                    for name in sd["params"]:
                        pid = f"{eid}::{name}"
                        self.store.run(
                            "MERGE (p:Parameter {id: $id}) SET p.name = $name, p.location = $loc "
                            "WITH p MATCH (e:Endpoint {id: $eid}) MERGE (e)-[:HAS_PARAM]->(p)",
                            {"id": pid, "name": name, "loc": loc, "eid": eid},
                        )
                        np_added += 1
                # path params ({id})
                for p in self._path_params(path):
                    pid = f"{eid}::{p}"
                    self.store.run(
                        "MERGE (p:Parameter {id: $id}) SET p.name = $name, p.location = 'path' "
                        "WITH p MATCH (e:Endpoint {id: $eid}) MERGE (e)-[:HAS_PARAM]->(p)",
                        {"id": pid, "name": p, "eid": eid},
                    )
                    np_added += 1
                if method in ("POST", "PUT", "PATCH"):
                    api_post_eps.append({"method": method, "path": path, "eid": eid})
                n += 1

        # body params (LLM) for the API-host write endpoints
        body = self._infer_body_params(api_post_eps)
        for ep in api_post_eps:
            for name in body.get(ep["path"], []):
                pid = f"{ep['eid']}::{name}"
                self.store.run(
                    "MERGE (p:Parameter {id: $id}) SET p.name = $name, p.location = 'body', p.inferred = true "
                    "WITH p MATCH (e:Endpoint {id: $eid}) MERGE (e)-[:HAS_PARAM]->(p)",
                    {"id": pid, "name": name, "eid": ep["eid"]},
                )
                np_added += 1
        return n, np_added

    def _graphql_probe(self, found: set) -> set:
        """Detect GraphQL endpoints via introspection and extract their operations
        (query/mutation/subscription roots + fields + args). Generic — works for any
        GraphQL server that exposes introspection (the default)."""
        out = set(found)
        self._graphql_ops: dict[str, list[dict]] = {}
        for path in _GRAPHQL_PATHS:
            try:
                resp = httpx.post(
                    self.base_url + path,
                    json={"query": _GRAPHQL_INTROSPECTION},
                    timeout=15, follow_redirects=True,
                )
            except Exception:
                continue
            if resp.status_code != 200 or "__schema" not in resp.text:
                continue
            try:
                schema = (resp.json().get("data") or {}).get("__schema") or {}
            except Exception:
                continue
            if not schema:
                continue
            ops: list[dict] = []
            for root, kind in (("queryType", "query"), ("mutationType", "mutation"), ("subscriptionType", "subscription")):
                rt = schema.get(root)
                if not rt:
                    continue
                for f in rt.get("fields") or []:
                    ops.append({
                        "kind": kind,
                        "name": f.get("name"),
                        "args": [a.get("name") for a in (f.get("args") or [])],
                    })
            if ops:
                out.add(("POST", path))
                self._graphql_ops[path] = ops
        return out

    def _link_orphaned_endpoints(self) -> None:
        """Link endpoints with no EXPOSES to a feature. Matches three ways:
        1) the collection base path (DELETE /api/Users/{id} -> GET /api/Users);
        2) the namespace prefix (GET /rest/web3/nftUnlocked -> the feature owning
           /rest/web3);
        3) feature-name keyword (POST /api/login -> feature "Login") — needed when a
           feature exposes nothing yet, so strategies 1-2 have no base to match on."""
        base_to_feature: dict[str, set[str]] = {}
        ns_to_feature: dict[str, set[str]] = {}
        for r in self.store.query(
            "MATCH (f:Feature)-[:EXPOSES]->(e:Endpoint) "
            "RETURN e.path AS path, collect(DISTINCT f.id) AS feats"
        ):
            path = r["path"]
            base_to_feature.setdefault(re.sub(r"/\{id\}$", "", path), set()).update(r["feats"])
            segs = [s for s in path.split("/") if s]
            if len(segs) >= 2:
                ns_to_feature.setdefault("/" + "/".join(segs[:2]), set()).update(r["feats"])

        # feature -> distinctive keywords, for the name-match fallback
        stop = {"view", "list", "read", "write", "get", "set", "add", "create", "update",
                "delete", "manage", "modify", "all", "self", "service", "and", "or", "the",
                "of", "by", "for", "with", "a", "an", "api", "index"}
        feature_keywords: list[tuple[str, list[str]]] = []
        for f in self.store.query("MATCH (f:Feature) RETURN f.id AS id, f.name AS name"):
            words = [w for w in re.findall(r"[a-z0-9]+", (f["name"] or "").lower()) if len(w) >= 3]
            kw = [w for w in words if w not in stop] or words
            feature_keywords.append((f["id"], kw))

        for r in self.store.query(
            "MATCH (e:Endpoint) WHERE NOT (e)<-[:EXPOSES]-(:Feature) "
            "RETURN e.id AS id, e.path AS path"
        ):
            path = r["path"]
            feats = set(base_to_feature.get(re.sub(r"/\{id\}$", "", path), []))
            segs = [s for s in path.split("/") if s]
            if len(segs) >= 2:
                feats |= ns_to_feature.get("/" + "/".join(segs[:2]), set())
            if not feats:
                pl = path.lower()
                best, best_score = None, 0
                for fid, kw in feature_keywords:
                    score = sum(len(w) for w in kw if w in pl)
                    if score > best_score:
                        best_score, best = score, fid
                if best and best_score >= 4:
                    feats = {best}
            for fid in feats:
                self.store.run(
                    "MATCH (f:Feature {id: $fid}), (e:Endpoint {id: $eid}) "
                    "MERGE (f)-[:EXPOSES]->(e)",
                    {"fid": fid, "eid": r["id"]},
                )

    # ------------------------------------------------------------------- run --
    def run(self) -> dict:
        # 1) discover + merge endpoints (advanced JS + method expansion)
        discovered = self._discover()
        for method, path in discovered:
            eid = f"{method} {path}"
            self.store.run(
                "MERGE (e:Endpoint {id: $id}) SET e.method = $m, e.path = $p, e.name = $m + ' ' + $p",
                {"id": eid, "m": method, "p": path},
            )

        # 2) load ALL endpoints (mapping's + newly discovered)
        eps = self.store.query(
            "MATCH (e:Endpoint) RETURN e.id AS id, e.method AS method, e.path AS path, e.host AS host"
        )
        if not eps:
            return {"endpoints": 0, "parameters": 0, "technologies": 0}

        # 3) probe each (no-auth + each role) → verify + access + response details
        #    First, capture the SPA catch-all fallback (a random path's body) so
        #    endpoints that just return index.html are recognized as false positives.
        fallback = self._probe("GET", f"/__verify_probe_{uuid.uuid4().hex[:8]}__")
        fallback_hash = fallback["hash"]

        header_samples: list[dict] = []
        post_eps: list[dict] = []
        self_described: set[str] = set()  # endpoints whose params came from the echo
        n_params = 0
        n_dropped = 0
        def _probe_one(ep):
            method, path, host = ep["method"], ep["path"], ep.get("host")
            anon = self._probe(method, path, host=host)
            roles = []
            for cred in self.credentials:
                role = cred.get("role") or "authenticated"
                rp = self._probe(method, path, headers=cred.get("headers"),
                                  cookies=cred.get("cookies"), host=host)
                roles.append((role, rp))
            return ep, anon, roles

        # probe every endpoint in parallel (requests are independent of each other),
        # then process sequentially — `pool.map` is the barrier: nothing below runs
        # until every probe has finished.
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            probe_results = list(pool.map(_probe_one, eps))

        for ep, anon, roles in probe_results:
            method, path = ep["method"], ep["path"]
            # verification: drop false positives.
            # - SPA catch-all (same body as a random path) -> drop
            # - 404/405/None -> drop
            # - 500 HTML on a NON-GET method -> a method probe that isn't supported -> drop
            # A 500 HTML on a GET path (a real route, e.g. an auth-gated page probed
            # unauthenticated) is kept.
            is_spa_shell = anon["hash"] and anon["hash"] == fallback_hash
            is_dead = anon["status"] in (404, 405) or anon["status"] is None
            is_false_method = (
                anon["status"] == 500 and method != "GET" and "json" not in (anon["content_type"] or "")
            )
            is_type_mismatch = (
                anon["status"] == 400 and bool(_TYPE_MISMATCH_RE.search(anon.get("sample", "")))
            )
            if is_spa_shell or is_dead or is_false_method or is_type_mismatch:
                self.store.run("MATCH (e:Endpoint {id: $id}) DETACH DELETE e", {"id": ep["id"]})
                n_dropped += 1
                continue
            header_samples.append(anon["headers"])
            self.store.run(
                "MATCH (e:Endpoint {id: $id}) SET e.status = $st, e.content_type = $ct, "
                "e.response_size = $sz, e.response_sample = $sm",
                {"id": ep["id"], "st": anon["status"], "ct": anon["content_type"],
                 "sz": anon["size"], "sm": anon["sample"]},
            )
            # self-describing JSON: the endpoint echoes its own accepted params
            # ({"path":..., "accepts":[...]}) — recover those param names + canonical path.
            sd = self._parse_self_describing(anon.get("sample", ""))
            if sd:
                if sd.get("path") and sd["path"] != path:
                    self.store.run(
                        "MATCH (e:Endpoint {id: $id}) SET e.canonical_path = $cp",
                        {"id": ep["id"], "cp": sd["path"]},
                    )
                if sd.get("params"):
                    loc = "body" if method in ("POST", "PUT", "PATCH") else "query"
                    for name in sd["params"]:
                        pid = f"{method} {path}::{name}"
                        self.store.run(
                            "MERGE (p:Parameter {id: $id}) SET p.name = $name, p.location = $loc "
                            "WITH p MATCH (e:Endpoint {id: $eid}) MERGE (e)-[:HAS_PARAM]->(p)",
                            {"id": pid, "name": name, "loc": loc, "eid": ep["id"]},
                        )
                        n_params += 1
                    self_described.add(ep["id"])  # authoritative params — skip LLM guess
            # access is re-derived from probing here — drop the mapping phase's links
            # first, so a stale 'anonymous' guess doesn't stack with the verified role
            # (the "two roles" confusion). The endpoint ends up with exactly the roles
            # that actually reach it.
            self.store.run(
                "MATCH (e:Endpoint {id: $id})-[r:ACCESSIBLE_WITH]->() DELETE r", {"id": ep["id"]}
            )
            # access: anonymous
            if anon["status"] is not None and anon["status"] not in (401, 403):
                self.store.run(
                    "MATCH (e:Endpoint {id: $id}), (r:Role {id: 'anonymous'}) "
                    "MERGE (e)-[:ACCESSIBLE_WITH]->(r)", {"id": ep["id"]},
                )
            # access: each credentialed role (grey-box) — link the specific role
            reached = False
            for role, rp in roles:
                self.store.run("MERGE (r:Role {id: $rid}) SET r.name = $rid", {"rid": role})
                if rp["status"] is not None and rp["status"] not in (401, 403):
                    self.store.run(
                        "MATCH (e:Endpoint {id: $id}), (r:Role {id: $rid}) "
                        "MERGE (e)-[:ACCESSIBLE_WITH]->(r)", {"id": ep["id"], "rid": role},
                    )
                    reached = True
            # access: protected (401/403) and no known role reached it → a generic
            # "authenticated" placeholder (some *other* role owns it, unknown to us).
            if anon["status"] in (401, 403) and not reached:
                self.store.run("MERGE (r:Role {id: 'authenticated'}) SET r.name = 'authenticated'")
                self.store.run(
                    "MATCH (e:Endpoint {id: $id}), (r:Role {id: 'authenticated'}) "
                    "MERGE (e)-[:ACCESSIBLE_WITH]->(r)", {"id": ep["id"]},
                )
            # path params
            for p in self._path_params(path):
                pid = f"{method} {path}::{p}"
                self.store.run(
                    "MERGE (p:Parameter {id: $id}) SET p.name = $name, p.location = 'path' "
                    "WITH p MATCH (e:Endpoint {id: $eid}) MERGE (e)-[:HAS_PARAM]->(p)",
                    {"id": pid, "name": p, "eid": ep["id"]},
                )
                n_params += 1
            if method in ("POST", "PUT", "PATCH"):
                post_eps.append(ep)

        # 3b) link orphaned endpoints to their collection's feature (EXPOSES)
        self._link_orphaned_endpoints()

        # 4) body params (LLM, one batch) — skip endpoints whose params we already
        # observed via the self-describing echo (authoritative), so we don't double-guess.
        post_eps_guess = [ep for ep in post_eps if ep["id"] not in self_described]
        body = self._infer_body_params(post_eps_guess)
        for ep in post_eps_guess:
            for name in body.get(ep["path"], []):
                pid = f"{ep['method']} {ep['path']}::{name}"
                self.store.run(
                    "MERGE (p:Parameter {id: $id}) SET p.name = $name, p.location = 'body', p.inferred = true "
                    "WITH p MATCH (e:Endpoint {id: $eid}) MERGE (e)-[:HAS_PARAM]->(p)",
                    {"id": pid, "name": name, "eid": ep["id"]},
                )
                n_params += 1
        n_verified = self._verify_body_params(post_eps_guess, body)  # marks params verified (no new params)

        # 4c) GraphQL operations (introspection) — store ops as params on the endpoint
        for path, ops in getattr(self, "_graphql_ops", {}).items():
            eid = f"POST {path}"
            self.store.run(
                "MATCH (e:Endpoint {id: $id}) SET e.graphql_operations = $ops",
                {"id": eid, "ops": json.dumps(ops)},
            )
            for op in ops:
                pid = f"{eid}::{op['name']}"
                self.store.run(
                    "MERGE (p:Parameter {id: $id}) SET p.name = $name, p.location = 'graphql', "
                    "p.kind = $kind, p.graphql_args = $args "
                    "WITH p MATCH (e:Endpoint {id: $eid}) MERGE (e)-[:HAS_PARAM]->(p)",
                    {"id": pid, "name": op["name"], "kind": op["kind"],
                     "args": json.dumps(op.get("args") or []), "eid": eid},
                )
                n_params += 1

        # 5) technologies
        techs = self._fingerprint(header_samples)
        for t in techs:
            self.store.run(
                "MERGE (t:Technology {id: $id}) SET t.name = $name, t.category = $cat, t.version = $ver",
                {"id": t["id"], "name": t["name"], "cat": t["category"], "ver": t.get("version")},
            )

        # 6) secret scan: flag endpoints whose response (or served files) leak secrets
        n_secrets = self._secret_scan()

        # 7) record the auth mechanism (JWT alg / cookie / basic) on the App node
        self._record_auth()

        # 8) mark file-upload endpoints + attach a `file` param (so threat-model sees uploads)
        self._mark_upload_endpoints()

        # 9) multi-origin: detect + probe cross-origin API hosts (api.test.com, …)
        n_api_eps, n_api_params = self._probe_api_hosts()

        # 9b) query params (from JS ?key=value) — run AFTER _probe_api_hosts so the
        # base-path-prefixed API-host endpoints exist and can be matched by suffix.
        n_params += self._write_query_params()

        # 10) input→sink: reflection detection (reflected-XSS/injection/open-redirect)
        #     and storage inference (a write endpoint stores its params in an entity).
        n_reflected = self._reflect_scan()
        n_stored = self._store_stored()

        self.store.close()
        return {"endpoints": len(eps) - n_dropped + n_api_eps,
                "parameters": n_params + n_api_params,
                "technologies": len(techs), "dropped": n_dropped,
                "verified_params": n_verified, "secret_endpoints": n_secrets,
                "reflected_params": n_reflected, "stored_params": n_stored}
