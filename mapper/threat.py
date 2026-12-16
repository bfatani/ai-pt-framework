"""Threat-model phase: *understand* the app's mechanisms (active probing), then
emit evidence-based vulnerability hypotheses with executable test plans.

Two steps:
  1. Understand — actively probe input endpoints with a harmless canary to learn
     how reflection/encoding works, how auth responds, etc.
  2. Hypothesize — the LLM reasons over the map + that understanding and emits
     Finding nodes, each carrying a TEST PLAN (attack + baseline + confirm_if)
     so the exploit phase can verify it deterministically.
"""
from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor, as_completed

import httpx

from gateway.client import OpenRouterClient
from gateway.config import GatewayConfig

from .hosts import absolute, host_of
from .store import GraphStore

_CANARY = "zxxReflectMarker123xxz"
_CANARY_PAYLOAD = f"<{_CANARY}>"
# command-injection canary: `echo $((1234*5678))` -> "7006652". The result is NOT
# present in the payload string, so a reflected/encoded input can't fake it — only a
# shell actually evaluating the arithmetic echoes "7006652".
_CMD_CANARY_EXPR = "1234*5678"
_CMD_CANARY_RESULT = str(1234 * 5678)
_CMD_PAYLOADS = [
    f"; echo $(({_CMD_CANARY_EXPR}))",
    f"$(echo $(({_CMD_CANARY_EXPR})))",
    f"| echo $(({_CMD_CANARY_EXPR}))",
]
# generic query-param names that often flow into a shell/command sink (for endpoints
# whose query params weren't discovered from JS)
_CMD_PARAM_GUESSES = ["host", "url", "cmd", "command", "exec", "ip", "address", "target", "path", "file"]

# common DB/backend error signatures that indicate a failed/injected query
_DB_ERROR_RE = re.compile(
    r"(?i)(sql|syntax|sequelize|sqlite|postgres|mysql|ora-|database error|stack trace|"
    r"unexpected token|malformed|typeerror|cast to|near \"|syntaxerror)"
)

_THREAT_PROMPT = """You are a vulnerability analyst for an authorized web-application penetration test.

Given the application map (features, relationships, endpoints, params, access) and the results of \
active mechanism-probing, reason about what could go wrong.

Do NOT work from a fixed checklist of vulnerability types. Derive vulnerabilities from first \
principles by applying these FIVE questions to EVERY feature and endpoint:

1. ACCESS — who can reach it, and *should* that be restricted? (a caller doing something they \
shouldn't, or reaching another user's data)
2. INPUT  — what does it *accept* (text, ids, files, XML, URLs), and is that input validated, \
parameterized, or encoded? (crafted input changing behavior, or being reflected/executed)
3. OUTPUT — what does it *return*, and is that sensitive or reflected back unencoded?
4. STATE  — what does it *change*? First name the business rule the feature is supposed to \
enforce (e.g. "a coupon is single-use", "price must be positive", "an order belongs to its \
buyer"), then hypothesize how that rule could be violated (extra fields, impossible values, \
repeated/replayed actions).
5. TRUST  — what does it *rely on* (client input, tokens, keys, signatures), and can that be \
forged or replayed?

These are HYPOTHESES only. For each, provide a TEST PLAN so the exploit phase can verify it:
- "category": a short label you derive from the reasoning (your own words, not a fixed list)
- "technique": a MITRE ATT&CK technique id where relevant
- "test": the attack request (method, path, params/body)
- "baseline": the control request — same except ONE variable
- "confirm_if": what result confirms the vulnerability

Return JSON only:
{
  "findings": [
    {
      "category": "short label",
      "name": "short name",
      "feature": "feature name",
      "endpoint": "METHOD /path",
      "hypothesis": "one-sentence hypothesis",
      "technique": "T1234",
      "test": {"method": "POST", "path": "/api/Users", "body": {"email": "x@y", "password": "x", "role": "admin"}},
      "baseline": {"method": "POST", "path": "/api/Users", "body": {"email": "x@y", "password": "x"}},
      "confirm_if": "201 and the created user has role=admin",
      "evidence": ["what in the map supports this"],
      "confidence": 0.7
    }
  ]
}

Order findings by impact (privilege escalation and data exposure first). Be honest with \
confidence (0-1)."""


_THREAT_TAXONOMY = """\
- SQL Injection — params flow into a SQL query (login, search, filters)
- NoSQL Injection — MongoDB/NoSQL backend; params used in $where / operators
- Server-Side Template Injection — templates (Handlebars/EJS/Pug/Jinja) render user input
- Command Injection — params reach shell/system/file calls
- XPath / LDAP Injection — XML XPath or LDAP/AD queries built from input
- XXE (XML External Entity) — XML parsing (uploads, SOAP, imports) with external entities
- Insecure Deserialization — serialized objects (Java/PHP/Node) accepted from client
- Header / CRLF Injection — input into response headers or email headers
- HTTP Parameter Pollution — duplicate params; ambiguous server parsing
- SSRF — server fetches a user-supplied URL (webhook, image/PDF import)
- HTTP Request Smuggling — front proxy/CDN; Content-Length/Transfer-Encoding ambiguity
- Host Header Injection — app trusts Host (password reset, redirect, cache key)
- HTTP Verb Tampering — method confusion on state-changing endpoints
- Reflected XSS — input reflected unencoded
- Stored XSS — input persisted then rendered
- DOM XSS — input reaches a client-side JS sink
- CSRF — state-changing request without an anti-CSRF token
- Clickjacking — no X-Frame-Options / CSP frame-ancestors
- Open Redirect — redirect target taken from user input
- Prototype Pollution — Node/Express; JSON body merged into objects (__proto__)
- ReDoS — regex built from user input
- Arbitrary File Read/Write — file paths from user input (traversal, upload)
- IDOR / Broken Access Control — object IDs in URLs with no ownership check
- Privilege Escalation — role/rights assumption (horizontal or vertical)
- Mass Assignment — server binds request body straight onto a model (role=admin)
- JWT weaknesses — alg none, weak HMAC secret, missing signature check
- Session fixation / hijacking — predictable or unrotated session tokens
- Sensitive Data Exposure — PII/creds/tokens in responses or logs
- Cryptographic weakness — weak hashes, hardcoded keys, ECB, predictable randomness
- Verbose errors / info disclosure — stack traces, debug info, server headers
- Security misconfiguration — default creds, exposed files, directory listing
- Missing security headers — no CSP / HSTS / X-Content-Type-Options
- Insecure cookies — no HttpOnly / Secure / SameSite on session cookies
- Directory traversal — ../ in file paths
- CORS misconfiguration — reflects arbitrary Origin + credentials
- Web cache poisoning — unkeyed input reflected in cached responses
- Business logic flaws — negative qty, coupon reuse, race condition, replay
- Brute force / rate limiting — no lockout on login/OTP
- Vulnerable components — outdated libraries with known CVEs"""


_FEATURE_THREAT_PROMPT = """You are a vulnerability analyst for an authorized web-application penetration test.

Given ONE feature of the application (its sub-features, endpoints, parameters, access, entities,
and the observed technology/response signals), determine which vulnerabilities COULD exist here.

Reason over the whole surface. For every endpoint ask:
1. ACCESS — who can reach it, and should that be restricted?
2. INPUT  — what does it accept, and is it validated/parameterized/encoded?
3. OUTPUT — what does it return, and is it sensitive or reflected unencoded?
4. STATE  — what does it change? First name the business rule, then hypothesize the violation.
5. TRUST  — what does it rely on, and can that be forged/replayed?

Then go through the FULL THREAT TAXONOMY below. For EACH class, judge whether it is PLAUSIBLE
here given the signals you see (backend/framework, content-type, headers, params). If plausible,
emit a hypothesis with a test plan. If not plausible, skip it. Cover the exotic classes too
(prototype pollution, request smuggling, SSRF, SSTI, XXE, cache poisoning) — not just XSS/SQLi/IDOR.

THREAT TAXONOMY:
__TAXONOMY__

These are HYPOTHESES only. For each, provide a TEST PLAN so the exploit phase can verify it.
Sections marked "REFLECTED INPUT" and "STORED INPUT" are already-confirmed sinks — treat them as
concrete, high-confidence hypotheses and give each a specific test.

Return JSON only:
{
  "findings": [
    {
      "category": "short label",
      "name": "short name",
      "feature": "feature name",
      "endpoint": "METHOD /path",
      "hypothesis": "one-sentence hypothesis",
      "technique": "T1234",
      "test": {"method": "POST", "path": "/api/Users", "body": {"email": "x@y", "password": "x", "role": "admin"}},
      "baseline": {"method": "POST", "path": "/api/Users", "body": {"email": "x@y", "password": "x"}},
      "confirm_if": "201 and the created user has role=admin",
      "evidence": ["what in the map supports this"],
      "confidence": 0.7
    }
  ]
}

Order findings by impact (privilege escalation and data exposure first). Be honest with \
confidence (0-1).""".replace("__TAXONOMY__", _THREAT_TAXONOMY)


# Canonical vulnerability taxonomy — collapse the LLM's free-form labels
# ("Broken access control", "Broken Access Control", "IDOR", "IDOR / BAC") into one
# label. Ordered most-specific first; the first keyword match wins.
_CATEGORY_RULES = [
    ("command injection", "Command Injection"),
    ("xxe", "XXE"),
    ("xpath", "XPath Injection"),
    ("ldap", "LDAP Injection"),
    ("crlf", "Header Injection"),
    ("deserialization", "Insecure Deserialization"),
    ("prototype pollution", "Prototype Pollution"),
    ("request smuggling", "Request Smuggling"),
    ("host header", "Host Header Injection"),
    ("parameter pollution", "HTTP Parameter Pollution"),
    ("verb tampering", "HTTP Verb Tampering"),
    ("jwt", "JWT Weaknesses"),
    ("webauthn", "Passkey / WebAuthn Abuse"),
    ("passkey", "Passkey / WebAuthn Abuse"),
    ("server-side request forgery", "SSRF"),
    ("ssrf", "SSRF"),
    ("cross-site request forgery", "CSRF"),
    ("csrf", "CSRF"),
    ("xsrf", "CSRF"),
    ("open redirect", "Open Redirect"),
    ("mass assignment", "Mass Assignment"),
    ("privilege escalation", "Privilege Escalation"),
    ("authentication bypass", "Authentication Bypass"),
    ("auth bypass", "Authentication Bypass"),
    ("brute force", "Brute Force / Rate Limiting"),
    ("rate limit", "Brute Force / Rate Limiting"),
    ("insecure direct object", "Broken Access Control"),
    ("idor", "Broken Access Control"),
    ("access control", "Broken Access Control"),
    ("authorization", "Broken Access Control"),
    ("path traversal", "Path Traversal"),
    ("file read", "Path Traversal"),
    ("file exposure", "Path Traversal"),
    ("file upload", "File Upload"),
    ("web cache", "Web Cache Poisoning"),
    ("cache poison", "Web Cache Poisoning"),
    ("race condition", "Race Condition"),
    ("toctou", "Race Condition"),
    ("captcha", "Captcha Bypass"),
    ("mfa", "MFA Bypass"),
    ("2fa", "MFA Bypass"),
    ("account takeover", "Account Takeover"),
    ("crypto", "Cryptographic Weakness"),
    ("cors", "CORS Misconfiguration"),
    ("cross-origin", "CORS Misconfiguration"),
    ("stored injection", "Stored Input (unconfirmed)"),
    ("stored", "Stored Input (unconfirmed)"),
    ("sql injection", "SQL Injection"),
    ("sqli", "SQL Injection"),
    ("sensitive data", "Sensitive Data Exposure"),
    ("information disclosure", "Information Disclosure"),
    ("data exposure", "Information Disclosure"),
    ("disclosure", "Information Disclosure"),
    ("credential", "Credential Exposure"),
    ("secret", "Credential Exposure"),
    ("session", "Session Management"),
    ("business logic", "Business Logic"),
    ("logic bypass", "Business Logic"),
    ("input validation", "Input Validation"),
    ("output encoding", "Output Encoding"),
    ("error handling", "Error Handling"),
    ("audit", "Audit Log Injection"),
    ("browser", "Browser Misconfiguration"),
    ("trust", "Trust / Insecure Design"),
    ("state", "State Manipulation"),
    ("injection", "Injection"),
]


def _norm_category(cat: str) -> str:
    c = (cat or "").lower()
    # compound labels ("X / Y", "X & Y") → normalize the primary (first) class
    c = re.split(r"\s*[/&]\s*", c)[0].strip()
    # XSS family — stored/reflected take precedence over generic "cross-site scripting"
    if "xss" in c or "cross-site scripting" in c:
        if "stored" in c:
            return "Stored XSS"
        if "reflected" in c:
            return "Reflected XSS"
        return "XSS"
    for pat, canonical in _CATEGORY_RULES:
        if pat in c:
            return canonical
    return c.title() or "Other"


def _norm_endpoint(ep: str) -> str:
    ep = (ep or "").lower().strip()
    ep = re.sub(r"/\d+(?=/|$)", "/{id}", ep)  # /rest/orders/1 -> /rest/orders/{id}
    return ep.replace(":id", "{id}")


def _param_signature(test: Any) -> str:
    """The parameter names an attack touches — the dedup discriminator, so two findings
    on the same endpoint with different params are NOT collapsed."""
    if not isinstance(test, dict):
        return ""
    for k in ("params", "body", "query"):
        v = test.get(k)
        if isinstance(v, dict) and v:
            return ",".join(sorted(v.keys()))
    return ""


def _hypothesize_one(surface: str, cfg: GatewayConfig) -> dict:
    """One LLM call over one feature surface. Standalone so it's safe to run
    across threads (the shared requests.Session is not thread-safe)."""
    client = OpenRouterClient(cfg)
    try:
        result = client.complete(
            [{"role": "system", "content": _FEATURE_THREAT_PROMPT},
             {"role": "user", "content": surface}],
            model=cfg.model, temperature=0, response_format={"type": "json_object"},
        )
        return result.json()
    except Exception:
        return {"findings": []}


class ThreatModelAgent:
    def __init__(self, base_url: str, max_workers: int = 5) -> None:
        self.base_url = base_url.rstrip("/")
        self.seed_host = host_of(base_url)
        self.store = GraphStore()
        self.cfg = GatewayConfig.from_env()
        self.client = OpenRouterClient(self.cfg)
        self.model = self.cfg.model
        self.max_workers = max_workers

    # ------------------------------------------------------- step 1: understand --
    def _understand(self) -> str:
        """Actively probe input endpoints with a canary to learn reflection/encoding."""
        lines = ["## Active mechanism probing", ""]

        # app-level fingerprint: framework, backend, auth — the signals the LLM needs
        # to judge which threat classes are PLAUSIBLE (prototype pollution on Node,
        # request smuggling behind a proxy, SQLi vs NoSQLi by backend).
        techs = self.store.query(
            "MATCH (t:Technology) RETURN t.name AS name, t.category AS cat, t.version AS ver ORDER BY t.name"
        )
        if techs:
            lines.append("## Technology fingerprint")
            for t in techs:
                v = f" ({t['ver']})" if t.get("ver") else ""
                lines.append(f"- {t['name']}{v} [{t['cat']}]")
        app = self.store.query(
            "MATCH (a:App) RETURN a.auth AS auth, a.jwt_alg AS alg, a.cors_misconfigured AS cors LIMIT 1"
        )
        if app and (app[0].get("auth") or app[0].get("cors")):
            a = app[0]
            alg = f" ({a['alg']})" if a.get("alg") else ""
            cors = "; CORS misconfigured (reflects arbitrary Origin)" if a.get("cors") else ""
            lines.append(f"- Auth: {a.get('auth') or 'none'}{alg}{cors}")
        lines.append("")

        # reflection/encoding on query-param endpoints
        qeps = self.store.query(
            "MATCH (e:Endpoint)-[:HAS_PARAM]->(p:Parameter {location:'query'}) "
            "RETURN DISTINCT e.id AS id, e.method AS m, e.path AS path, e.host AS host, p.name AS pname "
            "ORDER BY path LIMIT 25"
        )
        lines.append(f"Reflection test on {len(qeps)} query-param endpoints (canary <{_CANARY}>):")
        for r in qeps:
            url = absolute(r.get("host") or self.seed_host, r["path"].replace("{id}", "1")) + f"?{r['pname']}={_CANARY_PAYLOAD}"
            try:
                resp = httpx.get(url, timeout=15, follow_redirects=True)
                if _CANARY_PAYLOAD in resp.text:
                    lines.append(f"- {r['m']} {r['path']}?{r['pname']}=  **reflects canary UNENCODED** (XSS signal)")
                elif f"&lt;{_CANARY}&gt;" in resp.text or _CANARY in resp.text:
                    lines.append(f"- {r['m']} {r['path']}?{r['pname']}=  reflects canary but HTML-encoded (safe)")
                else:
                    lines.append(f"- {r['m']} {r['path']}?{r['pname']}=  does not reflect input")
            except Exception:
                pass

        # auth response observation (login)
        login = self.store.query(
            "MATCH (e:Endpoint {method:'POST'}) WHERE e.path CONTAINS 'login' RETURN e.path AS p, e.host AS host LIMIT 1"
        )
        if login:
            try:
                r = httpx.post(absolute(login[0].get("host") or self.seed_host, login[0]["p"]),
                               json={"email": "x@y", "password": "x"},
                               timeout=15, follow_redirects=True)
                lines.append(f"\nLogin ({login[0]['p']}) with dummy creds -> {r.status_code}: "
                             f"{r.text[:120].replace(chr(10), ' ')}")
            except Exception:
                pass

        lines.append("")
        lines.append(self._injection_probe())
        lines.append("")
        lines.append(self._command_injection_probe())
        lines.append("")
        lines.append(self._cors_probe())
        lines.append("")
        lines.append(self._auth_context())
        return "\n".join(lines)

    def _injection_probe(self) -> str:
        """Probe input endpoints with a single quote in each field to detect injection."""
        lines = ["Injection probe (single-quote in each input field; baseline vs injected):"]
        eps = self.store.query(
            "MATCH (e:Endpoint)-[:HAS_PARAM]->(p:Parameter) "
            "WHERE e.method IN ['POST','PUT','GET'] AND p.location IN ['body','query'] "
            "RETURN DISTINCT e.id AS id, e.method AS m, e.path AS path, e.host AS host, "
            "collect(DISTINCT p.name) AS params, collect(DISTINCT p.location) AS locs "
            "ORDER BY CASE WHEN e.path CONTAINS 'login' THEN 0 "
            "WHEN e.path CONTAINS 'search' THEN 1 WHEN e.path CONTAINS 'user' THEN 2 "
            "ELSE 3 END, path LIMIT 20"
        )
        for r in eps:
            if not r["params"]:
                continue
            url = absolute(r.get("host") or self.seed_host, r["path"].replace("{id}", "1"))
            for pname in r["params"][:4]:
                try:
                    if r["m"] == "GET":
                        base = httpx.get(url + f"?{pname}=test", timeout=15, follow_redirects=True)
                        inj = httpx.get(url + f"?{pname}='", timeout=15, follow_redirects=True)
                    else:
                        base = httpx.request(r["m"], url, json={pname: "test"}, timeout=15, follow_redirects=True)
                        inj = httpx.request(r["m"], url, json={pname: "'"}, timeout=15, follow_redirects=True)
                    changed = base.status_code != inj.status_code or _DB_ERROR_RE.search(inj.text)
                    if changed:
                        lines.append(f"- {r['m']} {r['path']} [{pname}] : {base.status_code} -> {inj.status_code} "
                                     f"**INJECTION SIGNAL** ({inj.text[:80].replace(chr(10), ' ')})")
                except Exception:
                    pass
        return "\n".join(lines)

    def _command_injection_probe(self) -> str:
        """Probe for OS command injection (shell metacharacter + computed-echo canary).
        The single-quote canary can't see shell sinks, so this sends `; echo $((…))`
        etc. and looks for the computed result — which a reflected input cannot fake."""
        lines = ["Command-injection probe (shell metacharacter + computed echo canary):"]
        targets: list[tuple[str, str, str]] = []  # (host, path, param name)

        for r in self.store.query(
            "MATCH (e:Endpoint)-[:HAS_PARAM]->(p:Parameter) "
            "WHERE e.method = 'GET' AND p.location IN ['query', 'body'] "
            "RETURN DISTINCT e.path AS path, e.host AS host, collect(DISTINCT p.name) AS params"
        ):
            for pname in r["params"][:4]:
                targets.append((r.get("host") or self.seed_host, r["path"], pname))

        # GET endpoints with no discovered query param -> guess command-injection-prone names
        for r in self.store.query(
            "MATCH (e:Endpoint) WHERE e.method = 'GET' "
            "AND NOT (e)-[:HAS_PARAM]->(:Parameter {location: 'query'}) "
            "RETURN DISTINCT e.path AS path, e.host AS host"
        ):
            for pname in _CMD_PARAM_GUESSES:
                targets.append((r.get("host") or self.seed_host, r["path"], pname))

        for host, path, pname in targets:
            url = absolute(host, path.replace("{id}", "1"))
            for pl in _CMD_PAYLOADS:
                try:
                    resp = httpx.get(url, params={pname: pl}, timeout=15, follow_redirects=True)
                except Exception:
                    continue
                if _CMD_CANARY_RESULT in resp.text:
                    lines.append(f"- {path} [{pname}] payload={pl!r} **COMMAND INJECTION SIGNAL** "
                                 f"(computed {_CMD_CANARY_RESULT} echoed: {resp.text[:60].strip()})")
                    self.store.run(
                        "MATCH (e:Endpoint {path: $p}) SET e.command_injection = true", {"p": path}
                    )
                    break
        return "\n".join(lines)

    def _cors_probe(self) -> str:
        """Check for CORS misconfiguration: does the server reflect an arbitrary Origin
        AND set Access-Control-Allow-Credentials: true?"""
        lines = ["CORS probe (Origin reflection + credentials):"]
        try:
            r = httpx.request("OPTIONS", self.base_url + "/", headers={"Origin": "https://evil.example"})
            acao = r.headers.get("access-control-allow-origin")
            acac = r.headers.get("access-control-allow-credentials")
            if acao and "evil.example" in acao:
                creds = "credentials: true" if (acac or "").lower() == "true" else "credentials: false"
                lines.append(f"- reflects arbitrary Origin -> {acao!r} with {creds} "
                             f"**CORS MISCONFIGURATION** (any site can read authenticated responses)")
                self.store.run("MATCH (a:App) SET a.cors_misconfigured = true")
            elif acao:
                lines.append(f"- reflects Origin -> {acao!r} but credentials not set (lower risk)")
            else:
                lines.append("- does not reflect Origin (no CORS misconfiguration)")
        except Exception:
            lines.append("- (CORS probe failed)")
        return "\n".join(lines)

    def _auth_context(self) -> str:
        """Surface app-level auth metadata + secret leaks so the LLM can reason about
        token forgery (e.g. HS256 JWT + a leaked signing secret = forgeable)."""
        lines = ["## App-level security context"]
        app = self.store.query("MATCH (a:App) RETURN a.auth AS auth, a.jwt_alg AS alg LIMIT 1")
        if app:
            a = app[0]
            if a.get("auth"):
                alg = f" ({a['alg']})" if a.get("alg") else ""
                lines.append(f"- Auth mechanism: {a['auth']}{alg}")
        sens = self.store.query(
            "MATCH (e:Endpoint) WHERE e.sensitive = true RETURN e.path AS p, e.sensitive_type AS t ORDER BY p"
        )
        if sens:
            lines.append("- Secret-leaking endpoints: " + "; ".join(f"{s['p']} ({s['t']})" for s in sens))
            if app and app[0].get("auth") == "jwt":
                lines.append("  (a leaked JWT signing secret means tokens are forgeable / re-signable)")
        if len(lines) == 1:
            lines.append("- (no app auth metadata recorded)")
        return "\n".join(lines)

    # -------------------------------------------------------- step 2: hypothesize --
    def _feature_surface(self, fid: str, name: str, understanding: str) -> str:
        """The threat surface for ONE feature: sub-features, endpoints, entities,
        plus the FLOW edges (TRIGGERS / NAVIGATES_TO) and the input→sink edges
        (REFLECTED_IN / STORED_IN) that turn a flat list into attack surface."""
        lines = [understanding, f"\n## Feature: {name}", ""]

        subs = self.store.query(
            "MATCH (c:Feature {parent: $pid}) RETURN c.name AS n ORDER BY n", {"pid": fid}
        )
        if subs:
            lines.append("Sub-features: " + ", ".join(s["n"] for s in subs))

        eps = self.store.query(
            "MATCH (f:Feature)-[:EXPOSES]->(e:Endpoint) "
            "WHERE f.id = $fid OR f.parent = $fid "
            "OPTIONAL MATCH (e)-[:HAS_PARAM]->(p:Parameter) "
            "OPTIONAL MATCH (e)-[:ACCESSIBLE_WITH]->(r:Role) "
            "RETURN e.method AS m, e.path AS path, e.status AS st, e.sensitive AS sensitive, "
            "e.content_type AS ct, "
            "collect(DISTINCT p.name) AS params, collect(DISTINCT r.id) AS access "
            "ORDER BY e.method, e.path",
            {"fid": fid},
        )
        lines.append(f"Endpoints ({len(eps)}):")
        for e in eps:
            ps = ",".join(e["params"]) or "-"
            acc = "/".join(e["access"]) or "?"
            sens = " [SECRET]" if e["sensitive"] else ""
            ct = f" {e['ct']}" if e.get("ct") else ""
            lines.append(f"- {e['m']} {e['path']}  status={e['st']}{ct}  params={ps}  access={acc}{sens}")

        # what this feature CALLS — the actions behind "click this → this happens"
        trig = self.store.query(
            "MATCH (f:Feature)-[t:TRIGGERS]->(e:Endpoint) "
            "WHERE f.id = $fid OR f.parent = $fid "
            "RETURN e.method AS m, e.path AS path, t.source AS src ORDER BY path",
            {"fid": fid},
        )
        if trig:
            lines.append("\nBackend calls (TRIGGERS):")
            for t in trig:
                lines.append(f"- {t['m']} {t['path']}  [via {t['src']}]")

        nav = self.store.query(
            "MATCH (f:Feature)-[:NAVIGATES_TO]->(g:Feature) "
            "WHERE f.id = $fid OR f.parent = $fid RETURN DISTINCT g.name AS n ORDER BY n",
            {"fid": fid},
        )
        if nav:
            lines.append("Navigates to: " + ", ".join(n["n"] for n in nav))

        refl = self.store.query(
            "MATCH (f:Feature)-[:EXPOSES]->(e:Endpoint)-[:HAS_PARAM]->(p:Parameter) "
            "WHERE (f.id = $fid OR f.parent = $fid) AND p.reflected = true "
            "RETURN e.method AS m, e.path AS path, p.name AS pname, p.reflection_context AS ctx",
            {"fid": fid},
        )
        if refl:
            lines.append("\nREFLECTED INPUT (XSS / injection / open-redirect candidates):")
            for r in refl:
                lines.append(f"- {r['m']} {r['path']}  param `{r['pname']}` reflected in {r['ctx']}")

        stor = self.store.query(
            "MATCH (f:Feature)-[:EXPOSES]->(e:Endpoint)-[:HAS_PARAM]->(p:Parameter)-[:STORED_IN]->(en:Entity) "
            "WHERE f.id = $fid OR f.parent = $fid "
            "RETURN e.method AS m, e.path AS path, p.name AS pname, en.name AS ent",
            {"fid": fid},
        )
        if stor:
            lines.append("\nSTORED INPUT (SQLi / stored-XSS candidates):")
            for s in stor:
                lines.append(f"- {s['m']} {s['path']}  param `{s['pname']}` stored in entity {s['ent']}")

        ents = self.store.query(
            "MATCH (f:Feature)-[:READS_WRITES]->(en:Entity) "
            "WHERE f.id = $fid OR f.parent = $fid RETURN DISTINCT en.name AS n ORDER BY n",
            {"fid": fid},
        )
        if ents:
            lines.append("\nEntities operated on: " + ", ".join(e["n"] for e in ents))

        flows = self.store.query(
            "MATCH (f:Feature)-[:FLOWS_TO]->(g:Feature) "
            "WHERE f.id = $fid OR f.parent = $fid RETURN DISTINCT g.name AS n ORDER BY n",
            {"fid": fid},
        )
        if flows:
            lines.append("Flows to: " + ", ".join(f["n"] for f in flows))

        return "\n".join(lines)

    def _orphan_surface(self, understanding: str) -> str:
        """Threat surface for endpoints no feature exposes — a catch-all so the
        feature-by-feature pass never leaves discovered endpoints unexamined."""
        eps = self.store.query(
            "MATCH (e:Endpoint) WHERE NOT (e)<-[:EXPOSES]-() "
            "OPTIONAL MATCH (e)-[:HAS_PARAM]->(p:Parameter) "
            "OPTIONAL MATCH (e)-[:ACCESSIBLE_WITH]->(r:Role) "
            "RETURN e.method AS m, e.path AS path, e.status AS st, e.accepts_file AS up, "
            "e.sensitive AS sensitive, collect(DISTINCT p.name) AS params, "
            "collect(DISTINCT r.id) AS access ORDER BY e.path"
        )
        if not eps:
            return ""
        lines = [understanding, f"\n## Unmapped endpoints (no owning feature) — {len(eps)}", ""]
        for e in eps:
            ps = ",".join(e["params"]) or "-"
            acc = "/".join(e["access"]) or "?"
            flags = []
            if e["up"]:
                flags.append("FILE-UPLOAD")
            if e["sensitive"]:
                flags.append("SECRET")
            f = f" [{','.join(flags)}]" if flags else ""
            lines.append(f"- {e['m']} {e['path']}  status={e['st']}  params={ps}  access={acc}{f}")
        return "\n".join(lines)

    def _hypothesize(self, surface: str) -> dict:
        try:
            result = self.client.complete(
                [{"role": "system", "content": _FEATURE_THREAT_PROMPT},
                 {"role": "user", "content": surface}],
                model=self.model, temperature=0, response_format={"type": "json_object"},
            )
            return result.json()
        except Exception:
            return {"findings": []}

    def _sink_findings(self) -> list[dict]:
        """Deterministic findings straight from the input→sink edges — no LLM. A
        reflected parameter is a concrete XSS / injection / open-redirect candidate;
        a stored parameter is a concrete SQLi / stored-XSS candidate. These are the
        highest-precision hypotheses the pipeline produces."""
        out: list[dict] = []

        for r in self.store.query(
            "MATCH (p:Parameter)-[:REFLECTED_IN]->(e:Endpoint) "
            "OPTIONAL MATCH (e)<-[:EXPOSES]-(f:Feature) "
            "RETURN e.method AS m, e.path AS path, p.name AS pname, p.location AS loc, "
            "p.reflection_context AS ctx, collect(DISTINCT f.name) AS feats"
        ):
            ctx = r["ctx"] or "html"
            path = r["path"]
            if ctx == "header":
                category, name, tech = "Open redirect / header injection", f"Header reflection via {r['pname']}", "T1204.001"
                test = {"method": r["m"], "path": path, "params": {r["pname"]: "https://evil.example"}}
                confirm = "the response Location (or injected header) carries the attacker value"
                conf = 0.8
            elif ctx in ("script", "attribute", "html"):
                category, name, tech = "Reflected XSS", f"Reflected XSS via {r['pname']}", "T1189"
                test = {"method": r["m"], "path": path, "params": {r["pname"]: "<script>alert(document.domain)</script>"}}
                confirm = "the payload is reflected unencoded in the response"
                conf = 0.8
            else:
                category, name, tech = "Reflected injection", f"Reflected JSON injection via {r['pname']}", "T1189"
                test = {"method": r["m"], "path": path, "params": {r["pname"]: "x'\"<script>"}}
                confirm = "the payload is reflected in the JSON response unencoded"
                conf = 0.7
            out.append({
                "category": category, "name": name,
                "feature": (r["feats"] or [""])[0], "endpoint": f"{r['m']} {path}",
                "hypothesis": f"parameter `{r['pname']}` is reflected unencoded in the response ({ctx})",
                "technique": tech, "test": test,
                "baseline": {"method": r["m"], "path": path, "params": {r["pname"]: "normal"}},
                "confirm_if": confirm,
                "evidence": [f"reflection detected: {r['pname']} reflected in {ctx}"],
                "confidence": conf, "_deterministic": True,
            })

        for s in self.store.query(
            "MATCH (p:Parameter)-[:STORED_IN]->(en:Entity) "
            "OPTIONAL MATCH (p)<-[:HAS_PARAM]-(e:Endpoint) "
            "OPTIONAL MATCH (e)<-[:EXPOSES]-(f:Feature) "
            "RETURN e.method AS m, e.path AS path, p.name AS pname, en.name AS ent, "
            "collect(DISTINCT f.name) AS feats"
        ):
            out.append({
                "category": "Stored Input (unconfirmed)", "name": f"Stored input via {s['pname']}",
                "feature": (s["feats"] or [""])[0], "endpoint": f"{s['m']} {s['path']}",
                "hypothesis": f"parameter `{s['pname']}` is persisted to entity {s['ent']} — stored XSS or SQL injection",
                "technique": "T1189", "test": {"method": s["m"], "path": s["path"], "params": {s["pname"]: "<script>alert(1)</script>'"}},
                "baseline": {"method": s["m"], "path": s["path"], "params": {s["pname"]: "normal"}},
                "confirm_if": f"the payload is later returned unencoded from {s['ent']}, or a DB error is triggered",
                "evidence": [f"storage inferred: {s['pname']} stored in entity {s['ent']}"],
                "confidence": 0.6, "_deterministic": True,
            })

        return out

    # ---------------------------------------------------------------- run --
    def run(self) -> dict:
        understanding = self._understand()
        # One focused pass per feature that actually exposes endpoints — the
        # leaf features (Login, Reset password, Checkout, Apply coupon, ...) are
        # where the attack surface lives, not the umbrella groups.
        feats = self.store.query(
            "MATCH (f:Feature)-[:EXPOSES]->(:Endpoint) "
            "RETURN DISTINCT f.id AS id, f.name AS name ORDER BY name"
        )

        # Build every surface up front (cheap Neo4j reads), then fan the LLM
        # calls out across threads — the model is the bottleneck (~85s/call), so
        # 5 workers turn ~55min of serial latency into ~12min.
        surfaces = [
            (feat["name"], self._feature_surface(feat["id"], feat["name"], understanding))
            for feat in feats
        ]
        # catch orphan endpoints that no feature exposes, so nothing is skipped
        orphan_surface = self._orphan_surface(understanding)
        if orphan_surface:
            surfaces.append(("Unmapped endpoints", orphan_surface))

        all_findings: list[dict] = []
        done = 0
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            futures = {
                pool.submit(_hypothesize_one, surface, self.cfg): name
                for name, surface in surfaces
            }
            for fut in as_completed(futures):
                name = futures[fut]
                try:
                    data = fut.result()
                except Exception:
                    data = {"findings": []}
                findings = [f for f in (data.get("findings") or []) if isinstance(f, dict)]
                all_findings.extend(findings)
                done += 1
                print(f"    [{done}/{len(surfaces)}] {name}: {len(findings)} hypotheses", flush=True)

        # deterministic input→sink findings (reflected/stored params) — these don't
        # depend on the LLM and are the highest-precision hypotheses we produce.
        sink_findings = self._sink_findings()
        all_findings.extend(sink_findings)

        # dedup + normalize: map every free-form label to the canonical taxonomy and
        # collapse duplicates (the deterministic sink pass and the LLM often both emit
        # "Reflected XSS" for the same endpoint+param). Keep the highest-confidence one.
        seen: dict[tuple[str, str, str], dict] = {}
        for f in all_findings:
            if not isinstance(f, dict):
                continue
            f["category"] = _norm_category(f.get("category", ""))
            key = (_norm_endpoint(f.get("endpoint", "")), f["category"],
                   _param_signature(f.get("test")))
            prev = seen.get(key)
            if prev is None or float(f.get("confidence", 0.5) or 0.5) > float(prev.get("confidence", 0.5) or 0.5):
                seen[key] = f
        all_findings = list(seen.values())

        # fresh slate: previous findings are stale once the map changed
        self.store.run("MATCH (f:Finding) DETACH DELETE f")

        n = 0
        for i, f in enumerate(all_findings):
            if not isinstance(f, dict):
                continue
            fid = f.get("id") or f"F-{i + 1:03d}"
            self.store.run(
                "MERGE (f:Finding {id: $id}) SET f.name = $name, f.category = $cat, "
                "f.hypothesis = $hyp, f.technique = $tech, f.test = $test, f.baseline = $base, "
                "f.confirm_if = $confirm, f.evidence = $ev, f.confidence = $conf, f.status = 'hypothesis', "
                "f.endpoint = $ep",
                {
                    "id": fid, "name": f.get("name", ""), "cat": f.get("category", ""),
                    "hyp": f.get("hypothesis", ""), "tech": f.get("technique", ""),
                    "test": json.dumps(f.get("test") or {}), "base": json.dumps(f.get("baseline") or {}),
                    "confirm": f.get("confirm_if", ""), "ev": f.get("evidence") or [],
                    "conf": float(f.get("confidence", 0.5) or 0.5), "ep": f.get("endpoint", ""),
                },
            )
            n += 1
            if f.get("feature"):
                self.store.run(
                    "MATCH (f:Finding {id: $fid}), (feat:Feature) "
                    "WHERE feat.name CONTAINS $name MERGE (feat)-[:HAS_FINDING]->(f)",
                    {"fid": fid, "name": f.get("feature")},
                )

        self.store.close()
        return {"findings": n}
