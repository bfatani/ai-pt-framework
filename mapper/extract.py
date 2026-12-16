"""Advanced JS endpoint extraction (ported from the Deepseek discovery agent).

More thorough than the mapping phase's basic extractor: resolves template-literal
concatenation (`host + '/rest/web3'` then `host + '/nftUnlocked'`), `${id}` /
`:id` interpolation, and preserves the HTTP method. Recall-oriented; probing
filters precision.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

_QUOTE = "['\"`]"

# any `/path/...` fragment (1+ segments) — generic, not namespace-limited, so routes
# like `/profile/image/file`, `/file-upload`, `/dataerasure` are found too. Static
# assets and non-route prefixes are filtered in `_norm_js_path`.
_JS_NAMESPACE_RE = re.compile(r"/[a-zA-Z0-9._~${}:-]+(?:/[a-zA-Z0-9._~${}:-]+)*")

# `.get/.post/...('/any/path')` — method + ANY path (a method call is a strong signal
# this is an endpoint, regardless of namespace: /profile/image/file, /file-upload, …).
# Bounded prefix (no runaway); `_norm_js_path` filters static assets.
_JS_METHOD_ANY_RE = re.compile(
    r"\.(get|post|put|delete|patch|head)\s*\(\s*[^()]{0,120}?("
    r"/(?:[a-zA-Z0-9._~${}:-]+)(?:/[a-zA-Z0-9._~${}:-]+)*)"
)

_JS_FETCH_RE = re.compile(rf"\b(?:fetch|axios)\s*\(\s*['\"`]([^'\"`]+)['\"`]")

# base-assignment for concatenation composition: `host = x + '/rest/web3'`
_JS_ASSIGN_BASE_RE = re.compile(
    r"([A-Za-z_$][\w$]*)\s*=(?!=|>)\s*[^\n;]{0,80}?(/(?:rest|api|b2b|graphql)[a-zA-Z0-9._~${}:$/-]*)"
)

_ASSET_EXTS = (
    ".js", ".css", ".html", ".htm", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".map", ".webp", ".json", ".pdf", ".xml",
)
_NUMERIC_PATH_RE = re.compile(r"/\d+(?:/\d+)*")
# common static/dir prefixes that are NOT routes
_NON_ROUTE_PREFIX_RE = re.compile(r"^/(?:assets|vendor|node_modules|images|css|js|fonts|lib|img)(?:/|$)", re.I)

_SCRIPT_SRC_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.I)

# Quoted path literals — far more precise than a bare `/path` scan in minified JS
# (which also matches division ops and regex literals). API routes in a bundle are
# quoted strings: "/api/recharge", '/api/x', `/api/${id}/x`.
_JS_QUOTED_PATH_RE = re.compile(
    r"['\"`](/(?:[a-zA-Z0-9._~${}:\-]+)(?:/[a-zA-Z0-9._~${}:\-]+)*)['\"`]"
)

# SPA config-based API base URL: baseURL/API_URL/apiUrl/... = "https://api.x.com"
# (also bare hostnames like `proxy.salammobile.sa` and `//host` protocol-relative)
_API_BASE_RE = re.compile(
    r"(?i)\b[\w.$-]*(?:api|base|host|endpoint|gateway|proxy|server|backend)[\w.$-]*\b"
    r"\s*[:=]\s*['\"`](https?://[^'\"`\s]+|//[^'\"`\s]+)['\"`]"
)
# an API base path is a bare host or an API namespace (/api, /apis, /rest, /graphql,
# /v1, /v2, ...). A specific resource/theme path (/mobilyTheme4/privicyBarServlet) is
# NOT a base — so a generic `*Url` key pointing at a theme/CDN asset is excluded.
_API_BASE_PATH_RE = re.compile(r"^/(?:api|apis|rest|graphql|v\d+)(?:/|$)", re.I)


def _norm_js_path(path: str) -> str | None:
    p = path.strip()
    if p.startswith(("http://", "https://")):
        return None  # full cross-origin URL — handled by extract_js_full_urls
    p = p.split("?", 1)[0]                        # drop any query string from the path
    p = re.sub(r"\$\{[^}]*\}", "{id}", p)        # ${t} -> {id}
    p = re.sub(r":[a-zA-Z]+(?=/|$)", "{id}", p)  # :id -> {id}
    if ":" in p:
        return None  # leftover colon = host:port or URL fragment, not a route
    p = re.sub(r"/{2,}", "/", p)
    p = p.rstrip("/")
    if not p.startswith("/"):
        p = "/" + p
    if p in ("", "/") or p.lower().endswith(_ASSET_EXTS) or _NUMERIC_PATH_RE.fullmatch(p):
        return None
    if "..." in p or re.fullmatch(r"/\.+", p):
        return None  # spread-syntax / dot artifact (e.g. `...props`, `/.`)
    if _NON_ROUTE_PREFIX_RE.match(p):
        return None
    return p


def extract_js_endpoints(js_code: str) -> list[tuple[str, str]]:
    """Return a sorted list of (METHOD, path) pairs found in the JS."""
    raw: dict[tuple[str, str], None] = {}
    explicit: set[str] = set()

    def add(method: str, path: str) -> None:
        p = _norm_js_path(path)
        if p is not None:
            raw[(method.upper(), p)] = None

    # 1) method-preserving call sites
    for m in _JS_METHOD_ANY_RE.finditer(js_code):
        add(m.group(1), m.group(2))
        p = _norm_js_path(m.group(2))
        if p:
            explicit.add(p)
    for m in _JS_FETCH_RE.finditer(js_code):
        add("GET", m.group(1))
    # request config objects: {method:"post", url:"/otp/verify"}
    for m in _JS_METHOD_URL_RE.finditer(js_code):
        add(m.group(1).upper(), m.group(2))
        p = _norm_js_path(m.group(2))
        if p:
            explicit.add(p)

    # 2) remaining quoted path literals default to GET (more precise than a bare
    #    `/path` scan, which floods minified JS with division/regex noise)
    for m in _JS_QUOTED_PATH_RE.finditer(js_code):
        p = _norm_js_path(m.group(1))
        if p is None or p in explicit:
            continue
        add("GET", m.group(1))

    # 3) concatenation composition (method-aware): base var + nearby suffix in the
    #    same class body. The method comes from the surrounding `.method(...)` call,
    #    so `.patch(host + '/reviews')` is recorded as PATCH, not GET.
    for m in _JS_ASSIGN_BASE_RE.finditer(js_code):
        ident, base = m.group(1), _norm_js_path(m.group(2))
        if base is None:
            continue
        window = js_code[m.end(): m.end() + 2500]
        # `.method(host + '/suffix')` — concat form, method preserved
        for cm in re.finditer(
            rf"\.(get|post|put|delete|patch|head)\s*\(\s*(?:[\w$]+\.)?{re.escape(ident)}\s*\+\s*['\"`]([^'\"`\s]+)['\"`]",
            window,
        ):
            s = _norm_js_path(cm.group(2))
            if s:
                add(cm.group(1).upper(), base + s)
        # `.method(`${host}/suffix`)` — template form, method preserved
        for cm in re.finditer(
            rf"\.(get|post|put|delete|patch|head)\s*\(\s*[^()]{{0,120}}?\$\{{(?:[\w$]+\.)?{re.escape(ident)}\}}([/][a-zA-Z0-9._~$:{{}}/-]+)",
            window,
        ):
            s = _norm_js_path(cm.group(2))
            if s:
                add(cm.group(1).upper(), base + s)
        # bare `host + '/suffix'` / `${host}/suffix` with no method call — GET fallback
        for cm in re.finditer(rf"(?:[\w$]+\.)?{re.escape(ident)}\s*\+\s*['\"`]([^'\"`\s]+)['\"`]", window):
            s = _norm_js_path(cm.group(1))
            if s:
                add("GET", base + s)
        for cm in re.finditer(rf"\$\{{(?:[\w$]+\.)?{re.escape(ident)}\}}([/][a-zA-Z0-9._~$:{{}}/-]+)", window):
            s = _norm_js_path(cm.group(1))
            if s:
                add("GET", base + s)

    # 4) `.concat()` URL composition (minified SPA request builders):
    #    method:"post",url:"/onboarding/orders/".concat(e,"/mnp") -> POST /onboarding/orders/{id}/mnp
    for m in _JS_METHOD_CONCAT_RE.finditer(js_code):
        method, base, args = m.group(1), m.group(2), m.group(3)
        result = base
        for a in args.split(","):
            a = a.strip()
            lit = re.match(r"['\"`]([^'\"`]*)['\"`]", a)
            if lit:
                result += lit.group(1)
            elif a:
                result += "{id}"  # variable segment
        add(method.upper(), result)

    return sorted((m, p) for (m, p) in raw)


def extract_script_srcs(html: str, base_url: str) -> list[str]:
    return [urljoin(base_url, m.group(1)) for m in _SCRIPT_SRC_RE.finditer(html)]


_FULL_URL_RE = re.compile(r"https?://[^\s'\"`<>]+")
# protocol-relative (`//api.x.com/v1`); (?<!:) stops it matching the `//` *inside* a
# full `https://api.x.com` URL (which previously produced a bogus `http://` duplicate).
_PROTOCOL_RELATIVE_RE = re.compile(r"(?<!:)//[a-zA-Z0-9][a-zA-Z0-9._-]*(?::\d+)?(?:/[^\s'\"`<>]*)?\b")
_URL_TRAILING = re.compile(r"[\s;,)\]}>'\"`]+$")


def _strip_url(u: str) -> str:
    return _URL_TRAILING.sub("", u)


def extract_js_full_urls(js_code: str) -> set[str]:
    """Return full http(s) + protocol-relative URLs found in JS — cross-origin API
    hosts the frontend calls (`fetch('https://api.test.com/users')`, `//api.test.com/x`)."""
    urls = {_strip_url(u) for u in _FULL_URL_RE.findall(js_code)}
    urls.update("http:" + _strip_url(m.group(0)) for m in _PROTOCOL_RELATIVE_RE.finditer(js_code))
    return urls


def extract_js_api_bases(js_code: str) -> set[str]:
    """Extract API base URLs from SPA config patterns
    (baseURL/API_URL/apiUrl = "https://api.x.com" or "//api.x.com/v1").

    Only a URL whose path is a *base* (bare host, or an API namespace like /api,
    /apis, /rest, /graphql, /v1) is kept — so a generic `*Url` key pointing at a
    specific theme/CDN asset (e.g. /mobilyTheme4/privicyBarServlet) is NOT mistaken
    for an API base."""
    out: set[str] = set()
    for m in _API_BASE_RE.finditer(js_code):
        u = m.group(1)
        path = urlparse(u).path
        if path in ("", "/") or _API_BASE_PATH_RE.match(path):
            out.add(u)
    return out


def extract_js_fetch_calls(js_code: str) -> list[tuple[str, str]]:
    """Return (method, url) pairs from fetch()/axios() calls, honouring an optional
    `{method:'POST'}` option in the SAME call. `fetch('/x')` -> ('GET', '/x')."""
    out: list[tuple[str, str]] = []
    for m in re.finditer(r"\b(?:fetch|axios)\s*\(\s*['\"`]([^'\"`]+)['\"`]([^)]{0,60})?\)", js_code):
        url = m.group(1)
        rest = m.group(2) or ""
        mm = re.search(r"method\s*:\s*['\"`]?(\w+)['\"`]?", rest, re.I)
        out.append(((mm.group(1) if mm else "GET").upper(), url))
    return out


_JS_QUERY_RE = re.compile(
    r"(/[a-zA-Z0-9._~${}:/-]+)\?([a-zA-Z_][a-zA-Z0-9_]*)\s*="
)

# `.concat()` URL composition: url:"/onboarding/orders/".concat(e,"/mnp")
# (variables become {id}). Also captures the surrounding method: "post".
_JS_METHOD_CONCAT_RE = re.compile(
    r'method\s*:\s*["\x27](\w+)["\x27]\s*,\s*url\s*:\s*["\x27]([^"\x27]+)["\x27]\s*\.concat\(([^)]*)\)'
)

# plain method+url request config: {method:"post", url:"/otp/verify"} — not .concat
_JS_METHOD_URL_RE = re.compile(
    r'method\s*:\s*["\x27](\w+)["\x27]\s*,\s*url\s*:\s*["\x27]([^"\x27]+)["\x27](?!\s*\.concat)'
)


def extract_js_query_params(js_code: str) -> dict[str, set[str]]:
    """Extract query-parameter names per endpoint path from JS `path?key=value`.

    Handles the concatenation form `` `path?current=` + x + `&new=` + y `` — the
    first param is matched by the regex, subsequent `&name=` fragments are picked
    up from the short window that follows.
    """
    out: dict[str, set[str]] = {}
    for m in _JS_QUERY_RE.finditer(js_code):
        raw = m.group(1)
        # strip a leading domain from absolute-URL href fragments — the regex grabs
        # /www.x.com/web/... when the HTML has href="https://www.x.com/web/...?k=v"
        raw = re.sub(r"^/+(?:[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?\.)+[a-z]{2,}", "", raw)
        path = _norm_js_path(raw)
        if not path:
            continue
        names = {m.group(2)}
        window = js_code[m.end(): m.end() + 200]
        names.update(re.findall(r"&([a-zA-Z_][a-zA-Z0-9_]*)\s*=", window))
        out.setdefault(path, set()).update(names)
    return out
