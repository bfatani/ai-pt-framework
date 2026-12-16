"""Observe the target: crawl pages, collect forms/links/JS endpoints/screenshots.

Multi-origin: follows any host under the seed's registered domain (so an SPA on
`test.com` that calls `api.test.com` gets both mapped).
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from .browser import Browser
from .extract import extract_js_endpoints, extract_js_full_urls, extract_js_api_bases, extract_js_fetch_calls
from .hosts import in_scope

_ASSET_EXTS = (
    ".js", ".css", ".html", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".map", ".webp", ".json", ".pdf", ".xml",
)
# API namespace fragments (anywhere in the string, incl. template literals)
_NS_RE = re.compile(r"/(?:api|rest|b2b|graphql)[a-zA-Z0-9._~${}:$/-]*")
# `.get/.post/...('/rest/x')` — method + fragment, bounded prefix (no runaway)
_METHOD_RE = re.compile(
    r"\.(get|post|put|delete|patch|head)\s*\(\s*[^()]{0,120}?(/(?:api|rest|b2b|graphql)[a-zA-Z0-9._~${}:$/-]*)"
)
_SCRIPT_SRC_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.I)


def _norm_path(p: str) -> str | None:
    p = p.split("?", 1)[0]
    p = re.sub(r"\$\{[^}]*\}", "{id}", p)
    p = re.sub(r":[a-zA-Z]+(?=/|$)", "{id}", p)
    p = p.rstrip("/")
    if not p.startswith("/"):
        p = "/" + p
    if p in ("", "/") or p.lower().endswith(_ASSET_EXTS):
        return None
    return p


class Observer:
    def __init__(
        self,
        base_url: str,
        max_pages: int = 15,
        capture_screenshots: bool = False,
        credentials: list[dict] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.max_pages = max_pages
        self.credentials = credentials or []
        first = self.credentials[0] if self.credentials else {}
        self.browser = Browser(capture_screenshots=capture_screenshots,
                               auth_headers=first.get("headers"), auth_cookies=first.get("cookies"))
        self._seen: set[str] = set()
        self._scheme = urlparse(self.base_url).scheme or "http"
        # Hosts that are the target's OWN application (portal + its backend), as
        # opposed to third-party SaaS parked on sibling subdomains (analytics,
        # community forum, careers portal). Seeded with the apex + its canonical
        # redirect target, then grown by functional signals (api config, form action).
        self._own_hosts: set[str] = set()

    def _in_scope(self, url: str) -> bool:
        return in_scope(self.base_url, urlparse(url).netloc)

    def _endpoints_in(self, text: str, out: dict, host: str) -> None:
        for m in _METHOD_RE.finditer(text):
            p = _norm_path(m.group(2))
            if p:
                out.setdefault((host, p), set()).add(m.group(1).upper())
        for m in _NS_RE.finditer(text):
            p = _norm_path(m.group(0))
            if p:
                out.setdefault((host, p), set()).add("GET")

    def _add_cross_origin(self, js: str, endpoints: dict) -> list[tuple[str, str, str]]:
        """Attribute cross-origin API references to their real host. A host referenced
        by an api-base config key (`base_url`/`api_url`/`base_api_url`) is the target's
        OWN backend → added to _own_hosts. fetch()/full-URL references are recorded only
        on hosts we already know are ours (so third-party analytics APIs don't leak in).
        Returns backend-call references `(source, method, url)` for TRIGGERS edges."""
        calls: list[tuple[str, str, str]] = []
        for base in extract_js_api_bases(js):
            uh = urlparse(base).netloc
            if uh and self._in_scope(base):
                self._own_hosts.add(uh)
                p = _norm_path(urlparse(base).path)
                if p:
                    endpoints.setdefault((uh, p), set()).add("GET")
                    calls.append(("api_base", "GET", base))
        for u in extract_js_full_urls(js):
            uh = urlparse(u).netloc
            if uh and uh in self._own_hosts:
                p = _norm_path(urlparse(u).path)
                if p:
                    endpoints.setdefault((uh, p), set()).add("GET")
        for method, u in extract_js_fetch_calls(js):
            uh = urlparse(u).netloc
            if uh:
                if uh in self._own_hosts:
                    p = _norm_path(urlparse(u).path)
                    if p:
                        endpoints.setdefault((uh, p), set()).add(method.upper())
                        calls.append(("fetch", method, u))
            else:
                # relative fetch('/api/x') — same-origin API call; the endpoint is
                # recorded by extract_js_endpoints, but keep it for a TRIGGERS edge.
                calls.append(("fetch", method, u))
        return calls

    def observe(self) -> dict:
        pages: list[dict] = []
        endpoints: dict[tuple[str, str], set[str]] = {}

        # seed the own-host set with the apex + its canonical redirect target
        seed_host = urlparse(self.base_url).netloc
        canonical = seed_host
        try:
            r = httpx.get(self.base_url, follow_redirects=True, timeout=15)
            canonical = urlparse(str(r.url)).netloc
        except Exception:
            pass
        self._own_hosts = {seed_host, canonical}

        queue = [self.base_url]
        while queue and len(self._seen) < self.max_pages:
            url = queue.pop(0)
            if url in self._seen:
                continue
            self._seen.add(url)

            host = urlparse(url).netloc
            pv = self.browser.view(url)
            soup = BeautifulSoup(pv.html, "html.parser")
            title = soup.title.get_text(strip=True) if soup.title else None

            links: list[str] = []
            nav_links: list[str] = []  # "Anchor -> /href" for the observation
            for a in soup.find_all("a", href=True):
                u = urljoin(url, a["href"])
                # only follow/record links on the target's OWN hosts — third-party
                # SaaS subdomains (community/careers) are navigation, not the target.
                if urlparse(u).netloc not in self._own_hosts:
                    continue
                if u not in links:
                    links.append(u)
                label = (a.get_text(" ", strip=True) or u)[:40]
                nav_links.append(f"{label} -> {u}")

            headings = [h.get_text(" ", strip=True) for h in soup.find_all(["h1", "h2", "h3"])]
            headings = list(dict.fromkeys(h for h in headings if h))[:12]
            text = " ".join(soup.get_text(" ", strip=True).split())[:500]
            nav_links = list(dict.fromkeys(nav_links))[:25]

            forms = [
                {
                    "method": (f.get("method") or "GET").upper(),
                    "action": urljoin(url, f.get("action", "")),
                    "inputs": [i.get("name") for i in f.find_all("input", attrs={"name": True})],
                }
                for f in soup.find_all("form")
            ]

            # record form actions with their REAL method (POST for login/register/…),
            # attributed to the form's actual submission host — a register form POSTs
            # to the API host (api.x.com), not the page host it sits on.
            for f in forms:
                ahost = urlparse(f["action"]).netloc
                if not (ahost and self._in_scope(f["action"])):
                    ahost = host
                else:
                    self._own_hosts.add(ahost)  # a form we submit to is our own backend
                p = _norm_path(urlparse(f["action"]).path)
                if p:
                    endpoints.setdefault((ahost, p), set()).add(f["method"])

            # record linked page routes as GET endpoints — on the link's own host
            # (already filtered to own hosts above).
            for u in links:
                uhost = urlparse(u).netloc or host
                p = _norm_path(urlparse(u).path)
                if p:
                    endpoints.setdefault((uhost, p), set()).add("GET")

            self._endpoints_in(pv.html, endpoints, host)
            # inline <script> blocks (no src) — the config keys like
            # window.base_api_url = 'https://api.mobily.com.sa/apis/api' live here,
            # not in an external JS file, so they'd otherwise be missed.
            backend_calls: list[tuple[str, str, str]] = []  # (source, method, url)
            for script in soup.find_all("script"):
                if script.get("src") or not (script.get_text() or "").strip():
                    continue
                backend_calls += self._add_cross_origin(script.get_text(), endpoints)
            for m in _SCRIPT_SRC_RE.finditer(pv.html):
                src = urljoin(url, m.group(1))
                # only the target's OWN scripts reveal its backend; a cross-origin
                # <script src> is third-party (analytics/marketing/chat) — skip.
                if urlparse(src).netloc in self._own_hosts:
                    try:
                        js = self.browser.raw(src)
                    except Exception:
                        continue
                    for method, path in extract_js_endpoints(js):
                        p = _norm_path(path)
                        if p:
                            endpoints.setdefault((host, p), set()).add(method.upper())
                            # a JS HTTP call is a backend-call trigger — Angular's
                            # HttpClient `.get/.post`, jQuery `$.ajax`, XHR, etc. — not
                            # just an endpoint. Record it so the page's feature gets a
                            # TRIGGERS edge (SPA apps have no <form> for these).
                            backend_calls.append(("js", method, path))
                    backend_calls += self._add_cross_origin(js, endpoints)

            pages.append({
                "url": url,
                "host": host,
                "title": title,
                "headings": headings,
                "text": text,
                "nav_links": nav_links,
                "forms": forms,
                "links": links,
                "backend_calls": backend_calls,
                "screenshot": pv.screenshot_b64,
            })
            queue.extend(l for l in links if l not in self._seen)

        # Access control (deterministic): probe every endpoint WITHOUT auth (the
        # "anonymous" role) and — for each credentialed role — WITH that role's
        # credentials. Status codes classify which roles can reach each endpoint.
        noauth = httpx.Client(follow_redirects=True, timeout=15.0)
        role_clients = [
            (c["role"], httpx.Client(follow_redirects=True, timeout=15.0,
                                     headers=c.get("headers") or None, cookies=c.get("cookies") or None))
            for c in self.credentials
        ]
        def probe(client, url: str, method: str) -> int | None:
            try:
                if method in ("POST", "PUT", "PATCH"):
                    return client.request(method, url, json={}).status_code
                return client.request(method, url).status_code
            except Exception:
                return None

        try:
            ep_list = []
            for (host, path) in sorted(endpoints):
                for method in sorted(endpoints[(host, path)]):
                    url = f"{self._scheme}://{host}{path.replace('{id}', '1')}"
                    no_auth = probe(noauth, url, method)
                    per_role = {}
                    for role, client in role_clients:
                        per_role[role] = probe(client, url, method)
                    ep_list.append({
                        "method": method,
                        "path": path,
                        "host": host,
                        "no_auth": no_auth,
                        "roles": per_role,
                    })
        finally:
            noauth.close()
            for _, c in role_clients:
                c.close()

        self.browser.close()
        return {
            "base_url": self.base_url,
            "pages": pages,
            "endpoints": ep_list,
            "roles": ["anonymous"] + [c["role"] for c in self.credentials],
            "technologies": [],
        }
