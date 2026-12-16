"""Shared multi-origin scope helpers: which hosts are in scope.

In scope = the seed host plus any host under the seed's registered domain
(e.g. seed `test.com` → `api.test.com`, `foo.test.com` in; `api.other.com`,
`test.com.evil.com` out).
"""
from __future__ import annotations

from urllib.parse import urlparse


def registered_scope(host: str) -> str:
    """Registered domain of a host. Last two labels for real TLDs (`test.com`,
    `app.test.com` → `test.com`); the last single label for reserved/local TLDs
    (`frontend.localhost` → `localhost`). Still a heuristic — a public-suffix list
    would be needed for multi-part TLDs like `co.uk`."""
    host = host.split(":")[0].lower()
    labels = host.split(".")
    if labels and labels[-1] in _SINGLE_LABEL_SCOPES:
        return labels[-1]
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


_SINGLE_LABEL_SCOPES = {"localhost", "local", "test", "internal", "lan", "home", "corp", "dev", "lab", "intranet"}


def host_of(url: str) -> str:
    return urlparse(url).netloc


def in_scope(seed_url: str, host: str) -> bool:
    """True if `host` shares the seed's registered domain (or is the seed itself)."""
    seed = host_of(seed_url).split(":")[0].lower()
    host = host.split(":")[0].lower()
    if host == seed:
        return True
    scope = registered_scope(seed)
    return host == scope or host.endswith("." + scope)


def absolute(host: str, path: str) -> str:
    """Build an absolute URL for a host + path (host may already include a port)."""
    if host.startswith("http"):
        return host.rstrip("/") + path
    return "http://" + host.rstrip("/") + path
