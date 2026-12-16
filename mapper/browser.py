"""Browser-backed observation via system headless Chromium (subprocess).

Renders the page after JS executes (important for SPAs) with ``--dump-dom``,
and optionally captures a screenshot with ``--screenshot``. Falls back to a
plain HTTP fetch if Chromium is unavailable.
"""
from __future__ import annotations

import base64
import shutil
import subprocess
import tempfile
from dataclasses import dataclass

import httpx

_CHROMIUM = shutil.which("chromium") or shutil.which("chromium-browser") or "/usr/bin/chromium"


@dataclass
class PageView:
    url: str
    html: str
    screenshot_b64: str | None
    title: str | None


def _run(args: list[str], timeout: int = 40) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(args, capture_output=True, timeout=timeout, text=True)
    except Exception:
        return None


class Browser:
    def __init__(
        self,
        capture_screenshots: bool = False,
        virtual_time_ms: int = 3000,
        auth_headers: dict | None = None,
        auth_cookies: dict | None = None,
    ) -> None:
        self.capture_screenshots = capture_screenshots
        self.virtual_time_ms = virtual_time_ms
        self.auth_headers = auth_headers or {}
        self._fallback = httpx.Client(
            follow_redirects=True, timeout=30.0,
            headers=self.auth_headers or None, cookies=auth_cookies or None,
        )

    def _base(self) -> list[str]:
        return [
            _CHROMIUM, "--headless", "--no-sandbox", "--disable-gpu",
            f"--virtual-time-budget={self.virtual_time_ms}",
        ]

    def _dom(self, url: str) -> str | None:
        r = _run(self._base() + ["--dump-dom", url])
        if r and r.returncode == 0 and r.stdout:
            return r.stdout
        return None

    def _shot(self, url: str) -> str | None:
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as f:
            png = f.name
        r = _run(self._base() + [f"--screenshot={png}", "--window-size=1280,900", url])
        if r and r.returncode == 0:
            try:
                with open(png, "rb") as f:
                    return base64.b64encode(f.read()).decode()
            except Exception:
                return None
        return None

    def view(self, url: str) -> PageView:
        html = self._dom(url)
        if html is not None:
            # A rendered page with no links/forms is likely a queue/login interstitial
            # (Queue-it, JS challenge) that hasn't redirected yet — Chromium dumps it
            # before the real page loads. Fall back to a plain fetch, which follows the
            # server redirects and usually returns the actual page.
            if "<a" not in html.lower() and "<form" not in html.lower():
                try:
                    r = self._fallback.get(url)
                    if r.text and len(r.text) > len(html):
                        html = r.text
                except Exception:
                    pass
            shot = self._shot(url) if self.capture_screenshots else None
            return PageView(url, html, shot, None)
        # fallback: plain fetch, no render, no screenshot
        r = self._fallback.get(url)
        return PageView(url, r.text, None, None)

    def raw(self, url: str) -> str:
        """Plain text fetch (for static assets like JS bundles — no rendering)."""
        return self._fallback.get(url).text

    def probe(self, url: str, method: str = "GET") -> dict:
        """Probe an endpoint with the configured auth; return status/content-type."""
        try:
            r = self._fallback.request(method, url)
            return {"status": r.status_code, "content_type": r.headers.get("content-type", "")}
        except Exception:
            return {"status": None, "content_type": ""}

    def close(self) -> None:
        self._fallback.close()
