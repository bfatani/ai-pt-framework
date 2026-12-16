"""Gateway configuration.

The model is **never hardcoded** — it comes from `OPENROUTER_MODEL` in the
environment / `.env`, or is passed explicitly per call. If neither is set, the
client raises rather than silently falling back to a baked-in default.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_BASE_URL = "https://openrouter.ai/api/v1"
_ENV_PATH = Path(__file__).resolve().parent.parent / ".env"


def _load_dotenv(path: Path) -> None:
    """Minimal .env loader (no dependency): sets env vars only if not already set."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        os.environ.setdefault(key.strip(), val.strip().strip('"').strip("'"))


_load_dotenv(_ENV_PATH)


@dataclass
class GatewayConfig:
    api_key: str
    base_url: str = DEFAULT_BASE_URL
    model: str | None = None          # default model; None = must be passed per call
    timeout: float = 120.0
    max_retries: int = 3
    http_referer: str | None = None   # optional OpenRouter attribution
    app_title: str | None = None

    @classmethod
    def from_env(cls) -> "GatewayConfig":
        api_key = os.environ.get("OPENROUTER_API_KEY")
        if not api_key:
            raise ValueError(
                "OPENROUTER_API_KEY is not set (put it in .env or the environment)"
            )
        return cls(
            api_key=api_key,
            base_url=os.environ.get("OPENROUTER_BASE_URL", DEFAULT_BASE_URL).rstrip("/"),
            model=os.environ.get("OPENROUTER_MODEL") or None,
            timeout=float(os.environ.get("OPENROUTER_TIMEOUT", "120")),
            max_retries=int(os.environ.get("OPENROUTER_MAX_RETRIES", "3")),
            http_referer=os.environ.get("OPENROUTER_HTTP_REFERER") or None,
            app_title=os.environ.get("OPENROUTER_APP_TITLE") or None,
        )
