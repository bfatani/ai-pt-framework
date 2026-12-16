"""Shared CLI helpers (credential parsing for grey-box runs)."""
from __future__ import annotations

import base64


def parse_credentials(args: list[str]) -> list[dict]:
    """Parse --role/--header/--cookie/--auth into a list of per-role credentials.

    --role=NAME opens a new role; --header/--cookie/--auth attach to the current
    role (default "authenticated" if none declared).
    e.g. --role=admin --header="Authorization: Bearer <A>" --role=user --header="..."
    """
    credentials: list[dict] = []
    current: dict | None = None

    def _role(name: str) -> dict:
        return {"role": name, "headers": {}, "cookies": {}}

    for a in args:
        if a.startswith("--role="):
            if current is not None:
                credentials.append(current)
            current = _role(a[len("--role="):])
        elif a.startswith("--header="):
            if current is None:
                current = _role("authenticated")
            k, _, v = a[len("--header="):].partition(":")
            if k and v:
                current["headers"][k.strip()] = v.strip()
        elif a.startswith("--cookie="):
            if current is None:
                current = _role("authenticated")
            k, _, v = a[len("--cookie="):].partition("=")
            if k and v:
                current["cookies"][k.strip()] = v.strip()
        elif a.startswith("--auth="):
            if current is None:
                current = _role("authenticated")
            current["headers"]["Authorization"] = "Basic " + base64.b64encode(a[len("--auth="):].encode()).decode()
    if current is not None:
        credentials.append(current)
    return credentials


def arg_value(args: list[str], name: str, default: str | None = None) -> str | None:
    """Return the value of --name=value, or default if absent."""
    prefix = f"{name}="
    return next((a[len(prefix):] for a in args if a.startswith(prefix)), default)
