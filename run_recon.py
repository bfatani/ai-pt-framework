#!/usr/bin/env python3
"""Run the recon phase against the current map (enriches Endpoint nodes in Neo4j).

Prerequisite: run mapping first (python3 run_map.py <base_url>), which seeds the
Endpoint/Feature/Role nodes. Recon probes each endpoint and adds parameters,
response details, and technologies.

Usage: python3 run_recon.py <base_url> [--role=NAME --header=K:V ...]
"""
from __future__ import annotations

import base64
import sys

from mapper.recon import ReconAgent


def main() -> None:
    args = sys.argv[1:]
    base_url = next((a for a in args if not a.startswith("--")), None)
    if not base_url:
        print("usage: python3 run_recon.py <base_url> [--role=NAME --header=K:V ...]")
        sys.exit(1)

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

    result = ReconAgent(base_url, credentials=credentials).run()
    print(f"recon: {result['endpoints']} endpoints, {result['parameters']} parameters, "
          f"{result['technologies']} technologies")


if __name__ == "__main__":
    main()
