#!/usr/bin/env python3
"""Run the mapping agent against a target.

Usage:
    python3 run_map.py <base_url> [--max-pages=N] [--vision|--no-vision] [--out=DIR]

Writes the feature map to <out>/map.json + <out>/map.md and stores it in Neo4j
(the seed layer of the persistent "pentester brain" graph).
"""
from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

from mapper.agent import MappingAgent


def render_markdown(m: dict) -> str:
    lines = [f"# App Map — {m.get('app', '')}", ""]

    # gather all roles across features
    roles = sorted({r for f in m.get("features", []) for r in (f.get("access") or [])})
    if roles:
        lines.append(f"**Roles:** {', '.join(roles)}\n")

    def children(pid: str) -> list[dict]:
        return [f for f in m.get("features", []) if f.get("parent") == pid]

    lines.append("## Features")
    roots = [f for f in m.get("features", []) if not f.get("parent")]

    def walk(f: dict, depth: int) -> None:
        indent = "  " * depth
        desc = f" — {f['description']}" if f.get("description") else ""
        acc = f.get("access")
        acc_s = f"  `[{', '.join(acc)}]`" if acc else ""
        lines.append(f"{indent}- **{f['name']}**{desc}{acc_s}")
        for c in children(f["id"]):
            walk(c, depth + 1)

    for r in roots:
        walk(r, 0)

    lines.append("\n## Entities")
    for e in m.get("entities", []):
        lines.append(f"- **{e['name']}**")

    lines.append("\n## Relations")
    for r in m.get("relations", []):
        note = f"  ({r['note']})" if r.get("note") else ""
        lines.append(f"- `{r.get('from')}` --{r.get('type')}--> `{r.get('to')}`{note}")

    return "\n".join(lines) + "\n"


def main() -> None:
    args = sys.argv[1:]
    base_url = next((a for a in args if not a.startswith("--")), None)
    if not base_url:
        print("usage: python3 run_map.py <base_url> [--max-pages=N] [--vision|--no-vision] "
              "[--header=K:V] [--cookie=k=v] [--auth=user:pass] [--role=R] [--out=DIR]")
        sys.exit(1)

    max_pages = int(next((a.split("=", 1)[1] for a in args if a.startswith("--max-pages=")), "15"))
    vision = None
    if "--vision" in args:
        vision = True
    elif "--no-vision" in args:
        vision = False
    out = next((a.split("=", 1)[1] for a in args if a.startswith("--out=")), "runs/latest")

    # grey-box auth: multiple roles, each with its own credential set.
    #   --role=NAME opens a new role; --header/--cookie/--auth attach to it.
    # e.g. --role=admin --header="Authorization: Bearer <A>" --role=user --header="Authorization: Bearer <U>"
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

    agent = MappingAgent(base_url, max_pages=max_pages, use_vision=vision, credentials=credentials)
    result = agent.run()
    m = result["map"]

    outdir = Path(out)
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "map.json").write_text(json.dumps(m, indent=2, ensure_ascii=False), encoding="utf-8")
    (outdir / "map.md").write_text(render_markdown(m), encoding="utf-8")

    print(render_markdown(m))
    print(f"\nmap written to {outdir}/map.json + map.md (and stored in Neo4j)")


if __name__ == "__main__":
    main()
