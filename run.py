#!/usr/bin/env python3
"""The orchestrator — runs the pentest pipeline end-to-end.

    python3 run.py http://target [--run-id=ID] [--role=admin --header=...] [--max-pages=N]

Stages run in order: mapping -> recon -> threat-model -> exploit. Run state is
kept in runs/<run-id>/manifest.json so the run is resumable — completed stages
are skipped on re-run. The Neo4j graph is the shared state every stage reads
and writes.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from mapper.agent import MappingAgent
from mapper.cli import arg_value, parse_credentials
from mapper.director import Director
from mapper.recon import ReconAgent
from mapper.threat import ThreatModelAgent

# Pipeline order. Later phases (exploit) slot in here.
STAGES = ["mapping", "recon", "threat_model"]


def _run_stage(stage: str, base_url: str, credentials: list[dict], max_pages: int) -> dict:
    if stage == "mapping":
        return MappingAgent(base_url, max_pages=max_pages, credentials=credentials).run()
    if stage == "recon":
        return ReconAgent(base_url, credentials=credentials).run()
    if stage == "threat_model":
        return ThreatModelAgent(base_url).run()
    raise ValueError(f"unknown stage: {stage}")


def _summarize(stage: str, result: dict) -> dict:
    if stage == "mapping":
        m = result.get("map", {})
        return {"features": len(m.get("features", [])), "entities": len(m.get("entities", []))}
    if stage == "threat_model":
        return {"findings": result.get("findings", 0)}
    return result  # recon already returns compact counts


def _manifest_path(run_id: str) -> Path:
    return Path("runs") / run_id / "manifest.json"


def _load_manifest(run_id: str) -> dict:
    p = _manifest_path(run_id)
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    return {"stages": {}}


def _save_manifest(run_id: str, manifest: dict) -> None:
    p = _manifest_path(run_id)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")


def main() -> None:
    args = sys.argv[1:]
    base_url = next((a for a in args if not a.startswith("--")), None)
    if not base_url:
        print("usage: python3 run.py <base_url> [--run-id=ID] [--role=NAME --header=K:V ...] [--max-pages=N]")
        sys.exit(1)

    run_id = arg_value(args, "--run-id") or time.strftime("%Y%m%d-%H%M%S")
    max_pages = int(arg_value(args, "--max-pages") or "15")
    credentials = parse_credentials(args)

    manifest = _load_manifest(run_id)
    manifest.setdefault("target", base_url)
    manifest.setdefault("started_at", time.strftime("%Y-%m-%d %H:%M:%S"))
    manifest.setdefault("credentials_roles", [c["role"] for c in credentials])

    for stage in STAGES:
        done = manifest["stages"].get(stage, {}).get("status") == "done"
        if done:
            print(f"[orchestrator] {stage}: already done — skipping")
            continue

        print(f"[orchestrator] ▶ {stage} ...")
        result = _run_stage(stage, base_url, credentials, max_pages)
        summary = _summarize(stage, result)
        manifest["stages"][stage] = {"status": "done", "finished_at": time.strftime("%Y-%m-%d %H:%M:%S"), "summary": summary}
        if stage == "mapping":
            out = Path("runs") / run_id
            out.mkdir(parents=True, exist_ok=True)
            (out / "map.json").write_text(
                json.dumps(result["map"], indent=2, ensure_ascii=False), encoding="utf-8")
        _save_manifest(run_id, manifest)
        print(f"[orchestrator] ✓ {stage} done: {summary}")

    # LLM director: read the graph, decide next step + focus areas (loop control)
    print("\n[orchestrator] ▶ director (assessing attack surface) ...")
    director = Director()
    plan = director.decide()
    director.close()
    manifest["director_plan"] = plan
    _save_manifest(run_id, manifest)
    print(f"[orchestrator] ✓ director: {plan.get('action')} — {plan.get('reason')}")
    for area in plan.get("focus", []):
        print(f"    · focus: {area}")

    print(f"\n[orchestrator] pipeline complete → runs/{run_id}/manifest.json")


if __name__ == "__main__":
    main()
