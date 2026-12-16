# AGENTS.md — AI-PT Framework (technical spec)

This file explains the codebase for an AI coding agent. It is the detailed, technical companion to `README.md` (which is user-facing) and `docs/HOW_IT_WORKS.md` (which is conceptual).

## Design philosophy (read first)

Three invariants govern every change:

1. **Accuracy > recall, and accuracy > false positives.** A wrong endpoint or a hallucinated vulnerability is worse than a missing one. Every deterministic signal is *verified* before it becomes a node/edge; every LLM claim is *grounded* in observed evidence or dropped.
2. **The framework is generic.** It must work on *any* web app — SPA or server-rendered, REST or GraphQL, one origin or many. **Never** hardcode a target, framework, or vendor name into detection logic. Anything target-specific belongs in the run data, not the code.
3. **Deterministic spine, LLM reasoning on top.** The map's structure (endpoints, params, sinks, hosts, flows) is built *deterministically* from crawling and probing. The LLM fills in *meaning* (feature names, entities, hypotheses) — and its output is validated against the deterministic spine (`_ground`).

The Neo4j graph is the single source of truth. Every stage reads and writes it; no stage keeps its own copy.

## File layout

```
mapper/
  observe.py    # Observer — crawls pages, extracts forms/links/JS endpoints
  browser.py    # Browser — Chromium (playwright) render with httpx fallback
  extract.py    # JS endpoint/URL/fetch extraction (regex-based, recall-oriented)
  agent.py      # MappingAgent — LLM builds Feature/Entity map, _ground filters it
  recon.py      # ReconAgent — probes endpoints, params, sinks, secrets, hosts
  threat.py     # ThreatModelAgent — 39-class taxonomy → Finding hypotheses
  director.py   # Director — reads graph, decides next action/focus
  store.py      # GraphStore — minimal Neo4j client over the HTTP API
  hosts.py      # host scoping (in_scope, registered_scope, absolute, host_of)
  prompt.py     # system prompts + observation rendering
  cli.py        # CLI helpers (arg parsing, credential parsing)
  mcp_server.py # optional MCP server
  schema.cypher # optional Neo4j constraints
gateway/
  client.py     # OpenRouterClient (OpenAI-compatible), JSON repair on truncation
  config.py     # GatewayConfig — reads .env
run.py          # orchestrator: mapping → recon → threat-model → director
run_map.py      # mapping stage only
run_recon.py    # recon stage only
```

## Pipeline — data flow

`run.py` calls, in order:

1. **MappingAgent.run()**
   - `_observe()` → `Observer.observe()` crawls (BFS up to `max_pages`) and returns `pages` (url, links, forms, backend_calls, fetch endpoints) and `endpoints` (keyed by `(host, path)`).
   - `_think()` → LLM produces `features`/`entities`/`relations` JSON; `_ground()` drops any leaf whose evidence doesn't trace to an observed path/anchor.
   - `_store_map()` → writes `Feature`/`Entity`/`Host`/`Endpoint` nodes + `EXPOSES`/`READS_WRITES`/`CONTAINS`/`RELATES_TO` edges. `EXPOSES` is deduped to the top-2 best-matching features per endpoint.
   - `_store_flows()` → writes `NAVIGATES_TO` (page→page links) and `TRIGGERS` (form/fetch/api-base → endpoint) edges. A JS call (`source="js"`) maps to the *endpoint's* owning feature; a form/fetch/api-base maps to the *page's* feature. Hub nodes (out-degree > `_NAV_HUB_LIMIT`) are dropped from `NAVIGATES_TO`.
   - `_store_api_bases()` → stores `base_paths` on `Host` nodes (from `window.base_api_url`-style config).

2. **ReconAgent.run()**
   - `_discover()` → JS extraction + wordlist/resource/spec/robots/GraphQL/LLM probing + method expansion.
   - Probes every endpoint (parallel) → verifies (drops SPA-shell/404/405/500-HTML/type-mismatch), records `status`/`content_type`, derives access (`ACCESSIBLE_WITH` → `Role`).
   - Writes params (`HAS_PARAM`) from self-describing JSON, path params, JS query params, and LLM-inferred body params.
   - `_secret_scan()` → flags `sensitive` endpoints (value patterns + JSON-only hash patterns; JWT is context-aware to skip bot tokens; deduped by value).
   - `_probe_api_hosts()` → detects cross-origin API hosts, enumerates `_API_WORDLIST` under each base path, re-probes seed paths.
   - `_reflect_scan()` → sends a canary to each param, detects reflection → `Parameter -[:REFLECTED_IN]-> Endpoint` with `reflection_context` (html/json/attribute/script/header).
   - `_store_stored()` → infers `Parameter -[:STORED_IN]-> Entity` from `TRIGGERS`(write) + `READS_WRITES`.

3. **ThreatModelAgent.run()**
   - `_understand()` → active probing (reflection canary, single-quote injection, command-injection echo, CORS, auth context) + technology fingerprint.
   - Per-feature `_feature_surface()` → endpoint list + `TRIGGERS`/`NAVIGATES_TO`/`REFLECTED_IN`/`STORED_IN` + entities + flows.
   - LLM reasons over the **full 39-class taxonomy** (see `_THREAT_TAXONOMY`), emitting a `Finding` per *plausible* class.
   - `_sink_findings()` → deterministic `Finding` nodes from `REFLECTED_IN`/`STORED_IN` (no LLM).
   - Dedup + normalize: `_norm_category` maps free-form labels to a canonical taxonomy, `_norm_endpoint` normalizes `{id}`/`:id`/numeric, `_param_signature` disambiguates params; keep highest confidence per `(endpoint, category, params)`.

4. **Director.decide()** → reads the graph, returns `{action, reason, focus[]}`.

## Neo4j graph schema

**Nodes** — `App`, `Feature` (has `parent` for hierarchy), `Entity`, `Endpoint` (`method`, `path`, `host`, `status`, `content_type`, `sensitive`, `sensitive_type`), `Parameter` (`name`, `location` in query/body/path/graphql, `reflected`, `reflection_context`), `Host` (`base_paths`), `Role`, `Technology`, `Finding` (`category`, `hypothesis`, `technique`, `test`, `baseline`, `confirm_if`, `evidence`, `confidence`, `status`).

**Edges**
| Edge | Meaning |
|---|---|
| `EXPOSES` | Feature/Host → Endpoint (owner → implemented endpoint) |
| `TRIGGERS` | Feature → Endpoint (action → backend call; has `method`, `source`) |
| `NAVIGATES_TO` | Feature → Feature (page link) |
| `READS_WRITES` | Feature → Entity (data model) |
| `CONTAINS` | Feature → sub-Feature |
| `FLOWS_TO` / `RELATES_TO` | LLM-declared feature relations |
| `CALLS` | Host → Host (frontend → backend origin) |
| `HAS_PARAM` | Endpoint → Parameter |
| `ACCESSIBLE_WITH` | Endpoint/Feature → Role |
| `REFLECTED_IN` | Parameter → Endpoint (reflection sink) |
| `STORED_IN` | Parameter → Entity (persistence sink) |
| `HAS_FINDING` | Feature → Finding |

Endpoint `id` is `"{METHOD} {path}"`, or `"{METHOD} {path} [{host}]"` for non-seed hosts (host-qualified to avoid collisions). Parameter `id` is `"{endpoint_id}::{name}"`.

## LLM usage

All LLM calls go through `gateway/client.py` (`OpenRouterClient`). `_extract_json` tolerates markdown fences/prose and **repairs truncated JSON** (longest valid prefix via `_close_truncated`). `MappingAgent._complete_json` retries 3× on malformed JSON.

LLM touchpoints:
- `mapper/prompt.py` — mapping system prompt + observation rendering.
- `mapper/recon.py` `_BODY_PARAM_PROMPT`, `_llm_next_probe` — param inference + endpoint guessing.
- `mapper/threat.py` `_FEATURE_THREAT_PROMPT` (+ `_THREAT_TAXONOMY`) — vulnerability hypotheses.

**The LLM's output is always untrusted data** — it is never string-interpolated into Cypher (values are always Cypher parameters), and it is grounded/deduped/normalized before storage.

## How to verify changes

```bash
# import + compile check
python3 -m py_compile mapper/*.py gateway/*.py run*.py

# run stages individually (Neo4j must be up)
python3 run_map.py http://localhost:3000
python3 run_recon.py http://localhost:3000
python3 -c "from mapper.threat import ThreatModelAgent; ThreatModelAgent('http://localhost:3000').run()"
```

Prefer deterministic logic over LLM changes; when you touch a regex/extractor, add a small assertion against a realistic snippet (the codebase's `_norm_*` and extractor functions are pure and easy to unit-test).

## Security boundary

This framework performs *active* probing (SQLi canaries, command-injection echoes, forged tokens, wordlist fuzzing). **Never** run it against a target without confirmed authorization. For local development, use a lab target (OWASP Juice Shop, WebGoat, DVWA).
