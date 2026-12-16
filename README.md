# AI-PT Framework

An AI-driven web-application penetration-testing framework where a **Neo4j property graph** is the persistent "pentester's brain" shared by every stage.

Instead of a flat list of endpoints, the framework builds a **flow-grounded attack surface**: *what the app is → what leads to what → what could be attacked*, then emits ranked, evidence-backed vulnerability hypotheses with concrete test plans.

> ⚠️ **Authorized testing only.** Run this against targets you own or have explicit written permission to test.

---

## The three stages

```
mapping  →  recon  →  threat-model
  (map)      (surface)   (hypotheses)
```

| Stage | What it does | Output |
|---|---|---|
| **mapping** | Crawls the app, then an LLM builds the map | `Feature`, `Entity`, `Host` nodes + flow edges |
| **recon** | Discovers + probes endpoints, params, sinks, secrets | `Endpoint`, `Parameter` nodes, `REFLECTED_IN` / `STORED_IN` edges |
| **threat-model** | Reasons over the **full 39-class threat taxonomy** per feature | `Finding` nodes (hypothesis + test plan) |

All stages read and write the **same Neo4j graph** — it is the single source of truth.

---

## Prerequisites

1. **Python 3.11+**
2. **Neo4j** (Community) — e.g. Docker:
   ```bash
   docker run -d --name neo4j -p 7474:7474 -p 7687:7687 \
     -e NEO4J_AUTH=neo4j/change-me \
     -v neo4j_data:/data neo4j:5
   ```
3. **OpenRouter** (or any OpenAI-compatible LLM gateway) API key.

## Setup

```bash
git clone https://github.com/bfatani/ai-pt-framework && cd ai-pt-framework
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
playwright install chromium          # for JS-rendered crawling

cp .env.example .env                 # then fill in your real values
```

`.env` (see `.env.example` for all options):
```
NEO4J_PASSWORD=change-me-to-a-strong-password
OPENROUTER_API_KEY=sk-or-v1-...
OPENROUTER_MODEL=anthropic/claude-sonnet-5-5   # any OpenRouter model id
```

---

## Run it

### 1. Start Neo4j
```bash
docker start neo4j     # or: docker run -d ... (above)
```

### 2. Run the full pipeline
```bash
python3 run.py http://localhost:3000 --run-id=my-first-run
```

That runs **mapping → recon → threat-model** end to end. Progress and per-stage summaries are printed to the console.

Authenticated testing (grey-box) — repeatable for multiple roles:
```bash
python3 run.py http://target --run-id=run2 \
  --role=admin --header="Authorization: Bearer <token>" \
  --role=user  --cookie="session=..."
```

---

## Where the output lives

```
runs/<run-id>/
  manifest.json   ← per-stage results
  map.json        ← full feature/entity map (raw LLM output)
```

And the **graph itself** in Neo4j Browser — `http://localhost:7474`:

```cypher
-- the whole map
MATCH (n)-[r]->(m) RETURN n, r, m LIMIT 300

-- the flow: feature → backend call
MATCH (f:Feature)-[r:TRIGGERS]->(e:Endpoint) RETURN f, r, e

-- the findings, ranked
MATCH (f:Finding) RETURN f.category, f.endpoint, f.confidence
ORDER BY f.confidence DESC
```

---

## Project layout

```
mapper/          the framework (observe, agent, recon, threat, …)
gateway/         LLM client (OpenRouter / OpenAI-compatible)
run.py           orchestrator (mapping → recon → threat-model)
requirements.txt
```

- **How it works** (for humans): [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md)
- **Technical spec** (for AI agents): [AGENTS.md](AGENTS.md)
