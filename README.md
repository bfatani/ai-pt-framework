# AI-PT Framework

An AI-driven web-application penetration-testing framework where a **Neo4j property graph** is the persistent "pentester's brain" shared by every stage.

Instead of a flat list of endpoints, the framework builds a **flow-grounded attack surface**: *what the app is → what leads to what → what could be attacked*, then emits ranked, evidence-backed vulnerability hypotheses with concrete test plans.

> ⚠️ **Authorized testing only.** Run this against targets you own or have explicit written permission to test.

---

## Architecture — four stages

```
mapping  →  recon  →  threat-model  →  director
  (map)      (surface)   (hypotheses)    (next step)
```

| Stage | What it does | Output |
|---|---|---|
| **mapping** | Crawls the app, then an LLM builds the map | `Feature`, `Entity`, `Host` nodes + flow edges |
| **recon** | Discovers + probes endpoints, params, sinks, secrets | `Endpoint`, `Parameter` nodes, `REFLECTED_IN` / `STORED_IN` edges |
| **threat-model** | Reasons over the **full 39-class threat taxonomy** per feature | `Finding` nodes (hypothesis + test plan) |
| **director** | Reads the graph, decides the next attack focus | a plan (`continue`/`stop` + focus areas) |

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
git clone <this-repo> && cd <this-repo>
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

## Run it — step by step

### 1. Start Neo4j
```bash
docker start neo4j     # or: docker run -d ... (above)
```

### 2. Run the full pipeline
```bash
python3 run.py http://localhost:3000 --run-id=my-first-run
```

That runs **mapping → recon → threat-model → director** end to end. Progress and per-stage summaries are printed to the console.

Optional flags:
```bash
# authenticated testing (grey-box) — repeatable for multiple roles
python3 run.py http://target --run-id=run2 \
  --role=admin --header="Authorization: Bearer <token>" \
  --role=user  --cookie="session=..."
```

### 3. Or run stages individually
```bash
python3 run_map.py    http://localhost:3000      # mapping only
python3 run_recon.py  http://localhost:3000      # recon only (needs a map)
```

---

## Where the output lives

```
runs/<run-id>/
  manifest.json   ← per-stage results + director plan
  map.json        ← full feature/entity map (raw LLM output)
docs/full-map.png ← rendered app map (example)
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

## Example results — OWASP Juice Shop

Full run against a local [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) (`docker run -p 3000:3000 bkimminich/juice-shop`):

### Recon results
| Metric | Value |
|---|---|
| Endpoints discovered | 224 |
| Parameters | 426 |
| Reflected params (XSS sinks) | 14 |
| Stored params (persistence sinks) | 87 |
| Secret-leaking endpoints | 3 |

### Threat-model results — 387 findings, 32 categories
```
55  Broken Access Control        9  HTTP Verb Tampering
50  Stored Input (unconfirmed)   8  Privilege Escalation
32  Business Logic               7  Brute Force / Rate Limiting
31  Sensitive Data Exposure      6  Directory Traversal
27  Verbose Errors               5  HTTP Parameter Pollution
22  Reflected XSS                4  SSRF · Cryptographic Weakness
21  Missing Security Headers     3  Session Mgmt · Cache Poisoning · Open Redirect
19  CSRF                        2  JWT · Insecure Cookies · CORS · Arbitrary File Write
18  Mass Assignment             1  Command Injection · File Upload · Host Header
16  SQL Injection
15  Security Misconfiguration
12  Stored XSS
```
Confidence: 134 high / 193 med / 60 low. Each finding carries a `test`, `baseline`, and `confirm_if`.

### The full map

![Application map](docs/full-map.png)

The **director** then correctly prioritized the next steps: unauthenticated write endpoints (`POST /api/users` role-param mass-assignment, `PUT /api/products/{id}`), case-variant authz bypass (`/api/Addresss` vs `/api/addresss`), and `/ftp/` directory traversal.

---

## Project layout

```
mapper/          the framework (observe, agent, recon, threat, …)
gateway/         LLM client (OpenRouter / OpenAI-compatible)
run.py           orchestrator (mapping → recon → threat-model → director)
run_map.py       mapping only
run_recon.py     recon only
docs/            full-map.png + HOW_IT_WORKS.md
AGENTS.md        technical spec for AI agents
```

See **[docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md)** for a human explanation of *how* it works, and **[AGENTS.md](AGENTS.md)** for the detailed technical/AI-facing spec.
