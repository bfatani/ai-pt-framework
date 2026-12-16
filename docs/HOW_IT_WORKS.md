# How AI-PT Works (for humans)

This explains, in plain language, **what each stage does and how it does it**. For run instructions, see the [README](../README.md); for the technical spec, see [AGENTS.md](../AGENTS.md).

## The big idea

A penetration tester's first job isn't attacking — it's **understanding the app**. What pages exist? What can you click? What does each click *do* behind the scenes? What data does it touch? Who's allowed to do what?

This tool automates that understanding, writes it into a **graph** (a network of boxes and arrows), and then has an AI **reason over that graph** to propose attacks. It runs three stages in sequence, and every stage reads and writes the same graph — so each one builds on the last.

---

## Stage 1 — Mapping: "what is this app?"

### What it does
Produces a map of the application: its *features* (things a user can do — "Login", "Search", "Checkout"), its *data entities* ("User", "Order", "Payment"), and the *hosts* it runs on.

### How it does it
1. **Crawls** the app like a real browser (it renders JavaScript, so single-page apps work). From every page it collects:
   - links (what you can click → the *navigation*),
   - forms (where you can type → the *actions*),
   - JavaScript (what the page calls in the background → the *backend calls*).
2. An **AI reads that crawl** and names the features and entities, linking them to the pages/endpoints it actually saw. If the AI claims a feature exists but the crawler never saw evidence for it, the claim is **dropped** — nothing is hallucinated into the map.
3. It connects things: *"Login" navigates to "Two-factor", "Checkout" triggers `POST /rest/basket/checkout`*, *"Cart" writes the "Basket item" entity*, and *the frontend calls the backend on `api.example.com`*.

The result is a **map of what leads to what**, not a flat list.

---

## Stage 2 — Recon: "what's under the hood?"

### What it does
Turns the map's endpoints into an **attack surface** — the technical facts an attacker cares about.

### How it does it
For every endpoint it:
1. **Probes** it (GET/POST/PUT/…) and records what comes back: does it exist, what status, what content type. Dead routes are thrown away.
2. **Finds the parameters** it accepts — from the URL, the form fields, the JavaScript, and by asking the AI to infer them.
3. **Checks who can reach it** (anonymous? a logged-in role?) by probing with and without credentials.
4. **Detects sinks** — where *your input* ends up:
   - **Reflection**: it sends a unique harmless marker and checks if that marker is echoed back. If it is, that's a reflected-XSS / injection candidate.
   - **Storage**: if a parameter is written to a data entity, that's a stored-XSS / second-order-injection candidate.
5. **Scans for leaked secrets** (private keys, API keys, JWTs, hardcoded passwords) in responses.
6. **Finds hidden API backends** — cross-origin hosts the frontend talks to, then enumerates common API paths under them.

---

## Stage 3 — Threat model: "what could go wrong?"

### What it does
Walks the whole map and, for each feature, decides **which of ~40 attack types are plausible**, then writes a concrete *test plan* for each.

### How it does it
1. It actively probes a little more (does input reflect? does a single-quote trigger a database error? does a shell echo come back?) to learn how the app *behaves*.
2. It reads the fingerprint (framework, backend, content types, security headers) to judge what's *possible* — Node.js makes prototype pollution plausible, a proxy makes request smuggling plausible, a PDF/URL feature makes SSRF plausible.
3. An **AI reasons class-by-class** through a catalog of ~40 attack types — SQL injection, XSS, SSRF, SSTI, XXE, prototype pollution, request smuggling, broken access control, business logic, and more. For each it asks *"is this plausible here?"* and, if so, writes:
   - a **hypothesis** (what might be wrong),
   - a **test** (the exact request to try),
   - a **baseline** (a harmless control request),
   - **what result would confirm it**.
4. Duplicates are merged and labels are normalized, so the output is a clean, ranked list of hypotheses rather than a pile of overlapping guesses.

The output is a list of **leads**, each ready to be tested — not yet proven.

---

## How it all fits together

Every stage writes to the same graph, so:

```
mapping        →  Feature, Entity, Host, and the flow edges (what → what)
recon          →  Endpoint, Parameter, and the sink edges (where input flows)
threat-model   →  Finding (a ranked hypothesis per plausible attack, with a test plan)
```

That's why the tool is a *pentester's brain*: it doesn't just dump a list — it holds the **relationships** between what the app is, what it does, and what could be attacked.

## What it's good at — and what it can't do

**Good at:** building a complete, connected picture of the app; finding *where* user input flows; enumerating the *full range* of possible attack types; prioritizing.

**Can't do (yet):**
- **Prove** a vulnerability — it proposes, it doesn't exploit.
- See things the browser can't see — server-side logic, backend infrastructure, or vulnerable *libraries* (those need other tools).
- Test stateful, multi-step attacks (login *then* act) unless you give it credentials.

That's by design: this is the *reconnaissance and reasoning* half. The *exploitation and confirmation* half is a separate, future stage.
