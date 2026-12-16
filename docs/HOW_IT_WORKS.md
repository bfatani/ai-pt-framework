# How AI-PT Works (for humans)

This is the plain-language explanation. For the user-facing run instructions, see the [README](../README.md); for the technical spec, see [AGENTS.md](../AGENTS.md).

## The big idea

A good penetration tester doesn't just fire random attacks. They first **understand the application** — its pages, what you can click, what each action *does* behind the scenes, what data it touches, and who's allowed to do what. Then they reason about *where* to attack.

This framework automates that "understand first" step. It builds a **living map of the application** (stored in a graph database) and then has an AI **reason over that map** to propose attacks.

Think of it as a **whiteboard that fills itself in**: pages, actions, backend calls, data, and access rules get drawn as boxes and arrows, and then an analyst studies that whiteboard to say *"here's where I'd try something."*

## The four stages

### 1. Mapping — "what is this app?"

A crawler visits the app like a real browser, reads every page, and collects:
- **links** (what you can click),
- **forms** (where you can type),
- **JavaScript** (what the page calls in the background).

Then an AI reads that crawl and names the *features* ("Login", "Checkout", "Search") and the *data entities* ("User", "Order", "Payment"). This becomes the map.

### 2. Recon — "what's under the hood?"

The framework probes every discovered endpoint and records the technical facts:
- does it exist, what does it return, what parameters does it accept,
- **is my input echoed back** (a reflection — a tell-tale sign of XSS),
- **is my input stored** (a persistence sink — a sign of stored attacks),
- does it leak secrets (passwords, keys, tokens).

This turns "here's a list of URLs" into "here's the *attack surface*."

### 3. Threat modeling — "what could go wrong?"

An AI walks the map **class by class** through a catalog of ~40 attack types — SQL injection, XSS, SSRF, prototype pollution, request smuggling, broken access control, business-logic flaws, and more. For each, it asks: *is this plausible here?* If yes, it writes down:

- a **hypothesis** (what might be wrong),
- a **test** (the exact request to try),
- a **baseline** (a harmless control request),
- **what result would confirm it**.

The output is a ranked list of *hypotheses*, each with a ready-to-run experiment.

### 4. Director — "where do we focus next?"

A final AI reads the whole map and decides the highest-value next move — e.g. *"the unauthenticated `POST /api/users` accepts a `role` field, so privilege escalation is the top target."*

## What the output looks like

For one run against [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) (a deliberately vulnerable app):

- **224 endpoints** discovered, **426 parameters**.
- **14 reflected** params (XSS candidates) and **87 stored** params (persistence candidates).
- **387 findings** across **32 categories** — from "Broken Access Control" (55) down to rare ones like "Prototype Pollution" and "Web Cache Poisoning".

Each finding is a *lead*, not a verdict. The framework tells you **where to look and how to test it**; the final "is this actually exploitable?" step (the *exploit agent*) is the next stage.

## What it's good at — and what it can't do

**Good at:** building a complete, connected picture of the app; finding *where* user input flows; enumerating the *full range* of possible attack types; prioritizing.

**Can't do (yet):**
- **Prove** a vulnerability — it proposes, it doesn't exploit.
- See things the browser can't see — server-side logic, backend infrastructure, or vulnerable *libraries* (those need other tools).
- Test stateful, multi-step attacks (login *then* act) unless you give it credentials.

That's by design: this is the *reconnaissance and reasoning* half. The *exploitation and confirmation* half is the next stage.
