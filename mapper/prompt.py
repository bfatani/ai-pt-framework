"""The "pt thinker" prompt — asks the LLM to map an app the way a pentester does.

Deliberately generic: no target-specific vocabulary. A fixed top-level taxonomy
keeps the map structurally deterministic across runs; only the app-specific
sub-features vary.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlparse

# Fixed top-level feature areas — the LLM must classify every capability into
# one of these, never invent its own top-level names. This is what makes the map
# structurally stable across runs and comparable across black/grey box.
CATEGORIES = [
    ("authentication", "Authentication"),
    ("account", "Account"),
    ("browsing", "Browsing & search"),
    ("commerce", "Commerce"),
    ("content", "User content"),
    ("messaging", "Messaging & notifications"),
    ("administration", "Administration"),
    ("integration", "Integrations"),
    ("other", "Other"),
]
_CATEGORY_IDS = ", ".join(c for c, _ in CATEGORIES)

SYSTEM = f"""You are an application-mapping analyst. You build a FUNCTIONAL MAP of a web \
application the way an experienced penetration tester does before hunting for vulnerabilities: \
you identify what the app DOES (its features) and how its features CONNECT to each other and to \
the data they operate on.

Given observations from exploring the target (pages, forms, links, API endpoints, and possibly \
screenshots), produce a feature map.

## Feature vs Entity (strict rule)
- A FEATURE is something a user DOES: an action or capability — a verb or verb phrase (Login, \
Register, Reset password, Search, Filter, Checkout, Upload, Change password, Export data).
- An ENTITY is a RECORD the app STORES: a noun (User, Product, Order, Basket, PaymentCard).
- The same concept must NOT appear as both. If "Wallet" is the stored record, then "Wallet" is the \
entity and the feature is the ACTION ("check wallet balance", "top up wallet").

## Fixed top-level taxonomy (REQUIRED)
Your top-level features MUST be exactly these fixed areas — no others:
{CATEGORIES[0][1]} (id: {CATEGORIES[0][0]})
{CATEGORIES[1][1]} (id: {CATEGORIES[1][0]})
{CATEGORIES[2][1]} (id: {CATEGORIES[2][0]})
{CATEGORIES[3][1]} (id: {CATEGORIES[3][0]})
{CATEGORIES[4][1]} (id: {CATEGORIES[4][0]})
{CATEGORIES[5][1]} (id: {CATEGORIES[5][0]})
{CATEGORIES[6][1]} (id: {CATEGORIES[6][0]})
{CATEGORIES[7][1]} (id: {CATEGORIES[7][0]})
{CATEGORIES[8][1]} (id: {CATEGORIES[8][0]})

Classify every capability under one of these. Use the area id as the top-level feature's id \
(e.g. "authentication", "commerce"). Sub-features nest under them with dotted ids \
(e.g. "authentication.login", "commerce.checkout"). Only include an area if the app actually has \
that kind of capability; if the app has none, omit it.

## Relations (edges)
- CONTAINS      parent feature -> sub-feature
- FLOWS_TO      one feature leads to the next   (Reset password FLOWS_TO Login)
- RELATES_TO    a loose association
- READS_WRITES  feature -> entity it operates on (Checkout READS_WRITES Order; Upload READS_WRITES the image)

REQUIRED: for every feature that operates on data, emit a READS_WRITES relation to the entity it \
reads or writes. The READS_WRITES links connect features to the data they operate on; a map \
without them is two disconnected lists, which is useless.

## Non-English / server-rendered portals
If the visible page text is in a non-English language (e.g. Arabic), or the app is a server-rendered \
portal (not a SPA), derive feature and entity names from the URL path slugs — they are \
language-stable. For example a path `/personal/mobile/prepaid/data-prepaid-plans` is the "Prepaid data \
plans" feature; `/personal/e-commerce/cart` is "Shopping cart"; `/online/quickpay` is "Quick pay"; \
`/devices` is "Devices". Use these English slugs to name features even when the headings/titles are in \
another language, and classify them into the fixed top-level areas (e.g. plans/checkout/cart -> commerce; \
coverage-check/store-locator -> other; media-center -> content).

## Rules
- Only assert what the observations support. If you are inferring rather than observing, say so in \
a "note" field.
- Cover at least: login, register, change password, reset password, 2fa, search/filter, \
basket/checkout/payment, upload/content, administration, notifications, data export/erasure — \
wherever the evidence shows them.
- Do not invent features, entities, or endpoints that are absent from the evidence.
- Emit READS_WRITES relations aggressively — they are the most important edges.

## Output
Return JSON only, exactly this shape:
{{
  "app": "one-line description",
  "features": [
    {{"id": "authentication", "name": "Authentication", "description": "...", "parent": null, "evidence": []}},
    {{"id": "authentication.login", "name": "Login", "parent": "authentication", "evidence": ["POST /rest/user/login"]}}
  ],
  "entities": [
    {{"id": "user", "name": "User", "evidence": ["GET /api/Users"]}}
  ],
  "relations": [
    {{"from": "authentication", "to": "authentication.login", "type": "CONTAINS"}},
    {{"from": "authentication.login", "to": "user", "type": "READS_WRITES"}}
  ]
}}

Top-level feature ids are exactly one of: {_CATEGORY_IDS}. Give each feature/entity an "evidence" \
list where you can, otherwise explain the inference in a "note"."""


CRITIQUE = """You are reviewing a draft application feature map against the raw observations to \
find what the first pass MISSED or got WRONG. Act like a second, more careful pentester.

Given the draft map and the raw observations, identify gaps. Look especially for:
- Features present in the observations but ABSENT from the map — e.g. an endpoint/page for \
registration, change-password, data-export, data-erasure, complaints, feedback, recycling, \
address management, payment cards — even if only the endpoint was observed, the *action* is a feature.
- Entities present in the observations but absent.
- Missing READS_WRITES links between a feature and the entity it operates on.
- Any concept that appears as BOTH a feature and an entity (violates the verb/noun rule) — flag it.
- Any feature that is NOT classified under the fixed top-level areas — reassign it.

Return JSON only, exactly this shape:
{
  "add_features": [ {"id","name","description","parent","evidence"} ],
  "add_entities": [ {"id","name","evidence"} ],
  "add_relations": [ {"from","to","type","note"} ],
  "notes": ["brief observations"]
}
Only return things that are genuinely missing or wrong; return empty lists if nothing is."""


def render_observations(obs: dict) -> str:
    """Turn raw observations into a compact text block for the model."""
    lines = ["## Observations", ""]
    lines.append(f"Target: {obs.get('base_url')}")

    pages = obs.get("pages", [])
    if pages:
        lines.append(f"\nPages explored ({len(pages)}):")
        for p in pages:
            lines.append(f"- {p.get('url')}  title={p.get('title')!r}")
            if p.get("headings"):
                lines.append(f"    headings: {' | '.join(p['headings'])}")
            if p.get("text"):
                lines.append(f"    text: {p['text']}")
            for f in p.get("forms", []):
                inputs = ", ".join(f.get("inputs") or [])
                lines.append(f"    form {f.get('method')} {f.get('action')}  inputs: {inputs}")
            if p.get("nav_links"):
                lines.append(f"    links: {' ; '.join(p['nav_links'])}")

    # Site paths from the link structure — the LANGUAGE-STABLE signal. For a
    # non-English or server-rendered portal, the visible text may be Arabic/etc.,
    # but the URL slugs (personal/mobile/prepaid, e-commerce/cart, quickpay) name
    # the features in a stable way. Render them so the model can map from them.
    paths = sorted({re.sub(r"\?.*$", "", urlparse(l).path) for p in pages for l in p.get("links", []) if urlparse(l).path and urlparse(l).path != "/"})
    if paths:
        lines.append(f"\nSite paths (URL slugs, {len(paths)}):")
        for pth in paths[:100]:
            lines.append(f"- {pth}")

    endpoints = obs.get("endpoints", [])
    if endpoints:
        lines.append(f"\nAPI endpoints observed ({len(endpoints)}):")
        for e in endpoints:
            lines.append(f"- {e.get('method')} {e.get('path')}")

    techs = obs.get("technologies", [])
    if techs:
        lines.append("\nTechnologies: " + ", ".join(t.get("name", "") for t in techs))

    roles = obs.get("roles", ["anonymous"])
    if len(roles) > 1:
        lines.append(f"\nRoles probed: {', '.join(roles)}")

    protected = [e for e in obs.get("endpoints", []) if e.get("no_auth") in (401, 403)]
    if protected:
        lines.append(f"\nProtected endpoints (401/403 without auth; {len(protected)}):")
        for e in protected:
            open_to = [r for r, s in (e.get("roles") or {}).items() if s is not None and s not in (401, 403)]
            suffix = f"  -> open to {', '.join(open_to)}" if open_to else ""
            lines.append(f"- {e.get('method')} {e.get('path')}{suffix}")

    return "\n".join(lines)


def render_critique(draft_map: dict, obs: dict) -> str:
    """Draft map + observations, for the critique/completion pass."""
    return (
        "## Draft map (first pass)\n"
        + json.dumps(draft_map, indent=2, ensure_ascii=False)
        + "\n\n"
        + render_observations(obs)
    )
