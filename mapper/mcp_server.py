"""MCP server exposing the map (Neo4j graph) to any MCP-capable agent.

The map becomes a *service*: any agent (Claude Code, Codex, our own agents) can
read the map through these tools to make its results better, and write back to it.

Run (stdio transport):
    python3 -m mapper.mcp_server

Register in Claude Code (.mcp.json) or Codex (config.toml) as a stdio server.
"""
from __future__ import annotations

import json

from mcp.server.mcpserver import MCPServer

from .store import GraphStore

_store = GraphStore()

server = MCPServer(
    name="pentest-map",
    instructions="The application map (Neo4j graph) for the current pentest engagement: "
                 "features, entities, endpoints, roles, and access control.",
)


def read_cypher(query: str) -> str:
    """Run a read-only Cypher query against the map and return rows as JSON."""
    rows = _store.query(query)
    return json.dumps(rows, indent=2, ensure_ascii=False, default=str)


def get_schema() -> str:
    """Describe the map: node labels and edge types with counts."""
    nodes = _store.query("MATCH (n) RETURN labels(n)[0] AS label, count(*) AS c ORDER BY c DESC")
    edges = _store.query("MATCH ()-[e]->() RETURN type(e) AS type, count(*) AS c ORDER BY c DESC")
    return json.dumps({"nodes": nodes, "edges": edges}, indent=2, ensure_ascii=False)


def list_features() -> str:
    """List top-level features with the roles that can access each."""
    rows = _store.query(
        "MATCH (f:Feature) WHERE f.parent IS NULL "
        "OPTIONAL MATCH (f)-[:ACCESSIBLE_WITH]->(r:Role) "
        "RETURN f.name AS feature, f.description AS description, collect(DISTINCT r.id) AS access "
        "ORDER BY feature"
    )
    return json.dumps(rows, indent=2, ensure_ascii=False)


def admin_only_endpoints() -> str:
    """List endpoints reachable only by a non-anonymous role (the high-value surface)."""
    rows = _store.query(
        "MATCH (e:Endpoint)-[:ACCESSIBLE_WITH]->(r:Role) "
        "WHERE NOT (e)-[:ACCESSIBLE_WITH]->(:Role {id:'anonymous'}) "
        "RETURN e.method AS method, e.path AS path, collect(DISTINCT r.id) AS roles "
        "ORDER BY path"
    )
    return json.dumps(rows, indent=2, ensure_ascii=False)


def get_feature_endpoints(feature_name: str) -> str:
    """Return the endpoints that implement a given feature (via EXPOSES)."""
    rows = _store.query(
        "MATCH (f:Feature)-[:EXPOSES]->(e:Endpoint) "
        "WHERE f.name CONTAINS $name "
        "RETURN f.name AS feature, e.method AS method, e.path AS path "
        "ORDER BY feature, path",
        {"name": feature_name},
    )
    return json.dumps(rows, indent=2, ensure_ascii=False)


def get_entity_features(entity_name: str) -> str:
    """Return the features that read/write a given entity (via READS_WRITES)."""
    rows = _store.query(
        "MATCH (f:Feature)-[:READS_WRITES]->(e:Entity) "
        "WHERE e.name CONTAINS $name "
        "RETURN f.name AS feature, e.name AS entity "
        "ORDER BY feature",
        {"name": entity_name},
    )
    return json.dumps(rows, indent=2, ensure_ascii=False)


def write_finding(finding_id: str, name: str, feature: str, note: str) -> str:
    """Record a Finding node linked to a Feature (gated write — exploit/threat phases)."""
    _store.run(
        "MERGE (f:Finding {id: $id}) SET f.name = $name, f.note = $note "
        "WITH f MATCH (feat:Feature {id: $feature}) MERGE (feat)-[:HAS_FINDING]->(f)",
        {"id": finding_id, "name": name, "feature": feature, "note": note},
    )
    return json.dumps({"status": "written", "finding": finding_id})


server.add_tool(read_cypher, name="read_cypher", description="Run a read-only Cypher query against the map.")
server.add_tool(get_schema, name="get_schema", description="Describe the map: node labels and edge types with counts.")
server.add_tool(list_features, name="list_features", description="List top-level features with their access roles.")
server.add_tool(admin_only_endpoints, name="admin_only_endpoints", description="List endpoints reachable only by a non-anonymous role.")
server.add_tool(get_feature_endpoints, name="get_feature_endpoints", description="Return the endpoints implementing a feature.")
server.add_tool(get_entity_features, name="get_entity_features", description="Return the features that read/write an entity.")
server.add_tool(write_finding, name="write_finding", description="Record a Finding linked to a Feature (gated write).")


if __name__ == "__main__":
    server.run(transport="stdio")
