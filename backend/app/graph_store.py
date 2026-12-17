from collections.abc import Iterable
from functools import cache
import json
import os

from neo4j import GraphDatabase, unit_of_work

from .graph_rules import FIELDS, Artifact, Link, node_title
from .review import review_notes
from .windows_security import security_flags


PREVIEW_LIMIT = 120
BATCH_SIZE = 500


class GraphConfigurationError(ValueError):
    pass


def graph_connection() -> tuple[str, str, str]:
    uri = os.environ.get("FORENSICS_NEO4J_URI", "")
    password = os.environ.get("FORENSICS_NEO4J_PASSWORD", "")
    if not uri or not password:
        raise GraphConfigurationError("Neo4j connection settings are missing.")
    return uri, os.environ.get("FORENSICS_NEO4J_USER", "neo4j"), password


@cache
def graph_driver(uri: str, user: str, password: str):
    return GraphDatabase.driver(
        uri, auth=(user, password), connection_timeout=3,
        connection_acquisition_timeout=5, max_transaction_retry_time=3,
    )


@cache
def prepare_graph(uri: str, user: str, password: str) -> None:
    with graph_driver(uri, user, password).session(database="neo4j") as session:
        session.run("CREATE CONSTRAINT case_graph_key IF NOT EXISTS FOR (g:CaseGraph) REQUIRE g.key IS UNIQUE").consume()
        session.run("CREATE CONSTRAINT evidence_artifact_key IF NOT EXISTS FOR (n:EvidenceArtifact) REQUIRE n.key IS UNIQUE").consume()


def batches(items: list[dict]) -> Iterable[list[dict]]:
    for start in range(0, len(items), BATCH_SIZE):
        yield items[start:start + BATCH_SIZE]


def replace_graph(tx, key: str, revision: str, nodes: list[dict], links: list[dict]) -> None:
    tx.run("""
        MERGE (g:CaseGraph {key: $key})
        SET g.write_counter = coalesce(g.write_counter, 0) + 1
    """, key=key).consume()
    tx.run("""
        MATCH (:CaseGraph {key: $key})-[:CONTAINS_ARTIFACT]->(old:EvidenceArtifact)
        DETACH DELETE old
    """, key=key).consume()
    for rows in batches(nodes):
        tx.run("""
            MATCH (g:CaseGraph {key: $key})
            UNWIND $rows AS row
            CREATE (n:EvidenceArtifact {key: $key + '/' + row.id})
            SET n += row
            CREATE (g)-[:CONTAINS_ARTIFACT]->(n)
        """, key=key, rows=rows).consume()
    for rows in batches(links):
        tx.run("""
            UNWIND $rows AS row
            MATCH (source:EvidenceArtifact {key: $key + '/' + row.source})
            MATCH (target:EvidenceArtifact {key: $key + '/' + row.target})
            CREATE (source)-[r:CORRELATED_WITH]->(target)
            SET r += row
        """, key=key, rows=rows).consume()
    tx.run("""
        MATCH (g:CaseGraph {key: $key})
        SET g.revision = $revision, g.node_count = $node_count, g.edge_count = $edge_count,
            g.flagged_count = $flagged_count
    """, key=key, revision=revision, node_count=len(nodes), edge_count=len(links),
         flagged_count=sum(n["flagged"] for n in nodes)).consume()


def build_graph(key: str, revision: str, artifacts: list[Artifact], links: list[Link]) -> None:
    connection = graph_connection()
    prepare_graph(*connection)
    notes = review_notes(artifacts, links)
    security = security_flags(artifacts)
    nodes = []
    for artifact in artifacts:
        flag = security.get(artifact.id)
        reasons = notes.get(artifact.id, [])
        sources = []
        if flag is not None:
            reasons = [*reasons, flag.reason]
            sources = [
                {
                    "id": item.id, "upload_id": item.upload_id, "source_reference": item.source_reference,
                    "timestamp": item.attributes["timestamp"],
                }
                for item in flag.supporting_records
            ]
        nodes.append({
            "id": artifact.id, "upload_id": artifact.upload_id, "kind": artifact.kind,
            "title": node_title(artifact), "source_reference": artifact.source_reference,
            "event_time": artifact.attributes.get("timestamp"),
            "flagged": bool(reasons), "review": reasons, "review_sources_json": json.dumps(sources),
            "attributes_json": json.dumps({field: artifact.attributes[field] for field in FIELDS if field in artifact.attributes}),
            "revision": revision,
        })
    edges = [
        {
            "id": link.id, "source": link.source, "target": link.target, "kind": link.kind,
            "confidence": link.confidence, "rule": link.rule, "explanation": link.explanation,
            "support_json": json.dumps(link.support),
        }
        for link in links
    ]
    with graph_driver(*connection).session(database="neo4j") as session:
        session.execute_write(replace_graph, key, revision, nodes, edges)


def decode_artifact(row: dict) -> None:
    row["attributes"] = json.loads(row.pop("attributes_json"))
    row["review_sources"] = json.loads(row.pop("review_sources_json") or "[]")


def read_preview(tx, key: str, revision: str, center: str | None = None) -> dict:
    summary = tx.run("""
        MATCH (g:CaseGraph {key: $key})
        RETURN g.revision AS revision, g.node_count AS node_count, g.edge_count AS edge_count,
               g.flagged_count AS flagged_count
    """, key=key).single()
    if summary is None:
        return {"state": "pending"}
    if summary["revision"] != revision:
        return {"state": "stale"}

    nodes = tx.run("""
        MATCH (g:CaseGraph {key: $key, revision: $revision})-[:CONTAINS_ARTIFACT]->(n:EvidenceArtifact {revision: $revision})
        WITH n, COUNT { (n)-[:CORRELATED_WITH]-() } AS degree,
             CASE WHEN $center IS NULL THEN 0 WHEN n.id = $center THEN 2
                  WHEN EXISTS { MATCH (n)-[:CORRELATED_WITH]-(m) WHERE m.id = $center } THEN 1 ELSE 0 END AS priority
        ORDER BY priority DESC, n.flagged DESC, degree DESC, n.kind, n.title, n.id LIMIT $limit
        RETURN n { .id, .upload_id, .kind, .title, .source_reference, .attributes_json, .review, .review_sources_json } AS artifact
    """, key=key, revision=revision, limit=PREVIEW_LIMIT, center=center).value("artifact")
    if len(nodes) != min(summary["node_count"], PREVIEW_LIMIT):
        return {"state": "stale"}

    links = tx.run("""
        MATCH (g:CaseGraph {key: $key, revision: $revision})-[:CONTAINS_ARTIFACT]->(s:EvidenceArtifact {revision: $revision})
        MATCH (s)-[r:CORRELATED_WITH]->(t:EvidenceArtifact {revision: $revision})<-[:CONTAINS_ARTIFACT]-(g)
        WHERE s.id IN $ids AND t.id IN $ids
        RETURN r { .id, .source, .target, .kind, .confidence, .rule, .explanation, .support_json } AS link
        ORDER BY link.kind, link.id
    """, key=key, revision=revision, ids=[node["id"] for node in nodes]).value("link")
    if len(nodes) == summary["node_count"] and len(links) != summary["edge_count"]:
        return {"state": "stale"}
    for node in nodes:
        decode_artifact(node)
    for link in links:
        link["support"] = json.loads(link.pop("support_json"))
    return {
        "state": "ready", "revision": revision, "node_count": summary["node_count"],
        "edge_count": summary["edge_count"], "flagged_count": summary["flagged_count"], "nodes": nodes, "links": links,
    }


def graph_preview(key: str, revision: str, center: str | None = None) -> dict:
    with graph_driver(*graph_connection()).session(database="neo4j") as session:
        return session.execute_read(read_preview, key, revision, center)


def read_timeline(tx, key: str, revision: str, kind: str | None, flagged: bool, offset: int, limit: int):
    filters = """
        MATCH (g:CaseGraph {key: $key, revision: $revision})-[:CONTAINS_ARTIFACT]->(n:EvidenceArtifact {revision: $revision})
        WHERE ($kind IS NULL OR n.kind = $kind) AND (NOT $flagged OR n.flagged)
    """
    params = dict(key=key, revision=revision, kind=kind, flagged=flagged)
    total = tx.run(filters + " RETURN count(n) AS total", **params).single()["total"]
    rows = tx.run(filters + """
        WITH n ORDER BY n.event_time ASC, n.id ASC SKIP $offset LIMIT $limit
        RETURN n { .id, .upload_id, .kind, .title, .source_reference, .attributes_json, .review, .review_sources_json } AS artifact
    """, **params, offset=offset, limit=limit).value("artifact")
    if not tx.run("MATCH (g:CaseGraph {key:$key, revision:$revision}) RETURN g.key", **params).single():
        return None
    for node in rows:
        decode_artifact(node)
    return {"total": total, "items": rows}


def graph_timeline(key: str, revision: str, kind: str | None, flagged: bool, offset: int, limit: int):
    with graph_driver(*graph_connection()).session(database="neo4j") as session:
        return session.execute_read(read_timeline, key, revision, kind, flagged, offset, limit)


@unit_of_work(timeout=6)
def read_paths(tx, key: str, revision: str, seeds: list[str], depth: int, limit: int) -> tuple[str, dict, bool]:
    summary = tx.run("""
        MATCH (g:CaseGraph {key: $key}) RETURN g.revision AS revision
    """, key=key).single()
    if summary is None:
        return "pending", {}, False
    if summary["revision"] != revision:
        return "stale", {}, False

    paths = {seed: [] for seed in seeds}
    frontier = seeds
    limited = False
    for _ in range(depth):
        if not frontier:
            break
        remaining = limit - (len(paths) - len(seeds))
        neighbors = tx.run("""
            MATCH (g:CaseGraph {key: $key, revision: $revision})
            UNWIND $frontier AS entry
            MATCH (g)-[:CONTAINS_ARTIFACT]->(s:EvidenceArtifact {key: $key + '/' + entry.id, revision: $revision})
            MATCH (s)-[r:CORRELATED_WITH]-(t:EvidenceArtifact {revision: $revision})<-[:CONTAINS_ARTIFACT]-(g)
            WHERE NOT t.id IN $seen
            WITH t, s, r, entry.rank AS rank
            ORDER BY rank, r.id
            WITH t, head(collect({
                rank: rank, id: r.id, parent: s.id, kind: r.kind, rule: r.rule,
                confidence: r.confidence, explanation: r.explanation, forward: r.source = s.id
            })) AS via
            RETURN t.id AS record_id, via
            ORDER BY via.rank, via.id, record_id
            LIMIT $limit
        """, key=key, revision=revision,
            frontier=[{"id": node, "rank": rank} for rank, node in enumerate(frontier)],
            seen=list(paths), limit=remaining + 1).data()
        frontier = []
        for row in neighbors[:remaining]:
            target = row["record_id"]
            step = row["via"]
            paths[target] = [*paths[step["parent"]], step | {"child": target}]
            frontier.append(target)
        if len(neighbors) > remaining:
            limited = True
            break
    latest = tx.run("""
        MATCH (g:CaseGraph {key: $key, revision: $revision}) RETURN g.revision AS revision
    """, key=key, revision=revision).single()
    if latest is None:
        return "stale", {}, False
    return "ready", {node: path for node, path in paths.items() if path}, limited


def graph_paths(key: str, revision: str, seeds: list[str], depth: int, limit: int) -> tuple[str, dict, bool]:
    with graph_driver(*graph_connection()).session(database="neo4j") as session:
        return session.execute_read(read_paths, key, revision, seeds, depth, limit)


@unit_of_work(timeout=5)
def read_dashboard_graph_totals(tx, cases: list[dict[str, str]]) -> dict:
    return tx.run("""
        UNWIND $cases AS evidence
        OPTIONAL MATCH (g:CaseGraph {key: evidence.key})
        WITH g, evidence, coalesce(g.revision = evidence.revision, false) AS current
        RETURN sum(CASE WHEN current THEN 1 ELSE 0 END) AS ready,
               sum(CASE WHEN g IS NULL THEN 1 ELSE 0 END) AS pending,
               sum(CASE WHEN g IS NOT NULL AND NOT current THEN 1 ELSE 0 END) AS stale,
               sum(CASE WHEN current THEN g.node_count ELSE 0 END) AS artifacts,
               sum(CASE WHEN current THEN g.edge_count ELSE 0 END) AS relationships
    """, cases=cases).single().data()


def dashboard_graph_totals(cases: list[dict[str, str]]) -> dict:
    with graph_driver(*graph_connection()).session(database="neo4j") as session:
        return session.execute_read(read_dashboard_graph_totals, cases)
