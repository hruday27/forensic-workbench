import { useEffect, useMemo, useRef, useState } from "react";
import { Background, Controls, MarkerType, Position, ReactFlow, type Edge, type Node, type ReactFlowInstance } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { ApiError, errorMessage, request, type Load } from "./api";
import { relationshipNames } from "./project";
import { graphLayers, neighborhood, shortestPath } from "./graphExploration";
import { formatIst } from "./time";
import { CaseTimeline } from "./CaseTimeline";

const artifactKinds: Record<string, string> = {
  browser_history: "Browser history", download: "Download", file_metadata: "File",
  process_log: "Process", network_log: "Network connection", system_log: "System event",
};
const relationshipKinds: Record<string, string> = relationshipNames;
const relationshipOrder = Object.keys(relationshipKinds);

type Fields = Record<string, string | number>;
type Artifact = {
  id: string;
  upload_id: string;
  review: string[];
  review_sources: {
    id: string;
    upload_id: string;
    source_reference: string;
    timestamp: string;
  }[];
  kind: string;
  title: string;
  upload_filename?: string | null;
  upload_sha256?: string | null;
  original_access_enabled: boolean;
  source_reference: string;
  attributes: Fields;
};
type Relationship = {
  id: string;
  source: string;
  target: string;
  kind: string;
  confidence: "source_linked" | "inferred";
  rule: string;
  explanation: string;
  support: Fields;
};
type Graph = {
  state: "empty" | "pending" | "stale" | "ready";
  revision: string | null;
  node_count: number;
  edge_count: number;
  flagged_count: number;
  nodes: Artifact[];
  links: Relationship[];
};
type GraphProps = {
  caseId: string; token: string; canUpload: boolean; canReveal: boolean;
  sessionExpired: () => void; openEvidence: () => void;
};
type Selection = { kind: "node" | "link"; id: string };

const timestampFields = new Set(["timestamp", "download_time", "file_time", "process_time", "connection_time",
  "visit_time", "parent_time", "event_time", "child_time", "process_start", "parent_start"]);

function FieldList({ fields }: { fields: Fields }) {
  return <dl className="graph-fields">{Object.entries(fields).map(([field, value]) => (
    <div key={field}>
      <dt>{field === "sha256" ? "SHA-256" : field === "upload_sha256" ? "Upload SHA-256" : field.replaceAll("_", " ")}</dt>
      <dd>{timestampFields.has(field) && typeof value === "string" ? formatIst(value) : value}</dd>
    </div>
  ))}</dl>;
}

function GraphLegend() {
  return (
    <aside className="graph-key" aria-labelledby="graph-key-heading">
      <h4 id="graph-key-heading">Graph legend</h4>
      <ul className="graph-key-types" aria-label="Record types">
        {Object.entries(artifactKinds).map(([kind, label]) => (
          <li key={kind}><span className={`graph-key-box graph-kind-${kind}`} aria-hidden="true" />{label}</li>
        ))}
      </ul>
      <ul className="graph-key-links" aria-label="Arrows and highlights">
        <li><span className="graph-key-arrow" aria-hidden="true" /> <span><strong>Source-linked</strong> · Shared ID</span></li>
        <li><span className="graph-key-arrow" data-line="dashed" aria-hidden="true" /> <span><strong>Inferred</strong> · Matching clues</span></li>
        <li><span className="graph-key-arrow" data-line="path" aria-hidden="true" /> <span><strong>Traced path</strong> · Route between boxes</span></li>
        <li><span className="graph-key-box" data-outline="match" aria-hidden="true" /> <span><strong>Find match</strong> · Amber outline</span></li>
        <li><span className="graph-key-box" data-outline="selected" aria-hidden="true" /> <span><strong>Selected box</strong> · Dark outline</span></li>
        <li><b className="graph-flag" aria-hidden="true">!</b><span><strong>Flagged</strong> · Review the source</span></li>
      </ul>
    </aside>
  );
}

function RelationshipEndpoint({ label, artifact, inspect }: {
  label: string;
  artifact: Artifact;
  inspect: (id: string) => void;
}) {
  return (
    <div className="graph-endpoint">
      <h5>{label}</h5>
      <button type="button" onClick={() => inspect(artifact.id)}>
        <span>{artifactKinds[artifact.kind] ?? artifact.kind}</span>
        <strong>{artifact.title}</strong>
        <small>{artifact.upload_filename ? `${artifact.upload_filename} · ` : ""}{artifact.source_reference}</small>
      </button>
    </div>
  );
}

function GraphCanvas({ graph, matches, pathNodes, pathEdges, selected, inspectNode, inspectEdge }: {
  graph: Pick<Graph, "nodes" | "links">;
  matches: Set<string>;
  pathNodes: Set<string>;
  pathEdges: Set<string>;
  selected?: Selection;
  inspectNode: (id: string) => void;
  inspectEdge: (id: string) => void;
}) {
  const [vertical, setVertical] = useState(() => matchMedia("(max-width: 760px)").matches);
  const [bounds, setBounds] = useState<{ width: number; height: number }>();
  const [flow, setFlow] = useState<ReactFlowInstance>();
  const canvas = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const media = matchMedia("(max-width: 760px)");
    const resize = () => setVertical(media.matches);
    media.addEventListener("change", resize);
    return () => media.removeEventListener("change", resize);
  }, []);
  useEffect(() => {
    if (!flow) return;
    const frame = requestAnimationFrame(() => void flow.fitView({ padding: 0.12, maxZoom: 1.2 }));
    return () => cancelAnimationFrame(frame);
  }, [flow, vertical, graph.nodes, bounds]);
  useEffect(() => {
    const element = canvas.current;
    if (!element) return;
    const measure = () => {
      const { clientWidth: width, clientHeight: height } = element;
      if (width > 0 && height > 0) {
        setBounds((previous) => previous?.width === width && previous.height === height ? previous : { width, height });
      }
    };
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    measure();
    return () => observer.disconnect();
  }, []);

  const { nodes, edges } = useMemo(() => {
    const positions = graphLayers(graph.nodes.map((node) => node.id), graph.links);
    const downwards = vertical && !Array.from(positions.values()).some(({ row }) => Math.abs(row) > 0.5);
    const nodes: Node[] = graph.nodes.map((node) => {
      const { lane, row } = positions.get(node.id)!;
      return {
        id: node.id,
        position: downwards ? { x: row * 190, y: lane * 140 } : { x: lane * 235, y: row * 102 },
        sourcePosition: downwards ? Position.Bottom : Position.Right,
        targetPosition: downwards ? Position.Top : Position.Left,
        className: [
          "evidence-graph-node", `graph-kind-${node.kind}`, matches.has(node.id) && "graph-match",
          pathNodes.has(node.id) && "graph-on-path", selected?.kind === "node" && selected.id === node.id && "graph-inspected",
        ].filter(Boolean).join(" "),
        data: { label: <><span>{node.review.length > 0 && <b className="graph-flag" aria-label="Flagged">!</b>}
          {artifactKinds[node.kind] ?? node.kind}</span><strong title={node.title}>{node.title}</strong></> },
        ariaLabel: `${artifactKinds[node.kind] ?? node.kind} ${node.title}${matches.has(node.id) ? ", search match" : ""}`,
      };
    });
    const edges: Edge[] = graph.links.map((link) => {
      const inferred = link.confidence === "inferred";
      const onPath = pathEdges.has(link.id);
      const adjacent = selected?.kind === "node" && (selected.id === link.source || selected.id === link.target);
      const dimmed = selected?.kind === "node" && !adjacent && !onPath;
      const inspected = selected?.kind === "link" && selected.id === link.id;
      const color = onPath ? "#176449" : inferred ? "#8c4a09" : "#263e5d";
      return {
        id: link.id, source: link.source, target: link.target, type: "default",
        markerEnd: { type: MarkerType.ArrowClosed, color, markerUnits: "userSpaceOnUse", width: 18, height: 18 },
        style: { stroke: color, opacity: dimmed ? 0.22 : 1, strokeWidth: onPath || inspected || adjacent ? 4 : 2.5,
          strokeDasharray: inferred ? "7 4" : undefined },
        ariaLabel: relationshipKinds[link.kind],
      };
    });
    return { nodes, edges };
  }, [graph, matches, pathNodes, pathEdges, selected, vertical]);

  return (
    <div ref={canvas} className="evidence-graph-canvas" aria-label="Interactive evidence graph">
      {bounds && <ReactFlow nodes={nodes} edges={edges} colorMode="light" onInit={setFlow}
        width={bounds.width} height={bounds.height} style={{ width: bounds.width, height: bounds.height }}
        fitView fitViewOptions={{ padding: 0.12, maxZoom: 1.2 }} minZoom={0.12} maxZoom={2.2}
        nodesDraggable={false} nodesConnectable={false} deleteKeyCode={null}
        onNodeClick={(_, node) => inspectNode(node.id)} onEdgeClick={(_, edge) => inspectEdge(edge.id)}>
        <Background gap={18} size={1} color="#cdd4cc" />
        <Controls showInteractive={false} />
      </ReactFlow>}
    </div>
  );
}

type ExplorerProps = {
  graph: Graph; investigator: boolean; center?: string; reveal: boolean; url: string;
  headers: Record<string, string>; sessionExpired: () => void; loadCenter: (id: string) => void;
};

function GraphExplorer({ graph, investigator, center, reveal, url, headers, sessionExpired, loadCenter }: ExplorerProps) {
  const canvasAnchor = useRef<HTMLDivElement>(null);
  const initial = center ?? (graph.nodes.length > 18 && graph.links.length
    ? (graph.nodes.find((node) => node.review.length > 0) ?? graph.nodes[0]).id : undefined);
  const [artifactType, setArtifactType] = useState("");
  const [relationshipType, setRelationshipType] = useState("");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<Selection | undefined>(initial ? { kind: "node", id: initial } : undefined);
  const [focus, setFocus] = useState<string | undefined>(initial);
  useEffect(() => {
    if (center) canvasAnchor.current?.scrollIntoView({ block: "nearest" });
  }, [center]);
  const [depth, setDepth] = useState(0);
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [traced, setTraced] = useState(false);
  const [viewReset, setViewReset] = useState(0);
  const view = useMemo(() => {
    let nodes = graph.nodes.filter((node) => !artifactType || node.kind === artifactType);
    const nodeIds = new Set(nodes.map((node) => node.id));
    let links = graph.links.filter((link) => nodeIds.has(link.source) && nodeIds.has(link.target)
      && (!relationshipType || link.kind === relationshipType));
    if (relationshipType) {
      const connected = new Set(links.flatMap((link) => [link.source, link.target]));
      nodes = nodes.filter((node) => connected.has(node.id));
    }
    if (focus) {
      const nearby = neighborhood(links, focus, depth);
      nodes = nodes.filter((node) => nearby.has(node.id));
      links = links.filter((link) => nearby.has(link.source) && nearby.has(link.target));
    }
    return { nodes, links };
  }, [graph, artifactType, relationshipType, focus, depth]);
  const nodeIndex = useMemo(() => new Map(view.nodes.map((node) => [node.id, node])), [view.nodes]);
  const linkIndex = useMemo(() => new Map(view.links.map((link) => [link.id, link])), [view.links]);
  const term = query.trim().toLowerCase();
  const matches = useMemo(() => new Set(term ? graph.nodes.filter((node) =>
    [node.title, node.upload_filename, node.upload_sha256, ...Object.values(node.attributes)]
      .some((value) => String(value ?? "").toLowerCase().includes(term)),
  ).map((node) => node.id) : []), [term, graph.nodes]);
  const path = useMemo(() => traced ? shortestPath(view.links, start, end) : undefined, [traced, view.links, start, end]);
  const pathNodes = useMemo(() => new Set(path?.flatMap((step) => [step.from, step.to])), [path]);
  const pathEdges = useMemo(() => new Set(path?.map((step) => step.edgeId)), [path]);
  const orderedLinks = [...view.links].sort(
    (left, right) => relationshipOrder.indexOf(left.kind) - relationshipOrder.indexOf(right.kind),
  );
  const pickedNode = selected?.kind === "node" ? nodeIndex.get(selected.id) : undefined;
  const pickedLink = selected?.kind === "link" ? linkIndex.get(selected.id) : undefined;
  const sourceNode = pickedLink && nodeIndex.get(pickedLink.source);
  const targetNode = pickedLink && nodeIndex.get(pickedLink.target);
  const inspectNode = (id: string) => setSelected({ kind: "node", id });
  const inspectEdge = (id: string) => setSelected({ kind: "link", id });
  const artifactLabel = (node: Artifact) => `${artifactKinds[node.kind] ?? node.kind} · ${node.title} · ${node.upload_id.slice(0, 8)} · ${node.source_reference}`;

  function clearPath() {
    setStart("");
    setEnd("");
    setTraced(false);
  }

  function resetFilters() {
    setArtifactType("");
    setRelationshipType("");
    setQuery("");
    setFocus(undefined);
    setDepth(0);
    setSelected(undefined);
    clearPath();
    setViewReset((value) => value + 1);
  }

  function showConnections(id: string) {
    if (graph.node_count > graph.nodes.length && center !== id) {
      loadCenter(id);
      return;
    }
    resetFilters();
    setFocus(id);
    inspectNode(id);
    requestAnimationFrame(() => canvasAnchor.current?.scrollIntoView({ block: "nearest" }));
  }

  return (
    <>
      <CaseTimeline url={url} headers={headers} revision={graph.revision!} reveal={reveal}
        flaggedCount={graph.flagged_count} inspect={showConnections} sessionExpired={sessionExpired} />
      <div className="graph-guide">
        <div>
          <p className="graph-count" role="status">{graph.node_count} {graph.node_count === 1 ? "artifact" : "artifacts"} · {graph.edge_count} {graph.edge_count === 1 ? "relationship" : "relationships"}</p>
          <p className="ui-help">A box is one evidence record. An arrow links two records. Select either to see its details below the graph.</p>
          {graph.nodes.length < graph.node_count && <p className="ui-help graph-message">Preview of {graph.nodes.length} of {graph.node_count} records. Use Timeline to focus on any record in this case.</p>}
          {graph.nodes.length > 8 && <div className="artifact-groups" aria-label="Grouped records">
            {Object.entries(artifactKinds).map(([kind, label]) => {
              const group = graph.nodes.filter((node) => node.kind === kind);
              return group.length > 0 && <details key={kind} className={`graph-kind-${kind}`}>
                <summary>{label} · {group.length}</summary>
                {group.map((item) => <button key={item.id} type="button" onClick={() => showConnections(item.id)}>
                  {item.review.length > 0 && <b className="graph-flag">!</b>}{item.title} · {item.source_reference}
                </button>)}
              </details>;
            })}
          </div>}
          <div className="graph-tools" role="group" aria-label="Graph filters">
            <div className="graph-field">
              <label htmlFor="graph-artifact-type">Artifact type</label>
              <select id="graph-artifact-type" value={artifactType} onChange={(event) => {
                setArtifactType(event.target.value); setFocus(undefined); setSelected(undefined); clearPath();
              }}>
                <option value="">All artifacts</option>
                {Object.entries(artifactKinds).filter(([kind]) => graph.nodes.some((node) => node.kind === kind))
                  .map(([kind, label]) => <option key={kind} value={kind}>{label}</option>)}
              </select>
            </div>
            <div className="graph-field">
              <label htmlFor="graph-relationship-type">Relationship type</label>
              <select id="graph-relationship-type" value={relationshipType} onChange={(event) => {
                setRelationshipType(event.target.value); setFocus(undefined); setSelected(undefined); clearPath();
              }}>
                <option value="">All links</option>
                {Object.entries(relationshipKinds).filter(([kind]) => graph.links.some((link) => link.kind === kind))
                  .map(([kind, label]) => <option key={kind} value={kind}>{label}</option>)}
              </select>
            </div>
            <div className="graph-field">
              <label htmlFor="graph-find">Find in graph</label>
              <input id="graph-find" type="search" value={query} onChange={(event) => setQuery(event.target.value)}
                placeholder="Find a record" maxLength={255} />
            </div>
            <button type="button" onClick={resetFilters}>Reset graph view</button>
          </div>
          {(artifactType || relationshipType || focus || term) && (
            <p className="graph-view-status" role="status">
              Showing {view.nodes.length} {view.nodes.length === 1 ? "artifact" : "artifacts"} · {view.links.length} {view.links.length === 1 ? "relationship" : "relationships"}
              {term && ` · ${matches.size} ${matches.size === 1 ? "match" : "matches"} in preview`}
            </p>
          )}
          {term && matches.size > 0 && (
            <div className="graph-field">
              <label htmlFor="focus-match">Focus on a matching record</label>
              <select id="focus-match" value={focus && matches.has(focus) ? focus : ""} onChange={(event) => {
                showConnections(event.target.value);
              }}>
                <option value="" disabled>Choose a record to see its connections</option>
                {graph.nodes.filter((node) => matches.has(node.id)).map((node) =>
                  <option key={node.id} value={node.id}>{artifactLabel(node)}</option>)}
              </select>
            </div>
          )}
        </div>
        <GraphLegend />
      </div>
      {focus && (
        <div className="case-actions graph-focus">
          <span>Neighborhood of {nodeIndex.get(focus)?.title}</span>
          <div className="graph-field"><label htmlFor="graph-depth">Neighborhood depth</label>
            <select id="graph-depth" value={depth} onChange={(event) => { setDepth(Number(event.target.value)); clearPath(); }}>
              <option value={0}>0 hops (selected record only)</option>
              {[1, 2, 3].map((hops) => <option key={hops} value={hops}>{hops} {hops === 1 ? "hop" : "hops"}</option>)}
            </select>
          </div>
          <button type="button" onClick={() => { setFocus(undefined); clearPath(); }}>Clear neighborhood</button>
        </div>
      )}
      <div ref={canvasAnchor}>
      {view.nodes.length ? (
        <GraphCanvas key={viewReset} graph={view} matches={matches} pathNodes={pathNodes} pathEdges={pathEdges}
          selected={selected} inspectNode={inspectNode} inspectEdge={inspectEdge} />
      ) : <p className="case-empty graph-message">No artifacts in this view. Reset or adjust the filters.</p>}
      </div>
      {orderedLinks.length > 0 && (
        <div className="graph-field graph-link-list">
          <label htmlFor="inspect-link">Inspect a relationship</label>
          <select id="inspect-link" value={pickedLink?.id ?? ""} onChange={(event) => inspectEdge(event.target.value)}>
            <option value="" disabled>Choose a connection or select an arrow</option>
            {orderedLinks.map((link) => (
              <option key={link.id} value={link.id}>
                {relationshipKinds[link.kind]} · {artifactLabel(nodeIndex.get(link.source)!)} → {artifactLabel(nodeIndex.get(link.target)!)}
              </option>
            ))}
          </select>
        </div>
      )}
      {pickedLink && (
        <section className="graph-inspector" aria-label="Relationship details">
          <header className="graph-inspector-heading">
            <h4>{relationshipKinds[pickedLink.kind]}</h4>
            <p className="graph-confidence" data-confidence={pickedLink.confidence}>
              {pickedLink.confidence === "inferred" ? "Inferred match" : "Source-linked match"}
            </p>
          </header>
          {sourceNode && targetNode && (
            <div className="graph-endpoints">
              <RelationshipEndpoint label="Source record" artifact={sourceNode} inspect={inspectNode} />
              <RelationshipEndpoint label="Target record" artifact={targetNode} inspect={inspectNode} />
            </div>
          )}
          <p>{pickedLink.explanation}</p>
          <h5>Matching fields</h5>
          <FieldList fields={{ ...pickedLink.support, rule: pickedLink.rule }} />
        </section>
      )}
      {pickedNode && (
        <section className="graph-inspector" aria-label="Artifact details">
          <header className="graph-inspector-heading">
            <h4>{pickedNode.title}</h4>
            <button type="button" onClick={() => showConnections(pickedNode.id)}>Focus neighborhood</button>
          </header>
          <p>{artifactKinds[pickedNode.kind] ?? pickedNode.kind} · {pickedNode.upload_filename ? `${pickedNode.upload_filename} · ` : ""}Source {pickedNode.source_reference}</p>
          {pickedNode.review.map((note) => <p className="review-note" key={note}>{note}</p>)}
          {pickedNode.review_sources?.length > 0 && (
            <details>
              <summary>Supporting failed sign-ins ({pickedNode.review_sources.length})</summary>
              <ul>
                {pickedNode.review_sources.map((source) => (
                  <li key={source.id}>
                    <button type="button" onClick={() => showConnections(source.id)}>
                      {formatIst(source.timestamp)} · Upload {source.upload_id.slice(0, 8)} · {source.source_reference}
                    </button>
                  </li>
                ))}
              </ul>
            </details>
          )}
          <p className="ui-help">Focus neighborhood shows the boxes within one or more arrows of this record.</p>
          <FieldList fields={{
            ...pickedNode.attributes,
            ...(pickedNode.upload_sha256 ? { upload_sha256: pickedNode.upload_sha256 } : {}),
            original_download: investigator && pickedNode.original_access_enabled ? "Allowed subject to integrity verification" : "Restricted",
          }} />
        </section>
      )}
      {view.nodes.length > 1 && (
        <details className="graph-trace">
          <summary>Trace a path</summary>
          <p className="ui-help">Choose two boxes to highlight the route with the fewest arrows.</p>
          <div className="graph-tools graph-path-controls">
            <div className="graph-field"><label htmlFor="graph-path-start">Path start</label>
              <select id="graph-path-start" value={start} onChange={(event) => { setStart(event.target.value); setTraced(false); }}>
                <option value="">Choose a record</option>
                {view.nodes.map((node) => <option key={node.id} value={node.id}>{artifactLabel(node)} · {node.upload_filename ?? "Source"} · {node.source_reference}</option>)}
              </select>
            </div>
            <div className="graph-field"><label htmlFor="graph-path-end">Path end</label>
              <select id="graph-path-end" value={end} onChange={(event) => { setEnd(event.target.value); setTraced(false); }}>
                <option value="">Choose a record</option>
                {view.nodes.map((node) => <option key={node.id} value={node.id}>{artifactLabel(node)} · {node.upload_filename ?? "Source"} · {node.source_reference}</option>)}
              </select>
            </div>
            <button type="button" disabled={!start || !end || start === end} onClick={() => setTraced(true)}>Trace path</button>
          </div>
          {path === null && <p className="graph-view-status" role="status">These records are disconnected in the current view. Try resetting the graph filters.</p>}
          {path && (
            <>
              <p className="graph-view-status" role="status">{path.length} {path.length === 1 ? "hop" : "hops"} highlighted</p>
              <ol className="graph-path-steps">
                {path.map((step) => {
                  const link = linkIndex.get(step.edgeId)!;
                  const forward = step.from === link.source;
                  return <li key={link.id}>
                    <button type="button" onClick={() => inspectEdge(link.id)}>
                      {artifactLabel(nodeIndex.get(step.from)!)} {forward ? "→" : "←"} {relationshipKinds[link.kind]} {forward ? "→" : "←"} {artifactLabel(nodeIndex.get(step.to)!)}
                    </button>
                  </li>;
                })}
              </ol>
            </>
          )}
        </details>
      )}
    </>
  );
}

export default function GraphPanel({ caseId, token, canUpload, canReveal, sessionExpired, openEvidence }: GraphProps) {
  const url = `/api/cases/${caseId}/graph`;
  const headers = useMemo(() => ({ Authorization: `Bearer ${token}` }), [token]);
  const [graph, setGraph] = useState<Load<Graph>>({ state: "loading" });
  const [working, setWorking] = useState(false);
  const [reveal, setReveal] = useState(false);
  const [center, setCenter] = useState<string>();

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      try {
        const params = new URLSearchParams({ reveal: String(reveal) });
        if (center) params.set("center", center);
        const response = await request(`${url}?${params}`, { headers, signal: controller.signal }, 25000);
        const value: Graph = await response.json();
        if (!controller.signal.aborted) setGraph({ state: "ready", value });
      } catch (problem) {
        if (controller.signal.aborted) return;
        if (problem instanceof ApiError && problem.status === 401) sessionExpired();
        else setGraph({ state: "error", message: errorMessage(problem) });
      }
    })();
    return () => controller.abort();
  }, [url, headers, sessionExpired, reveal, center]);

  async function build() {
    if (working) return;
    setWorking(true);
    setGraph({ state: "loading" });
    try {
      const response = await request(url, { method: "POST", headers }, 30000);
      const value: Graph = await response.json();
      setReveal(false);
      setCenter(undefined);
      setGraph({ state: "ready", value });
    } catch (problem) {
      if (problem instanceof ApiError && problem.status === 401) sessionExpired();
      else setGraph({ state: "error", message: errorMessage(problem) });
    } finally {
      setWorking(false);
    }
  }

  const current = graph.state === "ready" ? graph.value : undefined;

  return (
    <section className="graph-panel" aria-label="Evidence Dependency Graph">
      <h3>Evidence Dependency Graph</h3>
      <div className="case-actions graph-actions">
        <button type="button" className="case-primary" disabled={working || graph.state === "loading" || current?.state === "empty"}
          onClick={() => void build()}>{working ? "Building…" : "Build graph"}</button>
      </div>
      {graph.state === "loading" && <p className="case-empty graph-message" role="status">{working ? "Building the evidence graph…" : "Loading graph…"}</p>}
      {graph.state === "error" && <p className="account-error" role="alert">{graph.message}</p>}
      {current?.state === "empty" && <div className="case-actions graph-message">
        <p className="ui-help">A graph can be built when records are available to you in this case.</p>
        {canUpload && <button type="button" onClick={openEvidence}>Go to evidence upload</button>}
      </div>}
      {current?.state === "pending" && <p className="case-empty graph-message">Evidence is ready. Select Build graph to connect its records.</p>}
      {current?.state === "stale" && <p className="case-empty graph-message">The graph is out of date. Select Build graph to refresh it.</p>}
      {current?.state === "ready" && <>
        {canReveal && <div className="privacy-toolbar">
          <span>{reveal ? "Sensitive graph and timeline details visible" : "Sensitive graph and timeline details hidden"}</span>
          <button type="button" onClick={() => {
            setGraph({ state: "loading" });
            setReveal(!reveal);
          }}>{reveal ? "Hide details" : "Reveal details (logged)"}</button>
        </div>}
        <GraphExplorer graph={current} investigator={canReveal} url={url} center={center} reveal={reveal}
          headers={headers} sessionExpired={sessionExpired} loadCenter={(id) => {
            setGraph({ state: "loading" }); setCenter(id);
          }} />
      </>}
    </section>
  );
}
