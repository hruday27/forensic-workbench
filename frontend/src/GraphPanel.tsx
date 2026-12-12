import { useEffect, useMemo, useRef, useState } from "react";
import { Background, Controls, MarkerType, Position, ReactFlow, type Edge, type Node, type ReactFlowInstance } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { ApiError, errorMessage, request, type Load } from "./api";
import { relationshipNames } from "./project";
import { neighborhood, shortestPath } from "./graphExploration";
import { formatIst } from "./time";

const artifactKinds: Record<string, string> = {
  browser_history: "Browser history", download: "Download", file_metadata: "File",
  process_log: "Process", network_log: "Network connection", system_log: "System event",
};
const relationshipKinds: Record<string, string> = relationshipNames;
const relationshipOrder = Object.keys(relationshipKinds);
const demoFiles = [
  ["invoice-downloads.csv", "download"],
  ["invoice-file-metadata.json", "file_metadata"],
  ["invoice-process.csv", "process_log"],
  ["invoice-network.log", "network_log"],
] as const;

type Fields = Record<string, string | number>;
type Artifact = {
  id: string;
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
  nodes: Artifact[];
  links: Relationship[];
};
type GraphProps = { caseId: string; token: string; canUpload: boolean; sessionExpired: () => void };
type Selection = { kind: "node" | "link"; id: string };

const timestampFields = new Set(["timestamp", "download_time", "file_time", "process_time", "connection_time"]);

function FieldList({ fields }: { fields: Fields }) {
  return <dl className="graph-fields">{Object.entries(fields).map(([field, value]) => (
    <div key={field}>
      <dt>{field === "sha256" ? "SHA-256" : field === "upload_sha256" ? "Upload SHA-256" : field.replaceAll("_", " ")}</dt>
      <dd>{timestampFields.has(field) && typeof value === "string" ? formatIst(value) : value}</dd>
    </div>
  ))}</dl>;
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
    const present = Object.keys(artifactKinds).filter((kind) => graph.nodes.some((node) => node.kind === kind));
    const laneCounts = new Map<string, number>();
    const nodes: Node[] = graph.nodes.map((node) => {
      const lane = Math.max(0, present.indexOf(node.kind));
      const row = laneCounts.get(node.kind) ?? 0;
      laneCounts.set(node.kind, row + 1);
      return {
        id: node.id,
        position: vertical ? { x: row * 200, y: lane * 118 } : { x: lane * 192, y: row * 110 },
        sourcePosition: vertical ? Position.Bottom : Position.Right,
        targetPosition: vertical ? Position.Top : Position.Left,
        className: [
          "evidence-graph-node", `graph-kind-${node.kind}`, matches.has(node.id) && "graph-match",
          pathNodes.has(node.id) && "graph-on-path", selected?.kind === "node" && selected.id === node.id && "graph-inspected",
        ].filter(Boolean).join(" "),
        data: { label: <><span>{artifactKinds[node.kind] ?? node.kind}</span><strong>{node.title}</strong></> },
        ariaLabel: `${artifactKinds[node.kind] ?? node.kind} ${node.title}${matches.has(node.id) ? ", search match" : ""}`,
      };
    });
    const edges: Edge[] = graph.links.map((link) => {
      const inferred = link.confidence === "inferred";
      const onPath = pathEdges.has(link.id);
      const inspected = selected?.kind === "link" && selected.id === link.id;
      const color = onPath ? "#79e4c4" : inferred ? "#f0c175" : "#9dc7ff";
      return {
        id: link.id, source: link.source, target: link.target, type: "smoothstep",
        markerEnd: { type: MarkerType.ArrowClosed, color },
        style: { stroke: color, strokeWidth: onPath || inspected ? 4 : 2, strokeDasharray: inferred ? "6 4" : undefined },
        ariaLabel: relationshipKinds[link.kind],
      };
    });
    return { nodes, edges };
  }, [graph, matches, pathNodes, pathEdges, selected, vertical]);

  return (
    <div ref={canvas} className="evidence-graph-canvas" aria-label="Interactive evidence graph">
      {bounds && <ReactFlow nodes={nodes} edges={edges} colorMode="dark" onInit={setFlow}
        width={bounds.width} height={bounds.height} style={{ width: bounds.width, height: bounds.height }}
        fitView fitViewOptions={{ padding: 0.12, maxZoom: 1.2 }} minZoom={0.12} maxZoom={2.2}
        nodesDraggable={false} nodesConnectable={false} deleteKeyCode={null}
        onNodeClick={(_, node) => inspectNode(node.id)} onEdgeClick={(_, edge) => inspectEdge(edge.id)}>
        <Background gap={18} size={1} color="#304762" />
        <Controls showInteractive={false} />
      </ReactFlow>}
    </div>
  );
}

function GraphExplorer({ graph, investigator }: { graph: Graph; investigator: boolean }) {
  const [artifactType, setArtifactType] = useState("");
  const [relationshipType, setRelationshipType] = useState("");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<Selection>();
  const [focus, setFocus] = useState<string>();
  const [depth, setDepth] = useState(1);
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
  const matches = useMemo(() => new Set(term ? view.nodes.filter((node) =>
    [node.title, node.upload_filename, node.upload_sha256, ...Object.values(node.attributes)]
      .some((value) => String(value ?? "").toLowerCase().includes(term)),
  ).map((node) => node.id) : []), [term, view.nodes]);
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
  const artifactLabel = (node: Artifact) => `${artifactKinds[node.kind] ?? node.kind} · ${node.title}`;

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
    setDepth(1);
    setSelected(undefined);
    clearPath();
    setViewReset((value) => value + 1);
  }

  return (
    <>
      <p className="graph-count" role="status">{graph.node_count} {graph.node_count === 1 ? "artifact" : "artifacts"} · {graph.edge_count} {graph.edge_count === 1 ? "relationship" : "relationships"}</p>
      {graph.nodes.length < graph.node_count && <p className="case-empty graph-message">Exploring {graph.nodes.length} artifacts from this graph.</p>}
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
          <input id="graph-find" type="search" value={query} onChange={(event) => setQuery(event.target.value)} maxLength={255} />
        </div>
        <button type="button" onClick={resetFilters}>Reset graph view</button>
      </div>
      {(artifactType || relationshipType || focus || term) && (
        <p className="graph-view-status" role="status">
          Showing {view.nodes.length} {view.nodes.length === 1 ? "artifact" : "artifacts"} · {view.links.length} {view.links.length === 1 ? "relationship" : "relationships"}
          {term && ` · ${matches.size} highlighted ${matches.size === 1 ? "match" : "matches"}`}
        </p>
      )}
      {focus && (
        <div className="case-actions graph-focus">
          <span>Neighborhood of {nodeIndex.get(focus)?.title}</span>
          <div className="graph-field"><label htmlFor="graph-depth">Neighborhood depth</label>
            <select id="graph-depth" value={depth} onChange={(event) => { setDepth(Number(event.target.value)); clearPath(); }}>
              {[1, 2, 3].map((hops) => <option key={hops} value={hops}>{hops} {hops === 1 ? "hop" : "hops"}</option>)}
            </select>
          </div>
          <button type="button" onClick={() => { setFocus(undefined); clearPath(); }}>Clear neighborhood</button>
        </div>
      )}
      {view.nodes.length ? (
        <GraphCanvas key={viewReset} graph={view} matches={matches} pathNodes={pathNodes} pathEdges={pathEdges}
          selected={selected} inspectNode={inspectNode} inspectEdge={inspectEdge} />
      ) : <p className="case-empty graph-message">No artifacts in this view. Reset or adjust the filters.</p>}
      {view.links.length > 0 && <div className="graph-legend">
        <span data-line="solid">Source-linked</span><span data-line="dashed">Inferred</span>
        {pathEdges.size > 0 && <span data-line="path">Traced path</span>}
      </div>}
      {view.nodes.length > 1 && (
        <details className="graph-trace">
          <summary>Trace a path</summary>
          <div className="graph-tools graph-path-controls">
            <div className="graph-field"><label htmlFor="graph-path-start">Path start</label>
              <select id="graph-path-start" value={start} onChange={(event) => { setStart(event.target.value); setTraced(false); }}>
                <option value="">Choose an artifact</option>
                {view.nodes.map((node) => <option key={node.id} value={node.id}>{artifactLabel(node)} · {node.upload_filename ?? "Source"} · {node.source_reference}</option>)}
              </select>
            </div>
            <div className="graph-field"><label htmlFor="graph-path-end">Path end</label>
              <select id="graph-path-end" value={end} onChange={(event) => { setEnd(event.target.value); setTraced(false); }}>
                <option value="">Choose an artifact</option>
                {view.nodes.map((node) => <option key={node.id} value={node.id}>{artifactLabel(node)} · {node.upload_filename ?? "Source"} · {node.source_reference}</option>)}
              </select>
            </div>
            <button type="button" disabled={!start || !end || start === end} onClick={() => setTraced(true)}>Trace path</button>
          </div>
          {path === null && <p className="graph-view-status" role="status">No path in the displayed graph.</p>}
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
      {orderedLinks.length > 0 && (
        <div className="case-actions graph-link-list" aria-label="Graph relationships">
          {orderedLinks.map((link) => (
            <button key={link.id} type="button" aria-pressed={pickedLink?.id === link.id}
              onClick={() => inspectEdge(link.id)}>{relationshipKinds[link.kind]}</button>
          ))}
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
            <button type="button" onClick={() => { setFocus(pickedNode.id); setDepth(1); clearPath(); }}>Focus neighborhood</button>
          </header>
          <p>{artifactKinds[pickedNode.kind] ?? pickedNode.kind} · {pickedNode.upload_filename ? `${pickedNode.upload_filename} · ` : ""}Source {pickedNode.source_reference}</p>
          <FieldList fields={{
            ...pickedNode.attributes,
            ...(pickedNode.upload_sha256 ? { upload_sha256: pickedNode.upload_sha256 } : {}),
            original_download: investigator && pickedNode.original_access_enabled ? "Allowed subject to integrity verification" : "Restricted",
          }} />
        </section>
      )}
    </>
  );
}

export default function GraphPanel({ caseId, token, canUpload, sessionExpired }: GraphProps) {
  const url = `/api/cases/${caseId}/graph`;
  const headers = useMemo(() => ({ Authorization: `Bearer ${token}` }), [token]);
  const [graph, setGraph] = useState<Load<Graph>>({ state: "loading" });
  const [working, setWorking] = useState<"build" | "samples">();
  const [notice, setNotice] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      try {
        const response = await request(url, { headers, signal: controller.signal });
        const value: Graph = await response.json();
        if (!controller.signal.aborted) setGraph({ state: "ready", value });
      } catch (problem) {
        if (controller.signal.aborted) return;
        if (problem instanceof ApiError && problem.status === 401) sessionExpired();
        else setGraph({ state: "error", message: errorMessage(problem) });
      }
    })();
    return () => controller.abort();
  }, [url, headers, sessionExpired]);

  async function build(withSamples: boolean) {
    if (working) return;
    setWorking(withSamples ? "samples" : "build");
    setGraph({ state: "loading" });
    setNotice("");
    try {
      if (withSamples) {
        for (const [filename, artifact] of demoFiles) {
          const sample = await request(`/samples/${filename}`);
          if (sample.headers.get("Content-Type")?.includes("text/html")) {
            throw new ApiError(502, "A synthetic sample could not be loaded.");
          }
          try {
            await request(`/api/cases/${caseId}/evidence`, {
              method: "POST",
              headers: {
                ...headers, "Content-Type": "application/octet-stream",
                "X-Evidence-Name": filename, "X-Evidence-Type": artifact,
              },
              body: await sample.blob(),
            }, 35000);
          } catch (problem) {
            if (!(problem instanceof ApiError && problem.status === 409)) throw problem;
          }
        }
      }
      const response = await request(url, { method: "POST", headers }, 30000);
      const value: Graph = await response.json();
      setGraph({ state: "ready", value });
      if (withSamples) setNotice("Synthetic invoice evidence is in this case.");
    } catch (problem) {
      if (problem instanceof ApiError && problem.status === 401) sessionExpired();
      else setGraph({ state: "error", message: errorMessage(problem) });
    } finally {
      setWorking(undefined);
    }
  }

  const current = graph.state === "ready" ? graph.value : undefined;

  return (
    <section className="graph-panel" aria-label="Evidence Dependency Graph">
      <h3>Evidence Dependency Graph</h3>
      <div className="case-actions graph-actions">
        <button type="button" className="case-primary" disabled={Boolean(working) || graph.state === "loading" || current?.state === "empty"}
          onClick={() => void build(false)}>{working === "build" ? "Building…" : "Build graph"}</button>
        {canUpload && <button type="button" disabled={Boolean(working) || graph.state === "loading"}
          onClick={() => void build(true)}>{working === "samples" ? "Adding demo evidence…" : "Add invoice demo evidence"}</button>}
      </div>
      {notice && <p className="account-notice" role="status">{notice}</p>}
      {graph.state === "loading" && <p className="case-empty graph-message" role="status">{working === "samples" ? "Uploading synthetic records and building the graph…" : working ? "Building the evidence graph…" : "Loading graph…"}</p>}
      {graph.state === "error" && <p className="account-error" role="alert">{graph.message}</p>}
      {current?.state === "empty" && <p className="case-empty graph-message">Upload evidence or add the invoice demo records to build a graph.</p>}
      {current?.state === "pending" && <p className="case-empty graph-message">Evidence is ready. Select Build graph to connect its records.</p>}
      {current?.state === "stale" && <p className="case-empty graph-message">The graph is out of date. Select Build graph to refresh it.</p>}
      {current?.state === "ready" && <GraphExplorer graph={current} investigator={canUpload} />}
    </section>
  );
}
