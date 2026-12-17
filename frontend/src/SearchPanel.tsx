import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { ApiError, errorMessage, request, type Load } from "./api";
import { evidenceTypes, relationshipNames } from "./project";
import { formatIst, istFromInput, istToInput } from "./time";

const fields = {
  filename: "Filename", file_path: "File path", sha256: "SHA-256", process_id: "Process ID",
  url: "URL", ip_address: "IP address", evidence_id: "Evidence ID",
  parent_process_id: "Parent process ID", event_id: "Event ID", port: "Remote port", host: "Computer name",
};
const valueHints: Record<keyof typeof fields, string> = {
  filename: "Enter a filename", file_path: "Enter a file path", sha256: "Enter a 64-character hash",
  process_id: "Enter a process ID", url: "Enter a web address", ip_address: "Enter an IP address",
  parent_process_id: "Enter a parent process ID", event_id: "Enter an event ID",
  port: "Enter a port number", host: "Enter a computer name",
  evidence_id: "Enter an upload or record ID",
};
const textFields = new Set(["filename", "file_path", "url"]);
const privacyGroups = {
  show_filenames: "Filenames",
  show_locations: "File paths and URLs",
  show_network: "Computer names, network addresses and ports",
};
const previewLabels: Record<string, string> = { ...fields, port: "Port" };
const graphMessages = {
  pending: "Build the case graph to include connected records.",
  stale: "The case graph is out of date. Rebuild it, then run the search again.",
  unavailable: "The graph store is unavailable. Direct matches are available below.",
};

type EvidenceType = keyof typeof evidenceTypes;
type Condition = { field: keyof typeof fields; mode: "exact" | "contains"; value: string };
type DraftCondition = Condition & { key: string };
type PrivacyGroup = keyof typeof privacyGroups;
type Privacy = Record<PrivacyGroup, boolean>;
type Criteria = {
  conditions: Condition[];
  evidence_type: EvidenceType | null;
  start_time: string | null;
  end_time: string | null;
  depth: number;
  privacy: Privacy;
};
type DisplayCriteria = Omit<Criteria, "conditions" | "privacy"> & {
  conditions: (Omit<Condition, "value"> & { value: string | null })[];
};
type RecordLabel = { id: string; title: string | null; kind: EvidenceType };
type RecordSummary = RecordLabel & {
  upload_id: string; upload_filename: string | null; source_reference: string; timestamp: string | null;
  preview: Record<string, string | number | null>;
};
type PathStep = {
  parent: RecordLabel; child: RecordLabel; kind: keyof typeof relationshipNames;
  confidence: "source_linked" | "inferred"; rule: string; forward: boolean;
};
type Results = {
  direct: { record: RecordSummary; matches: (Omit<Condition, "value"> & { value: string | number | null; scope: "record" | "upload" })[] }[];
  connected: { record: RecordSummary; path: PathStep[]; needs_review: boolean }[];
  direct_limited: boolean;
  connected_limited: boolean;
  graph_state: keyof typeof graphMessages | "ready" | "not_requested";
  criteria: DisplayCriteria;
  disclosure: Disclosure;
};
type Disclosure = { needs_review: number; outside_selection: number | null; revealed: PrivacyGroup[] };
type HistoryEntry = {
  id: string; criteria: DisplayCriteria; direct_count: number; connected_count: number; created_at: string;
  disclosure: Disclosure | null;
};
type SearchProps = { caseId: string; token: string; canReveal: boolean; sessionExpired: () => void; showGraph: () => void };

const protectedFields: Privacy = { show_filenames: false, show_locations: false, show_network: false };
const makeCondition = (condition: Condition = { field: "filename", mode: "exact", value: "" }): DraftCondition =>
  ({ ...condition, key: crypto.randomUUID() });

function criteriaText(criteria: DisplayCriteria) {
  const parts = criteria.conditions.map(({ field, mode, value }) =>
    `${fields[field]} ${mode === "exact" ? "=" : "contains"} ${value ?? "Hidden"}`);
  if (criteria.evidence_type) parts.push(evidenceTypes[criteria.evidence_type]);
  if (criteria.start_time) parts.push(`From ${formatIst(criteria.start_time)}`);
  if (criteria.end_time) parts.push(`Through ${formatIst(criteria.end_time)}`);
  return parts.join(" · ");
}

function disclosureText(disclosure: Disclosure) {
  return disclosure.revealed.length ? `Sensitive fields shown: ${disclosure.revealed.map((group) => privacyGroups[group]).join(", ")}`
    : "Sensitive fields shown: none";
}

function PathLabel({ record }: { record: RecordLabel }) {
  return <><strong>{record.title ?? evidenceTypes[record.kind]}</strong>{record.title && ` (${evidenceTypes[record.kind]})`}</>;
}

function RecordCard({ record, distance, needsReview, children }: {
  record: RecordSummary; distance?: number; needsReview?: boolean; children: ReactNode;
}) {
  return (
    <li className="search-record">
      <details>
        <summary>
          <span className="search-record-title">
            <strong>{record.title ?? evidenceTypes[record.kind]}</strong>
            {record.title && <span>{evidenceTypes[record.kind]}</span>}
            {distance !== undefined && <span className="search-hop">{distance} {distance === 1 ? "hop" : "hops"}</span>}
            {needsReview && <span className="search-review">Needs review</span>}
          </span>
          <small>{record.upload_filename ?? "Upload filename hidden"} · {record.source_reference}</small>
        </summary>
        <div className="search-record-body">
          {children}
          {Object.keys(record.preview).length > 0 && (
            <dl className="graph-fields">
              {Object.entries(record.preview).map(([field, value]) => (
                <div key={field}><dt>{previewLabels[field]}</dt><dd>{value ?? <span className="search-hidden">Hidden</span>}</dd></div>
              ))}
            </dl>
          )}
          <details className="search-identifiers">
            <summary>Record identifiers</summary>
            <dl className="graph-fields">
              <div><dt>Record ID</dt><dd><code>{record.id}</code></dd></div>
              <div><dt>Upload ID</dt><dd><code>{record.upload_id}</code></dd></div>
              {record.timestamp && <div><dt>Event time</dt><dd>{formatIst(record.timestamp)}</dd></div>}
            </dl>
          </details>
        </div>
      </details>
    </li>
  );
}

function ResultList({ value, showGraph }: { value: Results; showGraph: () => void }) {
  const state = value.graph_state;
  const { criteria, disclosure } = value;
  const needsGraph = state === "stale" || state === "pending";
  return (
    <section className="search-results" aria-label="Investigation results">
      <p className="search-totals" role="status">
        <span><strong>{value.direct.length}</strong> direct {value.direct.length === 1 ? "match" : "matches"}</span>
        <span><strong>{value.connected.length}</strong> connected {value.connected.length === 1 ? "record" : "records"}</span>
      </p>
      <p className="search-disclosure">
        {disclosureText(disclosure)}
        {disclosure.needs_review > 0 && <span>{disclosure.needs_review} connected {disclosure.needs_review === 1 ? "record needs" : "records need"} review</span>}
        {disclosure.outside_selection !== null && <span>{disclosure.outside_selection} outside this selection</span>}
      </p>
      <p className="search-query-summary">{criteriaText(criteria)} · Graph depth {criteria.depth}</p>
      {(needsGraph || state === "unavailable") && (
        <div className="search-graph-status">
          <p>{graphMessages[state]}</p>
          {needsGraph && <button type="button" onClick={showGraph}>Open graph</button>}
        </div>
      )}
      {value.direct_limited && <p className="case-empty">Showing the first 50 direct matches. Add a filter to narrow the search.</p>}
      {value.connected_limited && <p className="case-empty">Showing the first 50 connected records by distance.</p>}
      {!value.direct.length && <p className="case-empty">No eligible evidence matched these filters.</p>}
      {value.direct.length > 0 && (
        <section aria-label="Direct matches">
          <h4>Direct matches</h4>
          <p className="ui-help search-result-help">These records match the filters you entered. Open a result to see which fields matched.</p>
          <ol className="search-records">{value.direct.map(({ record, matches }) => (
            <RecordCard key={record.id} record={record}>
              <p>Matches all submitted filters.</p>
              {matches.length > 0 && (
                <dl className="graph-fields">
                  {matches.map(({ field, mode, value, scope }, index) => (
                    <div key={index}>
                      <dt>{scope === "upload" ? "Upload " : ""}{fields[field]} <small>({mode === "exact" ? "exact" : "contains"})</small></dt>
                      <dd>{value ?? <span className="search-hidden">Hidden</span>}</dd>
                    </div>
                  ))}
                </dl>
              )}
            </RecordCard>
          ))}</ol>
        </section>
      )}
      {value.connected.length > 0 && (
        <section aria-label="Connected records">
          <h4>Connected records</h4>
          <p className="ui-help search-result-help">Open a record to see the arrows that connect it to a direct match.</p>
          <ol className="search-records">{value.connected.map(({ record, path, needs_review }) => (
            <RecordCard key={record.id} record={record} distance={path.length} needsReview={needs_review}>
              <p>Path from a direct match</p>
              <ol className="search-path">
                {path.map((step) => (
                  <li key={step.child.id}>
                    <PathLabel record={step.parent} />{" "}
                    <span>{step.forward ? "→" : "←"} {relationshipNames[step.kind]} {step.forward ? "→" : "←"}</span>{" "}
                    <PathLabel record={step.child} />
                    <small>{step.confidence === "inferred" ? "Inferred match" : "Source-linked match"} · {step.rule}</small>
                  </li>
                ))}
              </ol>
            </RecordCard>
          ))}</ol>
        </section>
      )}
    </section>
  );
}

export default function SearchPanel({ caseId, token, canReveal, sessionExpired, showGraph }: SearchProps) {
  const url = `/api/cases/${caseId}/search`;
  const headers = useMemo(() => ({ Authorization: `Bearer ${token}` }), [token]);
  const [conditions, setConditions] = useState(() => [makeCondition()]);
  const [kind, setKind] = useState<EvidenceType | "">("");
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [depth, setDepth] = useState(0);
  const [privacy, setPrivacy] = useState<Privacy>(protectedFields);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [results, setResults] = useState<Results>();
  const [history, setHistory] = useState<Load<HistoryEntry[]>>({ state: "loading" });
  const [historyOpen, setHistoryOpen] = useState(false);
  const [historyRevision, setHistoryRevision] = useState(0);
  const runButton = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      try {
        const response = await request(`${url}/history`, { headers, signal: controller.signal });
        const value: HistoryEntry[] = await response.json();
        if (!controller.signal.aborted) setHistory({ state: "ready", value });
      } catch (problem) {
        if (controller.signal.aborted) return;
        if (problem instanceof ApiError && problem.status === 401) sessionExpired();
        else setHistory({ state: "error", message: errorMessage(problem) });
      }
    })();
    return () => controller.abort();
  }, [url, headers, historyRevision, sessionExpired]);

  function update(key: string, changes: Partial<Condition>) {
    setConditions((previous) => previous.map((condition) => condition.key === key ? { ...condition, ...changes } : condition));
  }

  async function fetchResults(endpoint: string, body: () => Criteria | Privacy) {
    if (pending) return;
    setError("");
    setResults(undefined);
    setPending(true);
    setHistoryOpen(false);
    try {
      const response = await request(endpoint, { method: "POST", headers, body: JSON.stringify(body()) }, 20000);
      setResults(await response.json());
      setHistoryRevision((previous) => previous + 1);
    } catch (problem) {
      if (problem instanceof ApiError && problem.status === 401) sessionExpired();
      else setError(errorMessage(problem));
    } finally {
      setPending(false);
    }
  }

  function run(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void fetchResults(url, () => ({
      conditions: conditions.flatMap(({ field, mode, value }) => value.trim() ? [{ field, mode, value: value.trim() }] : []),
      evidence_type: kind || null,
      start_time: istFromInput(start),
      end_time: istFromInput(end),
      depth,
      privacy,
    }));
  }

  function restore(criteria: DisplayCriteria) {
    const editable = criteria.conditions.flatMap(({ field, mode, value }) => value === null ? [] : [makeCondition({ field, mode, value })]);
    setConditions(editable.length ? editable : [makeCondition()]);
    setKind(criteria.evidence_type ?? "");
    setStart(istToInput(criteria.start_time));
    setEnd(istToInput(criteria.end_time));
    setDepth(criteria.depth);
    setError("");
    setResults(undefined);
    setHistoryOpen(false);
    runButton.current?.focus();
  }

  return (
    <section className="search-panel" aria-label="Investigation search">
      <h3>Investigation search</h3>
      <p className="ui-help">Search for a detail you know, such as a filename or process ID. Each direct match must meet every condition you enter.</p>
      <form onSubmit={run}>
        <fieldset className="account-fields search-form" disabled={pending}>
          {conditions.map((condition, index) => (
            <div key={condition.key} className="search-condition" role="group" aria-label={`Search condition ${index + 1}`}>
              <div className="search-field">
                <label htmlFor={`search-field-${condition.key}`}>Search field</label>
                <select id={`search-field-${condition.key}`} value={condition.field} onChange={(event) => {
                  const field = event.target.value as Condition["field"];
                  update(condition.key, { field, value: "", mode: "exact" });
                }}>
                  {Object.entries(fields).map(([field, label]) => <option key={field} value={field}>{label}</option>)}
                </select>
              </div>
              <div className="search-field">
                <label htmlFor={`search-value-${condition.key}`}>Search value</label>
                <input id={`search-value-${condition.key}`} value={condition.value} maxLength={2048}
                  placeholder={valueHints[condition.field]}
                  onChange={(event) => update(condition.key, { value: event.target.value })} />
              </div>
              {textFields.has(condition.field) && <div className="search-field">
                <label htmlFor={`search-match-${condition.key}`}>Match</label>
                <select id={`search-match-${condition.key}`} value={condition.mode}
                  onChange={(event) => update(condition.key, { mode: event.target.value as Condition["mode"] })}>
                  <option value="exact">Exact</option><option value="contains">Contains</option>
                </select>
              </div>}
              {conditions.length > 1 && <button type="button" aria-label={`Remove condition ${index + 1}`}
                onClick={() => setConditions((previous) => previous.filter((item) => item.key !== condition.key))}>Remove</button>}
            </div>
          ))}
          <div className="case-actions">
            <button type="button" disabled={conditions.length >= 6} onClick={() => setConditions((previous) => [...previous, makeCondition()])}>
              Add condition
            </button>
          </div>
          <div className="search-filters">
            <div className="search-field">
              <label htmlFor="search-evidence-type">Evidence type</label>
              <select id="search-evidence-type" value={kind} onChange={(event) => setKind(event.target.value as EvidenceType | "")}>
                <option value="">All types</option>
                {Object.entries(evidenceTypes).map(([type, label]) => <option key={type} value={type}>{label}</option>)}
              </select>
            </div>
            <div className="search-field">
              <label htmlFor="search-depth">Graph depth</label>
              <select id="search-depth" aria-describedby="search-depth-help" value={depth} onChange={(event) => setDepth(Number(event.target.value))}>
                <option value={0}>0 · Direct matches only</option>
                <option value={1}>1 hop</option><option value={2}>2 hops</option><option value={3}>3 hops</option>
              </select>
              <small className="ui-help" id="search-depth-help">Each hop follows one arrow from a match to another record.</small>
            </div>
          </div>
          <details className="detail-disclosure search-time">
            <summary>Time range (IST){(start || end) && " · Set"}</summary>
            <div className="search-filters">
              <div className="search-field">
                <label htmlFor="search-start">Start time (IST)</label>
                <input id="search-start" type="datetime-local" step="any" value={start} onChange={(event) => setStart(event.target.value)} />
              </div>
              <div className="search-field">
                <label htmlFor="search-end">End time (IST)</label>
                <input id="search-end" type="datetime-local" step="any" value={end} onChange={(event) => setEnd(event.target.value)} />
              </div>
            </div>
          </details>
          {canReveal && <fieldset className="search-privacy">
            <legend>Reveal sensitive fields in this search</legend>
            <p className="ui-help">These details are hidden by default. Select any fields you want shown in the results.</p>
            {Object.entries(privacyGroups).map(([key, label]) => {
              const group = key as PrivacyGroup;
              return (
                <label key={group}>
                  <input type="checkbox" checked={privacy[group]} onChange={(event) => {
                    const checked = event.target.checked;
                    setPrivacy((previous) => ({ ...previous, [group]: checked }));
                    setResults(undefined);
                  }} />
                  {label}
                </label>
              );
            })}
          </fieldset>}
          <div className="case-actions">
            <button ref={runButton} type="submit" className="case-primary">{pending ? "Searching…" : "Run search"}</button>
            <button type="button" aria-controls="search-history" aria-expanded={historyOpen} onClick={() => setHistoryOpen(!historyOpen)}>
              Search history
            </button>
          </div>
        </fieldset>
      </form>
      {pending && <p role="status">Searching evidence…</p>}
      {error && <p className="account-error" role="alert">{error}</p>}
      <section className="search-history" id="search-history" hidden={!historyOpen} aria-label="Search history">
        <p className="ui-help search-result-help">Reuse filters fills the form. Run saved search repeats a search with protected values.</p>
        {history.state === "loading" && <p role="status">Loading search history…</p>}
        {history.state === "error" && <p className="account-error" role="alert">{history.message}</p>}
        {history.state === "ready" && (
          history.value.length ? <ol className="search-records">{history.value.map((entry) => (
            <li key={entry.id} className="search-history-entry">
              <div>
                <strong>{criteriaText(entry.criteria)}</strong>
                <small>{formatIst(entry.created_at)} · Depth {entry.criteria.depth} · {entry.direct_count} direct · {entry.connected_count} connected</small>
                {entry.disclosure && <small>{disclosureText(entry.disclosure)}</small>}
              </div>
              {entry.criteria.conditions.some((condition) => condition.value === null) ? (
                <button type="button" disabled={pending} onClick={() => void fetchResults(`${url}/history/${entry.id}/rerun`, () => privacy)}>
                  Run saved search
                </button>
              ) : (
                <button type="button" disabled={pending} onClick={() => restore(entry.criteria)}>Reuse filters</button>
              )}
            </li>
          ))}</ol> : <p className="case-empty">Your searches for this case will appear here.</p>
        )}
      </section>
      {results && <ResultList value={results} showGraph={showGraph} />}
    </section>
  );
}
