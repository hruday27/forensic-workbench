import { useEffect, useMemo, useState, type FormEvent } from "react";
import { ApiError, errorMessage, request, startDownload, type Load } from "./api";
import { evidenceTypes, relationshipNames } from "./project";
import { formatIst as time } from "./time";

type Kind = keyof typeof evidenceTypes;
type Query = { conditions: { field: string; mode: string; value: string | null }[]; evidence_type: Kind | null; depth: number };
type SavedSearch = { id: string; criteria: Query; created_at: string; direct_count: number; connected_count: number };
type SavedReport = { id: string; created_at: string };
type RecordReference = { id: string; kind: Kind; source_reference: string; upload_id: string; timestamp: string | null };
type Step = {
  parent: { kind: Kind }; child: { kind: Kind }; kind: keyof typeof relationshipNames;
  forward: boolean; confidence: "source_linked" | "inferred"; explanation: string;
};
type Event = { action: string; outcome: string; reason: string; created_at: string };
type Report = SavedReport & {
  case: { reference: string; title: string; status: string };
  author: string; conclusions: string; criteria: Query; search_saved_at: string;
  findings: {
    direct: { record: RecordReference }[];
    connected: { record: RecordReference; path: Step[]; needs_review: boolean }[];
    graph_state: string; direct_limited: boolean; connected_limited: boolean;
  };
  integrity: { upload_id: string; status: string; checked_at: string | null; originals_allowed: boolean }[];
  access_decisions: Event[]; audit: Event[];
};
type Props = { caseId: string; token: string; sessionExpired: () => void; openSearch: () => void };

const words = (value: string) => value.replaceAll("_", " ").replaceAll(".", " ");

function criteriaLabel(query: Query) {
  const filters = query.conditions.map((condition) =>
    `${words(condition.field)} ${condition.mode === "exact" ? "=" : "contains"} ${condition.value ?? "Hidden"}`);
  if (query.evidence_type) filters.push(evidenceTypes[query.evidence_type]);
  return [...filters, `Depth ${query.depth}`].join(" · ");
}

function Events({ title, events }: { title: string; events: Event[] }) {
  return <details className="report-disclosure">
    <summary>{title} ({events.length})</summary>
    {events.length ? <ul>{events.map((entry, index) => <li key={index}>
      <strong>{words(entry.action)}</strong> · {entry.outcome} · {words(entry.reason)}
      <time dateTime={entry.created_at}>{time(entry.created_at)}</time>
    </li>)}</ul> : <p>None recorded for this selection.</p>}
  </details>;
}

function Preview({ report }: { report: Report }) {
  const { findings } = report;
  return <article className="report-preview" aria-label="Investigation report preview">
    <header>
      <span className="case-ref">{report.case.reference}</span>
      <h4>{report.case.title}</h4>
      <p>{report.author} · Generated {time(report.created_at)}</p>
    </header>
    <h5>Search used for this report</h5>
    <p>{criteriaLabel(report.criteria)} · Saved {time(report.search_saved_at)}</p>
    <h5>Investigator conclusions</h5>
    <p className="report-conclusion">{report.conclusions || "No investigator conclusions recorded."}</p>
    <h5>Evidence found</h5>
    <p className="report-counts" role="status">
      <span>{findings.direct.length} direct {findings.direct.length === 1 ? "match" : "matches"}</span>
      <span>{findings.connected.length} connected {findings.connected.length === 1 ? "record" : "records"}</span>
    </p>
    {["stale", "pending", "unavailable"].includes(findings.graph_state) && <p>Graph state at generation was {findings.graph_state}.</p>}
    {(findings.direct_limited || findings.connected_limited) && <p>The report contains the returned search selection.</p>}
    <ul className="report-findings">
      {findings.direct.map(({ record }) => <li key={record.id}>
        <strong>{evidenceTypes[record.kind]}</strong><small>Direct match · {record.source_reference}</small>
      </li>)}
      {findings.connected.map(({ record, path, needs_review }) => <li key={record.id}>
        <details>
          <summary><strong>{evidenceTypes[record.kind]}</strong>
            <small>{path.length} {path.length === 1 ? "hop" : "hops"} · {needs_review ? "Needs review" : "Source-linked path"}</small>
          </summary>
          <ol>{path.map((step, index) => (
            <li key={index}>
              <strong>{evidenceTypes[step.parent.kind]} {step.forward ? "→" : "←"} {relationshipNames[step.kind]} {step.forward ? "→" : "←"} {evidenceTypes[step.child.kind]}</strong>
              <p>{step.explanation}</p>
            </li>
          ))}</ol>
        </details>
      </li>)}
    </ul>
    <details className="report-disclosure">
      <summary>Evidence integrity and original access ({report.integrity.length})</summary>
      {report.integrity.length ? <ul>{report.integrity.map((entry) => <li key={entry.upload_id}>
        <code>{entry.upload_id}</code>
        <p>{entry.status} · {entry.originals_allowed ? "Original download permitted" : "Original download restricted"}</p>
        {entry.checked_at && <time dateTime={entry.checked_at}>{time(entry.checked_at)}</time>}
      </li>)}</ul> : <p>No uploads in this selection.</p>}
    </details>
    <Events title="Original access decisions" events={report.access_decisions} />
    <Events title="Relevant audit events" events={report.audit} />
  </article>;
}

export default function ReportsPanel({ caseId, token, sessionExpired, openSearch }: Props) {
  const historyUrl = `/api/cases/${caseId}/search/history`;
  const url = `/api/cases/${caseId}/reports`;
  const headers = useMemo(() => ({ Authorization: `Bearer ${token}` }), [token]);
  const [sources, setSources] = useState<Load<{ queries: SavedSearch[]; reports: SavedReport[] }>>({ state: "loading" });
  const [searchId, setSearchId] = useState("");
  const [conclusions, setConclusions] = useState("");
  const [report, setReport] = useState<Report>();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      try {
        const options = { headers, signal: controller.signal };
        const [queries, reports] = await Promise.all([
          request(historyUrl, options).then((response) => response.json() as Promise<SavedSearch[]>),
          request(url, options).then((response) => response.json() as Promise<SavedReport[]>),
        ]);
        if (!controller.signal.aborted) {
          setSources({ state: "ready", value: { queries, reports } });
          setSearchId(queries[0]?.id ?? "");
        }
      } catch (problem) {
        if (controller.signal.aborted) return;
        if (problem instanceof ApiError && problem.status === 401) sessionExpired();
        else setSources({ state: "error", message: errorMessage(problem) });
      }
    })();
    return () => controller.abort();
  }, [historyUrl, url, headers, sessionExpired]);

  async function act(action: "create" | "open" | "pdf" | "json", id?: string) {
    if (pending) return;
    setPending(true);
    setError("");
    try {
      if (action === "pdf" || action === "json") {
        if (!report) return;
        const response = await request(`${url}/${report.id}/export/${action}`, { method: "POST", headers }, 25000);
        startDownload(await response.blob(), `${report.case.reference}-investigation-report.${action}`);
      } else {
        const response = action === "create"
          ? await request(url, { method: "POST", headers, body: JSON.stringify({ search_id: searchId, conclusions }) }, 20000)
          : await request(`${url}/${id}`, { headers });
        const next: Report = await response.json();
        setReport(next);
        if (action === "create") setSources((current) => current.state === "ready" ? {
          state: "ready", value: { ...current.value, reports: [next, ...current.value.reports].slice(0, 15) },
        } : current);
      }
    } catch (problem) {
      if (problem instanceof ApiError && problem.status === 401) sessionExpired();
      else setError(errorMessage(problem));
    } finally {
      setPending(false);
    }
  }

  function generate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (searchId) void act("create");
  }

  return <section className="report-panel" aria-label="Investigation reports">
    <h3>Investigation reports</h3>
    <p className="ui-help">Turn a saved search into a report you can download. The report keeps sensitive search fields hidden.</p>
    {sources.state === "loading" && <p role="status">Loading saved searches and reports…</p>}
    {sources.state === "error" && <p className="account-error" role="alert">{sources.message}</p>}
    {sources.state === "ready" && (
      <>
        {sources.value.queries.length ? (
          <form onSubmit={generate}>
            <fieldset className="account-fields report-fields" disabled={pending}>
              <div className="search-field"><label htmlFor="report-query">Saved search</label>
                <select id="report-query" value={searchId} onChange={(event) => setSearchId(event.target.value)}>
                  {sources.value.queries.map((item) => <option key={item.id} value={item.id}>{criteriaLabel(item.criteria)} · {time(item.created_at)}</option>)}
                </select>
              </div>
              <label>Investigator conclusions (optional)
                <textarea value={conclusions} rows={3} maxLength={4000} onChange={(event) => setConclusions(event.target.value)} />
              </label>
              <div className="case-actions"><button type="submit" className="case-primary">Generate report</button></div>
            </fieldset>
          </form>
        ) : <div className="case-actions"><p>Run a search for this case to create a report.</p><button type="button" onClick={openSearch}>Open search</button></div>}
        {sources.value.reports.length > 0 && <details className="report-disclosure">
          <summary>Saved reports ({sources.value.reports.length})</summary>
          <ul>{sources.value.reports.map((item) => (
            <li key={item.id}><button type="button" disabled={pending} onClick={() => void act("open", item.id)}>{time(item.created_at)}</button></li>
          ))}</ul>
        </details>}
      </>
    )}
    {pending && <p role="status">Preparing report…</p>}
    {error && <p className="account-error" role="alert">{error}</p>}
    {report && <><div className="case-actions report-downloads">
      <button type="button" className="case-primary" disabled={pending} onClick={() => void act("pdf")}>Download PDF</button>
      <button type="button" disabled={pending} onClick={() => void act("json")}>Download JSON</button>
    </div><Preview report={report} /></>}
  </section>;
}
