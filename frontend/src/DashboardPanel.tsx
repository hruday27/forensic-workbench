import { useEffect, useState } from "react";
import { ApiError, errorMessage, request, type Load } from "./api";
import { caseActivityLabel, caseStatuses, type CaseActivity, type CaseStatus } from "./project";
import { formatIst } from "./time";

type Summary = {
  investigations: Record<CaseStatus, number>;
  uploads: number;
  processed_records: number;
  pending_uploads: number;
  integrity: Partial<Record<"verified" | "failed" | "unchecked" | "unavailable", number>>;
  graph: { ready: number; pending: number; stale: number; artifacts: number; relationships: number } | null;
  recent_cases: { id: string; title: string; reference: string; status: CaseStatus; updated_at: string }[];
  activity: (CaseActivity & { case_id: string; case_title: string; case_reference: string })[];
};

type Props = {
  token: string;
  sessionExpired: () => void;
  openCase: (id: string) => void;
  openCases: (status?: CaseStatus) => void;
};

const count = new Intl.NumberFormat();
const statusKeys = Object.keys(caseStatuses) as CaseStatus[];
const integrityLabels = { verified: "Verified", unchecked: "Awaiting verification", failed: "Failed", unavailable: "Unavailable" };

export default function DashboardPanel({ token, sessionExpired, openCase, openCases }: Props) {
  const [summary, setSummary] = useState<Load<Summary>>({ state: "loading" });
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      try {
        const response = await request("/api/dashboard", {
          headers: { Authorization: `Bearer ${token}` }, signal: controller.signal,
        }, 16000);
        const value: Summary = await response.json();
        if (!controller.signal.aborted) setSummary({ state: "ready", value });
      } catch (problem) {
        if (controller.signal.aborted) return;
        if (problem instanceof ApiError && problem.status === 401) sessionExpired();
        else setSummary({ state: "error", message: errorMessage(problem) });
      }
    })();
    return () => controller.abort();
  }, [token, sessionExpired, revision]);

  function refresh() {
    setSummary({ state: "loading" });
    setRevision((value) => value + 1);
  }

  if (summary.state === "loading") return <p className="case-empty" role="status">Loading dashboard…</p>;
  if (summary.state === "error") {
    return <div className="case-panel dashboard-error"><p role="alert">{summary.message}</p><button onClick={refresh}>Retry</button></div>;
  }

  const data = summary.value;
  const total = statusKeys.reduce((sum, status) => sum + data.investigations[status], 0);

  return (
    <div className="dashboard">
      <dl className="dashboard-totals" aria-label="Investigation totals">
        <div><dt>Investigations</dt><dd>{count.format(total)}</dd><dd>{count.format(data.investigations.open + data.investigations.in_progress)} active</dd></div>
        <div><dt>Evidence records</dt><dd>{count.format(data.processed_records)}</dd><dd>{count.format(data.uploads)} processed uploads</dd></div>
        <div><dt>Verified uploads</dt><dd>{count.format(data.integrity.verified ?? 0)}</dd><dd>{count.format(data.integrity.unchecked ?? 0)} awaiting verification</dd></div>
        <div><dt>Graph relationships</dt><dd>{data.graph ? count.format(data.graph.relationships) : "—"}</dd>
          <dd>{data.graph ? `${count.format(data.graph.artifacts)} artifacts in current graphs` : "Graph service unavailable"}</dd></div>
      </dl>

      <div className="dashboard-layout">
        <section className="case-panel dashboard-cases" aria-labelledby="dashboard-recent">
          <div className="dashboard-title"><h2 id="dashboard-recent">Recent investigations</h2>
            <button type="button" onClick={() => openCases()}>All cases</button></div>
          {data.recent_cases.length ? (
            <ul className="dashboard-list">{data.recent_cases.map((item) => (
              <li key={item.id}>
                <button className="dashboard-row" type="button" onClick={() => openCase(item.id)}>
                  <span><span className="case-ref">{item.reference}</span><strong>{item.title}</strong>
                    <small>Updated <time dateTime={item.updated_at}>{formatIst(item.updated_at)}</time></small></span>
                  <span className="case-status" data-status={item.status}>{caseStatuses[item.status]}</span>
                </button>
              </li>
            ))}</ul>
          ) : <p className="case-empty">Your investigations will appear here.</p>}
        </section>

        <section className="case-panel dashboard-status" aria-labelledby="dashboard-status">
          <h2 id="dashboard-status">Cases by status</h2>
          <ul className="dashboard-status-list">{statusKeys.map((status) => {
            const statusCount = data.investigations[status];
            return (
              <li key={status}><button type="button" onClick={() => openCases(status)}>
                <span>{caseStatuses[status]}</span><strong>{count.format(statusCount)}</strong>
                <span className="dashboard-meter" aria-hidden="true">
                  <span data-status={status} style={{ width: total ? `${statusCount / total * 100}%` : "0%" }} />
                </span>
              </button></li>
            );
          })}</ul>
        </section>

        <section className="case-panel dashboard-activity" aria-labelledby="dashboard-activity">
          <h2 id="dashboard-activity">Recent case activity</h2>
          {data.activity.length ? (
            <ul className="dashboard-list">{data.activity.map((event) => (
              <li key={event.id}>
                <button className="dashboard-row" type="button" onClick={() => openCase(event.case_id)}>
                  <span><strong>{caseActivityLabel(event)}</strong><small>{event.case_reference} · {event.case_title}</small></span>
                  <span className="dashboard-event-time"><time dateTime={event.created_at}>{formatIst(event.created_at)}</time></span>
                </button>
              </li>
            ))}</ul>
          ) : <p className="case-empty">Case activity will appear here.</p>}
        </section>

        <section className="case-panel dashboard-health" aria-labelledby="dashboard-health">
          <h2 id="dashboard-health">Evidence integrity</h2>
          <dl className="dashboard-stat-list">
            {Object.entries(integrityLabels).map(([status, label]) => (
              <div key={status}><dt>{label}</dt><dd data-integrity={status}>{count.format(data.integrity[status as keyof Summary["integrity"]] ?? 0)}</dd></div>
            ))}
            <div><dt>Pending processing</dt><dd>{count.format(data.pending_uploads)}</dd></div>
          </dl>
          <h2>Graph readiness</h2>
          {data.graph ? <dl className="dashboard-stat-list">
            <div><dt>Current</dt><dd>{count.format(data.graph.ready)}</dd></div>
            <div><dt>Awaiting build</dt><dd>{count.format(data.graph.pending)}</dd></div>
            <div><dt>Needs rebuild</dt><dd>{count.format(data.graph.stale)}</dd></div>
          </dl> : <p className="case-empty">Graph statistics are temporarily unavailable.</p>}
        </section>
      </div>
      <div className="dashboard-footer"><button type="button" onClick={refresh}>Refresh dashboard</button></div>
    </div>
  );
}
