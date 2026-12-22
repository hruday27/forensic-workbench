import { useEffect, useMemo, useState } from "react";
import { ApiError, errorMessage, request, type Load } from "./api";
import { formatIst } from "./time";

type Event = {
  sequence: number; action: string; outcome: string; reason: string; created_at: string;
  actor_id: string | null; evidence_id: string | null; previous_hash: string; entry_hash: string;
};
type Check = { intact: boolean; checked: number; first_problem: number | null };
type Props = { caseId?: string; token: string; sessionExpired: () => void };

const pageSize = 25;
const actionNames: Record<string, string> = {
  "evidence.names": "Upload names revealed", "evidence.reveal": "Evidence fields revealed",
  "graph.reveal": "Graph fields revealed", "timeline.reveal": "Timeline fields revealed",
  "account.register": "Account created", "account.status": "Account status changed",
  "auth.login": "Sign-in attempt", "auth.logout": "Signed out",
  "case.create": "Case created", "case.update": "Case updated", "evidence.upload": "Evidence uploaded and processed",
  "evidence.preview": "Evidence preview", "evidence.integrity": "Integrity verification", "graph.build": "Graph build",
  "evidence.assign": "Log access assigned", "evidence.revoke": "Log access revoked",
  "search.run": "Investigation search", "original.download": "Original download", "original.permission_change": "Original permission change",
  "report.generate": "Report generated", "report.export": "Report export", "report.view": "Report access",
};

export default function AuditPanel({ caseId, token, sessionExpired }: Props) {
  const url = caseId ? `/api/cases/${caseId}/audit` : "/api/admin/audit";
  const headers = useMemo(() => ({ Authorization: `Bearer ${token}` }), [token]);
  const [events, setEvents] = useState<Load<Event[]>>({ state: "loading" });
  const [more, setMore] = useState(false);
  const [busy, setBusy] = useState<"check" | "more">();
  const [check, setCheck] = useState<Check>();
  const [error, setError] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      try {
        const response = await request(`${url}?limit=${pageSize}`, { headers, signal: controller.signal });
        const items: Event[] = await response.json();
        if (!controller.signal.aborted) {
          setEvents({ state: "ready", value: items });
          setMore(items.length === pageSize);
        }
      } catch (problem) {
        if (controller.signal.aborted) return;
        if (problem instanceof ApiError && problem.status === 401) sessionExpired();
        else setEvents({ state: "error", message: errorMessage(problem) });
      }
    })();
    return () => controller.abort();
  }, [url, headers, sessionExpired]);

  async function act(action: "check" | "more") {
    if (busy || events.state !== "ready") return;
    setBusy(action);
    setError("");
    try {
      if (action === "check") {
        setCheck(undefined);
        const response = await request(`${url}/verify`, { headers }, 20000);
        setCheck(await response.json());
      } else {
        const cursor = events.value.at(-1)?.sequence;
        const response = await request(`${url}?limit=${pageSize}&before=${cursor}`, { headers });
        const items: Event[] = await response.json();
        setEvents({ state: "ready", value: [...events.value, ...items] });
        setMore(items.length === pageSize);
      }
    } catch (problem) {
      if (problem instanceof ApiError && problem.status === 401) sessionExpired();
      else setError(errorMessage(problem));
    } finally {
      setBusy(undefined);
    }
  }

  return (
    <section className="audit-panel" aria-label={caseId ? "Case audit trail" : "System audit trail"}>
      <div className="integrity-heading">
        <h3>{caseId ? "Audit trail" : "System audit trail"}</h3>
        <button type="button" className="case-primary" disabled={Boolean(busy) || events.state !== "ready"}
          onClick={() => void act("check")}>{busy === "check" ? "Verifying…" : "Verify audit chain"}</button>
      </div>
      <p className="ui-help">
        {caseId ? "This log shows actions taken in the case and their outcomes." : "This log shows system activity, including account and sign-in events."}
        {" "}Verify audit chain checks the saved entries for changes or gaps.
      </p>
      {events.state === "loading" && <p role="status">Loading audit entries…</p>}
      {events.state === "error" && <p className="account-error" role="alert">{events.message}</p>}
      {error && <p className="account-error" role="alert">{error}</p>}
      {check && (
        <p role="status" className={check.intact ? "account-notice" : "account-error"}>
          {check.intact ? `Chain intact · ${check.checked} ${check.checked === 1 ? "entry" : "entries"} checked`
            : `Chain verification failed near entry ${check.first_problem}`}
        </p>
      )}
      {events.state === "ready" && (
        <>
          {events.value.length === 0 && <p className="case-empty">No audit entries yet.</p>}
          <ol className="search-records">
            {events.value.map((entry) => (
              <li key={entry.sequence} className="search-record">
                <details>
                  <summary>
                    <span className="search-record-title">
                      <strong>{actionNames[entry.action] ?? entry.action}</strong>
                      <span className="audit-outcome" data-outcome={entry.outcome}>{entry.outcome}</span>
                    </span>
                    <small><time dateTime={entry.created_at}>{formatIst(entry.created_at)}</time></small>
                  </summary>
                  <dl className="graph-fields search-record-body">
                    <div><dt>Entry</dt><dd>{entry.sequence}</dd></div>
                    <div><dt>{entry.action === "evidence.assign" || entry.action === "evidence.revoke" ? "Investigator ID" : "Reason"}</dt>
                      <dd>{entry.reason.replaceAll("_", " ")}</dd></div>
                    {entry.actor_id && <div><dt>Account ID</dt><dd><code>{entry.actor_id}</code></dd></div>}
                    {entry.evidence_id && <div><dt>Upload ID</dt><dd><code>{entry.evidence_id}</code></dd></div>}
                    <div><dt>Entry hash</dt><dd><code>{entry.entry_hash}</code></dd></div>
                    <div><dt>Previous hash</dt><dd><code>{entry.previous_hash}</code></dd></div>
                  </dl>
                </details>
              </li>
            ))}
          </ol>
          {more && <button type="button" disabled={Boolean(busy)} onClick={() => void act("more")}>Load older entries</button>}
        </>
      )}
    </section>
  );
}
