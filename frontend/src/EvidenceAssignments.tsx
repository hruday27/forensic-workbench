import { useEffect, useMemo, useState, type FormEvent } from "react";
import { ApiError, errorMessage, request, type Load } from "./api";
import { evidenceTypes } from "./project";

type Props = { token: string; sessionExpired: () => void };
type Case = { id: string; reference: string; title: string; owner_email: string };
type Log = { id: string; filename: string; artifact_type: keyof typeof evidenceTypes; assigned: boolean };
type AssignmentPage = {
  investigator: string; active: boolean; full_access: boolean; is_owner: boolean; items: Log[]; more: boolean;
};
const pageSize = 15;

export default function EvidenceAssignments({ token, sessionExpired }: Props) {
  const headers = useMemo(() => ({ Authorization: `Bearer ${token}` }), [token]);
  const [caseFilter, setCaseFilter] = useState({ q: "", offset: 0 });
  const [caseResults, setCaseResults] = useState<Load<Case[]>>({ state: "loading" });
  const [selectedCase, setSelectedCase] = useState<Case>();

  useEffect(() => {
    const controller = new AbortController();
    const params = new URLSearchParams({
      q: caseFilter.q, offset: String(caseFilter.offset), limit: String(pageSize + 1),
    });
    void (async () => {
      try {
        const response = await request(`/api/admin/cases?${params}`, { headers, signal: controller.signal });
        const value: Case[] = await response.json();
        if (!controller.signal.aborted) setCaseResults({ state: "ready", value });
      } catch (problem) {
        if (controller.signal.aborted) return;
        if (problem instanceof ApiError && problem.status === 401) sessionExpired();
        else setCaseResults({ state: "error", message: errorMessage(problem) });
      }
    })();
    return () => controller.abort();
  }, [caseFilter, headers, sessionExpired]);

  function findCases(q: string, offset = 0) {
    setSelectedCase(undefined);
    setCaseResults({ state: "loading" });
    setCaseFilter({ q, offset });
  }

  return (
    <section className="assignment-panel" aria-labelledby="assignment-heading">
      <h3 id="assignment-heading">Evidence access</h3>
      <p className="ui-help">Select a case to manage log access for its owner or another investigator.</p>
      <form className="case-filters" onSubmit={(event) => {
        event.preventDefault();
        findCases(String(new FormData(event.currentTarget).get("caseQuery") ?? "").trim());
      }}>
        <div className="case-filter-field">
          <label htmlFor="assignment-case-query">Case title or reference</label>
          <input id="assignment-case-query" name="caseQuery" maxLength={160} />
        </div>
        <button type="submit">Find cases</button>
      </form>
      {caseResults.state === "loading" && <p role="status">Loading cases…</p>}
      {caseResults.state === "error" && <p className="account-error" role="alert">{caseResults.message}</p>}
      {caseResults.state === "ready" && <>
        {caseResults.value.length === 0 && <p className="case-empty">No cases found.</p>}
        <ul className="case-rows" aria-label="Cases available for assignment">
          {caseResults.value.slice(0, pageSize).map((item) => (
            <li key={item.id}>
              <button type="button" className="case-row" aria-pressed={selectedCase?.id === item.id}
                onClick={() => setSelectedCase(item)}>
                <span><span className="case-ref">{item.reference}</span><strong>{item.title}</strong></span>
              </button>
            </li>
          ))}
        </ul>
        {(caseFilter.offset > 0 || caseResults.value.length > pageSize) && (
          <nav className="case-actions case-pagination" aria-label="Assignment case pages">
            <button type="button" disabled={caseFilter.offset === 0}
              onClick={() => findCases(caseFilter.q, caseFilter.offset - pageSize)}>Previous</button>
            <button type="button" disabled={caseResults.value.length <= pageSize}
              onClick={() => findCases(caseFilter.q, caseFilter.offset + pageSize)}>Next</button>
          </nav>
        )}
      </>}
      {selectedCase && <CaseAssignments key={selectedCase.id} selected={selectedCase} headers={headers}
        sessionExpired={sessionExpired} />}
    </section>
  );
}

function CaseAssignments({ selected, headers, sessionExpired }: {
  selected: Case; headers: HeadersInit; sessionExpired: () => void;
}) {
  const url = `/api/admin/cases/${selected.id}/assignments`;
  const [emailInput, setEmailInput] = useState("");
  const [selection, setSelection] = useState<{ email: string; offset: number }>();
  const [files, setFiles] = useState<Load<AssignmentPage>>({ state: "loading" });
  const [pending, setPending] = useState<string>();
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    if (!selection) return;
    const controller = new AbortController();
    const params = new URLSearchParams({
      email: selection.email, offset: String(selection.offset), limit: String(pageSize),
    });
    void (async () => {
      try {
        const response = await request(`${url}?${params}`, { headers, signal: controller.signal });
        const value: AssignmentPage = await response.json();
        if (!controller.signal.aborted) setFiles({ state: "ready", value });
      } catch (problem) {
        if (controller.signal.aborted) return;
        if (problem instanceof ApiError && problem.status === 401) sessionExpired();
        else setFiles({ state: "error", message: errorMessage(problem) });
      }
    })();
    return () => controller.abort();
  }, [headers, selection, sessionExpired, url]);

  function loadFiles(email: string, offset = 0) {
    setEmailInput(email);
    setFiles({ state: "loading" });
    setNotice("");
    setError("");
    setSelection({ email, offset });
  }

  function findInvestigator(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    loadFiles(emailInput.trim());
  }

  async function change(log: Log) {
    if (!selection || pending || files.state !== "ready") return;
    setPending(log.id);
    setNotice("");
    setError("");
    try {
      const response = await request(`${url}/${log.id}`, {
        method: "PUT", headers, body: JSON.stringify({ email: selection.email, assigned: !log.assigned }),
      });
      const updated: Log = await response.json();
      setFiles({
        state: "ready",
        value: { ...files.value, full_access: false, items: files.value.items.map((item) => item.id === updated.id ? updated : item) },
      });
      setNotice(updated.assigned ? `Assigned ${updated.filename}.` : `Revoked access to ${updated.filename}.`);
    } catch (problem) {
      if (problem instanceof ApiError && problem.status === 401) sessionExpired();
      else setError(errorMessage(problem));
    } finally {
      setPending(undefined);
    }
  }

  return (
    <section className="evidence-preview" aria-label="Assign case logs">
      <div className="assignment-owner">
        <div className="admin-account-name">
          <strong>{selected.reference} · {selected.title}</strong>
          <span>Case owner · {selected.owner_email}</span>
        </div>
        <button type="button" disabled={Boolean(pending)} onClick={() => loadFiles(selected.owner_email)}>
          Show owner’s logs
        </button>
      </div>
      <form className="case-filters" onSubmit={findInvestigator}>
        <div className="case-filter-field">
          <label htmlFor="assignment-email">Investigator’s account email</label>
          <input id="assignment-email" name="email" type="email" autoComplete="off" maxLength={254} required
            value={emailInput} disabled={Boolean(pending)} onChange={(event) => {
              setEmailInput(event.target.value);
              setSelection(undefined);
              setFiles({ state: "loading" });
              setNotice("");
              setError("");
            }} />
        </div>
        <button type="submit" disabled={Boolean(pending)}>Show logs</button>
      </form>
      {selection && files.state === "loading" && <p role="status">Loading logs…</p>}
      {files.state === "error" && <p className="account-error" role="alert">{files.message}</p>}
      {notice && <p className="account-notice" role="status">{notice}</p>}
      {error && <p className="account-error" role="alert">{error}</p>}
      {selection && files.state === "ready" && <>
        <h4>Logs for {files.value.investigator}{files.value.is_owner && " · Case owner"}</h4>
        <p className="ui-help">{files.value.is_owner
          ? "Revoke hides the selected log from the owner. Assign restores it. The owner can still edit the case and upload new logs."
          : "Assignments control which logs this investigator can review in Evidence, Graph, and Search."}</p>
        {!files.value.active && <p className="case-empty">This account is inactive. You can revoke existing assignments.</p>}
        {!files.value.is_owner && files.value.full_access && <p className="case-empty">
          This investigator currently has access to the whole case. Assigning a file switches them to selected files only.
        </p>}
        {files.value.items.length === 0 && <p className="case-empty">This case has no uploaded logs yet.</p>}
        <ul className="admin-accounts">
          {files.value.items.map((log) => (
            <li key={log.id}>
              <span className="admin-account-name">
                <strong>{log.filename}</strong>
                <small>{evidenceTypes[log.artifact_type]} · Upload {log.id.slice(0, 8)}</small>
              </span>
              <span className="case-status" data-status={log.assigned ? "closed" : "in_progress"}>
                {log.assigned ? "Assigned" : files.value.is_owner ? "Revoked" : "Unassigned"}
              </span>
              <button type="button" disabled={Boolean(pending) || (!files.value.active && !log.assigned)}
                aria-label={`${log.assigned ? "Revoke" : "Assign"} ${log.filename}`} onClick={() => void change(log)}>
                {pending === log.id ? "Saving…" : log.assigned ? "Revoke" : "Assign"}
              </button>
            </li>
          ))}
        </ul>
        {(selection.offset > 0 || files.value.more) && <nav className="case-actions case-pagination" aria-label="Assignment log pages">
          <button type="button" disabled={Boolean(pending) || selection.offset === 0}
            onClick={() => loadFiles(selection.email, selection.offset - pageSize)}>Previous</button>
          <button type="button" disabled={Boolean(pending) || !files.value.more}
            onClick={() => loadFiles(selection.email, selection.offset + pageSize)}>Next</button>
        </nav>}
      </>}
    </section>
  );
}
