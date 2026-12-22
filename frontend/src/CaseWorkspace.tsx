import { lazy, Suspense, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { ApiError, errorMessage, request, type Load } from "./api";
import { EvidencePanel } from "./EvidencePanel";
import { caseActivityLabel, caseStatuses as statuses, projectTitle, type CaseActivity, type CaseStatus, type WorkspaceView } from "./project";
import { formatIst } from "./time";

const DashboardPanel = lazy(() => import("./DashboardPanel"));
const GraphPanel = lazy(() => import("./GraphPanel"));
const SearchPanel = lazy(() => import("./SearchPanel"));
const AuditPanel = lazy(() => import("./AuditPanel"));
const ReportsPanel = lazy(() => import("./ReportsPanel"));
const AdminPanel = lazy(() => import("./AdminPanel"));

const viewMessages = {
  evidence: {
    title: "Evidence uploads",
    create: "Create a case to upload evidence.",
    select: "Select a case from the list to open its evidence.",
  },
  graph: {
    title: "Evidence graph",
    create: "Create a case to build an evidence graph.",
    select: "Select a case from the list to open its graph.",
  },
  search: {
    title: "Investigation search",
    create: "Create a case to search its evidence.",
    select: "Select a case from the list to search its evidence.",
  },
  audit: {
    title: "Audit trail",
    create: "Create a case to record its audit activity.",
    select: "Select a case from the list to open its audit trail.",
  },
  reports: {
    title: "Investigation reports",
    create: "Create a case to prepare an investigation report.",
    select: "Select a case from the list to open its reports.",
  },
};

type Filters = { query: string; status: string; offset: number };
type CaseItem = {
  id: string;
  reference: string;
  title: string;
  description: string;
  status: CaseStatus;
  version: number;
  updated_at: string;
  assigned_only?: boolean;
  owner_restricted?: boolean;
  access_version?: number;
};
type CasePage = { items: CaseItem[]; total: number };
type CaseDetail = { record: CaseItem; activity: CaseActivity[] };
type Editor = { kind: "new" } | { kind: "edit"; record: CaseItem };

const pageSize = 10;
const emptyFilters: Filters = { query: "", status: "", offset: 0 };

type WorkspaceProps = {
  token: string;
  displayName: string;
  email: string;
  role: string;
  canCreate: boolean;
  canAdminister: boolean;
  startView: WorkspaceView;
  signOut: () => void;
  signingOut: boolean;
  signOutError: string;
  sessionExpired: () => void;
};

function Status({ status }: { status: CaseStatus }) {
  return <span className="case-status" data-status={status}>{statuses[status]}</span>;
}

export function CaseWorkspace({
  token, displayName, email, role, canCreate, canAdminister, startView, signOut, signingOut, signOutError, sessionExpired,
}: WorkspaceProps) {
  const headers = useMemo(() => ({ Authorization: `Bearer ${token}` }), [token]);
  const [filters, setFilters] = useState<Filters>(emptyFilters);
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("");
  const [revision, setRevision] = useState(0);
  const [cases, setCases] = useState<Load<CasePage & { filters: Filters }>>({ state: "loading" });
  const [selected, setSelected] = useState<string>();
  const [detail, setDetail] = useState<Load<CaseDetail>>({ state: "loading" });
  const [tab, setTab] = useState<WorkspaceView>(startView);
  const [showDashboard, setShowDashboard] = useState(startView === "overview");
  const [showAdmin, setShowAdmin] = useState(canAdminister && !canCreate);
  const [editor, setEditor] = useState<Editor>();
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState("");
  const [conflict, setConflict] = useState(false);
  const detailPanel = useRef<HTMLElement>(null);

  useEffect(() => {
    if (showDashboard || showAdmin) return;
    const controller = new AbortController();
    const params = new URLSearchParams({ limit: String(pageSize), offset: String(filters.offset) });
    if (filters.query) params.set("q", filters.query);
    if (filters.status) params.set("status", filters.status);
    setCases({ state: "loading" });
    void (async () => {
      try {
        const response = await request(`/api/cases?${params}`, { headers, signal: controller.signal });
        const value: CasePage = await response.json();
        if (!controller.signal.aborted) setCases({ state: "ready", value: { ...value, filters } });
      } catch (problem) {
        if (controller.signal.aborted) return;
        if (problem instanceof ApiError && problem.status === 401) sessionExpired();
        else setCases({ state: "error", message: errorMessage(problem) });
      }
    })();
    return () => controller.abort();
  }, [filters, headers, revision, sessionExpired, showDashboard, showAdmin]);

  useEffect(() => {
    if (!showDashboard && !showAdmin && tab !== "overview" && !selected && !editor && cases.state === "ready"
      && cases.value.filters === filters && !filters.query && !filters.status
      && cases.value.total === 1 && cases.value.items[0]) {
      setSelected(cases.value.items[0].id);
    }
  }, [cases, editor, filters, selected, tab, showDashboard, showAdmin]);

  useEffect(() => {
    if (selected && !showDashboard && !showAdmin && window.matchMedia("(max-width: 760px)").matches) {
      detailPanel.current?.scrollIntoView({ block: "start" });
    }
  }, [selected, tab, showDashboard, showAdmin]);

  useEffect(() => {
    if (!selected || showDashboard || showAdmin) return;
    const controller = new AbortController();
    const options = { headers, signal: controller.signal };
    const url = `/api/cases/${selected}`;
    setDetail({ state: "loading" });
    void (async () => {
      try {
        const [recordResponse, activityResponse] = await Promise.all([
          request(url, options), request(`${url}/activity`, options),
        ]);
        const record: CaseItem = await recordResponse.json();
        const activity: CaseActivity[] = await activityResponse.json();
        if (!controller.signal.aborted) setDetail({ state: "ready", value: { record, activity } });
      } catch (problem) {
        if (controller.signal.aborted) return;
        if (problem instanceof ApiError && problem.status === 401) sessionExpired();
        else setDetail({ state: "error", message: errorMessage(problem) });
      }
    })();
    return () => controller.abort();
  }, [selected, headers, revision, sessionExpired, showDashboard, showAdmin]);

  const currentCase = detail.state === "ready" ? detail.value.record : undefined;
  const limitedAccess = Boolean(currentCase?.assigned_only || currentCase?.owner_restricted);

  // Clear already-rendered results if an administrator changes access in another session.
  useEffect(() => {
    if (!selected || currentCase?.id !== selected || showDashboard || showAdmin || editor) return;
    const controller = new AbortController();
    const { signal } = controller;
    let checking = false;
    async function checkAccess() {
      if (checking || document.hidden) return;
      checking = true;
      try {
        const response = await request(`/api/cases/${selected}`, { headers, signal });
        const updated: CaseItem = await response.json();
        if (!signal.aborted && updated.access_version !== currentCase?.access_version) {
          setDetail({ state: "loading" });
          if (updated.access_version && tab === "audit") setTab("overview");
          setRevision((value) => value + 1);
        }
      } catch (problem) {
        if (signal.aborted || !(problem instanceof ApiError)) return;
        if (problem.status === 401) sessionExpired();
        if (problem.status === 404) {
          setSelected(undefined);
          setRevision((value) => value + 1);
        }
      } finally {
        checking = false;
      }
    }
    const timer = window.setInterval(checkAccess, 10000);
    window.addEventListener("focus", checkAccess);
    return () => {
      controller.abort();
      window.clearInterval(timer);
      window.removeEventListener("focus", checkAccess);
    };
  }, [currentCase, selected, editor, headers, sessionExpired, showDashboard, showAdmin, tab]);

  function openEditor(next: Editor | undefined) {
    setSaveError("");
    setConflict(false);
    setEditor(next);
  }

  function openView(view: Exclude<WorkspaceView, "overview">) {
    openEditor(undefined);
    setShowDashboard(false);
    setTab(view);
    if (!selected) {
      setQuery("");
      setStatus("");
      setFilters(emptyFilters);
    }
  }

  function openCases(filter: CaseStatus | "" = "") {
    setSelected(undefined);
    setQuery("");
    setStatus(filter);
    setFilters({ ...emptyFilters, status: filter });
    setTab("overview");
    openEditor(undefined);
    setShowDashboard(false);
  }

  function openCase(id: string) {
    openCases();
    setSelected(id);
  }

  async function saveCase(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!editor || saving) return;
    const fields = new FormData(event.currentTarget);
    const title = String(fields.get("title") ?? "").trim();
    const description = String(fields.get("description") ?? "").trim();
    const caseStatus = String(fields.get("status") ?? "");
    const previous = editor.kind === "edit" ? editor.record : undefined;
    setSaving(true);
    setSaveError("");
    setConflict(false);
    try {
      const response = await request(previous ? `/api/cases/${previous.id}` : "/api/cases", {
        method: previous ? "PUT" : "POST",
        headers,
        body: JSON.stringify({ title, description, status: caseStatus, version: previous?.version }),
      });
      const saved: CaseItem = await response.json();
      if (!previous) {
        setQuery("");
        setStatus("");
        setFilters(emptyFilters);
      }
      setSelected(saved.id);
      openEditor(undefined);
      setRevision((current) => current + 1);
    } catch (problem) {
      if (problem instanceof ApiError && problem.status === 401) sessionExpired();
      else {
        setSaveError(errorMessage(problem));
        setConflict(problem instanceof ApiError && problem.status === 409);
      }
    } finally {
      setSaving(false);
    }
  }

  const record = editor?.kind === "edit" ? editor.record : undefined;

  return (
    <div className="case-workspace">
      <header className="workspace-bar">
        <a href="/" className="workspace-brand" title={projectTitle}>
          <span className="brand-mark" aria-hidden="true">FW</span>
          <span>Forensic Workbench</span>
        </a>
        <div className="workspace-identity">
          <div><strong>{displayName}</strong><span>{email} · {role}</span></div>
          <button type="button" onClick={signOut} disabled={signingOut || saving}>
            {signingOut ? "Signing out…" : "Sign out"}
          </button>
        </div>
      </header>
      <nav className="workspace-nav" aria-label="Workbench navigation">
        <button type="button" aria-current={showDashboard && !showAdmin ? "page" : undefined}
          disabled={saving} onClick={() => {
            openEditor(undefined);
            setShowAdmin(false);
            setShowDashboard(true);
          }}>Dashboard</button>
        {!showAdmin && <>
          <button type="button" aria-current={!showDashboard && tab === "overview" ? "page" : undefined}
            disabled={saving} onClick={() => openCases()}>Cases</button>
          <button type="button" aria-current={!showDashboard && tab === "evidence" ? "page" : undefined}
            disabled={saving} onClick={() => openView("evidence")}>
            {canCreate ? "Evidence uploads" : "Evidence"}
          </button>
          <button type="button" aria-current={!showDashboard && tab === "graph" ? "page" : undefined}
            disabled={saving} onClick={() => openView("graph")}>Evidence graph</button>
          <button type="button" aria-current={!showDashboard && tab === "search" ? "page" : undefined}
            disabled={saving} onClick={() => openView("search")}>Investigation search</button>
        </>}
        {canAdminister && <button type="button" aria-current={showAdmin ? "page" : undefined}
          disabled={saving} onClick={() => {
            openEditor(undefined);
            setShowAdmin(true);
          }}>Administration</button>}
      </nav>
      <main className="workspace-frame">
        <div className="workspace-heading">
          <h1>{showAdmin ? "Administration" : showDashboard ? "Dashboard" : "Investigations"}</h1>
          {canCreate && !showAdmin && <button className="case-primary" type="button" disabled={saving}
            onClick={() => {
              if (showDashboard) openCases();
              openEditor({ kind: "new" });
            }}>New case</button>}
        </div>
        {signOutError && <p className="account-error" role="alert">{signOutError}</p>}
        {showAdmin ? (
          <Suspense fallback={<p role="status">Loading administration…</p>}>
            <AdminPanel token={token} sessionExpired={sessionExpired} />
          </Suspense>
        ) : showDashboard ? (
          <Suspense fallback={<p className="case-empty" role="status">Loading dashboard…</p>}>
            <DashboardPanel token={token} sessionExpired={sessionExpired} openCase={openCase} openCases={openCases} />
          </Suspense>
        ) : <div className="case-grid">
          <section className="case-panel case-list" aria-label="Case list">
            <h2>Cases</h2>
            <form className="case-filters" onSubmit={(event) => {
              event.preventDefault();
              setFilters({ query: query.trim(), status, offset: 0 });
            }}>
              <label>
                Search cases
                <input type="search" value={query} maxLength={160} placeholder="Title or case ID"
                  onChange={(event) => setQuery(event.target.value)} />
              </label>
              <div className="case-filter-field">
                <label htmlFor="case-status-filter">Status filter</label>
                <select id="case-status-filter" value={status} onChange={(event) => setStatus(event.target.value)}>
                  <option value="">All statuses</option>
                  {Object.entries(statuses).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
                </select>
              </div>
              <button type="submit">Search</button>
            </form>
            {cases.state === "loading" && <p className="case-list-meta" role="status">Loading cases…</p>}
            {cases.state === "error" && <p className="account-error" role="alert">{cases.message}</p>}
            {cases.state === "ready" && (
              <>
                <p className="case-list-meta" role="status">
                  {cases.value.total === 0
                    ? (filters.query || filters.status ? "No matching cases." : "No cases yet.")
                    : `${cases.value.total} ${cases.value.total === 1 ? "case" : "cases"}`}
                </p>
                <ul className="case-rows">
                  {cases.value.items.map((item) => (
                    <li key={item.id}>
                      <button type="button" className="case-row" aria-pressed={selected === item.id}
                        disabled={saving} onClick={() => {
                          setSelected(item.id);
                          openEditor(undefined);
                          detailPanel.current?.scrollIntoView({ block: "nearest" });
                        }}>
                        <span><span className="case-ref">{item.reference}</span><strong>{item.title}</strong></span>
                        <Status status={item.status} />
                      </button>
                    </li>
                  ))}
                </ul>
                {cases.value.total > pageSize && (
                  <nav className="case-actions case-pagination" aria-label="Case pages">
                    <button type="button" disabled={filters.offset === 0}
                      onClick={() => setFilters({ ...filters, offset: filters.offset - pageSize })}>Previous</button>
                    <button type="button" disabled={filters.offset + pageSize >= cases.value.total}
                      onClick={() => setFilters({ ...filters, offset: filters.offset + pageSize })}>Next</button>
                  </nav>
                )}
              </>
            )}
          </section>

          <section ref={detailPanel} className="case-panel case-detail" aria-label="Case details">
            {editor ? (
              <>
                <h2>{editor.kind === "new" ? "Create a case" : "Edit case"}</h2>
                {saveError && <p className="account-error" role="alert">{saveError}</p>}
                {conflict && <button type="button" onClick={() => {
                  openEditor(undefined); setRevision((value) => value + 1);
                }}>Reload case</button>}
                <form key={record?.id ?? "new"} onSubmit={saveCase}>
                  <fieldset className="account-fields" disabled={saving}>
                    <label>Case title<input name="title" defaultValue={record?.title} maxLength={160} required autoFocus /></label>
                    <label>Description<textarea name="description" defaultValue={record?.description} maxLength={4000} rows={5} /></label>
                    <div className="case-status-field">
                      <label htmlFor="edited-case-status">Status</label>
                      <select id="edited-case-status" name="status" defaultValue={record?.status ?? "open"}>
                        {Object.entries(statuses).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
                      </select>
                    </div>
                    <div className="case-actions">
                      <button type="submit" className="case-primary">
                        {saving ? "Saving…" : editor.kind === "new" ? "Create case" : "Save changes"}
                      </button>
                      <button type="button" onClick={() => openEditor(undefined)}>Cancel</button>
                    </div>
                  </fieldset>
                </form>
              </>
            ) : selected ? (
              detail.state === "ready" && detail.value.record.id === selected ? (
                <>
                  <div className="case-detail-header">
                    <div><span className="case-ref">{detail.value.record.reference}</span><h2>{detail.value.record.title}</h2></div>
                    <Status status={detail.value.record.status} />
                  </div>
                  {detail.value.record.assigned_only && <p className="ui-help">You’re reviewing logs assigned to you for this case.</p>}
                  {detail.value.record.owner_restricted && <p className="ui-help" role="status">
                    Admin has restricted some logs. You can manage this case and review the logs available to you.
                  </p>}
                  <nav className="case-views" aria-label="Case views">
                    <button type="button" aria-pressed={tab === "overview"} onClick={() => {
                      if (tab !== "overview") setRevision((value) => value + 1);
                      setTab("overview");
                    }}>Overview</button>
                    <button type="button" aria-pressed={tab === "evidence"} onClick={() => setTab("evidence")}>Evidence</button>
                    <button type="button" aria-pressed={tab === "graph"} onClick={() => setTab("graph")}>Graph</button>
                    <button type="button" aria-pressed={tab === "search"} onClick={() => setTab("search")}>Search</button>
                    {!limitedAccess &&
                      <button type="button" aria-pressed={tab === "audit"} onClick={() => setTab("audit")}>Audit</button>}
                    <button type="button" aria-pressed={tab === "reports"} onClick={() => setTab("reports")}>Reports</button>
                  </nav>
                  {tab === "graph" ? (
                    <Suspense fallback={<p className="case-empty graph-message" role="status">Loading graph view…</p>}>
                      <GraphPanel key={detail.value.record.id} caseId={detail.value.record.id} token={token}
                        canUpload={canCreate && !detail.value.record.assigned_only} canReveal={canCreate}
                        sessionExpired={sessionExpired} openEvidence={() => setTab("evidence")} />
                    </Suspense>
                  ) : tab === "evidence" ? (
                    <EvidencePanel key={detail.value.record.id} caseId={detail.value.record.id} token={token}
                      canUpload={canCreate && !detail.value.record.assigned_only} canReveal={canCreate}
                      assignedOnly={Boolean(detail.value.record.assigned_only)} sessionExpired={sessionExpired} />
                  ) : tab === "search" ? (
                    <Suspense fallback={<p className="case-empty" role="status">Loading search…</p>}>
                      <SearchPanel key={detail.value.record.id} caseId={detail.value.record.id} token={token}
                        canReveal={canCreate} sessionExpired={sessionExpired} showGraph={() => setTab("graph")} />
                    </Suspense>
                  ) : tab === "audit" && !limitedAccess ? (
                    <Suspense fallback={<p className="case-empty" role="status">Loading audit trail…</p>}>
                      <AuditPanel key={detail.value.record.id} caseId={detail.value.record.id} token={token} sessionExpired={sessionExpired} />
                    </Suspense>
                  ) : tab === "reports" ? (
                    <Suspense fallback={<p className="case-empty" role="status">Loading reports…</p>}>
                      <ReportsPanel key={detail.value.record.id} caseId={detail.value.record.id} token={token} sessionExpired={sessionExpired}
                        openSearch={() => setTab("search")} />
                    </Suspense>
                  ) : (
                    <>
                      {detail.value.record.description && <p className="case-description">{detail.value.record.description}</p>}
                      {!detail.value.record.assigned_only && (
                        <div className="case-detail-meta">
                          <span>Updated <time dateTime={detail.value.record.updated_at}>{formatIst(detail.value.record.updated_at)}</time></span>
                          <button type="button" onClick={() => openEditor({ kind: "edit", record: detail.value.record })}>Edit case</button>
                        </div>
                      )}
                      {!limitedAccess && <>
                        <h3>Recent activity</h3>
                        <ol className="case-activity">
                          {detail.value.activity.map((event) => (
                            <li key={event.id}>
                              <strong>{caseActivityLabel(event)}</strong>
                              <span>{event.actor} · <time dateTime={event.created_at}>{formatIst(event.created_at)}</time></span>
                            </li>
                          ))}
                        </ol>
                      </>}
                    </>
                  )}
                </>
              ) : detail.state === "error" ? (
                <p className="account-error" role="alert">{detail.message}</p>
              ) : <p role="status">Loading case…</p>
            ) : tab !== "overview" ? (
              <>
                <h2>{viewMessages[tab].title}</h2>
                <p className="case-empty evidence-entry-hint">
                  {canCreate && cases.state === "ready" && cases.value.total === 0 && !filters.query && !filters.status
                    ? viewMessages[tab].create
                    : viewMessages[tab].select}
                </p>
              </>
            ) : (
              <p className="case-empty">{canCreate ? "Create a case or select one to see its details and activity." : "Select a case to see its details and activity."}</p>
            )}
          </section>
        </div>}
      </main>
    </div>
  );
}
