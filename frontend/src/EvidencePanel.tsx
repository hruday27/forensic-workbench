import { useEffect, useMemo, useState } from "react";
import { ApiError, errorMessage, request, type Load } from "./api";
import { UploadQueue } from "./UploadQueue";
import { IntegrityCheck } from "./IntegrityCheck";
import { OriginalAccessPanel } from "./OriginalAccessPanel";
import { evidenceTypes as types } from "./project";
import { formatIst } from "./time";

const uploadPageSize = 10;
const recordPageSize = 10;
const fieldLabels: Record<string, string> = {
  sha256: "SHA-256 from the record", url: "URL", ip_address: "IP address", process_id: "Process ID",
  parent_process_id: "Parent process ID", process_instance_id: "Process instance ID",
  file_instance_id: "File instance ID", boot_id: "Boot ID",
};
type Upload = {
  id: string;
  filename: string;
  artifact_type: keyof typeof types;
  sha256: string;
  byte_size: number;
  record_count: number;
  warning_count: number;
};

type RecordItem = {
  id: string;
  source_reference: string;
  attributes: Record<string, string | number>;
  warnings: string[];
};

type Page<T> = { items: T[]; total: number };

type EvidenceProps = {
  caseId: string;
  token: string;
  canUpload: boolean;
  canReveal: boolean;
  assignedOnly: boolean;
  sessionExpired: () => void;
};

function PageControls({
  label, offset, size, total, change,
}: {
  label: string;
  offset: number;
  size: number;
  total: number;
  change: (offset: number) => void;
}) {
  if (total <= size) return null;
  return (
    <nav className="case-actions case-pagination" aria-label={label}>
      <button type="button" disabled={offset === 0} onClick={() => change(offset - size)}>Previous</button>
      <button type="button" disabled={offset + size >= total} onClick={() => change(offset + size)}>Next</button>
    </nav>
  );
}

export function EvidencePanel({ caseId, token, canUpload, canReveal, assignedOnly, sessionExpired }: EvidenceProps) {
  const url = `/api/cases/${caseId}/evidence`;
  const headers = useMemo(() => ({ Authorization: `Bearer ${token}` }), [token]);
  const [uploads, setUploads] = useState<Load<Page<Upload>>>({ state: "loading" });
  const [records, setRecords] = useState<Load<Page<RecordItem>>>({ state: "loading" });
  const [selectedId, setSelectedId] = useState<string>();
  const [reveal, setReveal] = useState(false);
  const selected = uploads.state === "ready" ? uploads.value.items.find((row) => row.id === selectedId) : undefined;
  const [uploadOffset, setUploadOffset] = useState(0);
  const [recordOffset, setRecordOffset] = useState(0);
  const [revision, setRevision] = useState(0);
  const [recordRevision, setRecordRevision] = useState(0);
  const [integrityRevision, setIntegrityRevision] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    setUploads({ state: "loading" });
    void (async () => {
      try {
        const response = await request(`${url}?limit=${uploadPageSize}&offset=${uploadOffset}&reveal=${reveal}`, {
          headers, signal: controller.signal,
        });
        const value: Page<Upload> = await response.json();
        if (!controller.signal.aborted) setUploads({ state: "ready", value });
      } catch (problem) {
        if (controller.signal.aborted) return;
        if (problem instanceof ApiError && problem.status === 401) sessionExpired();
        else setUploads({ state: "error", message: errorMessage(problem) });
      }
    })();
    return () => controller.abort();
  }, [url, headers, uploadOffset, revision, reveal, sessionExpired]);

  useEffect(() => {
    if (!selected) return;
    const controller = new AbortController();
    setRecords({ state: "loading" });
    void (async () => {
      try {
        const response = await request(
          `${url}/${selected.id}/records?limit=${recordPageSize}&offset=${recordOffset}&reveal=${reveal}`,
          { headers, signal: controller.signal },
        );
        const value: Page<RecordItem> = await response.json();
        if (!controller.signal.aborted) setRecords({ state: "ready", value });
      } catch (problem) {
        if (controller.signal.aborted) return;
        if (problem instanceof ApiError && problem.status === 401) sessionExpired();
        else setRecords({ state: "error", message: errorMessage(problem) });
      }
    })();
    return () => controller.abort();
  }, [url, selected, headers, recordOffset, recordRevision, reveal, sessionExpired]);

  function selectUpload(id: string) {
    if (id === selectedId && recordOffset === 0) return;
    setRecords({ state: "loading" });
    setSelectedId(id);
    setRecordOffset(0);
  }

  return (
    <div className="evidence-panel">
      {canUpload && <UploadQueue url={url} headers={headers} sessionExpired={sessionExpired} onSaved={(id) => {
        selectUpload(id);
        setUploadOffset(0);
        setRevision((value) => value + 1);
      }} />}
      <section aria-labelledby="evidence-files-heading">
        <h3 id="evidence-files-heading">{assignedOnly ? "Assigned files" : "Uploaded files"}</h3>
        {canReveal && <div className="privacy-toolbar">
          <span>{reveal ? "Names and record details visible" : "Names and sensitive details hidden"}</span>
          <button type="button" onClick={() => {
            setUploads({ state: "loading" });
            setRecords({ state: "loading" });
            setReveal(!reveal);
          }}>{reveal ? "Hide details" : "Reveal details (logged)"}</button>
        </div>}
        {uploads.state === "loading" && <p role="status">Loading uploads…</p>}
        {uploads.state === "error" && <p className="account-error" role="alert">{uploads.message}</p>}
        {uploads.state === "ready" && (
          <>
            {!uploads.value.items.length && <p className="case-empty">{assignedOnly
              ? "There are no assigned files on this page."
              : "No uploaded files are available to you on this page."}</p>}
            {uploads.value.items.length > 0 && !selected &&
              <p className="ui-help">Select a file to see its records and verify the stored original.</p>}
            <ul className="case-rows">
              {uploads.value.items.map((item) => (
                <li key={item.id}>
                  <button type="button" className="case-row evidence-row" aria-pressed={selected?.id === item.id}
                    onClick={() => { selectUpload(item.id); }}>
                    <span><strong>{item.filename}</strong><small>{types[item.artifact_type]} · {item.record_count} {item.record_count === 1 ? "record" : "records"}</small></span>
                    {item.warning_count > 0 && <span className="case-status" data-status="in_progress">
                      {item.warning_count} with warnings
                    </span>}
                  </button>
                </li>
              ))}
            </ul>
            <PageControls label="Evidence upload pages" offset={uploadOffset} size={uploadPageSize}
              total={uploads.value.total} change={setUploadOffset} />
          </>
        )}
      </section>

      {selected && (
        <section className="evidence-preview" aria-label="Normalized records">
          <div className="case-detail-header"><h3>Normalized records</h3><span>{selected.filename}</span></div>
          <p className="ui-help">These are the fields read from the selected file. The source label points to the original row or entry.</p>
          {records.state === "loading" && <p role="status">Loading records…</p>}
          {records.state === "error" && <p className="account-error" role="alert">{records.message}</p>}
          {records.state === "ready" && (
            <>
              <ol className="evidence-records">
                {records.value.items.map((item) => (
                  <li key={item.id}>
                    <strong>Source {item.source_reference}</strong>
                    <dl>{Object.entries(item.attributes).map(([field, value]) => (
                      <div key={field}>
                        <dt>{fieldLabels[field] ?? field.replaceAll("_", " ")}</dt>
                        <dd>{["timestamp", "process_start", "parent_start", "modified_utc", "observed_utc"].includes(field) && typeof value === "string" ? formatIst(value) : value}</dd>
                      </div>
                    ))}</dl>
                    {item.warnings.map((warning) => <p className="evidence-warning" key={warning}>{warning}</p>)}
                  </li>
                ))}
              </ol>
              <PageControls label="Normalized record pages" offset={recordOffset} size={recordPageSize}
                total={records.value.total} change={setRecordOffset} />
            </>
          )}
          <details className="detail-disclosure">
            <summary>File fingerprint (Upload SHA-256)</summary>
            <p className="evidence-digest"><span>Calculated from the whole file when it was uploaded.</span><code>{selected.sha256}</code></p>
          </details>
          <IntegrityCheck key={`integrity-${selected.id}`} url={`${url}/${selected.id}`} headers={headers}
            sessionExpired={sessionExpired} revision={integrityRevision} checked={() => setRecordRevision((value) => value + 1)} />
          <OriginalAccessPanel key={`access-${selected.id}`} url={`${url}/${selected.id}`} filename={selected.filename} headers={headers}
            sessionExpired={sessionExpired} checked={() => {
              setRecordRevision((value) => value + 1);
              setIntegrityRevision((value) => value + 1);
            }} />
        </section>
      )}
    </div>
  );
}
