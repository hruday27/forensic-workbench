import { useEffect, useMemo, useState, type FormEvent } from "react";
import { ApiError, errorMessage, request, type Load } from "./api";
import { IntegrityCheck } from "./IntegrityCheck";
import { OriginalAccessPanel } from "./OriginalAccessPanel";
import { evidenceTypes as types } from "./project";
import { formatIst } from "./time";

const uploadPageSize = 10;
const recordPageSize = 10;
const uploadLimit = 5 * 1024 * 1024;
const fieldLabels: Record<string, string> = {
  sha256: "SHA-256", url: "URL", ip_address: "IP address", process_id: "Process ID",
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

export function EvidencePanel({ caseId, token, canUpload, sessionExpired }: EvidenceProps) {
  const url = `/api/cases/${caseId}/evidence`;
  const headers = useMemo(() => ({ Authorization: `Bearer ${token}` }), [token]);
  const [uploads, setUploads] = useState<Load<Page<Upload>>>({ state: "loading" });
  const [records, setRecords] = useState<Load<Page<RecordItem>>>({ state: "loading" });
  const [selected, setSelected] = useState<Upload>();
  const [uploadOffset, setUploadOffset] = useState(0);
  const [recordOffset, setRecordOffset] = useState(0);
  const [revision, setRevision] = useState(0);
  const [recordRevision, setRecordRevision] = useState(0);
  const [integrityRevision, setIntegrityRevision] = useState(0);
  const [artifact, setArtifact] = useState("");
  const [sampleFile, setSampleFile] = useState<File>();
  const [loadingSample, setLoadingSample] = useState(false);
  const [sending, setSending] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    setUploads({ state: "loading" });
    void (async () => {
      try {
        const response = await request(`${url}?limit=${uploadPageSize}&offset=${uploadOffset}`, {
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
  }, [url, headers, uploadOffset, revision, sessionExpired]);

  useEffect(() => {
    if (!selected) return;
    const controller = new AbortController();
    setRecords({ state: "loading" });
    void (async () => {
      try {
        const response = await request(
          `${url}/${selected.id}/records?limit=${recordPageSize}&offset=${recordOffset}`,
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
  }, [url, selected, headers, recordOffset, recordRevision, sessionExpired]);

  async function loadProcessSample() {
    setLoadingSample(true);
    setError("");
    setNotice("");
    try {
      const response = await request("/samples/invoice-process.csv");
      if (!response.headers.get("Content-Type")?.startsWith("text/csv")) {
        throw new Error("The sample response is not a CSV file.");
      }
      const file = new File([await response.blob()], "invoice-process.csv", { type: "text/csv" });
      setArtifact("process_log");
      setSampleFile(file);
    } catch {
      setError("Could not load the sample process log. Please try again.");
    } finally {
      setLoadingSample(false);
    }
  }

  async function upload(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (sending) return;
    const form = event.currentTarget;
    const fields = new FormData(form);
    const file = sampleFile ?? fields.get("file");
    setError("");
    setNotice("");
    if (!(file instanceof File) || !file.size || !artifact) {
      setError("Choose an evidence type and a nonempty file.");
      return;
    }
    if (file.size > uploadLimit) {
      setError("The upload exceeds 5 MiB.");
      return;
    }
    setSending(true);
    try {
      const response = await request(url, {
        method: "POST",
        headers: {
          ...headers, "Content-Type": "application/octet-stream",
          "X-Evidence-Name": encodeURIComponent(file.name), "X-Evidence-Type": artifact,
        },
        body: file,
      }, 35000);
      const saved: Upload = await response.json();
      form.reset();
      setArtifact("");
      setSampleFile(undefined);
      setRecordOffset(0);
      setUploadOffset(0);
      setSelected(saved);
      setRevision((value) => value + 1);
      setNotice(`Upload complete. ${saved.record_count} ${saved.record_count === 1 ? "record" : "records"} processed.`);
    } catch (problem) {
      if (problem instanceof ApiError && problem.status === 401) sessionExpired();
      else setError(errorMessage(problem));
    } finally {
      setSending(false);
    }
  }

  return (
    <div className="evidence-panel">
      {canUpload && (
        <section aria-labelledby="upload-evidence-heading">
          <h3 id="upload-evidence-heading">Upload evidence</h3>
          <form onSubmit={upload}>
            <fieldset className="account-fields evidence-form" disabled={sending || loadingSample}>
              <div className="case-status-field">
                <label htmlFor="artifact-type">Evidence type</label>
                <select id="artifact-type" name="artifact" required value={artifact} onChange={(event) => {
                  setArtifact(event.target.value);
                  if (event.target.value !== "process_log") setSampleFile(undefined);
                }}>
                  <option value="">Select a type</option>
                  {Object.entries(types).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
                </select>
              </div>
              {sampleFile ? (
                <div className="case-status-field">
                  <p role="status">Synthetic sample ready · {sampleFile.name}</p>
                  <button type="button" onClick={() => setSampleFile(undefined)}>Choose a different file</button>
                </div>
              ) : (
                <div className="case-status-field">
                  <label htmlFor="evidence-file">Evidence file</label>
                  <input id="evidence-file" name="file" type="file" accept=".csv,.json,.txt,.log"
                    aria-describedby="evidence-file-help" required />
                  <small id="evidence-file-help">CSV, JSON, TXT, or LOG. Up to 5 MiB per file.</small>
                </div>
              )}
              <div className="case-actions">
                <button className="case-primary" type="submit">{sending ? "Uploading and processing…" : "Upload file"}</button>
                {!sampleFile && <button type="button" onClick={loadProcessSample}>
                  {loadingSample ? "Loading sample…" : "Use sample process log"}
                </button>}
              </div>
            </fieldset>
          </form>
          {notice && <p className="account-notice" role="status">{notice}</p>}
          {error && <p className="account-error" role="alert">{error}</p>}
        </section>
      )}

      <section aria-labelledby="evidence-files-heading">
        <h3 id="evidence-files-heading">Uploaded files</h3>
        {uploads.state === "loading" && <p role="status">Loading uploads…</p>}
        {uploads.state === "error" && <p className="account-error" role="alert">{uploads.message}</p>}
        {uploads.state === "ready" && (
          <>
            {!uploads.value.items.length && <p className="case-empty">No evidence uploaded for this case.</p>}
            <ul className="case-rows">
              {uploads.value.items.map((item) => (
                <li key={item.id}>
                  <button type="button" className="case-row evidence-row" aria-pressed={selected?.id === item.id}
                    onClick={() => { setSelected(item); setRecordOffset(0); }}>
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
          <p className="evidence-digest"><span>Upload SHA-256</span><code>{selected.sha256}</code></p>
          <IntegrityCheck key={selected.id} url={`${url}/${selected.id}`} headers={headers}
            sessionExpired={sessionExpired} revision={integrityRevision} checked={() => setRecordRevision((value) => value + 1)} />
          <OriginalAccessPanel key={selected.id} url={`${url}/${selected.id}`} filename={selected.filename} headers={headers}
            sessionExpired={sessionExpired} checked={() => {
              setRecordRevision((value) => value + 1);
              setIntegrityRevision((value) => value + 1);
            }} />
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
                        <dd>{field === "timestamp" && typeof value === "string" ? formatIst(value) : value}</dd>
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
        </section>
      )}
    </div>
  );
}
