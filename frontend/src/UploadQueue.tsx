import { useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, errorMessage, request } from "./api";
import { evidenceTypes } from "./project";
import { suggestEvidence, type EvidenceType } from "./suggestEvidence";

type PendingFile = {
  id: string;
  file: File;
  type: EvidenceType | "";
  status: "reading" | "ready" | "sending" | "failed";
  message?: string;
};

type Props = {
  url: string;
  headers: Record<string, string>;
  sessionExpired: () => void;
  onSaved: (id: string) => void;
};

export function UploadQueue({ url, headers, sessionExpired, onSaved }: Props) {
  const [queue, setQueue] = useState<PendingFile[]>([]);
  const [sending, setSending] = useState(false);
  const [summary, setSummary] = useState("");
  const [error, setError] = useState("");
  const operation = useRef<AbortController | undefined>(undefined);
  useEffect(() => () => operation.current?.abort(), []);

  function update(id: string, changes: Partial<PendingFile>) {
    setQueue((rows) => rows.map((row) => row.id === id ? { ...row, ...changes } : row));
  }

  function remove(id: string) {
    setQueue((rows) => rows.filter((row) => row.id !== id));
  }

  async function add(files: File[]) {
    setSummary("");
    setError("");
    const added: PendingFile[] = [];
    const rejected: string[] = [];
    for (const file of files) {
      if (file.size === 0 || file.size > 5 * 1024 * 1024 || !/\.(csv|tsv|json|jsonl|ndjson|txt|log)$/i.test(file.name)) {
        rejected.push(file.name);
      } else {
        added.push({ id: crypto.randomUUID(), file, type: "", status: "reading" });
      }
    }
    if (rejected.length) setError("Empty, unsupported or over 5 MiB — " + rejected.join(", "));
    setQueue((rows) => [...rows, ...added]);
    for (const row of added) {
      try {
        const type = await suggestEvidence(row.file);
        update(row.id, { type, status: "ready", message: type ? "Suggested from fields" : "Select the type manually" });
      } catch {
        update(row.id, { status: "ready", message: "Could not identify the fields. Check the format and type." });
      }
    }
  }

  async function upload(event: FormEvent) {
    event.preventDefault();
    if (sending || !queue.length || queue.some((row) => !row.type || row.status === "reading")) return;
    const controller = new AbortController();
    operation.current = controller;
    setSending(true);
    setSummary("");
    let files = 0;
    let records = 0;
    let lastSaved = "";
    try {
      for (const row of queue) {
        if (controller.signal.aborted) return;
        update(row.id, { status: "sending", message: "Uploading…" });
        try {
          const response = await request(url, {
            method: "POST", signal: controller.signal, body: row.file,
            headers: { ...headers, "Content-Type": "application/octet-stream",
              "X-Evidence-Name": encodeURIComponent(row.file.name), "X-Evidence-Type": row.type },
          }, 35000);
          const saved = await response.json();
          lastSaved = saved.id;
          files++;
          records += saved.record_count;
          remove(row.id);
        } catch (problem) {
          if (controller.signal.aborted) return;
          if (problem instanceof ApiError && problem.status === 401) { sessionExpired(); return; }
          update(row.id, { status: "failed", message: errorMessage(problem) });
        }
      }
    } finally {
      if (!controller.signal.aborted) {
        if (lastSaved) onSaved(lastSaved);
        setSummary(`${files} of ${queue.length} ${queue.length === 1 ? "file" : "files"} uploaded · ${records} ${records === 1 ? "record" : "records"} processed.`);
        setSending(false);
      }
    }
  }

  return <section aria-labelledby="upload-evidence-heading">
    <h3 id="upload-evidence-heading">Upload evidence</h3>
    <form onSubmit={upload}>
      <fieldset className="account-fields evidence-form" disabled={sending}>
        <label htmlFor="evidence-file">Evidence files</label>
        <input id="evidence-file" type="file" multiple accept=".csv,.tsv,.json,.jsonl,.ndjson,.txt,.log"
          aria-describedby="evidence-file-help" onChange={(event) => {
            const files = Array.from(event.currentTarget.files ?? []);
            event.currentTarget.value = "";
            void add(files);
          }} />
        <small id="evidence-file-help">Choose one or more CSV, TSV, JSON, JSONL, NDJSON, TXT or LOG exports. Each file can contain up to 5 MiB and 10,000 records.</small>
        {error && <p role="alert" className="account-error">{error}</p>}
        {queue.length > 0 && <>
          <p className="ui-help">Confirm the evidence type for each file before upload. Suggestions use the fields in the file.</p>
          {queue.map((row) => <div className="upload-choice" key={row.id}>
            <div><strong>{row.file.name}</strong>
              <small className={row.status === "failed" ? "account-error" : ""}>
                {row.status === "reading" ? "Checking fields…" : row.message}</small>
            </div>
            <select aria-label={`Evidence type for ${row.file.name}`} required disabled={row.status === "reading"}
              value={row.type} onChange={(event) => update(row.id, {
                type: event.target.value as EvidenceType | "", status: "ready", message: "Selected manually",
              })}>
              <option value="">Select a type</option>
              {Object.entries(evidenceTypes).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
            <button type="button" onClick={() => remove(row.id)} aria-label={`Remove ${row.file.name}`}>Remove</button>
          </div>)}
          <button type="submit" className="case-primary" disabled={queue.some((row) => !row.type || row.status === "reading")}>
            {sending ? "Uploading…" : queue.length === 1 ? "Upload file" : `Upload ${queue.length} files`}
          </button>
        </>}
      </fieldset>
    </form>
    {summary && <p className="account-notice" role="status">{summary}</p>}
  </section>;
}
