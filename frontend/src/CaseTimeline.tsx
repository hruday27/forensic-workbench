import { useEffect, useState } from "react";
import { ApiError, errorMessage, request, type Load } from "./api";
import { evidenceTypes } from "./project";
import { formatIst } from "./time";

type Entry = {
  id: string;
  upload_id: string;
  kind: keyof typeof evidenceTypes;
  title: string;
  attributes: { timestamp?: string };
  source_reference: string;
  review: string[];
};
type Page = { total: number; items: Entry[] };
type Props = {
  url: string;
  revision: string;
  headers: Record<string, string>;
  reveal: boolean;
  flaggedCount: number;
  inspect: (id: string) => void;
  sessionExpired: () => void;
};
const pageSize = 12;

export function CaseTimeline({ url, revision, headers, reveal, flaggedCount, inspect, sessionExpired }: Props) {
  const [mode, setMode] = useState<"all" | "review" | "closed">(flaggedCount ? "review" : "closed");
  const [kind, setKind] = useState("");
  const [offset, setOffset] = useState(0);
  const [page, setPage] = useState<Load<Page>>({ state: "loading" });
  useEffect(() => {
    if (mode === "closed") return;
    const controller = new AbortController();
    const params = new URLSearchParams({ revision, reveal: String(reveal), limit: String(pageSize),
      flagged: String(mode === "review"), offset: String(offset) });
    if (kind) params.set("kind", kind);
    setPage({ state: "loading" });
    void (async () => {
      try {
        const response = await request(`${url}/timeline?${params}`, { headers, signal: controller.signal }, 25000);
        const value: Page = await response.json();
        if (!controller.signal.aborted) setPage({ state: "ready", value });
      } catch (problem) {
        if (controller.signal.aborted) return;
        if (problem instanceof ApiError && problem.status === 401) sessionExpired();
        else setPage({ state: "error", message: errorMessage(problem) });
      }
    })();
    return () => controller.abort();
  }, [url, revision, headers, mode, offset, kind, reveal, sessionExpired]);

  function toggle(next: "all" | "review") {
    setOffset(0);
    setKind("");
    setMode(mode === next ? "closed" : next);
  }

  return <section className="case-timeline" aria-label="Investigation timeline">
    <div className="case-actions">
      <button type="button" aria-pressed={mode === "all"} onClick={() => toggle("all")}>Timeline</button>
      <button type="button" aria-pressed={mode === "review"} onClick={() => toggle("review")}>
        Flagged records ({flaggedCount})
      </button>
    </div>
    {mode !== "closed" && <>
      <div className="case-actions timeline-options">
        <span className="ui-help">{mode === "all" ? "Oldest first in IST. Undated events appear last." :
          "Review these patterns against the source records before drawing conclusions."}</span>
        <select value={kind} aria-label="Timeline evidence type" onChange={(event) => {
          setKind(event.target.value); setOffset(0);
        }}>
          <option value="">All evidence types</option>
          {Object.entries(evidenceTypes).map(([key, label]) => <option value={key} key={key}>{label}</option>)}
        </select>
      </div>
      {page.state === "loading" && <p role="status">Loading events…</p>}
      {page.state === "error" && <p role="alert" className="account-error">{page.message}</p>}
      {page.state === "ready" && <>
        {!page.value.total && <p className="ui-help">{mode === "review"
          ? "No records matched the review rules in this selection." : "No matching events."}</p>}
        <ol className="timeline-list">
          {page.value.items.map((entry) => <li key={entry.id} data-flagged={entry.review.length > 0}>
            <button type="button" onClick={() => inspect(entry.id)}>
              <time>{entry.attributes.timestamp ? formatIst(entry.attributes.timestamp) : "Time unavailable"}</time>
              <span><strong>{evidenceTypes[entry.kind]} · {entry.title}</strong>
                <small>Upload {entry.upload_id.slice(0, 8)} · {entry.source_reference}</small>
                {entry.review.map((note) => <span className="review-note" key={note}>{note}</span>)}
              </span>
              <span className="timeline-open">Show in graph ↓</span>
            </button>
          </li>)}
        </ol>
        {page.value.total > pageSize && <div className="case-actions case-pagination">
          <button type="button" disabled={!offset} onClick={() => setOffset(offset - pageSize)}>Previous</button>
          <span>{offset + 1}–{offset + page.value.items.length} of {page.value.total}</span>
          <button type="button" disabled={offset + pageSize >= page.value.total} onClick={() => setOffset(offset + pageSize)}>Next</button>
        </div>}
      </>}
    </>}
  </section>;
}
