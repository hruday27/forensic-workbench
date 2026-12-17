import { useEffect, useRef, useState } from "react";
import { ApiError, errorMessage, request, startDownload, type Load } from "./api";
import { formatIst } from "./time";

const reasons: Record<string, string> = {
  enabled: "Original downloads enabled",
  disabled: "Original downloads restricted",
  permission_disabled: "Download denied · File permission is restricted",
  investigator_required: "Download denied · Investigator role required",
  owner_required: "Permission change denied · Case owner required",
  authentication_required: "Request denied · Sign-in required",
  target_not_accessible: "Request denied · Case or upload access required",
  match: "Original verified and released",
  authentication_failed: "Download blocked · Authenticated decryption failed",
  digest_mismatch: "Download blocked · SHA-256 mismatch",
  payload_missing: "Download blocked · Stored original unavailable",
  key_unavailable: "Download blocked · Wrapping key unavailable",
  key_unwrap_failed: "Download blocked · Stored key could not be unlocked",
};

type Access = {
  enabled: boolean; can_manage: boolean; can_request: boolean;
  recent_events: { id: string; reason: string; outcome: string; created_at: string }[];
};
type Props = {
  url: string; filename: string; headers: Record<string, string>;
  sessionExpired: () => void; checked: () => void;
};

export function OriginalAccessPanel({ url, filename, headers, sessionExpired, checked }: Props) {
  const accessUrl = `${url}/original-access`;
  const [access, setAccess] = useState<Load<Access>>({ state: "loading" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const operation = useRef<AbortController>(null);
  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      try {
        const response = await request(accessUrl, { headers, signal: controller.signal });
        const value: Access = await response.json();
        if (!controller.signal.aborted) setAccess({ state: "ready", value });
      } catch (problem) {
        if (controller.signal.aborted) return;
        if (problem instanceof ApiError && problem.status === 401) sessionExpired();
        else setAccess({ state: "error", message: errorMessage(problem) });
      }
    })();
    return () => {
      controller.abort();
      operation.current?.abort();
    };
  }, [accessUrl, headers, sessionExpired]);

  async function act(change?: boolean) {
    if (busy) return;
    const controller = new AbortController();
    operation.current = controller;
    setBusy(true);
    setError("");
    setNotice("");
    const options = { headers, signal: controller.signal };
    try {
      if (change !== undefined) {
        const response = await request(accessUrl, { ...options, method: "PUT", body: JSON.stringify({ enabled: change }) });
        setAccess({ state: "ready", value: await response.json() });
      } else {
        const response = await request(`${url}/original`, { ...options, method: "POST" }, 20000);
        const blob = await response.blob();
        if (controller.signal.aborted) return;
        const original = response.headers.get("Content-Disposition")?.split("filename*=UTF-8''")[1];
        startDownload(blob, original ? decodeURIComponent(original) : filename);
        setNotice("Original verified. Download started.");
        checked();
      }
    } catch (problem) {
      if (controller.signal.aborted) return;
      if (problem instanceof ApiError && problem.status === 401) {
        sessionExpired();
        return;
      }
      if (change === undefined && problem instanceof ApiError && [409, 503].includes(problem.status)) checked();
      setError(errorMessage(problem));
    } finally {
      if (!controller.signal.aborted) {
        if (change === undefined) {
          try {
            const response = await request(accessUrl, options);
            const value: Access = await response.json();
            if (!controller.signal.aborted) setAccess({ state: "ready", value });
          } catch (problem) {
            if (!controller.signal.aborted && problem instanceof ApiError && problem.status === 401) sessionExpired();
          }
        }
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  }

  const details = access.state === "ready" ? access.value : undefined;
  return (
    <section className="integrity-check original-access" aria-label="Original file access">
      <h4>Original file access</h4>
      {access.state === "loading" && <p role="status">Loading access details…</p>}
      {access.state === "error" && <p className="account-error" role="alert">{access.message}</p>}
      {details && (
        <>
          <p className="original-policy">
            <strong>{details.enabled ? "Allowed for case investigators" : "Restricted"}</strong>
          </p>
          <p className="ui-help original-access-help">
            {details.enabled ? "The app verifies the original before releasing the download."
              : details.can_manage ? "Allow downloads here when case investigators need a copy of the original."
                : "The case owner controls permission to download the original."}
          </p>
          <div className="case-actions">
            {details.can_manage && (
              <button type="button" disabled={busy} onClick={() => void act(!details.enabled)}>
                {details.enabled ? "Restrict original downloads" : "Allow original downloads"}
              </button>
            )}
            {details.can_request && (
              <button type="button" className="case-primary" disabled={busy} onClick={() => void act()}>
                Download verified original
              </button>
            )}
          </div>
          {notice && <p className="account-notice" role="status">{notice}</p>}
          {error && <p className="account-error" role="alert">{error}</p>}
          {details.recent_events.length > 0 && (
            <details className="integrity-history">
              <summary>Recent original access</summary>
              <ul>{details.recent_events.map((event) => (
                <li key={event.id}>
                  <strong>{reasons[event.reason] ?? event.outcome}</strong>
                  <time dateTime={event.created_at}>{formatIst(event.created_at)}</time>
                </li>
              ))}</ul>
            </details>
          )}
        </>
      )}
    </section>
  );
}
