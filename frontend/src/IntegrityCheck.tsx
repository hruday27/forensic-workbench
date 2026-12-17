import { useEffect, useState } from "react";
import { ApiError, errorMessage, request, type Load } from "./api";
import { formatIst } from "./time";

const labels = {
  verified: "Verified",
  failed: "Failed",
  unavailable: "Unavailable",
};

const descriptions = {
  match: "The recovered original matches the SHA-256 recorded at upload.",
  authentication_failed: "The stored original failed authenticated decryption.",
  digest_mismatch: "The recovered original differs from the SHA-256 recorded at upload.",
  payload_missing: "The stored original is unavailable.",
  key_unavailable: "The evidence encryption key is unavailable.",
  key_unwrap_failed: "The configured key could not unlock the stored evidence key.",
};

type Verification = {
  id: string;
  status: keyof typeof labels;
  reason: keyof typeof descriptions;
  checked_at: string;
};

type Protection = {
  cipher: string;
  key_wrap: string;
  stored_key_id: string | null;
  active_key_id: string | null;
  stored_key_available: boolean;
};

type IntegrityProps = {
  url: string;
  headers: Record<string, string>;
  sessionExpired: () => void;
  revision: number;
  checked: () => void;
};


export function IntegrityCheck({ url, headers, sessionExpired, revision, checked }: IntegrityProps) {
  const [history, setHistory] = useState<Load<Verification[]>>({ state: "loading" });
  const [protection, setProtection] = useState<Load<Protection>>({ state: "loading" });
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      const options = { headers, signal: controller.signal };
      const [checks, details] = await Promise.allSettled([
        request(`${url}/integrity`, options).then((response) => response.json() as Promise<Verification[]>),
        request(`${url}/protection`, options).then((response) => response.json() as Promise<Protection>),
      ]);
      if (controller.signal.aborted) return;
      if ([checks, details].some((result) => result.status === "rejected"
        && result.reason instanceof ApiError && result.reason.status === 401)) {
        sessionExpired();
        return;
      }
      setHistory(checks.status === "fulfilled"
        ? { state: "ready", value: checks.value }
        : { state: "error", message: errorMessage(checks.reason) });
      setProtection(details.status === "fulfilled"
        ? { state: "ready", value: details.value }
        : { state: "error", message: errorMessage(details.reason) });
    })();
    return () => controller.abort();
  }, [url, headers, sessionExpired, revision]);

  async function runCheck() {
    if (pending) return;
    setPending(true);
    setError("");
    try {
      const response = await request(`${url}/integrity`, { method: "POST", headers });
      const result: Verification = await response.json();
      setHistory((current) => ({
        state: "ready",
        value: [result, ...(current.state === "ready" ? current.value : [])].slice(0, 5),
      }));
      checked();
    } catch (problem) {
      if (problem instanceof ApiError && problem.status === 401) sessionExpired();
      else setError(errorMessage(problem));
    } finally {
      setPending(false);
    }
  }

  const completed = history.state === "ready" ? history.value : [];
  const latest = completed[0];
  const encryption = protection.state === "ready" ? protection.value : undefined;

  return (
    <section className="integrity-check" aria-label="Stored original integrity">
      <div className="integrity-heading">
        <h4>Stored original integrity</h4>
        <button type="button" onClick={runCheck} disabled={pending || history.state === "loading"}>
          {pending ? "Verifying…" : "Verify integrity"}
        </button>
      </div>
      <p className="ui-help">Verify that the stored copy matches the file you uploaded.</p>
      {encryption && (
        <details className="detail-disclosure">
          <summary>Encryption and key details</summary>
          <dl className="graph-fields evidence-protection" aria-label="Encryption and keys">
            <div><dt>Original encryption</dt><dd>{encryption.cipher}</dd></div>
            <div><dt>Key wrapping</dt><dd>{encryption.key_wrap}</dd></div>
            <div>
              <dt>Stored wrapping key</dt>
              <dd>{encryption.stored_key_id ? <code>{encryption.stored_key_id}</code> : "Stored original unavailable"}</dd>
            </div>
            <div><dt>Active wrapping key</dt><dd>{encryption.active_key_id ? <code>{encryption.active_key_id}</code> : "Unavailable"}</dd></div>
          </dl>
        </details>
      )}
      {encryption?.stored_key_id && !encryption.stored_key_available && <p className="account-error">The stored wrapping key is unavailable.</p>}
      {error && <p className="account-error" role="alert">{error}</p>}
      {history.state === "error" && <p className="account-error" role="alert">{history.message}</p>}
      {protection.state === "error" && <p className="account-error" role="alert">{protection.message}</p>}
      <div role="status" className="integrity-result">
        {history.state === "loading" && <p>Loading checks…</p>}
        {history.state === "ready" && !latest && <p>Awaiting first integrity check.</p>}
        {latest && (
          <>
            <div>
              <span className="integrity-status" data-result={latest.status}>{labels[latest.status]}</span>
              <time dateTime={latest.checked_at}>{formatIst(latest.checked_at)}</time>
            </div>
            <p>{descriptions[latest.reason]}</p>
          </>
        )}
      </div>
      {completed.length > 1 && (
        <details className="integrity-history">
          <summary>Previous checks</summary>
          <ul>
            {completed.slice(1).map((check) => (
              <li key={check.id}>
                <span>{labels[check.status]} · {descriptions[check.reason]}</span>
                <time dateTime={check.checked_at}>{formatIst(check.checked_at)}</time>
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
