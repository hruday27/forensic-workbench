import { useEffect, useMemo, useState } from "react";
import { ApiError, errorMessage, request, type Load } from "./api";
import AuditPanel from "./AuditPanel";
import EvidenceAssignments from "./EvidenceAssignments";
import { roleNames, type AccountRole } from "./project";

type Props = { token: string; sessionExpired: () => void };
type User = { id: string; display_name: string; email: string; is_active: boolean; roles: AccountRole[] };
const pageSize = 25;

function Accounts({ token, sessionExpired }: Props) {
  const headers = useMemo(() => ({ Authorization: `Bearer ${token}` }), [token]);
  const [accounts, setAccounts] = useState<Load<User[]>>({ state: "loading" });
  const [offset, setOffset] = useState(0);
  const [revision, setRevision] = useState(0);
  const [pending, setPending] = useState<string>();
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      try {
        const response = await request(`/api/admin/users?limit=${pageSize + 1}&offset=${offset}`, {
          headers, signal: controller.signal,
        });
        const items: User[] = await response.json();
        if (!controller.signal.aborted) setAccounts({ state: "ready", value: items });
      } catch (problem) {
        if (controller.signal.aborted) return;
        if (problem instanceof ApiError && problem.status === 401) sessionExpired();
        else setAccounts({ state: "error", message: errorMessage(problem) });
      }
    })();
    return () => controller.abort();
  }, [headers, offset, revision, sessionExpired]);

  function moveTo(nextOffset: number) {
    setAccounts({ state: "loading" });
    setNotice("");
    setError("");
    setOffset(nextOffset);
    setRevision((value) => value + 1);
  }

  async function changeStatus(account: User) {
    if (pending || accounts.state !== "ready") return;
    setPending(account.id);
    setNotice("");
    setError("");
    try {
      const response = await request(`/api/admin/users/${account.id}/status`, {
        method: "PATCH", headers, body: JSON.stringify({ is_active: !account.is_active }),
      });
      const updated: User = await response.json();
      setAccounts({ state: "ready", value: accounts.value.map((item) => item.id === updated.id ? updated : item) });
      setNotice(`${updated.display_name} ${updated.is_active ? "activated" : "deactivated"}.`);
    } catch (problem) {
      if (problem instanceof ApiError && problem.status === 401) sessionExpired();
      else setError(errorMessage(problem));
    } finally {
      setPending(undefined);
    }
  }

  return (
    <section aria-label="User accounts">
      <h3>User accounts</h3>
      <p className="case-empty">Deactivating an investigator ends their active sessions.</p>
      {accounts.state === "loading" && <p role="status">Loading accounts…</p>}
      {accounts.state === "error" && <>
        <p className="account-error" role="alert">{accounts.message}</p>
        <button type="button" onClick={() => moveTo(offset)}>Retry</button>
      </>}
      {notice && <p className="account-notice" role="status">{notice}</p>}
      {error && <p className="account-error" role="alert">{error}</p>}
      {accounts.state === "ready" && <>
        <ul className="admin-accounts">
          {accounts.value.slice(0, pageSize).map((account) => {
            const action = account.is_active ? "Deactivate" : "Activate";
            return <li key={account.id}>
              <span className="admin-account-name">
                <strong>{account.display_name}</strong>
                <span>{account.email}</span>
                <small>{account.roles.map((role) => roleNames[role]).join(", ")}</small>
              </span>
              <span className="case-status" data-status={account.is_active ? "open" : "closed"}>
                {account.is_active ? "Active" : "Inactive"}
              </span>
              {!account.roles.includes("administrator") && <button type="button" disabled={Boolean(pending)}
                aria-label={`${action} ${account.email}`} onClick={() => void changeStatus(account)}>
                {pending === account.id ? "Saving…" : action}
              </button>}
            </li>;
          })}
        </ul>
        {(offset > 0 || accounts.value.length > pageSize) && <nav className="case-actions case-pagination" aria-label="Account pages">
          <button type="button" disabled={Boolean(pending) || offset === 0} onClick={() => moveTo(offset - pageSize)}>Previous</button>
          <button type="button" disabled={Boolean(pending) || accounts.value.length <= pageSize}
            onClick={() => moveTo(offset + pageSize)}>Next</button>
        </nav>}
      </>}
    </section>
  );
}

export default function AdminPanel(props: Props) {
  const [tab, setTab] = useState<"accounts" | "assignments" | "audit">("accounts");
  return (
    <div className="case-panel">
      <nav className="case-views" aria-label="Administration views">
        <button type="button" aria-pressed={tab === "accounts"} onClick={() => setTab("accounts")}>Accounts</button>
        <button type="button" aria-pressed={tab === "assignments"} onClick={() => setTab("assignments")}>Evidence access</button>
        <button type="button" aria-pressed={tab === "audit"} onClick={() => setTab("audit")}>System audit</button>
      </nav>
      {tab === "audit" ? <AuditPanel {...props} /> : tab === "assignments" ? <EvidenceAssignments {...props} /> : <Accounts {...props} />}
    </div>
  );
}
