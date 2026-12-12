import { useEffect, useState } from "react";
import { AccountPage } from "./AccountPage";
import { projectTitle } from "./project";

type Connection = "checking" | "connected" | "unavailable";

const status: Record<Connection, string> = {
  checking: "Checking API connection",
  connected: "API connected",
  unavailable: "API unavailable",
};

export function App() {
  const path = window.location.pathname.replace(/\/$/, "");
  if (path === "/evidence") return <AccountPage startView="evidence" />;
  if (path === "/graph") return <AccountPage startView="graph" />;
  if (path === "/search") return <AccountPage startView="search" />;
  if (path === "/audit") return <AccountPage startView="audit" />;
  if (path === "/reports") return <AccountPage startView="reports" />;
  if (path === "/dashboard") return <AccountPage startMode="login" />;
  return path === "/account" ? <AccountPage /> : <ConnectionPage />;
}

function ConnectionPage() {
  const [connection, setConnection] = useState<Connection>("checking");
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 4000);
    let active = true;

    async function checkConnection() {
      try {
        const response = await fetch("/api/health", {
          headers: { Accept: "application/json" },
          signal: controller.signal,
        });
        if (!response.ok) throw new Error("API health check failed.");
        const body = await response.json();
        if (active) {
          const healthy = body?.status === "ok" && body?.service === "forensic-workbench";
          setConnection(healthy ? "connected" : "unavailable");
        }
      } catch {
        if (active) setConnection("unavailable");
      } finally {
        window.clearTimeout(timeout);
      }
    }

    void checkConnection();
    return () => {
      active = false;
      controller.abort();
      window.clearTimeout(timeout);
    };
  }, [attempt]);

  function retry() {
    setConnection("checking");
    setAttempt((current) => current + 1);
  }

  return (
    <main className="workbench">
      <header className="workbench-header">
        <h1>{projectTitle}</h1>
        <nav className="account-entry-links" aria-label="Workbench access">
          <a className="account-link" href="/dashboard">Dashboard</a>
          <a className="account-link" href="/account">Create an account or sign in</a>
          <a className="account-link" href="/evidence">Evidence uploads</a>
          <a className="account-link" href="/graph">Evidence graph</a>
          <a className="account-link" href="/search">Investigation search</a>
        </nav>
      </header>
      <section className="connection-panel" aria-labelledby="connection-heading">
        <h2 id="connection-heading">Development connection</h2>
        <p className="status" data-state={connection} role="status">
          <span className="status-mark" aria-hidden="true" />
          {status[connection]}
        </p>
        {connection === "unavailable" && (
          <p className="connection-help">Start the FastAPI server on port 8000, then check again.</p>
        )}
        <button type="button" onClick={retry} disabled={connection === "checking"}>
          Check again
        </button>
      </section>
    </main>
  );
}

