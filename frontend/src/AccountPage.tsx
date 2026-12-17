import { useCallback, useState, type FormEvent } from "react";
import { ApiError, errorMessage, request } from "./api";
import { CaseWorkspace } from "./CaseWorkspace";
import { projectTitle, roleNames, type AccountRole, type WorkspaceView } from "./project";

type Mode = "register" | "login";

type Account = {
  display_name: string;
  email: string;
  roles: AccountRole[];
};

type Session = { token: string; account: Account };

export function AccountPage({ startView = "overview", startMode }: { startView?: WorkspaceView; startMode?: Mode }) {
  const [mode, setMode] = useState<Mode>(startMode ?? (startView === "overview" ? "register" : "login"));
  const [email, setEmail] = useState("");
  const [session, setSession] = useState<Session>();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const registering = mode === "register";
  const sessionExpired = useCallback(() => {
    setSession(undefined);
    setMode("login");
    setError("");
    setNotice("Your session expired. Sign in again.");
  }, []);

  function switchMode(next: Mode) {
    setError("");
    setNotice("");
    setMode(next);
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const fields = new FormData(event.currentTarget);
    const formEmail = String(fields.get("email") ?? "").trim();
    const password = String(fields.get("password") ?? "");
    setEmail(formEmail);
    setPending(true);
    setError("");
    setNotice("");
    try {
      if (registering) {
        await request("/api/auth/register", {
          method: "POST",
          body: JSON.stringify({
            email: formEmail,
            password,
            display_name: String(fields.get("display_name") ?? "").trim(),
          }),
        });
        setMode("login");
        setNotice("Account created. Sign in with your password.");
        return;
      }

      const response = await request("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ email: formEmail, password }),
      });
      const { access_token: token } = (await response.json()) as { access_token: string };
      const profile = await request("/api/auth/me", { headers: { Authorization: `Bearer ${token}` } });
      const account: Account = await profile.json();
      setSession({ token, account });
    } catch (problem) {
      setError(errorMessage(problem));
    } finally {
      setPending(false);
    }
  }

  async function signOut() {
    if (!session || pending) return;
    setPending(true);
    setError("");
    setNotice("");
    try {
      await request("/api/auth/logout", {
        method: "POST",
        headers: { Authorization: `Bearer ${session.token}` },
      });
    } catch (problem) {
      if (!(problem instanceof ApiError && problem.status === 401)) {
        setError(errorMessage(problem));
        return;
      }
    } finally {
      setPending(false);
    }
    setSession(undefined);
    setMode("login");
    setNotice("Signed out.");
  }

  if (session) {
    return (
      <CaseWorkspace
        token={session.token}
        displayName={session.account.display_name}
        email={session.account.email}
        role={session.account.roles.map((role) => roleNames[role]).join(", ")}
        canCreate={session.account.roles.includes("investigator")}
        canAdminister={session.account.roles.includes("administrator")}
        startView={startView}
        signOut={signOut}
        signingOut={pending}
        signOutError={error}
        sessionExpired={sessionExpired}
      />
    );
  }

  return (
    <main className="account-page">
      <header className="account-brand">
        <a className="account-back" href="/">
          <span className="brand-mark" aria-hidden="true">FW</span>
          <span>Forensic Workbench</span>
        </a>
        <p>{projectTitle}</p>
      </header>
      <section className="account-panel" aria-labelledby="account-heading">
        <h1 id="account-heading">{registering ? "Create your account" : "Sign in"}</h1>
        {startView !== "overview" && !registering && <p className="case-empty account-intent">
          Sign in to open {startView === "graph" ? "the Evidence graph." : startView === "search" ? "Investigation search."
            : startView === "audit" ? "the audit trail." : startView === "reports" ? "investigation reports." : "Evidence uploads."}
        </p>}
        {notice && <p className="account-notice" role="status">{notice}</p>}
        {error && <p className="account-error" role="alert">{error}</p>}
            <form key={mode} onSubmit={submit}>
              <fieldset className="account-fields" disabled={pending}>
                {registering && (
                  <label>
                    Display name
                    <input name="display_name" autoComplete="name" maxLength={120} required />
                  </label>
                )}
                <label>
                  Email
                  <input name="email" type="email" autoComplete="username" maxLength={254}
                    value={email} onChange={(event) => setEmail(event.target.value)} required />
                </label>
                <div className="account-password">
                  <label>
                    Password
                    <input name="password" type="password" autoComplete={registering ? "new-password" : "current-password"}
                      minLength={registering ? 12 : 1} maxLength={128}
                      aria-describedby={registering ? "password-help" : undefined} required />
                  </label>
                  {registering && <span id="password-help">Use at least 12 characters.</span>}
                </div>
                <button className="account-submit" type="submit">
                  {registering ? (pending ? "Creating account…" : "Create account") : (pending ? "Signing in…" : "Sign in")}
                </button>
              </fieldset>
            </form>
            <p className="account-switch">
              {registering ? "Already registered?" : "Need an account?"}{" "}
              <button type="button" onClick={() => switchMode(registering ? "login" : "register")} disabled={pending}>
                {registering ? "Sign in" : "Create an account"}
              </button>
            </p>
      </section>
    </main>
  );
}
