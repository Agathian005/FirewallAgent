import { useQueryClient } from "@tanstack/react-query";
import { createContext, useContext, useEffect, useState } from "react";
import { NavLink, Route, Routes } from "react-router";
import { ApiError, forgetKey, request, savedKey, saveKey, useApi } from "./api";
import { ErrorNote } from "./components/basics";
import { Approvals } from "./pages/Approvals";
import { AuditLog } from "./pages/AuditLog";
import { Evaluation } from "./pages/Evaluation";
import { IncidentPage, Incidents } from "./pages/Incidents";
import { Live, SessionPage } from "./pages/Live";
import { Overview } from "./pages/Overview";
import { Policies } from "./pages/Policies";
import { Threats } from "./pages/Threats";
import type { Me, Stats } from "./types";

const MeContext = createContext<Me>({ name: "", is_admin: false, is_approver: false });
export const useMe = () => useContext(MeContext);

const Mark = () => (
  <svg className="mark" viewBox="0 0 24 24" aria-hidden="true">
    <rect width="24" height="24" rx="5" />
    <path d="M7 6v12M17 6v12M7 12h10" />
  </svg>
);

export function App() {
  const [signedIn, setSignedIn] = useState(savedKey() !== null);
  const [expired, setExpired] = useState(false);
  const client = useQueryClient();

  useEffect(() => {
    const leave = () => {
      if (savedKey() === null) return; // a failed sign-in, not an ended one
      forgetKey();
      client.clear();
      setExpired(true);
      setSignedIn(false);
    };
    window.addEventListener("signed-out", leave);
    return () => window.removeEventListener("signed-out", leave);
  }, [client]);

  if (!signedIn) return <SignIn expired={expired} onDone={() => setSignedIn(true)} />;
  return (
    <Shell
      onSignOut={() => {
        forgetKey();
        client.clear();
        setExpired(false);
        setSignedIn(false);
      }}
    />
  );
}

function SignIn({ expired, onDone }: { expired: boolean; onDone: () => void }) {
  const [key, setKey] = useState("");
  const [problem, setProblem] = useState(
    expired ? "Your key is no longer valid. Running the demo again replaces all demo keys." : "",
  );
  const [busy, setBusy] = useState(false);

  async function submit() {
    setBusy(true);
    setProblem("");
    saveKey(key.trim());
    try {
      const me = await request<Me>("GET", "/me");
      if (me.is_admin || me.is_approver) return onDone();
      setProblem(`${me.name} is neither an approver nor an administrator, so there is nothing to show.`);
    } catch (error) {
      const refused = error instanceof ApiError && (error.status === 401 || error.status === 403);
      setProblem(refused ? "This key does not work. Copy the whole key, from fwa_user_ to the end." : String((error as Error).message));
    }
    forgetKey();
    setBusy(false);
  }

  return (
    <main className="signin">
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
      >
        <h1>
          <Mark /> FirewallAgent
        </h1>
        <label htmlFor="key">Your key</label>
        <input
          id="key"
          type="password"
          autoComplete="off"
          autoFocus
          required
          placeholder="fwa_user_…"
          value={key}
          onChange={(event) => setKey(event.target.value)}
        />
        {problem && <p className="note bad" role="alert">{problem}</p>}
        <button className="primary" disabled={busy}>
          {busy ? "Checking…" : "Sign in"}
        </button>
        <p className="quiet">
          The demo prints an approver key and an administrator key. The key stays in this tab and is
          forgotten when you close it.
        </p>
      </form>
    </main>
  );
}

function Shell({ onSignOut }: { onSignOut: () => void }) {
  const me = useApi<Me>("/me", 60);
  const stats = useApi<Stats>("/stats?hours=24", 5);
  if (me.error) return <main className="page"><ErrorNote error={me.error} /></main>;
  if (!me.data) return null;
  const badge = (count: number | undefined, what: string) =>
    count ? <span className="badge" aria-label={`${count} ${what}`}>{count}</span> : null;

  return (
    <MeContext.Provider value={me.data}>
      <div className="shell">
        <header className="side">
          <div className="brand">
            <Mark /> FirewallAgent
          </div>
          <nav aria-label="Main">
            <NavLink to="/" end>Overview</NavLink>
            <NavLink to="/live">Live</NavLink>
            <NavLink to="/threats">Threats</NavLink>
            <NavLink to="/approvals">Approvals {badge(stats.data?.pending_approvals, "waiting")}</NavLink>
            <NavLink to="/incidents">Incidents {badge(stats.data?.open_incidents, "open")}</NavLink>
            <NavLink to="/policies">Policies</NavLink>
            <NavLink to="/audit">Audit log</NavLink>
            <NavLink to="/evaluation">Evaluation</NavLink>
          </nav>
          <div className="who">
            <div>
              <strong>{me.data.name}</strong>
              <span>
                {[me.data.is_approver && "Approver", me.data.is_admin && "Administrator"]
                  .filter(Boolean)
                  .join(", ")}
              </span>
            </div>
            <button onClick={onSignOut}>Sign out</button>
          </div>
        </header>
        <main className="page">
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/live" element={<Live />} />
            <Route path="/sessions/:id" element={<SessionPage />} />
            <Route path="/threats" element={<Threats />} />
            <Route path="/approvals" element={<Approvals />} />
            <Route path="/incidents" element={<Incidents />} />
            <Route path="/incidents/:id" element={<IncidentPage />} />
            <Route path="/policies" element={<Policies />} />
            <Route path="/audit" element={<AuditLog />} />
            <Route path="/evaluation" element={<Evaluation />} />
            <Route path="*" element={<h1>There is no such page</h1>} />
          </Routes>
        </main>
      </div>
    </MeContext.Provider>
  );
}
