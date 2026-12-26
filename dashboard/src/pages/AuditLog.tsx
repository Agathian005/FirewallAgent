import { useState } from "react";
import { request, useApi, useChange } from "../api";
import { AuditTable } from "../components/AuditTable";
import { ErrorNote, Panel } from "../components/basics";
import type { AuditEvent, Report } from "../types";

type Checkpoint = { size: number; created_at: string };

function saveFile(name: string, content: unknown) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(content, null, 2)], { type: "application/json" }));
  const link = Object.assign(document.createElement("a"), { href: url, download: name });
  link.click();
  URL.revokeObjectURL(url);
}

export function AuditLog() {
  const [limit, setLimit] = useState(50);
  const [badFile, setBadFile] = useState("");
  const events = useApi<AuditEvent[]>(`/audit/events?newest=true&limit=${limit}`, 5);
  const check = useChange((checkpoint?: unknown) => request<Report>("POST", "/audit/verify", checkpoint));
  const sign = useChange(
    () => request<Checkpoint>("POST", "/audit/checkpoints"),
    (c) => saveFile(`firewallagent-checkpoint-${c.size}.json`, c),
  );

  async function checkWithFile(file: File | undefined) {
    if (!file) return;
    setBadFile("");
    try {
      check.mutate(JSON.parse(await file.text()));
    } catch {
      setBadFile(`${file.name} is not a checkpoint file.`);
    }
  }

  const report = check.data;
  return (
    <>
      <header className="top"><h1>Audit log</h1></header>
      <Panel title="Has anyone changed the log?">
        <div className="actions">
          <button className="primary" disabled={check.isPending} onClick={() => check.mutate(undefined)}>Check the log</button>
          <label className="button">
            Check against a saved checkpoint
            <input
              type="file"
              accept="application/json,.json"
              onChange={(event) => {
                void checkWithFile(event.target.files?.[0]);
                event.target.value = ""; // so that the same file can be chosen again
              }}
            />
          </label>
          <button disabled={sign.isPending} onClick={() => sign.mutate(undefined)}>Save a signed checkpoint</button>
        </div>
        {badFile && <p className="note bad" role="alert">{badFile}</p>}
        {(check.error ?? sign.error) && <ErrorNote error={(check.error ?? sign.error)!} />}
        {report && !check.isPending && (
          <div className={`note ${report.ok ? "good" : "bad"}`} role="status">
            <b>{report.ok ? "No changes found." : "The log or the records were changed."}</b>{" "}
            Checked {report.entries} entries and {report.calls_checked} calls{check.variables ? ", and the checkpoint" : ""}.
            {report.calls_from_before_the_log > 0 && ` ${report.calls_from_before_the_log} calls are older than the log and cannot be checked.`}
            {!report.ok && <ul>{report.problems.map((p) => <li key={p}>{p}</li>)}</ul>}
          </div>
        )}
        <p className="quiet">
          Each entry holds the hash of the one before it, so an edit breaks the chain. A checkpoint
          kept on another computer also catches someone who rewrites the whole log.
        </p>
      </Panel>
      <Panel title="Entries, newest first">
        {events.error && <ErrorNote error={events.error} />}
        {events.data && <AuditTable events={events.data} />}
        {events.data && events.data.length === limit && limit < 500 && (
          <button onClick={() => setLimit(Math.min(500, limit + 150))}>Show more</button>
        )}
      </Panel>
    </>
  );
}
