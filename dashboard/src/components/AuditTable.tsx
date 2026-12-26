import type { AuditEvent } from "../types";
import { dateTime, eventDetail, eventWord } from "../words";
import { Empty } from "./basics";

export function AuditTable({ events }: { events: AuditEvent[] }) {
  if (!events.length) return <Empty>No entries. Calls from before Phase 4 were not logged.</Empty>;
  return (
    <div className="scroll">
      <table className="audit">
        <thead>
          <tr><th>No.</th><th>Time</th><th>What</th><th>Who</th><th>Detail</th><th>Hash</th></tr>
        </thead>
        <tbody>
          {events.map((event) => (
            <tr key={event.seq}>
              <td className="num">{event.seq}</td>
              <td className="num">{dateTime(event.at)}</td>
              <td>{eventWord(event.kind)}</td>
              <td>{event.actor.name}</td>
              <td className="wide">
                <details>
                  <summary>{eventDetail(event) || "Show entry"}</summary>
                  <pre>{JSON.stringify(event.data, null, 2)}</pre>
                </details>
              </td>
              <td title={`${event.hash}\nprevious: ${event.previous}`}><code>{event.hash.slice(0, 10)}</code></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
