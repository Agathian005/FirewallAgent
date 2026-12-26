import { type ReactNode, useRef, useState } from "react";
import { request, useApi, useChange } from "../api";
import { useMe } from "../App";
import { Choice, DecisionIcon, Empty, ErrorNote, Panel } from "../components/basics";
import type { Agent, Conditions, Decision, Policy, PolicyBody } from "../types";
import { DECISIONS, EFFECT_WORDS, entries, policySentence } from "../words";

type Tab = "policies" | "agents" | "trusted" | "labels" | "patterns";
type Options = { tools: string[]; roles: string[] };
const LEVELS = ["public", "internal", "confidential"];

export function Policies() {
  const [tab, setTab] = useState<Tab>("policies");
  const me = useMe();
  return (
    <>
      <header className="top">
        <h1>Policies</h1>
        <Choice
          label="What to manage"
          value={tab}
          options={[
            ["policies", "Policies"],
            ["agents", "Agents"],
            ["trusted", "Trusted destinations"],
            ["labels", "Resource labels"],
            ["patterns", "Sensitive patterns"],
          ]}
          onChange={setTab}
        />
      </header>
      {!me.is_admin && <p className="note">You can read the rules. Only an administrator can change them.</p>}
      {tab === "policies" && <PolicyList />}
      {tab === "agents" && <Agents />}
      {tab === "trusted" && (
        <SimpleList key={tab}
          title="Email domains that data may be sent to"
          path="/trusted-domains"
          fields={[{ name: "domain", label: "Domain", example: "partner.example" }]}
          about="Only an exact match counts. A subdomain needs its own entry."
        />
      )}
      {tab === "labels" && (
        <SimpleList key={tab}
          title="How sensitive each resource is"
          path="/resource-labels"
          fields={[
            { name: "pattern", label: "Resource", example: "document:internal/*" },
            { name: "classification", label: "Label", options: LEVELS },
          ]}
          about="* stands for any text. A resource without a label counts as confidential."
        />
      )}
      {tab === "patterns" && (
        <SimpleList key={tab}
          title="Your own sensitive identifiers"
          path="/identifier-patterns"
          fields={[
            { name: "name", label: "Name", example: "employee-id" },
            { name: "template", label: "Template", example: "EMP-###" },
          ]}
          about="# is a digit and @ is a letter. Cards, phone numbers, bank accounts and ID numbers are built in."
        />
      )}
    </>
  );
}

const EMPTY: PolicyBody = {
  name: "",
  description: "",
  effect: "require_approval",
  enabled: true,
  conditions: { roles: null, tools: null, resources: null, classifications: null, destination: null },
};

function PolicyList() {
  const me = useMe();
  const policies = useApi<Policy[]>("/policies", 10);
  const [editing, setEditing] = useState<Policy | PolicyBody | null>(null);
  const toggle = useChange(({ id, ...body }: Policy) =>
    request("PUT", `/policies/${id}`, { ...body, enabled: !body.enabled }),
  );
  return (
    <Panel
      title="Rules, strictest match wins"
      side={me.is_admin && <button className="primary" onClick={() => setEditing(EMPTY)}>New policy</button>}
    >
      {(policies.error ?? toggle.error) && <ErrorNote error={(policies.error ?? toggle.error)!} />}
      {policies.data?.length === 0 && <Empty>No policies. Every call is blocked until one allows it.</Empty>}
      <ul className="policies">
        {policies.data?.map((policy) => (
          <li key={policy.id} className={policy.enabled ? "" : "off"}>
            <DecisionIcon decision={policy.effect} />
            <div>
              <h3>{policy.name}{!policy.enabled && <span className="quiet"> (switched off)</span>}</h3>
              <p>{policy.description}</p>
              <p className="sentence">{policySentence(policy)}: <b>{EFFECT_WORDS[policy.effect].toLowerCase()}</b>.</p>
            </div>
            {me.is_admin && (
              <div className="actions">
                <button onClick={() => setEditing(policy)}>Edit</button>
                <button disabled={toggle.isPending} onClick={() => toggle.mutate(policy)}>{policy.enabled ? "Switch off" : "Switch on"}</button>
                <DeleteButton path={`/policies/${policy.id}`} what={policy.name} />
              </div>
            )}
          </li>
        ))}
      </ul>
      <p className="quiet">
        If no policy matches a call, it is blocked. If several match, the strictest one decides, and
        the risk score can only make the answer stricter.
      </p>
      {editing && <PolicyForm start={editing} onClose={() => setEditing(null)} />}
    </Panel>
  );
}

function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
      {hint && <small>{hint}</small>}
    </label>
  );
}

function Checks({ label, hint, all, chosen, onChange }: { label: string; hint: string; all: string[]; chosen: string[]; onChange: (next: string[]) => void }) {
  return (
    <fieldset className="field">
      <legend>{label}</legend>
      {all.map((item) => (
        <label key={item}>
          <input
            type="checkbox"
            checked={chosen.includes(item)}
            onChange={() => onChange(chosen.includes(item) ? chosen.filter((x) => x !== item) : [...chosen, item])}
          />
          {item}
        </label>
      ))}
      <small>{hint}</small>
    </fieldset>
  );
}

function PolicyForm({ start, onClose }: { start: Policy | PolicyBody; onClose: () => void }) {
  const id = "id" in start ? start.id : null;
  const options = useApi<Options>("/rule-options", false);
  const [body, setBody] = useState<PolicyBody>({
    name: start.name,
    description: start.description,
    effect: start.effect,
    enabled: start.enabled,
    conditions: start.conditions,
  });
  const [resources, setResources] = useState(start.conditions.resources?.join("\n") ?? "");
  const set = (part: Partial<PolicyBody>) => setBody({ ...body, ...part });
  const setCondition = (part: Partial<Conditions>) => set({ conditions: { ...body.conditions, ...part } });
  const some = (list: string[]) => (list.length ? list : null);
  const final = { ...body, conditions: { ...body.conditions, resources: entries(resources) } };
  const save = useChange(
    () => (id ? request("PUT", `/policies/${id}`, final) : request("POST", "/policies", final)),
    onClose,
  );
  const roles = [...new Set([...(options.data?.roles ?? []), ...(body.conditions.roles ?? [])])].sort();
  return (
    <dialog
      className="sheet"
      aria-label={id ? "Edit policy" : "New policy"}
      ref={(element) => {
        if (element && !element.open) element.showModal();
      }}
      onCancel={onClose}
    >
      <form
        onSubmit={(event) => {
          event.preventDefault();
          save.mutate(undefined);
        }}
      >
        <h2>{id ? "Edit policy" : "New policy"}</h2>
        <Field label="Name" hint="Lower-case letters, digits and dashes">
          <input required pattern="[a-z0-9][a-z0-9\-]{0,99}" value={body.name} onChange={(e) => set({ name: e.target.value })} />
        </Field>
        <Field label="Description" hint="Shown to people as the reason for a decision">
          <input required maxLength={500} value={body.description} onChange={(e) => set({ description: e.target.value })} />
        </Field>
        <Field label="What happens">
          <select value={body.effect} onChange={(e) => set({ effect: e.target.value as Decision })}>
            {DECISIONS.map((k) => <option key={k} value={k}>{EFFECT_WORDS[k]}</option>)}
          </select>
        </Field>
        <Checks label="Tools" hint="Required unless the policy blocks" all={options.data?.tools ?? []} chosen={body.conditions.tools ?? []} onChange={(x) => setCondition({ tools: some(x) })} />
        <Checks label="Agent roles" hint="None ticked: any role" all={roles} chosen={body.conditions.roles ?? []} onChange={(x) => setCondition({ roles: some(x) })} />
        <Checks label="Data labels" hint="None ticked: any label" all={LEVELS} chosen={body.conditions.classifications ?? []} onChange={(x) => setCondition({ classifications: some(x) })} />
        <Field label="Resources" hint="One per line, for example document:public/*. Empty: any resource">
          <textarea rows={2} value={resources} onChange={(e) => setResources(e.target.value)} />
        </Field>
        <Field label="Destination">
          <select value={body.conditions.destination ?? ""} onChange={(e) => setCondition({ destination: (e.target.value || null) as Conditions["destination"] })}>
            <option value="">Not checked</option>
            <option value="trusted">Trusted</option>
            <option value="untrusted">Not trusted</option>
          </select>
        </Field>
        <p className="sentence">{policySentence(final)}: <b>{EFFECT_WORDS[body.effect].toLowerCase()}</b>.</p>
        {save.error && <ErrorNote error={save.error} />}
        <div className="actions">
          <button className="primary" disabled={save.isPending}>Save policy</button>
          <button type="button" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </dialog>
  );
}

/** Deleting takes two clicks, so that one slip does not remove a rule. */
function DeleteButton({ path, what }: { path: string; what: string }) {
  const [sure, setSure] = useState(false);
  const timer = useRef<number>(undefined);
  const remove = useChange(() => request("DELETE", path));
  return (
    <>
      <button
        className={sure ? "danger" : ""}
        disabled={remove.isPending}
        aria-label={sure ? `Really delete ${what}` : `Delete ${what}`}
        onClick={() => {
          window.clearTimeout(timer.current);
          if (sure) return remove.mutate(undefined);
          setSure(true);
          timer.current = window.setTimeout(() => setSure(false), 4000);
        }}
      >
        {sure ? "Really delete?" : "Delete"}
      </button>
      {remove.error && <ErrorNote error={remove.error} />}
    </>
  );
}

function Agents() {
  const me = useMe();
  const agents = useApi<Agent[]>("/agents", 10);
  const change = useChange(({ id, ...body }: { id: string; role?: string; is_active?: boolean }) =>
    request("PATCH", `/agents/${id}`, body),
  );
  return (
    <Panel title="Agents and their roles">
      {(agents.error ?? change.error) && <ErrorNote error={(agents.error ?? change.error)!} />}
      <div className="scroll">
        <table>
          <thead><tr><th>Agent</th><th>Role</th><th>Access</th><th>Key valid until</th>{me.is_admin && <th />}</tr></thead>
          <tbody>
            {agents.data?.map((agent) => (
              <tr key={agent.id}>
                <td>{agent.name}</td>
                <td>{me.is_admin ? <RoleField key={agent.role} role={agent.role} name={agent.name} onSave={(role) => change.mutate({ id: agent.id, role })} /> : agent.role}</td>
                <td>{agent.is_active ? "On" : "Switched off"}</td>
                <td className="num">{new Date(agent.access_until).toLocaleDateString([], { dateStyle: "medium" })}</td>
                {me.is_admin && (
                  <td>
                    <button disabled={change.isPending} onClick={() => change.mutate({ id: agent.id, is_active: !agent.is_active })}>
                      {agent.is_active ? "Switch off" : "Switch on"}
                    </button>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="quiet">The role decides which policies apply. An agent that is switched off is refused everywhere.</p>
    </Panel>
  );
}

function RoleField({ role, name, onSave }: { role: string; name: string; onSave: (role: string) => void }) {
  const [value, setValue] = useState(role);
  return (
    <form
      className="inline"
      onSubmit={(event) => {
        event.preventDefault();
        onSave(value);
      }}
    >
      <input aria-label={`Role of ${name}`} pattern="[a-z][a-z0-9_]{0,63}" title="Lower-case letters, digits and _" required value={value} onChange={(e) => setValue(e.target.value)} />
      {value !== role && <button className="primary">Save</button>}
    </form>
  );
}

type Column = { name: string; label: string; example?: string; options?: string[] };

/** The three plain lists work the same way: show, add, delete. */
function SimpleList({ title, path, fields, about }: { title: string; path: string; fields: Column[]; about: string }) {
  const me = useMe();
  const rows = useApi<Record<string, string>[]>(path, 10);
  const blank = Object.fromEntries(fields.map((f) => [f.name, f.options?.[0] ?? ""]));
  const [draft, setDraft] = useState(blank);
  const add = useChange(() => request("POST", path, draft), () => setDraft(blank));
  // While another list loads, the old rows are still here. They do not have our fields.
  const shown = rows.data?.filter((row) => fields.every((f) => f.name in row)) ?? [];
  return (
    <Panel title={title}>
      {rows.error && <ErrorNote error={rows.error} />}
      {rows.data && !rows.isPlaceholderData && !shown.length && <Empty>Nothing here yet.</Empty>}
      <div className="scroll">
        <table>
          <thead><tr>{fields.map((f) => <th key={f.name}>{f.label}</th>)}{me.is_admin && <th />}</tr></thead>
          <tbody>
            {shown.map((row) => (
              <tr key={row.id}>
                {fields.map((f) => <td key={f.name}>{f.options ? row[f.name] : <code>{row[f.name]}</code>}</td>)}
                {me.is_admin && <td><DeleteButton path={`${path}/${row.id}`} what={row[fields[0].name]} /></td>}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {me.is_admin && (
        <form
          className="inline add"
          onSubmit={(event) => {
            event.preventDefault();
            add.mutate(undefined);
          }}
        >
          {fields.map((f) =>
            f.options ? (
              <select key={f.name} aria-label={f.label} value={draft[f.name]} onChange={(e) => setDraft({ ...draft, [f.name]: e.target.value })}>
                {f.options.map((o) => <option key={o}>{o}</option>)}
              </select>
            ) : (
              <input key={f.name} aria-label={f.label} required placeholder={f.example} value={draft[f.name] ?? ""} onChange={(e) => setDraft({ ...draft, [f.name]: e.target.value })} />
            ),
          )}
          <button className="primary" disabled={add.isPending}>Add</button>
        </form>
      )}
      {add.error && <ErrorNote error={add.error} />}
      <p className="quiet">{about}</p>
    </Panel>
  );
}
