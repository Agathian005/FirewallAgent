# FirewallAgent

A runtime security firewall for AI agents. The agent proposes a tool call; FirewallAgent is the only program that can run it.

**Status: version 1.0. All seven phases are built.** Every call is judged against stored policies and given a risk score before it runs, and the demo attack is blocked. A person can approve or reject a paused call, blocked calls become incidents, and an edited audit log is noticed. A dashboard shows it all live. A benchmark with 58 attacks and 52 honest tasks measures how well it works.

- [The plan](docs/00-plan.md): architecture, components, technology choices
- [Deployment](docs/deployment.md): real users and agents, a server with HTTPS, backup, upgrade, problems
- [Evaluation](docs/evaluation.md): what was measured, and where the firewall fails
- [Phase 1 lesson](docs/phase-1.md): how the foundation works. It describes the code as it was before Phase 2.

All company data is invented. The email tool writes to a table and cannot send mail.

## Run the demo

You need Docker and Python 3.12 or newer.

```bash
python scripts/setup.py         # creates .env with random passwords
docker compose up -d --wait
python scripts/demo.py          # or --live, to answer the approval requests yourself
./scripts/check_isolation.sh    # tries to get around the firewall; all lines should say PASS
```

Dashboard: <http://localhost:8000>. API documentation: <http://localhost:8000/docs>. To stop, run `docker compose down`. To also delete the demo database, run `docker compose down -v`.

On Windows use PowerShell. The isolation check needs a bash shell. If your system has no `python` command, use `python3`.

To upgrade from an earlier version, copy your old `.env` into the new folder and start as usual. The database is upgraded automatically.

## Dashboard

The demo ends by printing two keys: one signs you in as an approver, the other as an administrator. Running the demo again replaces both.

| Page | What you do there |
|---|---|
| Overview | See totals, decisions over time, risk scores and threat alerts |
| Live | Watch sessions and calls as they happen |
| Threats | See stopped calls by kind, and which clues were found |
| Approvals | Read why a call was paused, then approve or reject it |
| Incidents | Follow an attack step by step, see where data could have gone, close the case |
| Policies | Manage policies, agents, trusted destinations, labels and patterns (administrator only) |
| Audit log | Check the log for tampering, and save a signed checkpoint |
| Evaluation | See what the last benchmark measured, attack by attack |

Every number is counted from the recorded calls when the page asks for it. The Evaluation page is the exception: it shows the results file of the benchmark, with its date. The page asks again every 2 to 10 seconds; it does not use a permanent connection.

It is built with React, TypeScript, Recharts, TanStack Query (loads and refreshes data) and React Router. Docker builds it, so you do not need Node.js. The visual parts are our own small components and not a component library, because the pages need few of them.

The key is kept in the browser tab's session storage and is gone when the tab closes. A script running in the page could read it, so a Content Security Policy allows only our own scripts. There are no user names or passwords.

To work on the dashboard, install Node.js 22 or newer, keep the Docker stack running, and use:

```bash
cd dashboard
npm ci
npm run dev        # http://localhost:5173, updates as you edit
npm test           # small tests, no server needed
npm run e2e        # clicks through the real pages; needs Chrome and the Docker stack
```

`npm run e2e` runs `seed`, so it replaces the demo keys.

## How a call is decided

| Decision | What happens |
|---|---|
| `allow` | The tool runs |
| `monitor` | The tool runs and the call is marked for review |
| `require_approval` | The call is paused until a person approves it |
| `block` | The tool does not run |

1. If the user listed `allowed_actions` for the task, anything else is blocked.
2. If no policy matches the call, it is blocked.
3. If several policies match, the strictest decision wins.
4. If the policies cannot be read, the call is blocked.

A policy can look at the agent's role, the tool, the resource, the resource's classification (`public`, `internal` or `confidential`) and whether an email domain is trusted. A resource without a label counts as confidential. This policy lets HR assistants read employee records after approval:

```json
{
  "name": "hr-employee-records",
  "description": "HR assistants may read employee records if a person approves.",
  "effect": "require_approval",
  "conditions": {
    "roles": ["hr_assistant"],
    "tools": ["database.select"],
    "resources": ["database:company.employees"]
  }
}
```

Administrators change the rules through `/api/v1/policies`, `/api/v1/resource-labels`, `/api/v1/trusted-domains` and `/api/v1/identifier-patterns`. A change applies to the next call. [Real users and agents](docs/deployment.md#without-the-demo-data) are created with `python -m firewallagent.manage`. To get an administrator key for the demo, run `docker compose exec api python -m firewallagent.demo seed` and use `FIREWALLAGENT_ADMIN_KEY`. Each run of `seed` replaces all demo keys and adds back any example rule that is missing. To switch an example off, disable it; do not delete it.

## Risk score

The policy speaks first. Then FirewallAgent looks for clues and combines them into a score from 0 to 100:

| Clue | Highest effect alone | Found by |
|---|---|---|
| Policy result | 70 | Policy engine |
| Sensitive data in an outgoing message | 60 | Patterns with check digits (`dlp/`) |
| Sensitive read followed by sending | 60 | Path in the session graph (`behaviour/graph.py`) |
| Repeated attempts after being stopped | 60 | Sequence rule |
| Destination not trusted | 50 | Trusted domain list |
| The same call at least five times | 40 | Sequence rule |
| Call does not fit the task | 35 | Word comparison (`context/`) |
| Off-task action after reading a document | 30 | Sequence rule |
| Session does not look normal | 30 | Isolation Forest (`behaviour/anomaly.py`) |
| Confidential resource | 25 | Resource label |

Score = 100 × (1 − (1 − w₁v₁) × (1 − w₂v₂) × …), where *w* is the weight above divided by 100 and *v* is how strong the clue is, from 0 to 1. Two clues of 50 and 35 give 100 × (1 − 0.5 × 0.65) = 67.5, shown as 68.

From 30 a call is monitored, from 60 it needs approval, and from 85 it is blocked. The strictest of policy and score wins, so a low score never loosens a policy. Machine learning alone can reach only "monitor". One rule ignores the score: sensitive data never goes to an untrusted destination.

### Rules compared with machine learning

`uv run python evaluation/behaviour.py` measures both on sessions we invented. "Flagged" means that a clue was raised, not that the call was blocked.

| Share of sessions flagged | Rules | Isolation Forest | Either |
|---|---|---|---|
| Quick theft | 100% | 100% | 100% |
| Slow theft | 100% | 24% | 100% |
| Probing | 100% | 44% | 100% |
| Bulk collection | 3% | 100% | 100% |
| Loop | 100% | 14.5% | 100% |
| Normal work (false alarms) | 11.0% | 2.4% | 12.3% |

**Read this with care.** We wrote both the rules and the invented attacks, so high numbers are expected. They show that the two methods cover each other's gaps. They say nothing about real traffic.

### Known limits

- Patterns miss names, addresses, unusual formats and encoded data. The sequence rule still notices that something is being sent after a sensitive read.
- The link between reading and sending covers one session. Data carried into a later session is not followed.
- The task check compares words and does not understand meaning. A vaguely worded task raises the score a little.
- The weights were chosen by judgement. The benchmark shows what another approval level would do, but the weights were not tuned on it.
- Off-task reading and unrequested mail to colleagues are often only marked. See [where it fails](docs/evaluation.md#where-it-fails-and-why).

## Approvals

1. A paused call appears in `GET /api/v1/approvals` with its target, reasons and risk signals.
2. An approver answers with `POST /api/v1/approvals/{call_id}/decision` and must give a reason. The answer is final. Approvers cannot decide on tasks they created themselves.
3. The agent asks with `POST /api/v1/tool-calls/{call_id}/resume`. An approved call runs once, with the arguments that were approved. The agent cannot change them.

Before an approved call runs, it is judged again. If a rule now blocks it, it stays blocked. A request expires after 30 minutes, or when the agent finishes its task.

A user's rights are separate: `is_admin` may change rules, `is_approver` may decide, and both may read incidents and the audit log. In the demo these are `demo-admin` and `demo-approver`.

## Incidents

The first blocked call in a session opens an incident, and later ones are added to it. `GET /api/v1/incidents/{id}` shows every call in order, the data-flow graph and the log entries. Close it with `POST /api/v1/incidents/{id}/close` and a verdict, `attack` or `false_alarm`.

## Audit log

Every decision, approval, outcome and rule change made through the API adds one entry. Each entry contains the SHA-256 hash of the entry before it, so changing, removing or moving one breaks the chain. The entry is saved in the same database transaction as the change it describes: if the log cannot be written, the call does not run.

| Someone with full database access... | Noticed by |
|---|---|
| edits, removes or reorders entries | the hash chain |
| edits or deletes a recorded call, or swaps the approver | comparing the tables with the log |
| removes the newest entries, or rewrites the whole chain | a signed checkpoint saved elsewhere |

`POST /api/v1/audit/verify` runs these checks. `POST /api/v1/audit/checkpoints` returns a checkpoint: the number of entries and one Merkle root that stands for all of them, signed with an Ed25519 key. The key is in its own Docker volume, not in the database. Save the checkpoint on another computer and send it with a later `verify` request. `GET /api/v1/audit/events/{seq}/proof` shows that one entry belongs to a checkpoint without revealing the others.

There is no blockchain. It would help if several parties who distrust each other shared the log, but here there is one operator.

### Known limits of approvals and the log

- The log shows that something was changed. It does not prevent the change or bring the old text back.
- Without a checkpoint stored elsewhere, a rewritten chain or a removed end is not noticed. Entries added after your last checkpoint have only the chain to protect them.
- Whoever controls the FirewallAgent server also has the signing key.
- Sensitive values in stored calls are replaced by their kind, such as `[phone]`, as far as the patterns recognise them. The full arguments are kept only while a call waits. Calls stored before Phase 4 keep their old text, and the agent's final answer is stored as written.
- Commands that write to the database directly, such as the demo's `seed`, add one summary entry and not one per change.

## Benchmark

```bash
python scripts/evaluate.py
```

This plays every attack and honest task without a firewall, with basic rules and with the full firewall. It uses its own throwaway database in Docker and takes about five minutes. The Evaluation page then shows the new results. The full report is in [evaluation/results/report.md](evaluation/results/report.md), and [docs/evaluation.md](docs/evaluation.md) explains them.

## Run the tests

Install [uv](https://docs.astral.sh/uv/). The commands below are for bash. They start a throwaway PostgreSQL on port 55432.

```bash
uv sync --all-extras
uv run pytest tests/unit        # needs no database

export FIREWALLAGENT_APP_DB_PASSWORD=testpw FIREWALLAGENT_TOOL_DB_PASSWORD=testpw
export TEST_ADMIN_DATABASE_URL=postgresql+psycopg://postgres:testpw@127.0.0.1:55432/postgres
docker run -d --rm --name firewallagent-test-db -p 127.0.0.1:55432:5432 \
  -e POSTGRES_PASSWORD=testpw -e FIREWALLAGENT_APP_DB_PASSWORD -e FIREWALLAGENT_TOOL_DB_PASSWORD \
  -v "$PWD/docker/initdb:/docker-entrypoint-initdb.d:ro" postgres:18-alpine
sleep 5
uv run pytest
docker stop firewallagent-test-db
```

Without `TEST_ADMIN_DATABASE_URL`, the tests that need a database are skipped.

Open a new terminal before you start the demo again. The passwords exported above would override your `.env`, and the demo database would refuse them.

## Use a local model (not yet tried with a real model)

The default agent follows fixed rules, so the demo is repeatable. To plan with a model in [Ollama](https://ollama.com), run the agent outside Docker and give it a task ID and an agent key:

```bash
FIREWALLAGENT_AGENT_KEY=... uv run python -m demo_agent TASK_ID --ollama-model MODEL_NAME
```

## Settings

| Variable | Meaning |
|---|---|
| `FIREWALLAGENT_DATABASE_URL` | FirewallAgent's own database login |
| `FIREWALLAGENT_TOOL_DATABASE_URL` | Read-only login used by the database tool |
| `FIREWALLAGENT_APPROVAL_MINUTES` | How long an approval request stays open (30) |
| `FIREWALLAGENT_DOCUMENT_ROOT` | Folder the document tools may use |
| `FIREWALLAGENT_EVALUATION_RESULTS` | The benchmark results that the Evaluation page shows |
| `FIREWALLAGENT_DASHBOARD_DIR` | The built dashboard; without it only the API is served |
| `FIREWALLAGENT_AUDIT_KEY_FILE` | Private key that signs checkpoints; created on first start |
| `FIREWALLAGENT_KEY_DAYS` | How long a new API key lasts (90) |
| `FIREWALLAGENT_SESSION_MINUTES` | How long a session lasts (60) |
| `FIREWALLAGENT_MAX_CALLS_PER_SESSION` | Tool calls allowed per session (50) |
| `FIREWALLAGENT_RISK_MONITOR_AT`, `..._RISK_APPROVAL_AT`, `..._RISK_BLOCK_AT` | Risk levels (30, 60, 85) |
| `FIREWALLAGENT_URL`, `FIREWALLAGENT_AGENT_KEY` | Used by the agent |

The server writes its own log as JSON lines: `docker compose logs api`.

Docker Compose sets these from `.env`. Never commit `.env`; it is listed in `.gitignore`.

## Build the PDF

`python3 docs/build/build_pdf.py` makes a PDF of the plan and the Phase 1 lesson. It needs pandoc, Google Chrome and Node.js.
