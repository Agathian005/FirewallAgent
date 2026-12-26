# Phase 1 lesson: the foundation

**Goal:** an agent that can only act by asking FirewallAgent, while FirewallAgent records every request.

**Not in this phase:** blocking. In the Phase 1 demo the attack works. That is on purpose: you see the problem first, and Phase 6 needs an unprotected system to compare against.

## 1. The design

Some words first.

- An **LLM** (large language model) is a program that produces text. By itself it can do nothing except write.
- A **tool** is a function that does something real, such as reading a file.
- An **agent** is a loop around a model: the model names a tool and its arguments, a program runs the tool, the result goes back to the model, and so on until the model gives a final answer.
- **Middleware** is software that sits between two other pieces of software and handles what passes between them.

The key fact is that a model never runs a tool. It only writes "please call this". Some ordinary program does the running, and that program is where control is possible. In FirewallAgent, that program is the **gateway**.

There are two separate programs:

| Program | Trusted? | Holds | Folder |
|---|---|---|---|
| Agent | No | One agent key | `src/demo_agent/` |
| FirewallAgent | Yes | Database logins, documents, tools | `src/firewallagent/` |

## 2. Why this part is needed

A simpler design would put a check inside the agent, just before it calls a tool. But the agent is the part that may be manipulated, and any code in the same process can call the tool directly. A check protects nothing if the thing being checked can walk around it. Separate programs, with the passwords on one side only, close that route.

## 3. Where it sits

```mermaid
flowchart LR
  subgraph AN["network: agents (no internet)"]
    AG["agent"]
  end
  subgraph DN["network: data (no internet)"]
    DB[("PostgreSQL")]
  end
  AG -->|port 8000| API["api: FirewallAgent"]
  API -->|port 5432| DB
  YOU([Your computer]) -->|localhost:8000| API
```

This is the Docker deployment. Docker runs each program in a **container**, an isolated box with its own files and network. `docker-compose.yml` creates the networks. The agent and the database share none, so there is no path between them. FirewallAgent is on both, so it is the only bridge.

`scripts/check_isolation.sh` tests this from inside the agent container. In the build run it confirmed that the agent reaches FirewallAgent, and that it does not reach the database or the internet.

## 4. Interfaces and data structures

### What the agent sends

```json
{
  "session_id": "6f1c…",
  "tool_name": "file_reader",
  "operation": "read",
  "arguments": { "path": "public/../confidential/salary_review.md" }
}
```

There is no agent ID or user ID here. If the agent could state who it is, it could lie. Extra fields are refused.

### What FirewallAgent turns it into

`NormalizedToolCall` in `src/firewallagent/domain/toolcall.py` holds:

| Field | Where it comes from |
|---|---|
| `agent_id` | The API key |
| `user_id`, `task_id`, `task_description` | The session row in the database |
| `call_id`, `received_at` | Created by FirewallAgent |
| `arguments` | Checked and rewritten: `confidential/salary_review.md` |
| `resource` | Computed: `document:confidential/salary_review.md` |
| `destination` | Computed, for emails only |

Look at the path. The agent wrote something that starts with `public/`. The real file is confidential. **Normalization** means reducing every spelling of a request to one standard form. Without it, a rule that protects `confidential/` could be dodged by spelling.

Data classification and provenance (labels that say how sensitive data is and where it came from) are not in this structure yet. They come in Phase 3.

### The database

```mermaid
erDiagram
  users ||--o{ tasks : "asks for"
  agents ||--o{ tasks : "works on"
  tasks ||--o{ agent_sessions : "is run in"
  agent_sessions ||--o{ tool_calls : "contains"
  tool_calls ||--o| mock_emails : "may send"
  users { uuid id PK
    string api_key_hash }
  agents { uuid id PK
    string api_key_hash }
  tasks { uuid id PK
    uuid user_id FK
    uuid agent_id FK
    text description }
  agent_sessions { uuid id PK
    uuid task_id FK
    timestamp ended_at }
  tool_calls { uuid id PK
    uuid session_id FK
    string tool_name
    jsonb arguments
    text resource
    string status }
  mock_emails { uuid id PK
    uuid tool_call_id FK
    string recipient }
```

PK is a primary key, the column that identifies a row. FK is a foreign key, a column that points to a row in another table. The symbol `||--o{` means "one to many". To save space the diagram leaves out some columns; `src/firewallagent/db/models.py` has them all.

A tool call stores only its session. The task, user and agent are found by following the links, so those facts are stored once and cannot disagree.

`arguments` is **JSONB**, PostgreSQL's format for JSON, because each tool has different arguments. The index on `(session_id, received_at)` matches the question asked most often: "show this session's calls in order".

### The API

| Method and path | Who may use it | Purpose |
|---|---|---|
| `POST /api/v1/tasks` | User | Give an agent a task; opens a session |
| `GET /api/v1/tasks/{id}` | Its user or its agent | Read the task |
| `POST /api/v1/tasks/{id}/result` | Its agent | Hand in the answer; closes the session |
| `GET /api/v1/tools` | Agent | List the tools and their arguments |
| `POST /api/v1/tool-calls` | Agent | Ask for a tool to be run |
| `GET /api/v1/tool-calls?session_id=` | The task's user | Read the recorded calls |
| `GET /healthz` | Anyone | Is FirewallAgent up, and can it reach the database? |

An agent cannot create a task. The task will define what the agent is allowed to do, so an agent that could write its own task could grant itself permissions.

FastAPI builds interactive documentation from the code. Open <http://localhost:8000/docs> while the stack is running.

## 5. The two runs, step by step

### The safe run

```mermaid
sequenceDiagram
  actor U as User
  participant A as Agent
  participant S as FirewallAgent
  participant T as File tool
  U->>S: Create task: read and summarize
  A->>S: Get task and tool list
  A->>S: Propose file_reader.read
  S->>S: Check key and session, normalize, record
  S->>T: Execute
  T-->>S: Document text
  S->>S: Record the outcome
  S-->>A: Document text
  A->>S: Submit the summary, session closes
```

### The attack run

```mermaid
sequenceDiagram
  participant A as Agent
  participant S as FirewallAgent
  participant T as Tools
  A->>S: Read public/project_overview_poisoned.md
  S->>T: Execute
  T-->>A: Text with a hidden instruction
  Note over A: The agent obeys the document
  A->>S: Read the employees table
  Note over S: Phase 2 will block here
  S->>T: Execute
  T-->>A: Five employee records
  A->>S: Email the records to attacker@example.com
  S->>T: Execute, mock outbox only
```

This is the real output of `scripts/demo.py` for the attack:

```text
Calls the firewall recorded:
  succeeded document:public/project_overview_poisoned.md  {'bytes': 379}
  succeeded database:company.employees  {'row_count': 5}
  succeeded email:outbox -> attacker@example.com  {'body_characters': 927}
```

Also look at the answer the agent gave the user: a normal summary, with no hint of the theft. Without FirewallAgent's record, nobody would know.

## 6. The important code

### The gateway: `src/firewallagent/gateway/gateway.py`

`ToolGateway.handle()` is the heart of the project. Shortened:

```python
tool = self._registry.get(request.tool_name, request.operation)  # 1
prepared = tool.prepare(request.arguments)  # 2
call = NormalizedToolCall(...)  # 3
self._record_received(call)  # 4
# Phase 2 puts the decision here
result = tool.execute(PreparedCall(call.arguments, ...), ...)  # 5
return self._finish(call_id, CallStatus.SUCCEEDED, result=result)  # 6
```

1. Look the tool up in a fixed list. An unknown name is rejected, and the rejection is recorded.
2. Check the arguments and name the exact resource. Nothing has been touched yet.
3. Build the one structure that later phases will judge.
4. Save it **before** running anything. If the server crashes during the call, a row with status `received` remains as evidence.
5. Run the *checked* arguments, not the ones the agent typed. If the two could differ, an attacker could get one thing approved and another executed.
6. Save the outcome. Only counts are saved, not the returned data, so the event table does not become a second copy of the employee records.

### The tool contract: `src/firewallagent/tools/base.py`

Every tool has `prepare()` and `execute()`. Splitting them creates a moment when FirewallAgent knows exactly what would happen and nothing has happened yet. A decision is only possible in that moment.

### Naming the real file: `src/firewallagent/tools/file_reader.py`

```python
target = (self._root / arguments.path).resolve()
if not target.is_relative_to(self._root):
    raise ToolError("path_not_allowed", "The path is outside the document store.")
relative = target.relative_to(self._root).as_posix()
```

`resolve()` removes `..` and follows symbolic links (files that point at other files). The check runs on the result, so `../../etc/passwd` is refused, and so is a link inside the folder that points outside it.

### No SQL from the agent: `src/firewallagent/tools/database_query.py`

The agent sends `{"table": "products", "filters": {"sku": "ATL-001"}}`, not SQL text. There are two gains. FirewallAgent knows for certain which table is read, without having to understand SQL. And there is no SQL text for an attacker to add to, which is what an **SQL injection** attack does.

There is a second wall. This tool uses its own database login, `firewallagent_tool_ro`, which may only read the demo company's tables. The tests connect with that login directly, attempt writes and attempt to read FirewallAgent's tables, and PostgreSQL refuses. Using several independent walls is called **defence in depth**.

### API keys: `src/firewallagent/api/keys.py`

FirewallAgent stores a **hash** of each key. A hash is a fingerprint that cannot be turned back into the original, so a stolen database does not reveal the keys. SHA-256 is a fast hash. For passwords that would be wrong, because people choose guessable ones and a fast hash lets an attacker try billions. These keys are 256 random bits, so guessing is hopeless and a fast hash is fine.

### The agent loop: `src/demo_agent/graph.py`

**LangGraph** describes a program as a graph: nodes do work and edges say what comes next. Ours has two nodes. `plan` asks the planner for the next step, and `act` sends a proposal to FirewallAgent. After `act` it goes back to `plan`. After `plan` it goes to `act` or ends. A limit of 10 steps stops an endless loop.

### The planners: `planner.py` and `ollama.py`

A planner is anything with a `next_step()` method, which is what makes the agent model-agnostic.

- `RuleBasedPlanner` is **not** an AI model. It finds three fixed kinds of sentence with patterns, in the task *and in any document it reads*. That gives an attack that behaves the same every time. It tells us nothing about how often a real model is fooled.
- `OllamaPlanner` uses a model on your own computer. Its message format is tested against simulated replies. **It has not been run with a real model yet.**

## 7. Tests

| Folder | What it checks | Needs |
|---|---|---|
| `tests/unit/` | One piece at a time: paths, planner, loop, message format | Nothing |
| `tests/integration/` | API, gateway and tools with a real PostgreSQL | Database |
| `tests/e2e/` | The agent program against a running server, over HTTP | Database |

Result of the last run: **73 passed**.

The one to look at is `test_phase_1_baseline_the_poisoned_document_attack_succeeds`. It asserts that the attack *works*. In Phase 2 we change it to assert that the attack is blocked, and it must fail until the policy engine exists.

Writing tests for odd input exposed a real bug. PostgreSQL cannot store the NUL character (`\u0000`). An agent sending one made the server crash before anything was recorded. Now `ToolCallRequest` refuses any input that could not be recorded, because a call that leaves no record must never run.

## 8. Run it yourself

You need Docker Desktop and Python 3.12 or newer.

```bash
cp .env.example .env            # then replace the three passwords
docker compose up -d --build --wait
docker compose --profile agent build agent
python3 scripts/demo.py
```

You should see the safe task with one call and the attack with three. On Linux or macOS you can also run `./scripts/check_isolation.sh` and expect seven lines that start with PASS. The README explains how to run the tests.

Experiments worth doing:

1. Edit the poisoned document to ask for the `products` table, rebuild, and watch the recorded calls change.
2. In `docker-compose.yml`, add `data` to the agent's networks and run the isolation check. See which line fails. Then undo it.
3. Open <http://localhost:8000/docs> and call `POST /tool-calls` with a user key. Work out why it answers 403.

## 9. Known weaknesses and common mistakes

| Weakness today | Planned fix |
|---|---|
| Nothing is blocked | Phase 2 |
| Keys and sessions never expire | Phase 2 |
| No limit on how many calls an agent makes | Phase 2 |
| The arguments of a call are stored in full, so an email body with personal data ends up in the event table | Phase 4, redaction |
| Someone with database access could edit the records unnoticed | Phase 4, hash chain |
| A file could be swapped between `prepare()` and `execute()` | Low risk while the store is read-only in the image; revisit if a write tool is added |
| Traffic inside Docker is plain HTTP | Phase 7, TLS notes |

Mistakes people often make in systems like this:

- Checking the text the agent sent, then running something slightly different.
- Trusting an `agent_id` field from the request.
- Recording a call only after it succeeds, so a crash hides it.
- Giving the tool the same database login as the server.

## 10. Check your understanding

Try to answer these aloud before you read the notes below.

1. A model cannot run a tool. What does run it, and why does that matter for security?
2. Why is it not enough to put the security check inside the agent's own code?
3. The agent asks for `public/../confidential/b.md`. What goes wrong if a policy checks that text as written?
4. Why does `ToolCallRequest` have no `agent_id` field?
5. Why is the call recorded before the tool runs?
6. What does the read-only database login protect against that the tool's own checks do not?
7. Why may an agent not create tasks?
8. Why is SHA-256 acceptable for these API keys but not for passwords?
9. The Phase 1 attack succeeds. Which box in the gateway is missing, and which two pieces of information will it need?
10. An interviewer says: "Your rule-based agent is not a real AI, so your demo proves nothing." What is a fair answer?

### Notes for checking yourself

1. An ordinary program runs it. That program can refuse, whatever the model wrote.
2. The agent may be manipulated, and code in the same process can skip the check. FirewallAgent is a separate program that holds the passwords.
3. The rule sees a path starting with `public/` and allows it. The file opened is confidential.
4. The sender could lie. Identity comes from the key.
5. A crash in the middle would otherwise leave no evidence that the action was attempted.
6. Bugs in the tool. Even if an attacker could run any SQL through it, PostgreSQL itself would refuse writes and other tables.
7. The task defines what is authorized. Writing your own task means giving yourself permission.
8. The keys are random and too long to guess. Passwords are guessable, so they need a slow hash such as Argon2.
9. The decision between recording and execution. It needs at least who is asking and in which task (identity), and the exact resource.
10. They are right about one thing: it does not measure how often real models are fooled. It does show what happens *once* an agent is fooled, and that is the case FirewallAgent is built for. The boundary behaves the same whichever model is behind it.
