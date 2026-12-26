# Deployment

How to run FirewallAgent on your own computer and on a server, add real users and agents, back it up and upgrade it.

**What this version is:** a working prototype with mock tools. The email tool writes to a table, and the documents and company tables are invented. Read [before you use it for real](#before-you-use-it-for-real) before you give it anything that matters.

## What runs where

| Container | Job | Can be reached from |
|---|---|---|
| `db` | PostgreSQL: rules, calls, approvals, incidents, audit log | the firewall only |
| `migrate` | Brings the database up to date at each start, then ends | nothing |
| `api` | The firewall, the tools and the dashboard | this computer, port 8000 |
| `agent` | The demo agent, started for one task at a time | nothing |
| `https` | Optional: HTTPS for other computers | the network, ports 80 and 443 |

The agent's network has one other member, the firewall. That is what makes the firewall hard to go around: the agent has no path to the database, the documents or the internet.

## On your own computer

You need Docker (Docker Desktop on Windows and Mac) and Python 3.12 or newer.

```bash
python scripts/setup.py          # creates .env with random passwords
docker compose up -d --wait      # the first start takes a few minutes
python scripts/demo.py           # plays the demo and prints two dashboard keys
```

The dashboard is at <http://127.0.0.1:8000>. If port 8000 is in use, add `FIREWALLAGENT_PORT=8010` to `.env` and start again. The demo script then needs the new address too: in PowerShell `$env:FIREWALLAGENT_URL = "http://127.0.0.1:8010"`, in bash `export FIREWALLAGENT_URL=http://127.0.0.1:8010`.

| You want to | Command |
|---|---|
| Stop, and keep all data | `docker compose down` |
| Start again | `docker compose up -d --wait` |
| See what the server writes | `docker compose logs api` |
| Delete everything, data included | `docker compose down -v` |

## Without the demo data

The demo creates invented users, agents and rules. To start clean, do not run `demo.py`. An empty FirewallAgent has no policies, and a call that no policy allows is blocked. Everything is therefore closed until you open it.

```bash
docker compose exec api python -m firewallagent.manage add-user maya --admin
docker compose exec api python -m firewallagent.manage add-user ravi --approver
docker compose exec api python -m firewallagent.manage add-user ticket-system
docker compose exec api python -m firewallagent.manage add-agent support-bot --role support
docker compose exec api python -m firewallagent.manage list
```

Each `add` prints a key once. Only a hash of it is stored, so a lost key cannot be shown again, only replaced.

| Kind | May |
|---|---|
| User without rights | create tasks for agents and read those tasks |
| `--approver` | answer approval requests, close incidents, read the rules and the log |
| `--admin` | change the rules and agents, close incidents, read the log |
| Agent | propose tool calls for its own tasks, nothing else |

Then sign in to the dashboard as the administrator, open **Policies**, and add resource labels, trusted domains and policies.

| Later you want to | Command after `docker compose exec api python -m firewallagent.manage` |
|---|---|
| Replace a lost or leaked key | `new-key user maya` or `new-key agent support-bot` |
| Stop someone at once | `disable user maya` or `disable agent support-bot` |
| Let them in again | `enable user maya` |

Keys last 90 days. Every one of these commands is written to the audit log, without the key.

## On a server

1. Use a Linux server with Docker, and a domain name that points to it. Open only ports 80 and 443, and SSH for yourself.
2. Copy the project there and run `python3 scripts/setup.py`.
3. Add the domain to `.env`: `FIREWALLAGENT_DOMAIN=firewall.example.com`
4. Start with both files:

```bash
docker compose -f docker-compose.yml -f docker-compose.https.yml up -d --wait
```

[Caddy](https://caddyserver.com/) then gets a free certificate and renews it. Ports 80 and 443 must be reachable from the internet for that. Port 8000 stays bound to the server itself, so nobody can go around HTTPS. This matters because keys travel with every request.

To try it at home, set `FIREWALLAGENT_DOMAIN=localhost` and open <https://localhost>. The browser warns you, because Caddy signs that certificate itself.

### An agent on another computer

Such an agent uses the HTTPS address and its own key. But the isolation described above holds only inside this Compose setup. On another computer **you** must make sure that the agent has no other way to its tools: no database password, no mail login, no open internet. Otherwise it can simply not ask the firewall.

## Settings

Set these in `.env`, unless the table says otherwise.

| Variable | Meaning | If missing |
|---|---|---|
| `POSTGRES_PASSWORD` | Database administrator | does not start |
| `FIREWALLAGENT_APP_DB_PASSWORD` | The firewall's own database login | does not start |
| `FIREWALLAGENT_TOOL_DB_PASSWORD` | Read-only login of the database tool | does not start |
| `FIREWALLAGENT_PORT` | Port on this computer | 8000 |
| `FIREWALLAGENT_DOMAIN` | Address for HTTPS | the HTTPS file does not start |

The limits below have tested defaults. To change one, add it under `environment` of the `migrate` service in `docker-compose.yml`, which `api` shares.

| Variable | Meaning | Default |
|---|---|---|
| `FIREWALLAGENT_RISK_MONITOR_AT` | Risk score from which a call is marked | 30 |
| `FIREWALLAGENT_RISK_APPROVAL_AT` | ... needs a person | 60 |
| `FIREWALLAGENT_RISK_BLOCK_AT` | ... is blocked | 85 |
| `FIREWALLAGENT_APPROVAL_MINUTES` | How long a request waits for an answer | 30 |
| `FIREWALLAGENT_SESSION_MINUTES` | How long a session lasts | 60 |
| `FIREWALLAGENT_MAX_CALLS_PER_SESSION` | Tool calls allowed in one session | 50 |
| `FIREWALLAGENT_KEY_DAYS` | How long a new key lasts | 90 |

The passwords in `.env` are used only when the database is created. Changing them later does not change the database, and the firewall can then no longer sign in.

## Backup and restore

```bash
python scripts/backup.py save backups/monday
python scripts/backup.py restore backups/monday     # replaces the current data
```

The backup holds the database, the documents and the key that signs checkpoints. It is not encrypted. Keep it as safe as the server, and do not commit it. `.env` is not in it, so keep a copy of that somewhere safe as well.

With the HTTPS file in use, tell the script about it first: `export COMPOSE_FILE=docker-compose.yml:docker-compose.https.yml`

Also save a signed checkpoint now and then: **Audit log**, then **Save a signed checkpoint**. Keep it on another computer. It is what shows that nobody rewrote the log.

## Upgrade

1. Make a backup.
2. Stop the old version with `docker compose down`. Do not add `-v`, which deletes the data.
3. Put the new version in its folder and copy your `.env` into it.
4. Run `docker compose up -d --wait`. The database is upgraded automatically.

There is no automatic way back to an older version. If you need one, start the old version with an empty database and restore the backup.

## If something does not work

| What you see | Reason and remedy |
|---|---|
| `copy .env.example to .env` | There is no `.env`. Run `python scripts/setup.py`. |
| `migrate` ends with "password authentication failed" | `.env` does not match the database. Use the `.env` from when it was created. Also check that no variable of the same name is set in your terminal, because it wins over `.env`. |
| "port is already allocated" | Another program uses port 8000. Set `FIREWALLAGENT_PORT`. |
| "Cannot connect to the Docker daemon" | Start Docker Desktop and wait until it says that it is running. |
| The dashboard does not accept a key | Running the demo again replaces all demo keys. Use the newest ones, or `manage new-key`. |
| Every call is blocked | No policy allows it. Open the call in the dashboard to see the reason. |

## Before you use it for real

This list is honest about what is missing. None of it is built.

- **Real tools.** Each tool is a class in `src/firewallagent/tools/`. A real mail or file tool must be written and tested, and its credentials belong on the firewall's side only.
- **Your own measurement.** The benchmark uses invented cases and an invented company. Measure with your own tasks before you rely on the scores.
- **Sign-in for people.** Users have a long key and no password, no second factor and no single sign-on.
- **Several servers.** One server process handles everything, and one audit chain orders all calls. There is no failover.
- **Alarms.** Incidents appear in the dashboard. Nobody gets an email or a message.
- **Limits per client.** A session has a limit of 50 calls. There is no general limit on requests per minute.
- **Cleaning up.** Old calls and log entries are kept for ever.
- **An outside review.** Nobody but us has tested the security.
