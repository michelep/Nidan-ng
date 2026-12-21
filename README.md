# Nidan-ng

Nidan-ng is a self-hosted network monitoring, asset inventory, vulnerability tracking and distributed scanning platform.

It combines a **FastAPI** backend, a **PHP** web console, a **MariaDB/MySQL** database and a lightweight **Python scan agent** to provide a complete operational view of a network without requiring a heavyweight SIEM stack.

- **Version:** `0.0.3`
- **Author:** Michele "o-zone@zerozero.it" Pinassi
- **Website:** <https://www.zerozone.it>
- **License:** GNU General Public License v3.0 (GPL-3.0)

## Main Features

- **Network inventory:** hosts, open TCP/UDP ports with explicit `open` / `open|filtered` states, port history, detected technologies, tags, notes and assignments; edit/delete for monitored network segments. Service banners are sanitized (safe text or truncated hex preview for binary/non-UTF-8 payloads) with on-demand expansion and non-blocking fingerprint diagnostics for suspicious/conflicting service mappings.
- **Distributed scanning:** registered scan agents with one-time tokens, heartbeat, job polling, capability reporting and asynchronous result submission.
- **Multi-network agents & adaptive net-picker:** agents can be assigned to multiple network segments; the PHP/Vanilla JS picker adapts between `list` (<=25 networks), hierarchical `tree` (sites/VLANs) and paginated `remote` search for large inventories, with overlap warnings and persistent assigned chips.
- **Scan tools:** support for `nmap`, `whatweb`, `nuclei` and Net-SNMP (`snmpbulkwalk`) when available on the agent host.
- **SNMP per-agent options:** optional SNMP profile selection and validated IP/CIDR seed list per agent; local credentials remain on agents and are never exposed by APIs/UI.
- **Scheduling:** manual, interval and cron-based scan schedules with edit modal, AJAX active/paused toggle, delete, next-run preview, port presets/normalization, UDP/161 SNMP hint and guardrail warnings.
- **Network events:** host discovered/up/down, service discovered/closed/changed, vulnerability discovered and nuclei scan events, with pagination and ACK workflow.
- **Maintenance windows (mute rules):** scheduled maintenance scopes (`global`, `host`, `network`, `site`, `change_request`) that suppress external notifications/webhooks and demote `Actionable Unacked` without hiding events, host status or SNMP diagnostics; includes overlap warnings, early termination and badges in dashboard/host/Network Map.
- **ACK policy:** configurable criticality-based acknowledgement policy with security/high-severity overrides and mass-anomaly detection.
- **Network Map:** hierarchical Cytoscape.js map with semantic zoom:
  `Sites → Networks/VLANs → Infrastructure topology → Endpoint clusters`.
  Includes heatmap view, filters, search, overlays, blast radius and node/edge detail panels.
- **Operational Summary dashboard:** actionable unacknowledged events, open ports, vulnerabilities, node distribution, top services, active IPs and needs-attention panel.
- **Vulnerability management:** NVD CVE/CWE and CISA KEV feed synchronization with explicit KEV flag/due date/ransomware metadata, technology/version matching, host findings and status workflow.
- **Threat intelligence UI:** paginated/filterable CVE feed (text search, severity, KEV-only, technology/CWE filters), sorting by CVSS v3/severity/date, KEV badges, expandable CVE details, tracked-technology management with empty states and host drill-down from `host_technologies`.
- **Active monitoring:** ping, TCP and HTTP monitors with thresholds, history and actions (webhook or notification channel).
- **Notification channels:** email (SMTP), Telegram and webhook channels with per-channel criticality filters, minimum severity, overrides and delivery-mode settings.
- **Webhooks:** event subscriptions with optional HMAC-SHA256 signatures.
- **Change management:** change requests, linked hosts and drift verification.
- **Executive reports:** aggregated KPI/risk snapshots per global/site/network scope, on-demand or scheduled (manual/weekly/monthly/cron), HTML/PDF/JSON/CSV output with notification delivery and explicit `N/A / Not scanned` when vulnerability data is absent.
- **ACL and users:** local and LDAP authentication, active users, groups, per-feature read/write ACL rules and explicit `Unauthorized` page handling.
- **Dark responsive UI:** English/Italian language selector, accessible controls and modals.
- **Audit log:** paginated action/event/notification/scan log with filters by action, user and entity type.

## Architecture

```text
nidan-ng/
├── backend/          FastAPI application, SQLAlchemy models, background loops, installer
│   ├── app/          API routers, models, scanner helpers, monitoring, notifications, intel
│   ├── sql/          Main schema (schema_nidan.sql) and incremental migrations
│   ├── install.py    Database bootstrap / migration / admin management CLI
│   └── requirements.txt
├── frontend/         PHP web console
│   ├── public/       Web root (index.php, login.php, JS/CSS/assets)
│   ├── src/          API client, session auth, views, i18n helpers
│   ├── lang/         Italian and English dictionaries
│   └── composer.json
├── agent/            Python distributed scan agent
│   ├── main.py       Agent loop
│   ├── scanner.py    nmap/socket scanning orchestration
│   ├── snmp.py       Net-SNMP adapter and selective SNMP phase
│   ├── tools.py      Tool/capability detection
│   ├── monitor.py    Distributed active monitor checks
│   └── nidan-agent.service
├── CHANGELOG
└── LICENSE
```

## Requirements

### Backend and database

- Python 3.10+ (recommended)
- MariaDB 10.6+ / MySQL 8+
- Python packages from `backend/requirements.txt`
- Optional for threat-intelligence synchronization: outbound HTTPS access to NVD and CISA feeds

### Frontend

- PHP 8.1+ with `curl` and `json` extensions
- Composer (or an existing `frontend/vendor/` directory)
- Any web server able to serve `frontend/public/` as document root (Apache, Nginx + PHP-FPM, or PHP built-in server for testing)

### Scan agent

- Python 3.10+
- `httpx` Python package
- Optional external tools on the agent host:
  - `nmap`
  - `whatweb`
  - `nuclei`
  - Net-SNMP (`snmpbulkwalk`) for SNMP topology collection

## Installation

### 1. Clone the repository

```bash
git clone <repository-url> nidan-ng
cd nidan-ng
```

### 2. Create the MariaDB database and user

Use a dedicated database and a strong password:

```sql
CREATE DATABASE nidan CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'nidan'@'127.0.0.1' IDENTIFIED BY 'CHANGE_ME_STRONG_PASSWORD';
GRANT ALL PRIVILEGES ON nidan.* TO 'nidan'@'127.0.0.1';
FLUSH PRIVILEGES;
```

Alternatively, a consolidated SQL schema is available in `backend/sql/schema_nidan.sql`:

```bash
mysql -u root -p < backend/sql/schema_nidan.sql
```

### 3. Install and configure the backend

```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Edit `backend/.env` and set at minimum:

```dotenv
DATABASE_URL=mysql+pymysql://nidan:CHANGE_ME_STRONG_PASSWORD@127.0.0.1:3306/nidan?charset=utf8mb4
JWT_SECRET_KEY=<long-random-secret>
```

Generate a JWT secret with:

```bash
openssl rand -hex 32
```

Useful backend configuration variables:

| Variable | Description | Default |
|---|---|---|
| `APP_NAME` | Application name | `Nidan-ng` |
| `DATABASE_URL` | SQLAlchemy database URL | MariaDB `nidan` on localhost |
| `AUTH_PROVIDER` | `local` or `ldap` | `local` |
| `JWT_SECRET_KEY` | JWT signing secret | change in production |
| `JWT_ALGORITHM` | JWT algorithm | `HS256` |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | JWT lifetime | `480` |
| `SCAN_JOB_TIMEOUT_MINUTES` | Timeout for stale `running` scan jobs | `60` |
| `SNMP_ENCRYPTION_KEY` | Optional Fernet key for encrypted SNMP profile credentials | derived from JWT secret |
| `LDAP_SERVER_URI`, `LDAP_BASE_DN`, `LDAP_*` | LDAP configuration | disabled |
| `NVD_API_KEY` | Optional NVD API key | empty |
| `INTEL_SYNC_INTERVAL_SECONDS` | CVE/CWE/KEV sync interval | `21600` |
| `REPORT_OUTPUT_DIR` | Directory for generated Executive Report artifacts | `backend/reports_output` |

### 4. Initialize/upgrade the database

From `backend/` with the virtualenv active:

```bash
python install.py
```

What it does:

- detects whether the database is already installed;
- creates missing tables (from ORM metadata, or with `--sql-file ../sql/schema_nidan.sql` if preferred);
- applies pending SQL migrations in `sql/migrations` and records them in `schema_migrations`;
- ensures the `Admins` group and full ACL rules exist;
- creates/verifies the initial administrator account.

Common installer options:

```bash
python install.py --admin-user admin --admin-password 'YourStrongPassword' --admin-email admin@example.com
python install.py --reset-password --admin-password 'NewStrongPassword'
python install.py --reset-database --yes          # DESTRUCTIVE: drops all tables and recreates them
python install.py --skip-migrations               # skip SQL migrations on an existing DB
python install.py --sql-file sql/schema_nidan.sql # use a specific SQL schema file
```

> If no `--admin-password` is supplied on a fresh install, the installer uses the bootstrap password `CambiamiSubito123!`. Change it immediately after first login.

Migrations are also added to `schema_nidan.sql` for fresh installations.

### 5. Start the backend API

From `backend/`:

```bash
source .venv/bin/activate
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

- API base URL: `http://<server>:8000/api/v1`
- OpenAPI/Swagger UI: `http://<server>:8000/docs`
- Health: API responds under `/api/v1/...`

The backend also starts internal background loops for threat-intel sync, scheduled scans, active monitors, report schedules/queued reports and scan-job timeout handling. Unless you know what you are doing, run a single backend worker process so background loops are not duplicated.

### 6. Install and configure the frontend

```bash
cd frontend
composer install --no-interaction
```

Configure the backend API URL for PHP. The frontend reads `NIDAN_API_BASE_URL` (or `NIDAN_API_BASE`) from the process/web-server environment; if unset it defaults to `http://127.0.0.1:8000/api/v1`.

For a local test with PHP's built-in server:

```bash
NIDAN_API_BASE_URL=http://127.0.0.1:8000/api/v1 php -S 127.0.0.1:8080 -t public
```

Then open:

```text
http://127.0.0.1:8080/login.php
```

For production with Apache/Nginx:

- set the web root to `frontend/public/`;
- expose `NIDAN_API_BASE_URL` to PHP (for example via PHP-FPM `env[...]` or web-server `SetEnv`/`fastcgi_param`);
- ensure session storage is writable by the PHP process;
- serve the console over HTTPS whenever possible.

### 7. Install a scan agent

Follow the same steps on a machine inside the network segment to scan:

```bash
cd agent
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Create `agent/.env`:

```dotenv
NIDAN_AGENT_MASTER_URL=http://<master-ip>:8000/api/v1
NIDAN_AGENT_TOKEN=<token-generated-in-the-agents-page>
NIDAN_AGENT_POLL_INTERVAL=10
NIDAN_AGENT_HEARTBEAT_INTERVAL=15
NIDAN_AGENT_MAX_WORKERS=32
NIDAN_AGENT_MAX_TARGETS=4096
```

Optional agent variables:

| Variable | Description | Default |
|---|---|---|
| `NIDAN_AGENT_VERIFY_TLS` | Verify API TLS certificate | `true` |
| `NIDAN_AGENT_VERSION` | Reported agent version | `1.0.0` |
| `NIDAN_AGENT_SNMP_ENABLED` | Enable SNMP collection phase | `true` |
| `NIDAN_AGENT_SNMP_BUDGET_SECONDS` | SNMP phase time budget | `30` |
| `NIDAN_AGENT_SNMP_MAX_WORKERS` | SNMP concurrency | `4` |
| `NIDAN_AGENT_SNMP_MAX_TARGETS` | Maximum SNMP targets per phase | `256` |
| `NIDAN_AGENT_SNMP_RATE_LIMIT_SECONDS` | Per-target rate limit | `0.2` |
| `NIDAN_AGENT_SNMP_PROFILES` | JSON map of local SNMP credentials by profile name | empty |

Start the agent from the parent directory of `agent/`:

```bash
cd ..
python3 -m agent.main
```

The agent capabilities are detected automatically and visible in the **Agents** page:

- `NMAP`
- `WHATWEB`
- `NUCLEI`
- `SNMP` (requires `snmpbulkwalk` from Net-SNMP)

#### Optional systemd service

A service unit is provided at `agent/nidan-agent.service`. Adjust paths/user if not installing under `/opt/nidan-ng`, then:

```bash
sudo cp agent/nidan-agent.service /etc/systemd/system/nidan-agent.service
sudo systemctl daemon-reload
sudo systemctl enable --now nidan-agent
sudo systemctl status nidan-agent
```

#### SNMP credentials

SNMP profile credentials are stored encrypted in the database and are **not** sent to agents in job payloads. Configure local credentials on each agent using `agent/.env` or a JSON config file, for example:

```dotenv
NIDAN_AGENT_SNMP_PROFILES={"core-snmp":{"version":"v2c","community":"your-community"}}
```

For SNMPv3, provide `version`, `security_level` (`noAuthNoPriv` / `authNoPriv` / `authPriv`), `username`, `auth_protocol`, `auth_password`, `priv_protocol`, `priv_password`.

SNMP is collected separately from the nmap scan window with timeout/retry, concurrency and target rate limits. Diagnostic states (`auth_failed`, `timeout`, `unsupported`) are recorded without marking the host as down.

In the **Agents** page each agent can optionally select an SNMP profile and configure an SNMP seed IP/CIDR list; seed entries prioritize matching scan targets for SNMP enrichment. The master sends only non-secret profile metadata and the agent merges local credentials by profile name.

## Ports & Daemons and Banner Sanitization

The host detail page **Porte & Daemon Rilevati** normalizes all port banners before storage and rendering:

- text banners have control/replacement characters removed and are truncated to a safe length;
- binary/non-UTF-8 payloads are represented as `[binary payload] size=<N> hex=<truncated hex>` and shown with a localized **binary payload** badge and expandable hex excerpt;
- text responses are shown as **raw response** with an on-demand truncated textual excerpt;
- tables use fixed/responsive columns with internal horizontal scrolling and `overflow-wrap:anywhere` to avoid layout deformation or page overflow;
- UDP probes distinguish confirmed `open` from `open_filtered` (stored in existing `ports`/`port_history` state enum, shown as `open|filtered` and excluded from open-only service counts);
- potential fingerprint conflicts (for example public DNS/Cloudflare fingerprints on a host exposing OpenWrt/uHTTPd/Dropbear services) are flagged with a non-blocking diagnostic badge/tooltip.

## Threat Intelligence (CVE / CWE / KEV / Tech)

- `CVE & CWE Feeds` supports text search (`CVE ID`, `CWE`, description), severity, technology, CWE and `KEV only` filters, sorting by CVSS v3/severity/publication/update date, pagination and total count.
- CISA KEV entries carry explicit `is_kev`, `kev_due_date` and `kev_ransomware` fields (migration `0016`) with backfill from legacy `raw_json.kev`; KEV entries show a KEV badge and metadata details.
- CVE IDs link to NVD detail, CWE badges link to correlated CVE searches, and each row exposes keyboard-accessible expandable details.
- `Node Technologies` shows tracked status, associated-host counts with drill-down to impacted nodes, related CVE/KEV counts, actionable empty states and a quick **New Technology** / **Sync Feed** workflow.

## Maintenance Windows (Mute Rules)

**Finestre di Manutenzione** lets operators schedule `global`, `host`, `network`, `site` or `change_request` maintenance windows with UTC start/end times. Active windows can:

- suppress external notifications and webhooks (`suppress_notifications`);
- demote actionable events (`suppress_ack_actionable`) so newly ingested events have `requires_ack=0` and active-window events are excluded from `Actionable Unacked` while remaining in history;
- keep host status, scans and SNMP diagnostics (`auth_failed`, `timeout`, `unsupported`) visible;
- show `In maintenance` badges on the Operational Summary, host detail and Network Map with links to the active window.

Windows support overlap warnings, `scheduled`/`active`/`expired`/`cancelled` states, early termination (`End now`), filtering by `active`/`upcoming`/`past`, ACL feature `maintenance` and CSRF protection in the PHP console.

## First Use

1. Open the frontend and log in:
   - username: `admin`
   - password: the one supplied to `install.py` (or bootstrap password `CambiamiSubito123!`)
2. Change the admin password from **Preferences**.
3. Create a site hierarchy and scan networks in **Reti monitorate** / **Network Map** (or via API).
4. Register a scan agent in **Agenti** and copy the generated token into `agent/.env`.
5. Start the agent and wait for the heartbeat/capabilities to appear.
6. Create a scan schedule or run a manual scan. Results populate hosts, ports, services and events.
7. Review:
   - **Dashboard** — Operational Summary, host distribution, top services, active IPs.
   - **Network Map** — sites, networks/VLANs, L2/L3 topology, endpoint clusters, overlays and search.
   - **Eventi di Rete** — event history with ACK actions for events requiring acknowledgement.
   - **Nodi di Rete** / node detail — ports, history, technologies, vulnerabilities, notes, tags and criticality.
   - **Service Tag Cloud** — detected services as interactive bubbles.
   - **Vulnerabilities**, **CVE / CWE / KEV / Tech**, **Change Management**.
   - **Monitoring**, **Notifications**, **Webhook**.
   - **Users, Groups & ACL** — active users, groups, group assignment and per-feature ACL rules.
   - **Report Esecutivi** — generate/download executive reports and manage report schedules.
   - **Finestre di Manutenzione** — schedule mute windows, overlap checks, early termination and suppression status.
   - **Logs** — paginated audit trail.

## Main UI Pages

| Page | Purpose |
|---|---|
| Dashboard | Operational Summary KPIs, node distribution, active IPs, top services, needs attention |
| Network Map | Hierarchical interactive map: Sites → Networks/VLANs → Infrastructure → Endpoint clusters |
| Events | Network events, filtering, pagination and ACK |
| Hosts / Node details | Inventory, sanitized ports/daemons/banners with expansion, tags, notes, criticality, vulnerabilities, topology |
| Service Tag Cloud | Detected services and hosts by service |
| Networks | Scan network segments, manual scan jobs, edit/delete networks |
| Schedules | Scan schedules (manual / interval / cron), edit, pause/resume, run now |
| Agents | Distributed agent registration, multi-network assignment, tokens, status, capabilities, SNMP options |
| Monitoring | Active ping/TCP/HTTP monitors and checks |
| Notifications | Notification channels, criticality filters and history |
| Vulnerabilities | Open findings and status workflow |
| Intel | Filterable/sortable CVE/CWE/KEV feed, KEV badges, tracked technologies and host drill-down |
| Changes | Change requests and drift verification |
| Maintenance Windows | Mute rules/maintenance windows for notifications and actionable ACK |
| Contacts & Groups | Contacts and dynamic user groups |
| Webhooks | Event webhook subscriptions and delivery state |
| Executive Reports | On-demand/scheduled executive reports, history, downloads and notification delivery |
| Users, Groups & ACL | Active users, groups, membership, feature read/write rules |
| Logs | Paginated action/event/audit log with filters |
| Preferences | Email, password and UI language |

## ACL Model

Features are protected with read/write ACL rules per group. Default `Admins` group has full access. Features include:

`dashboard`, `network_map`, `reports`, `networks`, `schedules`, `agents`, `hosts`, `contacts_groups`, `vulnerabilities`, `changes`, `maintenance`, `intel`, `logs`, `webhooks`, `monitoring`, `notifications`, `users`.

- Sidebar entries are hidden when the user cannot read the corresponding feature.
- Direct access to a forbidden page returns HTTP `403` with an `Unauthorized` error.
- API endpoints enforce the same ACL rules server-side.
- Group ACL configuration is edited from **Users, Groups & ACL → group Edit modal**.
- Users are assigned to groups from **Users, Groups & ACL → user Edit modal**.

## Backup and Maintenance

- Back up the MariaDB database regularly (`mysqldump` or physical snapshots).
- Back up `backend/.env` securely (contains JWT and optional SNMP encryption secrets).
- Upgrade procedure:
  1. Pull/deploy new code.
  2. Install updated Python dependencies if `requirements.txt` changed.
  3. Run `backend/.venv/bin/python install.py` to apply pending migrations.
  4. Restart the backend service and agents as needed.
- Reset admin password:

```bash
cd backend
./.venv/bin/python install.py --reset-password --admin-password 'NewStrongPassword'
```

## Security Notes

- Passwords are hashed with Argon2.
- Agent tokens are stored as SHA-256 hashes; the plaintext token is shown only once at creation/reset.
- JWT secret, `.env` files and agent credentials must never be committed to the repository.
- SNMP profile credentials are encrypted at rest; graph/detail API responses never expose credentials.
- Binary/control-character service banners are never stored or rendered raw; API/UI expose only sanitized previews or truncated hex excerpts.
- Webhook deliveries support optional HMAC-SHA256 signatures.
- Use HTTPS and a reverse proxy/firewall for production deployments; restrict MariaDB access to the backend host.

## Development Checks

```bash
# Backend
cd backend
./.venv/bin/python -m compileall -q app install.py

# Agent
cd ../agent
python3 -m compileall -q .

# Frontend
cd ../frontend
find src public -name '*.php' -print0 | xargs -0 -n1 php -l
```

## License

Nidan-ng is released under the GNU General Public License v3.0. See the `LICENSE` file for full terms.
