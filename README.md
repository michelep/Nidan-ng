# Nidan-ng

Nidan-ng is a self-hosted network monitoring, asset inventory, vulnerability tracking and distributed scanning platform.

It combines a **FastAPI** backend, a **PHP** web console, a **MariaDB/MySQL** database and a lightweight **Python scan agent** to provide a complete operational view of a network without requiring a heavyweight SIEM stack.

- **Version:** `0.0.6`
- **Author:** Michele "o-zone@zerozero.it" Pinassi
- **Website:** <https://www.zerozone.it>
- **License:** GNU General Public License v3.0 (GPL-3.0)

## Main Features

- **Network inventory:** hosts, open TCP/UDP ports with explicit `open` / `open|filtered` states, port history, normalized detected technologies with per-port CVE/KEV badges, tags, notes and assignments; edit/delete for monitored network segments. Network Nodes supports server/client search by IP, hostname, tag and current/historical MAC (exact or OUI prefix). Service banners are sanitized (safe text or truncated hex preview for binary/non-UTF-8 payloads) with on-demand expansion and non-blocking fingerprint diagnostics for suspicious/conflicting service mappings.
- **Distributed scanning:** registered scan agents with one-time tokens, heartbeat, job polling, capability reporting and asynchronous result submission.
- **Multi-network agents & adaptive net-picker:** agents can be assigned to multiple network segments; the PHP/Vanilla JS picker adapts between `list` (<=25 networks), hierarchical `tree` (sites/VLANs) and paginated `remote` search for large inventories, with overlap warnings and persistent assigned chips.
- **Scan tools:** support for `nmap`, `whatweb`, `nuclei` and Net-SNMP (`snmpbulkwalk`) when available on the agent host.
- **SNMP per-agent options:** optional SNMP profile selection and validated IP/CIDR seed list per agent; local credentials remain on agents and are never exposed by APIs/UI.
- **Scheduling:** manual, interval and cron-based scan schedules with edit modal, AJAX active/paused toggle, delete, next-run preview, port presets/normalization, UDP/161 SNMP hint and guardrail warnings.
- **Network events:** host discovered/up/down, service discovered/closed/changed, vulnerability discovered and nuclei scan events, with pagination, ACK workflow and unacknowledged-only filter.
- **Maintenance windows (mute rules):** scheduled maintenance scopes (`global`, `host`, `network`, `site`, `change_request`) that suppress external notifications/webhooks and demote `Actionable Unacked` without hiding events, host status or SNMP diagnostics; includes overlap warnings, early termination and badges in dashboard/host/Network Map.
- **ACK policy:** configurable criticality-based acknowledgement policy with security/high-severity overrides and mass-anomaly detection.
- **Network Map:** hierarchical Cytoscape.js map with semantic zoom:
  `Sites → Networks/VLANs → Infrastructure topology → Endpoint clusters`.
  Includes heatmap view, filters, search, overlays, blast radius and node/edge detail panels.
- **Operational Summary dashboard:** actionable unacknowledged events, open ports, vulnerabilities, node distribution, top services, active IPs and needs-attention panel.
- **Vulnerability management:** NVD CVE/CWE and CISA KEV feed synchronization with explicit KEV flag/due date/ransomware metadata, alias/CPE-aware normalized technology matching, backport-aware `needs_review` and suspicious-fingerprint `unverified` states, host findings and status workflow.
- **Threat intelligence UI:** paginated/filterable CVE feed (text search, severity, KEV-only, normalized Technology key/CWE filters), sorting by CVSS v3/severity/date, KEV badges, expandable CVE details, tracked-technology management with empty states and host drill-down from `host_technologies`.
- **Active monitoring:** ping, TCP and HTTP monitors with thresholds, history and actions (webhook or notification channel).
- **Notification channels:** email (SMTP), Telegram and webhook channels with per-channel criticality filters, minimum severity, overrides and delivery-mode settings. Mail channels can fall back to the global backend SMTP configuration in `.env`.
- **Webhooks:** event subscriptions with optional HMAC-SHA256 signatures.
- **Change management:** change requests, linked hosts and drift verification.
- **Executive reports:** aggregated KPI/risk snapshots per global/site/network scope, on-demand or scheduled (manual/weekly/monthly/cron), HTML/PDF/JSON/CSV output with notification delivery and explicit `N/A / Not scanned` when vulnerability data is absent.
- **ACL and users:** local and LDAP authentication, active users, groups, per-feature read/write ACL rules and explicit `Unauthorized` page handling.
- **Dark responsive UI:** English/Italian language selector, accessible controls and modals.
- **Audit log:** paginated action/event/notification/scan log with filters by action, user and entity type, colored action badges and compact paginated table.
- **Host detail cockpit:** operational header with KPI strip, `Overview` / `Security & Vulns` / `Activity & Changes` / `Diagnostics` shareable tabs, deduplicated MAC/fingerprint, `DHCP moved` badge and IP/MAC identity history, Admin-only identity candidate merge/reject, tech-tag grouping, normalized technology table (tech key/version/distro) with per-port CVE/KEV badges linking to filtered Intel feeds, TLS certificate card, maintenance badges, `Forget node` with confirmation/audit, and a 24h/48h uptime widget with flap/latency KPIs, accessible tooltips and drill-down into activity checks/events.
- **On-demand LLM risk analysis:** node-detail panel supporting OpenWebUI (Local/Cloud), Google Gemini and Anthropic Claude, with deterministic redacted context building, token pruning/caps, `prompt_hash` MariaDB cache, explicit refresh, external-endpoint confirmation, structured output (`risk_delta`, `correlations`, `quick_wins`, `blind_spots`), copy/export JSON and no automatic calls on ingest/page load.
- **Daily Digest (opt-in):** per-user daily email digest disabled by default, configurable delivery time/timezone/severity/scope/flags in Preferences, ACL-filtered content, maintenance/KEV sections, multipart HTML/plain template with dark header and CID-embedded local logo, `Send test digest` rate limiting, idempotent delivery audit and CLI worker with lock/dry-run.
- **Data Retention & System Health:** dedicated System Health page (separate from Import / Export) with ACL-protected retention policies for `monitor_checks`, `port_history`, `action_logs` and `notification_history`, rollup retention for monitoring checks, dry-run preview, async manual runs, run history, batch CLI worker with lock, database/disk telemetry with TTL cache, configurable thresholds/trend and backup/restore guardrails.
- **TLS certificate monitoring:** periodic CLI worker verifies HTTPS endpoints with SNI, local CA bundle support (PKI/air-gapped), expiry/hostname/chain status, certificate-change/alert audit logs, host detail TLS card, Daily Digest TLS alerts and compact LLM context metadata.
- **GitHub update notifications:** locked CLI worker checks releases through a MariaDB cache with TTL/ETag and `releases/latest` → `tags` fallback; no GitHub calls from login/web pages. ACL `updates` controls System Health status and "Check now", a one-shot login popup shows available versions with per-user dismiss, and admin Daily Digest includes the notice once per version.
- **DHCP-aware host identity & IP reconciliation:** strong/medium/weak fingerprint signals in `host_fingerprints`, `host_ip_history` and `host_identity_candidates`; strong unique matches move the existing `host_id` and log the move, while weak/conflicting matches create Admin-reviewed candidates instead of silent merges. Same-IP MAC/certificate swaps are flagged, Node detail shows IP history, `DHCP moved` badge and candidate merge/reject (Admins + CSRF), and Daily Digest reports swap notices.
- **Technology normalization & CVE/KEV matching:** alias/regex rules normalize banners/daemons into canonical `tech_key` + CPE/version/distro; normalized host technologies and per-port `host_cve_matches` support backport-aware `needs_review`, suspicious-fingerprint `unverified`, filtered Technology dropdown in Intel feeds and per-port CVE/KEV badges on Node detail.
- **MAC address search:** Network Nodes searches IP, hostname, tags and MAC addresses; MAC input accepts `:`/`-`/`.`/plain hex (lowercased) with exact full MAC or OUI prefix >=4 hex; indexed `mac_norm` columns on `hosts`/`host_fingerprints` and `host_mac_history` enable current/historical matching without leading-wildcard LIKE, with Historical MAC/Randomized indicators and `tabular-nums` display.
- **Grouped NOC sidebar:** collapsible ACL-aware navigation groups (`Operations`, `Inventory & Map`, `Security & Vulns`, `Changes & Ops`, `Reporting & Admin`), active-group pinning, `localStorage` persistence, quick filter (`/` shortcut), compact rail mode and responsive behavior while keeping existing routes/URLs unchanged.

## Architecture

```text
nidan-ng/
├── backend/          FastAPI application, SQLAlchemy models, background loops, installer
│   ├── app/          API routers, models, scanner, identity/tech services, monitoring, notifications, retention, LLM, digest
│   ├── sql/          Main schema (schema_nidan.sql) and incremental migrations (0009–0027)
│   ├── install.py    Database bootstrap / migration / admin management CLI
│   ├── workers/     CLI workers (run via cron/systemd or from API actions)
│   │   ├── retention_worker.py  Data Retention CLI worker (batches, rollup, dry-run, lock)
│   │   ├── digest_worker.py     Daily Digest CLI worker (timezone, ACL, dry-run, lock)
│   │   ├── tls_worker.py        TLS/SSL certificate verification worker (SNI, PKI, dry-run, lock)
│   │   ├── update_check_worker.py GitHub release update-check worker (TTL cache, ETag, dry-run, lock)
│   │   ├── identity_reconcile_worker.py DHCP-aware host fingerprint/IP reconciliation worker (backfill, candidates, dry-run, lock)
│   │   ├── tech_normalize_worker.py Technology banner/daemon normalization + CVE/KEV match worker (backfill, dry-run, lock)
│   │   └── monitor_worker.py    Active monitoring tick/loop worker (leases, failover, dry-run, lock)
│   └── requirements.txt
├── frontend/         PHP web console
│   ├── public/       Web root (index.php, login.php, JS/CSS/assets)
│   ├── src/          API client, session auth, views, i18n helpers
│   ├── bin/          CLI wrappers (retention_worker.php, tls_worker.php, update_check_worker.php, identity_reconcile_worker.php, tech_normalize_worker.php)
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
- System timezone database (`tzdata`) for per-user Daily Digest timezones (falls back to UTC if unavailable)
- Optional for threat-intelligence synchronization: outbound HTTPS access to NVD and CISA feeds
- Optional for LLM analysis: network reachability to the configured OpenWebUI/Gemini/Claude endpoint; air-gapped deployments can keep `LLM_ENABLED=false`
- Optional for email/Daily Digest: SMTP server reachable from the backend host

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
| `BACKUP_EXPORT_DIR` | Dedicated path checked for backup/export disk telemetry (default `backend/backups`) | empty |
| `LOG_DIR` | Dedicated path checked for log disk telemetry (default `backend/logs`) | empty |

#### LLM Risk Analysis configuration (on-demand)

| Variable | Description | Default |
|---|---|---|
| `LLM_ENABLED` | Enable on-demand LLM analysis APIs/UI | `false` |
| `LLM_PROVIDER` | Default routing provider: `openwebui`, `gemini`, `claude` | `openwebui` |
| `LLM_ALLOW_EXTERNAL_ENDPOINTS` | Allow providers/endpoints classified as Cloud/external | `false` |
| `LLM_OPENWEBUI_BASE_URL` | OpenWebUI API base URL | `http://127.0.0.1:3000/api` |
| `LLM_OPENWEBUI_MODEL` | OpenWebUI model name | empty |
| `LLM_OPENWEBUI_API_KEY` | Optional OpenWebUI API key | empty |
| `LLM_GEMINI_ENDPOINT` | Gemini API endpoint | Google v1beta endpoint |
| `LLM_GEMINI_MODEL` | Gemini model | `gemini-2.0-flash` |
| `LLM_GEMINI_API_KEY` | Gemini API key (never stored in DB/UI/logs) | empty |
| `LLM_CLAUDE_ENDPOINT` | Claude Messages API endpoint | `https://api.anthropic.com/v1/messages` |
| `LLM_CLAUDE_MODEL` | Claude model | `claude-3-5-sonnet-latest` |
| `LLM_CLAUDE_API_KEY` | Claude API key (never stored in DB/UI/logs) | empty |
| `LLM_TIMEOUT_SECONDS` / `LLM_CONNECT_TIMEOUT_SECONDS` | Strict request/connect timeouts (no automatic retries) | `20` / `5` |
| `LLM_MAX_CONTEXT_CHARS` | Hard cap for compact context payload | `12000` |
| `LLM_MAX_PORTS` | Max ports included in LLM context | `25` |
| `LLM_MAX_CVES` | Max CVEs included (ordered by KEV/CVSS) | `15` |
| `LLM_BANNER_SNIPPET_LEN` | Max banner snippet length in context | `120` |
| `LLM_MAX_OUTPUT_TOKENS` | Max output tokens requested from provider | `800` |
| `LLM_CACHE_TTL_HOURS` | Assessment cache TTL keyed by provider/model/`prompt_hash` | `24` |

#### SMTP and Daily Digest configuration

| Variable | Description | Default |
|---|---|---|
| `SMTP_HOST` | SMTP server hostname | empty |
| `SMTP_PORT` | SMTP server port | `587` |
| `SMTP_ENCRYPTION` | `tls` (STARTTLS), `ssl` or `none` | `tls` |
| `SMTP_AUTH` | Enable SMTP authentication | `true` |
| `SMTP_USERNAME` / `SMTP_PASSWORD` | SMTP credentials (env only; never exposed in UI/logs) | empty |
| `SMTP_FROM_ADDRESS` | Default sender email address | empty |
| `SMTP_FROM_NAME` | Default sender display name | `Nidan-ng` |
| `SMTP_TIMEOUT` | SMTP timeout in seconds | `10` |
| `SMTP_VERIFY_TLS` | Verify TLS certificates | `true` |
| `SMTP_LOGO_PATH` | Optional local logo path for CID embedding; defaults to `frontend/public/assets/logo.png` | empty |
| `APP_PUBLIC_URL` | Optional absolute base URL used for digest opt-out link | empty |
| `DIGEST_TEST_RATE_LIMIT_SECONDS` | Minimum seconds between test digest requests per user | `300` |

#### Data Retention and telemetry configuration

| Variable | Description | Default |
|---|---|---|
| `RETENTION_TELEMETRY_CACHE_TTL_SECONDS` | Cache TTL for DB size/top-table/disk telemetry | `120` |
| `RETENTION_TOP_TABLES_LIMIT` | Number of largest tables shown | `10` |
| `RETENTION_DB_WARNING_GB` / `RETENTION_DB_CRITICAL_GB` | Database size thresholds | `50` / `100` GB |
| `RETENTION_DISK_WARNING_FREE_PERCENT` / `RETENTION_DISK_CRITICAL_FREE_PERCENT` | Disk free percentage thresholds | `15` / `5` |
| `RETENTION_DISK_WARNING_FREE_GB` / `RETENTION_DISK_CRITICAL_FREE_GB` | Disk free GB thresholds | `20` / `5` |
| `RETENTION_BACKUP_IMPORT_MAX_GB` | Maximum allowed backup restore payload size | `5` GB |

#### Update check configuration

| Variable | Description | Default |
| --- | --- | --- |
| `UPDATE_CHECK_ENABLED` | Enable GitHub update checks (web login only reads DB cache) | `true` |
| `UPDATE_CHECK_REPO` | GitHub repository in `owner/repo` format | `michelep/Nidan-ng` |
| `UPDATE_CHECK_CHANNEL` | `stable`, `prerelease` or `tags` | `stable` |
| `UPDATE_CHECK_TTL_HOURS` | Cache TTL before the worker contacts GitHub | `24` |
| `UPDATE_CHECK_TIMEOUT_SEC` | GitHub HTTP timeout seconds | `5` |
| `GITHUB_TOKEN` | Optional GitHub token for higher API rate limits (env only) | empty |

#### Logging, DB pool and monitoring reliability configuration

| Variable | Description | Default |
| --- | --- | --- |
| `LOG_LEVEL` | Backend root log level | `INFO` |
| `LOG_ENABLE_FILE` | Also write rotating file under `LOG_DIR` (stderr/journald always enabled) | `false` |
| `LOG_FILE_NAME` | Rotating log file name | `nidan-backend.log` |
| `LOG_ROTATE_MAX_BYTES` / `LOG_ROTATE_BACKUP_COUNT` | Rotating file size/backups | `20000000` / `5` |
| `DB_POOL_SIZE` / `DB_MAX_OVERFLOW` / `DB_POOL_TIMEOUT` | SQLAlchemy pool sizing and checkout timeout | `5` / `10` / `30` |
| `DB_POOL_RECYCLE_SECONDS` / `DB_CONNECT_TIMEOUT_SECONDS` | Recycle and PyMySQL connect timeout | `1800` / `10` |
| `MONITOR_POLL_SECONDS` | Backend monitor loop interval | `10` |
| `MONITOR_BATCH_SIZE` / `MONITOR_MAX_CONCURRENCY` | Due monitor batch and bounded check concurrency | `200` / `16` |
| `MONITOR_LEASE_SECONDS` / `MONITOR_RETRY_SECONDS` | Lease expiry and failed-claim retry delay | `120` / `15` |
| `MONITOR_AGENT_POLL_LIMIT` | Max monitors claimed per agent poll | `100` |
| `MONITOR_AGENT_OFFLINE_SECONDS` / `MONITOR_AGENT_OVERDUE_SECONDS` | Failover thresholds for agent-bound monitors | `90` / `120` |
| `MONITOR_AGENT_FAILOVER_ENABLED` / `MONITOR_AGENT_FAILOVER_ALERT_ENABLED` | Backend fallback for unavailable agents and audit alert | `true` / `true` |
| `WEBHOOK_QUEUE_MAXSIZE` / `WEBHOOK_WORKERS` | Bounded webhook queue/workers | `500` / `4` |
| `WEBHOOK_TIMEOUT_SECONDS` / `WEBHOOK_MAX_RETRIES` / `WEBHOOK_RETRY_BACKOFF_SECONDS` | Webhook delivery timeout/retry | `5` / `1` / `1` |
| `NOTIFICATION_QUEUE_MAXSIZE` / `NOTIFICATION_WORKERS` | Bounded async monitor notification queue/workers | `200` / `2` |
| `NOTIFICATION_HTTP_TIMEOUT_SECONDS` | Telegram/notification HTTP timeout | `10` |
| `FEED_SYNC_HOST_BATCH_SIZE` | Host enrichment batch size/commit cadence during CVE/KEV sync | `200` |

#### TLS/SSL certificate monitoring configuration

| Variable | Description | Default |
|---|---|---|
| `TLS_WARN_DAYS` | Days remaining threshold for `warning` status | `30` |
| `TLS_CRIT_DAYS` | Days remaining threshold for `critical` status | `7` |
| `TLS_TIMEOUT_SEC` | Strict TLS connect/handshake timeout | `5` |
| `TLS_CA_BUNDLE_PATH` | Optional local CA bundle for internal PKI/air-gapped validation | empty |
| `TLS_HTTPS_PORTS` | Comma-separated common HTTPS ports considered candidates | `443,8443,9443,4443,10443` |
| `TLS_EXCLUDED_HOST_IDS` / `TLS_EXCLUDED_PORTS` | Optional alert suppression exclusions (state is still stored) | empty |
| `TLS_BATCH_SIZE` | Candidate batch size for CLI worker | `100` |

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

## Host Detail Cockpit

The **Nodo di Rete** detail page is an operational triage cockpit:

- executive header with IP/hostname, status, maintenance badges and quick actions (`Edit`, `Run scan`, `Mute / Maintenance`, `Forget node`);
- micro-KPI strip (`Last scan`, `Last activity`, open ports, risk/vulns, agent/site) with localized dates;
- shareable tabs `#overview`, `#vulns`, `#activity`, `#diagnostics` preserving `?tab=` and anchor;
- **Overview:** ownership/context, notes, exposure/tech with `tech:*` header tags collapsed as `+N headers`, and the existing Ports & Daemons table with sanitized banners and `open|filtered` semantics;
- **Security & Vulns:** Nuclei status/context, vulnerability/KEV table, scan history and the on-demand LLM Risk Analysis panel;
- **Activity & Changes:** network events, port changes and maintenance timeline with `Actionable Unacked`, plus paginated port history; anomalous uptime cells link to a time-window drill-down of monitoring checks and events;
- **Diagnostics:** SNMP `auth_failed`/`timeout`/`unsupported` diagnostics, raw banners and ingest metadata;
- **Uptime 24h/48h:** 96-bucket strip (15 min for 24h, 30 min for 48h) with `NO_DATA` excluded from uptime percentage, coverage count, flaps/transitions, average/p95 latency, maintenance overlay (`MAINT` non-blocking), accessible tooltips and drill-down;
- **Forget node:** permanent deletion guarded by explicit confirmation and CSRF, removes host-dependent data (including notification history) with cascade cleanup, emits `host_removed` event and writes `host.delete` to the audit log.

## LLM Risk Analysis (On-Demand)

The analysis panel lives in **Host detail → Security & Vulns** and is never invoked automatically on ingest or page load.

- Providers configured only in `backend/.env`: **OpenWebUI** (`Local`/`Cloud` based on endpoint host), **Google Gemini** and **Anthropic Claude** (`Cloud`).
- Cloud/external endpoints require both `LLM_ALLOW_EXTERNAL_ENDPOINTS=true` and the explicit confirmation checkbox in the UI/API request.
- The deterministic context builder sends a compact JSON snapshot after redaction (passwords, tokens, API keys, Bearer headers, URLs with credentials, PEM blocks, long hex/base64 and binary payloads), removes generic `tech:*` tags, limits ports/CVEs, truncates banners and enforces `LLM_MAX_CONTEXT_CHARS`.
- CVE ordering prioritizes KEV, then CVSS/severity; objective state includes `Actionable Unacked`, SNMP diagnostics and active maintenance windows.
- `HostAiAssessment` rows cache results by `(host_id, provider, model, prompt_hash)` within `LLM_CACHE_TTL_HOURS`; the UI supports explicit refresh, shows estimated payload tokens/characters and cache status, and provides copy/export JSON.
- Output schema is normalized to `risk_delta`, `correlations`, `quick_wins` and `blind_spots`; upstream calls use strict timeouts, no automatic retry, and sanitized errors/logs without API keys or prompt secrets.
- ACL feature `llm` controls read/execute permissions; `Admins` receive full access via migration `0020`.

## Daily Digest and SMTP

- **Daily Digest** is strictly opt-in (`user_digest_preferences.enabled = 0` by default) and configured from **Preferences → Daily Digest** with CSRF protection.
- Per-user options: enabled toggle, delivery time, IANA timezone, channel (`email`), minimum severity, `only_actionable_unacked`, `include_kev`, `include_maintenance`, scope (`all`, `critical`, `assigned`) and `skip_if_empty`.
- Digest content is filtered by the user's ACL features and scope; it combines significant network events, KEV exposures and active/upcoming maintenance windows in a compact HTML table-based email plus plain-text alternative.
- Emails use a dark `#0b1524` header with cyan-blue accents, `tabular-nums` KPIs, strict HTML escaping, localized EN/IT copy, opt-out footer and the Nidan-ng logo embedded inline via CID (`nidan-logo@nidan-ng`) from local disk.
- Global SMTP configuration lives in `backend/.env` and supports authenticated SSL, STARTTLS (`tls`), plain (`none`), TLS verification and sanitized errors with no credential dumps.
- `Send test digest` is rate-limited per user; the result of the latest test and daily delivery is shown in Preferences.
- `backend/workers/digest_worker.py` evaluates each user's timezone/delivery time, uses a non-blocking lock (`/tmp/nidan-digest.lock` by default), enforces one delivery per `(user_id, digest_date)` via unique constraint, supports `--dry-run` (validates SMTP without sending) and returns `ok`/`partial`/`failed` states. Example cron entry:

```bash
*/15 * * * * cd /opt/nidan-ng/backend && .venv/bin/python workers/digest_worker.py --json
```

## TLS/SSL Certificate Monitoring

- Worker `backend/workers/tls_worker.py` (or `frontend/bin/tls_worker.php` lock wrapper) finds open TCP HTTPS candidates from `ports` (common HTTPS ports or `https`/`ssl`/`tls` service/daemon names) and runs TLS handshakes with SNI using strict timeouts and a configurable local CA bundle (`TLS_CA_BUNDLE_PATH`) for internal PKI/air-gapped environments; no CRL/OCSP online dependency.
- Metadata is stored in `host_tls_certificates` (unique per `(host_id, port, sni_host)`, indexed by `(not_after, status)`) with subject/issuer CN, `serial_sha256`, TLS version/cipher, validity dates, `days_remaining`, self-signed/chain/hostname flags, `status` (`ok`/`warning`/`critical`/`expired`/`error`), sanitized `last_error` and `checked_at`.
- Worker runs in batches with non-blocking lock, structured `ActionLog` events (`host.tls_alert`, `host.tls_certificate_changed`, `host.tls_recovered`) and `--dry-run` (read-only checks, no DB/log writes). Maintenance windows and configured exclusions suppress alerts only; real certificate state is still read and stored.
- Host detail **Security & Vulns** shows a compact TLS card with badges, days remaining/expiry (`tabular-nums`), issuer, SNI/port, TLS/cipher, flags and last check. TLS alerts also appear in Daily Digest (ACL/scope/maintenance-aware) and as compact metadata in the LLM risk context builder. Example cron entry:

```bash
30 4 * * * cd /opt/nidan-ng/backend && .venv/bin/python workers/tls_worker.py --json
```

## Monitoring Reliability, Leases and Logging

- Background loops (`monitor`, `scan_scheduler`, `intel_sync`, `report_scheduler`) run under an asyncio supervisor with done-callback logging, automatic restart on task failure and persistent `worker_heartbeats` rows (`last_run_at`, `last_ok_at`, `last_error`, `processed_count`, `duration_ms`). System Health shows ACL-gated heartbeat state/staleness.
- Monitor scheduling uses atomic leases on `host_monitors` (`locked_by`, `locked_until`, `lease_token`, `last_result_token`) with composite indexes for due selection and stale-lease recovery. `next_check_at` advances only after execution (drift-minimizing cadence); checks run with bounded concurrency outside the claim transaction. Agent result submission is idempotent via optional `lease_token` and retries safely after network loss.
- Agent-bound monitors fail over to backend execution when the agent is missing/inactive/offline or the monitor is overdue beyond `MONITOR_AGENT_OFFLINE_SECONDS` / `MONITOR_AGENT_OVERDUE_SECONDS` (configurable, with `monitor.agent_failover` audit event); `agent_id` is preserved so the agent can resume when healthy.
- `backend/workers/monitor_worker.py` provides a CLI one-shot/loop worker with `--dry-run` reporting due counts, failover candidates, active/stale leases and batch timing without DB writes. Backend logging writes structured stderr/journald always and optionally a rotating file in `LOG_DIR` (fallback with warning if unwritable; see `backend/nidan-backend.logrotate`). Webhook and notification dispatch use bounded queues with explicit rejection/backpressure, timeouts and retries; feed sync host enrichment is committed in bounded batches.

## MAC Address Search and Historical Matching

- `hosts.mac_norm`, `host_fingerprints.mac_norm` (12 lowercase hex chars) and `host_mac_history` are created/backfilled by migration `0027_mac_search.sql`; `mac_norm` columns and history index are indexed. ORM events keep `mac_norm` synchronized when host/fingerprint MACs change, and identity reconciliation records old/new MAC history on swaps and merges.
- API `GET /api/v1/hosts?q=...` accepts `tag`, `status`, `q` and preserves `hosts` ACL. MAC input normalization strips `:`, `-`, `.` and spaces, lowercases hex, supports exact 12-hex matching or OUI prefixes of 4-11 hex chars using indexed prefix conditions (`mac_norm LIKE 'prefix%'`, no leading wildcard). It searches current `hosts`/`host_fingerprints` MACs, `host_mac_history` current/historical records and `host.identity_swap` audit-log old/new MACs as fallback; IP/hostname/tag text search remains available and combines with status/tag filters.
- Network Nodes UI keeps client-side search plus a GET search form; rows include searchable MAC/history records, show a `tabular-nums` MAC column, a subtle `Historical MAC` badge when the match is historical and a `Randomized` badge for locally-administered/randomized MACs. Table overflow is contained in a horizontal-scroll wrapper for narrow screens; EN/IT labels included.

## Technology Normalization and CVE/KEV Matching

- Banner/daemon normalization runs in the ingest/enrichment path and in the locked CLI worker (`tech_normalize_worker.py`), never during page rendering. `tech_aliases` stores regex/alias rules -> canonical `tech_key`, optional vendor/category and `cpe_prefix`; normalized fields on `host_technologies` are `port`, `proto`, `tech_key`, `version_norm`, `distro_tag`, `confidence`, `last_seen` (legacy `technology_id`, `detected_version`, source/first/last_seen remain populated for compatibility).
- CPE/version extraction supports common daemon banners (OpenSSH `9.2p1`, Apache `2.4.62`, Nginx, Samba, MariaDB/MySQL, PostgreSQL, Redis, PHP, BIND, etc.); distro tags detect `debian`, `ubuntu`, `centos`, `rhel`, `fedora`, `alpine`, `suse`, `arch` and package suffixes (`+deb12u2`/`ubuntu`). Unversioned suspicious matches are marked `unverified`.
- `host_cve_matches` (host_id, cve_id, tech_key, port/port_id/proto, version_norm, distro_tag, match_type, confidence, is_kev, status, matched_at) is rebuilt by the CVE matcher enrichment. Rules:
  - Non-distro version range overlap -> `status=matched`, `confidence=high` (confirmed `HostVulnerability` created).
  - Distro-packaged version overlapping a vulnerable range -> `status=needs_review`, `match_type=backport_overlap`, `confidence=medium` (no hard false-positive vulnerability).
  - Suspicious fingerprint (`analyze_host_ports` warning) -> `status=unverified`, `match_type=unverified_fingerprint`, `confidence=low`.
  - `open|filtered` UDP ports without daemon are skipped for normalization/CVE matching.
- Feed sync maps NVD CPE URIs/aliases through `tech_aliases.cpe_prefix` to canonical Technologies (e.g. Apache `http_server` -> `apache`, Samba `samba` -> `samba`), and CISA KEV flags flow into `host_cve_matches.is_kev`. Intel CVE & CWE Feeds expose normalized `tech_key` values in the Technology filter (`cve_tech=openssh` or legacy numeric id) and support `kev_only=1`.
- Node detail ports show `CVE n` / `KEV n` badges (`tabular-nums`) linking to the filtered Intel view (links respect `intel` ACL; badges remain visible without intel read), plus `Da revisionare` / `Non verificato` counts and normalized tech key/version/distro in detected technologies. Example worker cron: `cd /opt/nidan-ng/backend && .venv/bin/python workers/tech_normalize_worker.py --json` (`--dry-run`, `--host-id`, `--batch-size`, lock wrapper `frontend/bin/tech_normalize_worker.php`).
- Migration `0026_tech_cve_matching.sql` creates `tech_aliases`, `host_cve_matches`, adds `technologies.tech_key` and normalized `host_technologies` columns/indexes with seeded common technology aliases/CPE prefixes.

## DHCP-Aware Host Identity and IP Reconciliation

- Signals are stored in `host_fingerprints` (`host_id`, `mac`, `is_mac_randomized`, `fqdn_norm`, `tls_sha256`, `ssh_sha256`, `snmp_id`, `port_sig_hash`, `fp_hash`, `updated_at`). Strong signals are non-randomized MAC, SSH key, TLS certificate `serial_sha256` and SNMP identity; medium is normalized FQDN/PTR/mDNS (`.local` and trailing dot normalized); weak is port/banner signature and randomized MAC.
- Scoring weights: strong MAC/SSH `100`, TLS serial `95`, SNMP ID `90`, medium FQDN `45`, weak port signature `20`, randomized MAC `5` (capped at `100`). Only a **single unambiguous strong match** automatically moves `host_id` to the observed IP, records `host_ip_history` (`first_seen`/`last_seen`/`is_current`) and writes `host.ip_move` to `action_logs`. Any medium/weak match, multiple strong matches or strong conflict creates a separate host + `host_identity_candidates` row (`pending`) for Admin review — ambiguous duplicates are never merged silently.
- Same-IP MAC change or TLS certificate serial change is logged as `host.identity_swap` (`MAC swap`/`Cert swap`) and included in Daily Digest for users with `hosts` ACL/scope. A same-IP MAC matching another known host queues a conflict candidate without overwriting the current host.
- Admin-only merge/reject endpoints (`POST /api/v1/hosts/identity/candidates/{id}/merge|reject`, `require_admin`) are mirrored in Node detail with CSRF forms. Merge keeps the target `host_id` stable, adopts the newer observed IP for duplicate candidates, transfers data/history/notes/ports/TLS/events, marks the candidate `merged` and deletes the source; reject marks it `rejected`.
- Node detail shows fingerprint signals, IP history table, `DHCP moved` badge, pending candidates, swap notices and Admin merge/reject actions. Working data may be reconciled by ingest (`resolve_host_for_observation`) and by the locked CLI worker: `cd /opt/nidan-ng/backend && .venv/bin/python workers/identity_reconcile_worker.py --json` (supports `--dry-run`, `--host-id`, `--batch-size`, lock via `frontend/bin/identity_reconcile_worker.php`).
- Migration `0025_host_identity.sql` creates `host_fingerprints`, `host_ip_history` and `host_identity_candidates` with indexes for lookups up to ~10k hosts; no external network calls are performed by the reconciliation service.

## Update Notifications

- `backend/workers/update_check_worker.py` (or `frontend/bin/update_check_worker.php` lock wrapper) is the only component that calls the GitHub API; it stores the result in `system_update_checks` with per-repo/channel TTL, ETag/304 handling, timeout/error sanitization and `releases/latest` → `tags` fallback. Run it periodically (for example hourly; TTL prevents unnecessary GitHub calls).
- The web login flow never contacts GitHub: successful login schedules a one-shot popup on the next console load, which reads cached status through `GET /api/v1/system/update` (ACL `updates`). The popup shows current → latest version, a safe `https://github.com/...` release link, a System Health link and a CSRF-protected "Dismiss" action stored per user/version in `user_update_dismissals`.
- **System Health** shows cached update status, last check/error, stale-cache badge and a CSRF-protected **Check now** action (`POST /api/v1/system/update/check`, ACL `updates` write) that launches the locked worker asynchronously. The page is accessible with either `retention` or `updates` ACL.
- Admin Daily Digest recipients receive the update notice once per version; after a successful digest send `system_update_checks.notified_version` is updated so subsequent digests deduplicate it. Example cron entry: `17 * * * * cd /opt/nidan-ng/backend && .venv/bin/python workers/update_check_worker.py --json >> /var/log/nidan-update-check.log 2>&1`.
- No automatic download or installation is performed; operators review the GitHub release manually.

## Data Retention and System Health

Data Retention is managed in the dedicated **System Health** page (separate from **Import / Export**) and protected by ACL feature `retention` plus CSRF for write actions.

- Default policies (migration `0019`):
  - `monitor_checks`: raw `30` days, rollup `180` days, `rollup_then_delete`, batch `5000`;
  - `port_history`: raw `90` days, `delete`;
  - `action_logs`: raw `365` days, `delete`;
  - `notification_history`: raw `90` days, `delete`.
- Rollups for monitoring checks aggregate daily per host/monitor counts and latency stats in `monitor_checks_rollups`; historical tables are never purged synchronously in web requests or ingest.
- Dry-run computes counts without deleting; `Run now` spawns the CLI worker asynchronously. The UI shows policy status, last deletion counts and run history.
- CLI worker `backend/workers/retention_worker.py` (or `frontend/bin/retention_worker.php` wrapper) runs in small commit batches with a non-blocking lock, supports `--dry-run`, `--dataset`, `--batch-size`, `--max-batches`, `--json`, and returns `ok`/`partial`/`failed` without masking errors. Example cron entry:

```bash
0 3 * * * cd /opt/nidan-ng/backend && .venv/bin/python workers/retention_worker.py --json
```

- **System Health telemetry** (cached with TTL `120s` default) reports database size, top tables from `information_schema.TABLES` (`DATA_LENGTH + INDEX_LENGTH` plus `DATA_FREE` reclaimable space), table count, trend from previous snapshot, and free/used space on deduplicated mounts for MariaDB datadir (`SELECT @@datadir`), backup/export path and log path.
- Thresholds are configurable in `.env`; warnings/critical states are shown with badges and `tabular-nums`, and missing permissions/paths fall back explicitly to `N/A`.
- Retention worker records critical telemetry warnings in `retention_runs.summary_json`, `ActionLog` (`retention.warning`) and CLI stderr without altering policy `partial/failed` status.
- **Import / Export guardrails:** backup/restore UI warns when disk space is warning/critical based on telemetry, displays the configured maximum restore file size, and blocks uploads/API payloads exceeding `RETENTION_BACKUP_IMPORT_MAX_GB` (HTTP 413). Backup/restore remains focused on configuration snapshots, with secrets excluded from exports.

## Navigation and Sidebar

The NOC sidebar is grouped into collapsible ACL-aware sections:

- **Operations:** Dashboard, Eventi di Rete, Monitoring
- **Inventory & Map:** Nodi di Rete, Network Map, Service Tag Cloud, Referenti
- **Security & Vulns:** Vulnerabilities, CVE / CWE / KEV / Tech
- **Changes & Ops:** Reti Monitorate, Pianificazioni, Agenti, Change Management, Finestre di Manutenzione
- **Reporting & Admin:** Report Esecutivi, Webhook, Notifiche, System Health, Logs, Utenti, Gruppi & ACL, Import / Export
- **Footer:** Informazioni

Groups with no ACL-authorized items are hidden automatically; the active page's group is always open. Open/closed state persists in `localStorage`, a quick filter (`/` shortcut) narrows visible items, and a rail toggle (auto-collapsed on narrow screens) recovers horizontal space. All existing `?page=...` routes and bookmarks remain unchanged.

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
   - **Nodi di Rete** / node detail — IP/hostname/tag/MAC search (exact/OUI/historical, `DHCP moved`), operational cockpit with Overview/Security/Activity/Diagnostics tabs, ports with CVE/KEV badges, normalized technologies, history, uptime 24h/48h, vulnerabilities, on-demand LLM risk analysis, identity candidates, notes, tags, criticality and Forget node.
   - **Service Tag Cloud** — detected services as interactive bubbles.
   - **Vulnerabilities**, **CVE / CWE / KEV / Tech** (normalized Technology filter, KEV-only, backport `needs_review`), **Change Management**.
   - **Monitoring**, **Notifications**, **Webhook**.
   - **Users, Groups & ACL** — active users, groups, group assignment and per-feature ACL rules (including `retention`, `llm` and `updates`).
   - **Report Esecutivi** — generate/download executive reports and manage report schedules.
   - **Finestre di Manutenzione** — schedule mute windows, overlap checks, early termination and suppression status.
   - **System Health** — Data Retention policies/dry-run/run history, DB/disk telemetry and GitHub update status/check-now.
   - **Preferences → Daily Digest** — enable/configure opt-in digest and send a rate-limited test email.
   - **Logs** — paginated audit trail with action badges and filters.

## Main UI Pages

| Page | Purpose |
|---|---|
| Dashboard | Operational Summary KPIs, node distribution, active IPs, top services, needs attention |
| Network Map | Hierarchical interactive map: Sites → Networks/VLANs → Infrastructure → Endpoint clusters |
| Events | Network events, search, unacknowledged-only filter, pagination and ACK |
| Hosts / Node details | IP/hostname/tag/MAC search with Historical MAC/Randomized indicators; operational cockpit with KPIs, Overview/Security/Activity/Diagnostics tabs, sanitized ports/banners with CVE/KEV badges, normalized technologies, IP/MAC history, identity candidates, uptime 24h/48h, TLS card, LLM risk analysis, tags, notes, assignments, vulnerabilities, topology and Forget node |
| Service Tag Cloud | Detected services and hosts by service |
| Networks | Scan network segments, manual scan jobs, edit/delete networks, paginated scan history (15 per page) |
| Schedules | Scan schedules (manual / interval / cron), edit, pause/resume, run now |
| Agents | Distributed agent registration, multi-network assignment, tokens, status, capabilities, SNMP options |
| Monitoring | Active ping/TCP/HTTP monitors and checks |
| Notifications | Notification channels, criticality filters and history |
| Vulnerabilities | Open findings and status workflow |
| Intel | Filterable/sortable CVE/CWE/KEV feed with normalized Technology keys, KEV badges, tracked technologies and host drill-down |
| Changes | Change requests and drift verification |
| Maintenance Windows | Mute rules/maintenance windows for notifications and actionable ACK |
| Contacts & Groups | Contacts, functional contact groups and member drill-down |
| Webhooks | Event webhook subscriptions and delivery state |
| Executive Reports | On-demand/scheduled executive reports, history, downloads and notification delivery |
| System Health | Data Retention policies/dry-run/run history, DB size/top-table/disk telemetry and thresholds (separate from Import / Export) and GitHub update check status |
| Users, Groups & ACL | Active users, groups, membership, feature read/write rules (including `retention`, `llm`, `updates`) |
| Logs | Paginated action/event/audit log with filters, search and colored action badges |
| Preferences | Email, password, UI language and opt-in Daily Digest configuration/test |

## ACL Model

Features are protected with read/write ACL rules per group. Default `Admins` group has full access. Features include:

`dashboard`, `network_map`, `reports`, `networks`, `schedules`, `agents`, `hosts`, `contacts_groups`, `vulnerabilities`, `changes`, `maintenance`, `intel`, `logs`, `webhooks`, `monitoring`, `notifications`, `users`, `retention`, `llm`, `updates`.

- Sidebar groups and entries are hidden when the user cannot read the corresponding feature; empty groups are omitted automatically.
- `retention` controls System Health/Data Retention; `llm` controls on-demand LLM assessment APIs/panel; `updates` controls System Health update status/login popup/check-now. All are seeded read/write for `Admins`.
- Identity candidate merge/reject endpoints are Admin-only (`require_admin`) and CSRF-protected in Node detail; Intel CVE/KEV filtered links respect `intel` read ACL while host-detail badges remain readable without Intel access.
- Direct access to a forbidden page returns HTTP `403` with an `Unauthorized` error.
- API endpoints enforce the same ACL rules server-side.
- Group ACL configuration is edited from **Users, Groups & ACL → group Edit modal**.
- Users are assigned to groups from **Users, Groups & ACL → user Edit modal**.

## Backup and Maintenance

- Back up the MariaDB database regularly (`mysqldump` or physical snapshots).
- Back up `backend/.env` securely (contains JWT, optional SNMP encryption keys, LLM API keys and SMTP credentials). Never commit it.
- **Import / Export** is intended for JSON backup/restore and configuration snapshots; restore is guarded by a configurable maximum file size and disk-space warnings from System Health telemetry. Retention is managed separately in **System Health**.
- Scheduled maintenance jobs (ready-to-copy Alpine/BusyBox crontab: `deploy/crontabs/nidan-ng`):
  - `backend/workers/digest_worker.py` — daily digest delivery (cron/systemd timer, lock file, `--dry-run` SMTP validation).
  - `backend/workers/retention_worker.py` or `frontend/bin/retention_worker.php` — batched retention/rollup worker (lock file, `--dry-run`, `partial/failed` status).
  - `backend/workers/tls_worker.py` or `frontend/bin/tls_worker.php` — periodic TLS certificate verification (SNI, PKI bundle, lock, `--dry-run`, batch).
  - `backend/workers/update_check_worker.py` or `frontend/bin/update_check_worker.php` — periodic GitHub release check (TTL cache, ETag/304, fallback tags, lock, `--dry-run`, `--force`).
  - `backend/workers/identity_reconcile_worker.py` or `frontend/bin/identity_reconcile_worker.php` — DHCP-aware fingerprint backfill, IP history and duplicate candidate reconciliation (lock, `--dry-run`).
  - `backend/workers/tech_normalize_worker.py` or `frontend/bin/tech_normalize_worker.php` — technology banner/daemon normalization and CVE/KEV match rebuild (lock, `--dry-run`).
  - `backend/workers/monitor_worker.py` — active monitoring tick/loop with lease claims, failover and read-only `--dry-run` diagnostics.
  - Enable cron/systemd timers manually according to your deployment; all workers are idempotent, support dry-run where applicable and are lock-protected against overlapping runs.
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
- LLM provider endpoints/models/API keys stay only in `backend/.env`; prompts are redacted and capped, results are cached in MariaDB by prompt hash, external endpoints require explicit allow-list + confirmation, and no LLM call is made on page load/ingest.
- SMTP credentials stay in `.env`; the mailer masks secrets in errors/logs, verifies TLS by default and embeds the logo via CID from a local asset (air-gapped friendly).
- Daily Digest is disabled by default per user, content is filtered by the user's ACL/scope and timezone, test sends are rate-limited, and delivery is idempotent via unique `(user_id, digest_date)`.
- Data Retention run errors/warnings are sanitized; dry-run and plan output never include credentials; historical tables are only purged by the locked CLI worker in batches.
- Technology normalization and CVE/KEV matching run only in ingest/enrichment and the locked CLI worker, never on page load; suspicious fingerprints are stored as low-confidence `unverified` and distro backports as `needs_review` instead of hard false positives.
- MAC search normalizes input to 12-hex `mac_norm` and uses indexed exact/prefix conditions without leading-wildcard LIKE; it preserves `hosts` ACL and never exposes historical MACs outside authorized host views.
- Update checks never contact GitHub from login/web pages; the locked worker writes an ETag/TTL cache and web UI reads only MariaDB state.
- Use HTTPS and a reverse proxy/firewall for production deployments; restrict MariaDB access to the backend host.

## Development Checks

```bash
# Backend
cd backend
./.venv/bin/python -m compileall -q app install.py *_worker.py

# Agent
cd ../agent
python3 -m compileall -q .

# Frontend
cd ../frontend
find src public -name '*.php' -print0 | xargs -0 -n1 php -l
```

## License

Nidan-ng is released under the GNU General Public License v3.0. See the `LICENSE` file for full terms.
