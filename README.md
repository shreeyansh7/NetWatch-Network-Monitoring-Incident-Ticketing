# NetWatch — Network Monitoring, Alerting, and Incident Ticketing

A lightweight service-operations tool: it concurrently probes network targets (TCP ports and HTTP/HTTPS endpoints), records latency history and uptime, opens incident tickets automatically on sustained failure or degradation, dispatches rate-limited webhook/email alerts, auto-resolves incidents on recovery, and surfaces live KPIs on a web dashboard.

## Screenshots

### 1. All Targets Healthy
![NetWatch All Targets Up](docs/screenshots/all_up.png)

### 2. High-Severity Incident Open & Alert Dispatched
![NetWatch Incident Open](docs/screenshots/incident_open.png)

### 3. Incident Resolved & Real MTTR Recorded
![NetWatch Incident Resolved](docs/screenshots/resolved.png)

## How It Works

- `app/monitor.py`: Runs target checks concurrently every `N` seconds (`ThreadPoolExecutor` for TCP connect and HTTP/HTTPS `GET` with `certifi` CA verification) in a background thread and reloads `targets.json` safely.
- `app/engine.py`: Pure incident-state machine — opens `down` (`high`) after consecutive failures, opens `degraded` (`medium`) after consecutive slow checks, auto-resolves on recovery, and hydrates unresolved DB incidents on startup so restarts never duplicate or orphan tickets.
- `app/alerts.py`: Rate-limited alert dispatcher supporting JSON webhooks and SMTP email with per-`(target, type)` cooldowns and a global hourly burst cap. Every alert dispatch or suppression is persisted in SQLite.
- `app/db.py`: Stores checks, incidents, and alert history in SQLite (WAL mode) and computes 24h uptime %, average latency, recent check history, and MTTR.
- `app/main.py`: FastAPI backend serving `/`, `/api/summary`, `/api/incidents`, `POST /api/incidents/{id}/ack`, `/api/alerts`, `/api/targets/{name}/history`, and `/api/health`.

## Run Locally

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --port 8000        # open http://127.0.0.1:8000
# or: docker compose up --build
python -m pytest -v                     # unit & integration tests
```

## Configuration

Edit `targets.json` to choose what to monitor.

| Variable | Default | Description |
| --- | --- | --- |
| `NETWATCH_TARGETS` | `targets.json` | Path to JSON target list |
| `NETWATCH_DB` | `netwatch.db` | SQLite database path |
| `NETWATCH_INTERVAL` | `10` | Check cadence in seconds |
| `NETWATCH_FAIL_THRESHOLD` | `3` | Consecutive failures to open a `down` incident |
| `NETWATCH_SLOW_MS` | `500` | Latency threshold (ms) for slow checks |
| `NETWATCH_SLOW_THRESHOLD` | `3` | Consecutive slow checks to open a `degraded` incident |
| `NETWATCH_ALERT_COOLDOWN` | `300` | Per-`(target, type)` alert cooldown in seconds |
| `NETWATCH_ALERT_MAX_PER_HOUR` | `20` | Global max outbound alerts per rolling hour |
| `NETWATCH_WEBHOOK_URL` | *(unset)* | Optional webhook URL (`POST` JSON payload) |
| `NETWATCH_SMTP_HOST` | *(unset)* | Optional SMTP server host for email alerts |
| `NETWATCH_SMTP_PORT` | `587` | SMTP port |
| `NETWATCH_SMTP_USER` | *(unset)* | SMTP username |
| `NETWATCH_SMTP_PASS` | *(unset)* | SMTP password |
| `NETWATCH_ALERT_FROM` | `netwatch@localhost` | Sender email address |
| `NETWATCH_ALERT_TO` | *(unset)* | Comma-separated recipient email addresses |
| `NETWATCH_SMTP_TLS` | `true` | Enable `STARTTLS` for SMTP |
| `NETWATCH_ALERT_ON_RESOLVE` | `false` | Also send alerts when incidents auto-resolve |

## Triggering a Local Test Incident

1. Start a local test HTTP server: `python -m http.server 9000`
2. Add `{"name": "Local test service", "type": "http", "url": "http://127.0.0.1:9000"}` to `targets.json`
3. Stop the port-9000 server and wait ~30 seconds for 3 failed checks to open a `high`-severity incident and dispatch an alert
4. Click **Acknowledge** on the dashboard, restart `python -m http.server 9000`, and watch the incident auto-resolve and update **Mean Time to Resolve**
