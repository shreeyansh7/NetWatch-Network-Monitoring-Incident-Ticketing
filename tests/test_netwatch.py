import asyncio
import json
import urllib.parse

import pytest

from app import db, monitor
from app.engine import IncidentEngine
from app.main import app


@pytest.fixture()
def isolated_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test.db"
    targets_file = tmp_path / "targets.json"
    targets_file.write_text(
        json.dumps([{"name": "Local TCP", "type": "tcp", "host": "127.0.0.1", "port": 9999}])
    )
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(monitor, "TARGETS_FILE", str(targets_file))
    db.init()
    return db_file, targets_file


def test_db_zero_latency_and_error_fields(isolated_env):
    db.add_check("Local TCP", True, 0.0, None)
    stats = db.target_stats("Local TCP")
    assert stats["checks"] == 1
    assert stats["current_up"] is True
    assert stats["last_latency_ms"] == 0.0
    assert stats["last_error"] is None

    db.add_check("Local TCP", False, None, "Connection refused")
    stats = db.target_stats("Local TCP")
    assert stats["current_up"] is False
    assert stats["last_latency_ms"] is None
    assert stats["last_error"] == "Connection refused"


def test_db_no_duplicate_open_incidents_and_ack_flow(isolated_env):
    assert db.open_incident("Local TCP", "down", "high", "Connection refused") is True
    assert db.open_incident("Local TCP", "down", "high", "Connection refused") is False
    assert db.open_count() == 1

    all_inc = db.incidents()
    assert len(all_inc) == 1
    inc_id = all_inc[0]["id"]
    assert db.ack_incident(inc_id) is True
    assert db.ack_incident(inc_id) is False
    assert db.incidents(status="acknowledged")[0]["id"] == inc_id
    assert db.incidents(status="active")[0]["id"] == inc_id

    assert db.close_incident("Local TCP", "down") == 1
    assert db.open_count() == 0
    assert db.mttr_seconds() is not None
    assert len(db.incidents(status="resolved")) == 1


def test_monitor_cycle_and_startup_hydration(isolated_env, monkeypatch):
    targets = [
        {"name": "API", "type": "http", "url": "https://example.com"},
        {"name": "BadType", "type": "icmp"},
    ]
    results = {
        "API": (False, None, "HTTP 503 Service Unavailable"),
        "BadType": (False, None, "Unsupported target type: icmp"),
    }

    def fake_run_check(t):
        return results[t["name"]]

    monkeypatch.setattr(monitor, "run_check", fake_run_check)
    monkeypatch.setenv("NETWATCH_FAIL_THRESHOLD", "2")

    engine = monitor.build_engine()
    monitor.cycle(targets, engine)
    assert db.open_count() == 0

    monitor.cycle(targets, engine)
    assert db.open_count() == 2

    # Simulate process restart: new engine hydrated from DB should not duplicate incidents
    restarted_engine = monitor.build_engine()
    monitor.cycle(targets, restarted_engine)
    assert db.open_count() == 2

    # Simulate recovery after restart: open incidents must be closed
    results["API"] = (True, 42.0, None)
    results["BadType"] = (True, 5.0, None)
    monitor.cycle(targets, restarted_engine)
    assert db.open_count() == 0


def test_run_check_validation_and_http_scheme():
    ok, lat, err = monitor.run_check({"name": "bad", "type": "ftp"})
    assert ok is False and lat is None and "Unsupported target type" in err

    ok, lat, err = monitor.run_check({"name": "bad_url", "type": "http", "url": "file:///etc/passwd"})
    assert ok is False and lat is None and "Invalid HTTP URL" in err


def test_check_http_uses_certifi_ssl_context(monkeypatch):
    import ssl
    import urllib.request

    captured = {}

    class DummyResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(req, timeout=None, context=None):
        captured["url"] = req.full_url
        captured["timeout"] = timeout
        captured["context"] = context
        return DummyResponse()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    ok, lat, err = monitor.check_http("https://example.com", timeout=4.0)
    assert ok is True
    assert lat is not None
    assert err is None
    assert captured["url"] == "https://example.com"
    assert captured["timeout"] == 4.0
    assert isinstance(captured["context"], ssl.SSLContext)


def test_cycle_handles_none_err_and_none_latency(isolated_env, monkeypatch):
    monkeypatch.setattr(monitor, "run_check", lambda t: (False, None, None))
    engine = IncidentEngine(fail_threshold=1)
    monitor.cycle([{"name": "Local TCP", "type": "tcp"}], engine)
    incs = db.incidents()
    assert len(incs) == 1
    assert incs[0]["detail"] == "check failed"


def _asgi_request(method: str, path: str, query: str = ""):
    async def run():
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": urllib.parse.unquote(path),
            "raw_path": path.encode(),
            "query_string": query.encode(),
            "headers": [],
            "client": ("127.0.0.1", 12345),
            "server": ("127.0.0.1", 8000),
        }
        messages = []
        called = False
        response_done = asyncio.Event()

        async def receive():
            nonlocal called
            if not called:
                called = True
                return {"type": "http.request", "body": b"", "more_body": False}
            await response_done.wait()
            return {"type": "http.disconnect"}

        async def send(msg):
            messages.append(msg)
            if msg["type"] == "http.response.body" and not msg.get("more_body", False):
                response_done.set()

        await app(scope, receive, send)
        start = next(m for m in messages if m["type"] == "http.response.start")
        body = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body")
        return start["status"], body

    return asyncio.run(run())


def test_api_endpoints(isolated_env):
    db.add_check("Local TCP", True, 12.3, None)
    db.open_incident("Local TCP", "down", "high", "timed out")

    status, body = _asgi_request("GET", "/api/health")
    assert status == 200
    assert json.loads(body) == {"status": "ok"}

    status, body = _asgi_request("GET", "/api/summary")
    assert status == 200
    summary = json.loads(body)
    assert summary["open_incidents"] == 1
    assert summary["targets"][0]["name"] == "Local TCP"
    assert summary["targets"][0]["last_latency_ms"] == 12.3
    assert len(summary["targets"][0]["history"]) == 1

    status, body = _asgi_request("GET", "/api/targets/Local%20TCP/history", "limit=10")
    assert status == 200
    assert len(json.loads(body)["history"]) == 1

    status, body = _asgi_request("GET", "/api/incidents", "status=open")
    assert status == 200
    incs = json.loads(body)
    assert len(incs) == 1
    inc_id = incs[0]["id"]

    status, body = _asgi_request("POST", f"/api/incidents/{inc_id}/ack")
    assert status == 200
    assert json.loads(body) == {"ok": True}

    status, _ = _asgi_request("POST", f"/api/incidents/{inc_id}/ack")
    assert status == 404

    status, body = _asgi_request("GET", "/")
    assert status == 200
    assert b"NetWatch" in body

    status, body = _asgi_request("GET", "/api/alerts")
    assert status == 200
    assert isinstance(json.loads(body), list)


def test_alert_rate_limiting_and_channels(isolated_env, monkeypatch):
    from app.alerts import AlertDispatcher

    sent_webhooks = []
    sent_emails = []

    class DummyResp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(req, timeout=None, context=None):
        sent_webhooks.append(json.loads(req.data.decode("utf-8")))
        return DummyResp()

    class DummySMTP:
        def __init__(self, host, port, timeout=None):
            self.host = host
            self.port = port

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def starttls(self, context=None):
            pass

        def login(self, user, pwd):
            pass

        def send_message(self, msg):
            sent_emails.append((msg["Subject"], msg["To"], msg.get_content()))

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    monkeypatch.setattr("smtplib.SMTP", DummySMTP)

    alerter = AlertDispatcher(
        cooldown_seconds=300,
        max_per_hour=2,
        webhook_url="https://hooks.example.test/netwatch",
        smtp_host="smtp.example.test",
        alert_to="ops@example.test",
    )

    # First alert dispatches to both webhook and email
    res1 = alerter.notify("incident_opened", "Local test service", "down", "high", "Connection refused", now=1000.0)
    assert [r["status"] for r in res1] == ["sent", "sent"]
    assert len(sent_webhooks) == 1
    assert len(sent_emails) == 1

    # Same target+type within cooldown is rate-limited
    res2 = alerter.notify("incident_opened", "Local test service", "down", "high", "Connection refused", now=1050.0)
    assert res2[0]["status"] == "rate_limited"
    assert len(sent_webhooks) == 1

    # Different target succeeds (2nd in global hourly window)
    res3 = alerter.notify("incident_opened", "API", "down", "high", "HTTP 500", now=1060.0)
    assert [r["status"] for r in res3] == ["sent", "sent"]

    # 3rd target hits global max_per_hour=2 limit
    res4 = alerter.notify("incident_opened", "DB", "down", "high", "timed out", now=1070.0)
    assert res4[0]["status"] == "rate_limited"
    assert "global rate limit" in res4[0]["detail"]

    # Past cooldown and 1hr window -> allowed again
    res5 = alerter.notify("incident_opened", "Local test service", "down", "high", "Connection refused", now=5000.0)
    assert [r["status"] for r in res5] == ["sent", "sent"]

    # Alert log stored in DB
    alerts = db.recent_alerts(limit=20)
    assert len(alerts) >= 6


def test_monitor_cycle_triggers_alert_on_open(isolated_env, monkeypatch):
    from app.alerts import AlertDispatcher

    monkeypatch.setattr(monitor, "run_check", lambda t: (False, None, "Connection refused"))
    engine = IncidentEngine(fail_threshold=2)
    alerter = AlertDispatcher(cooldown_seconds=300)
    target = [{"name": "Local test service", "type": "http", "url": "http://127.0.0.1:9000"}]

    monitor.cycle(target, engine, alerter=alerter)
    assert len(db.recent_alerts()) == 0

    monitor.cycle(target, engine, alerter=alerter)
    alerts = db.recent_alerts()
    assert len(alerts) == 1
    assert alerts[0]["target"] == "Local test service"
    assert alerts[0]["status"] == "logged"
