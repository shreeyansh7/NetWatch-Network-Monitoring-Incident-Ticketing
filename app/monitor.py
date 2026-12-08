from concurrent.futures import ThreadPoolExecutor
import json
import logging
import os
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import certifi

from . import db
from .alerts import AlertDispatcher
from .engine import IncidentEngine

logger = logging.getLogger("netwatch.monitor")
_SSL_CTX = ssl.create_default_context(cafile=certifi.where())

_INITIAL_TARGETS_FILE = os.environ.get("NETWATCH_TARGETS", "targets.json")
_INITIAL_INTERVAL = float(os.environ.get("NETWATCH_INTERVAL", "10"))
TARGETS_FILE = _INITIAL_TARGETS_FILE
INTERVAL = _INITIAL_INTERVAL


def _targets_file() -> str:
    if TARGETS_FILE != _INITIAL_TARGETS_FILE:
        return TARGETS_FILE
    return os.environ.get("NETWATCH_TARGETS", TARGETS_FILE)


def _interval() -> float:
    if INTERVAL != _INITIAL_INTERVAL:
        return max(0.5, float(INTERVAL))
    return max(0.5, float(os.environ.get("NETWATCH_INTERVAL", str(INTERVAL))))


def check_tcp(host, port, timeout=3.0):
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
        return True, (time.perf_counter() - start) * 1000, None
    except OSError as e:
        return False, None, str(e)


def check_http(url, timeout=5.0):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False, None, f"Invalid HTTP URL: {url}"
    req = urllib.request.Request(url, headers={"User-Agent": "NetWatch/1.0"})
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_SSL_CTX) as r:
            ok = r.status < 400
            err = None if ok else f"HTTP {r.status}"
        return ok, (time.perf_counter() - start) * 1000, err
    except urllib.error.HTTPError as e:
        e.close()
        return False, None, f"HTTP {e.code} {e.reason}".strip()
    except Exception as e:
        return False, None, str(e)


def run_check(t):
    kind = t.get("type")
    if kind == "tcp":
        if "host" not in t or "port" not in t:
            return False, None, "TCP target missing host or port"
        timeout = float(t.get("timeout", 3.0))
        return check_tcp(t["host"], int(t["port"]), timeout=timeout)
    if kind == "http":
        if "url" not in t:
            return False, None, "HTTP target missing url"
        timeout = float(t.get("timeout", 5.0))
        return check_http(t["url"], timeout=timeout)
    return False, None, f"Unsupported target type: {kind}"


def load_targets():
    with open(_targets_file()) as f:
        data = json.load(f)
    if not isinstance(data, list):
        raise ValueError("targets file must contain a JSON array")
    return data


def _format_detail(err, lat):
    if err:
        return err
    if lat is not None:
        return f"latency {lat:.0f} ms"
    return "check failed"


def build_engine() -> IncidentEngine:
    engine = IncidentEngine(
        fail_threshold=int(os.environ.get("NETWATCH_FAIL_THRESHOLD", "3")),
        slow_ms=float(os.environ.get("NETWATCH_SLOW_MS", "500")),
        slow_threshold=int(os.environ.get("NETWATCH_SLOW_THRESHOLD", "3")),
    )
    for inc in db.unresolved_incidents():
        engine.restore_open(inc["target"], inc["type"])
    return engine


def cycle(targets, engine, alerter: AlertDispatcher | None = None):
    if not targets:
        return
    workers = min(16, len(targets))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(run_check, t) for t in targets]
        results = []
        for t, fut in zip(targets, futures):
            try:
                results.append((t, fut.result()))
            except Exception as e:
                results.append((t, (False, None, str(e))))

    for t, (up, lat, err) in results:
        db.add_check(t["name"], up, lat, err)
        for a in engine.process(t["name"], up, lat):
            if a[0] == "open":
                detail = _format_detail(err, lat)
                opened = db.open_incident(t["name"], a[1], a[2], detail)
                if opened and alerter is not None:
                    alerter.notify("incident_opened", t["name"], a[1], a[2], detail)
            else:
                closed = db.close_incident(t["name"], a[1])
                if closed and alerter is not None:
                    alerter.notify("incident_resolved", t["name"], a[1], "info", "Target recovered")


def loop(stop: threading.Event):
    engine = build_engine()
    alerter = AlertDispatcher()
    targets = []
    while not stop.is_set():
        started = time.monotonic()
        try:
            targets = load_targets()
        except Exception as e:
            logger.warning("Failed to reload targets: %s", e)
        try:
            cycle(targets, engine, alerter=alerter)
        except Exception:
            logger.exception("Monitor cycle failed")
        elapsed = time.monotonic() - started
        stop.wait(max(0.1, _interval() - elapsed))
