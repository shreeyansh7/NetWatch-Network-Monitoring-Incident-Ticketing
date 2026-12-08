from contextlib import contextmanager
import os
import sqlite3
import time

_INITIAL_DB_PATH = os.environ.get("NETWATCH_DB", "netwatch.db")
DB_PATH = _INITIAL_DB_PATH


def _db_path() -> str:
    if DB_PATH != _INITIAL_DB_PATH:
        return DB_PATH
    return os.environ.get("NETWATCH_DB", DB_PATH)


def conn():
    path = _db_path()
    if path != ":memory:":
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
    c = sqlite3.connect(path, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA busy_timeout=10000")
    return c


@contextmanager
def get_conn():
    c = conn()
    try:
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()


def init():
    with get_conn() as c:
        if _db_path() != ":memory:":
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=NORMAL")
        c.executescript("""
        CREATE TABLE IF NOT EXISTS checks(
            id INTEGER PRIMARY KEY, target TEXT, ts REAL, up INTEGER, latency_ms REAL, error TEXT);
        CREATE INDEX IF NOT EXISTS idx_checks ON checks(target, ts);
        CREATE TABLE IF NOT EXISTS incidents(
            id INTEGER PRIMARY KEY, target TEXT, type TEXT, severity TEXT,
            status TEXT, opened_at REAL, closed_at REAL, detail TEXT);
        CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status, opened_at);
        CREATE INDEX IF NOT EXISTS idx_incidents_target_type ON incidents(target, type, status);
        CREATE TABLE IF NOT EXISTS alerts(
            id INTEGER PRIMARY KEY, ts REAL, target TEXT, type TEXT, severity TEXT,
            channel TEXT, status TEXT, detail TEXT);
        CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
        """)


def add_check(target, up, latency_ms, error):
    with get_conn() as c:
        c.execute(
            "INSERT INTO checks(target,ts,up,latency_ms,error) VALUES(?,?,?,?,?)",
            (target, time.time(), int(up), latency_ms, error),
        )


def open_incident(target, itype, severity, detail=""):
    with get_conn() as c:
        existing = c.execute(
            "SELECT 1 FROM incidents WHERE target=? AND type=? AND status!='resolved' LIMIT 1",
            (target, itype),
        ).fetchone()
        if existing:
            return False
        c.execute(
            "INSERT INTO incidents(target,type,severity,status,opened_at,detail) "
            "VALUES(?,?,?,?,?,?)",
            (target, itype, severity, "open", time.time(), detail),
        )
        return True


def close_incident(target, itype):
    with get_conn() as c:
        cur = c.execute(
            "UPDATE incidents SET status='resolved', closed_at=? "
            "WHERE target=? AND type=? AND status!='resolved'",
            (time.time(), target, itype),
        )
        return cur.rowcount


def ack_incident(incident_id):
    with get_conn() as c:
        cur = c.execute(
            "UPDATE incidents SET status='acknowledged' WHERE id=? AND status='open'",
            (incident_id,),
        )
        return cur.rowcount > 0


def unresolved_incidents():
    with get_conn() as c:
        return [
            dict(r)
            for r in c.execute(
                "SELECT id, target, type, severity, status, opened_at, detail "
                "FROM incidents WHERE status!='resolved' ORDER BY opened_at ASC"
            )
        ]


def incidents(limit=50, status=None):
    with get_conn() as c:
        if status in ("active", "unresolved"):
            rows = c.execute(
                "SELECT * FROM incidents WHERE status!='resolved' "
                "ORDER BY opened_at DESC, id DESC LIMIT ?",
                (limit,),
            )
        elif status in ("open", "acknowledged", "resolved"):
            rows = c.execute(
                "SELECT * FROM incidents WHERE status=? "
                "ORDER BY opened_at DESC, id DESC LIMIT ?",
                (status, limit),
            )
        else:
            rows = c.execute(
                "SELECT * FROM incidents ORDER BY opened_at DESC, id DESC LIMIT ?",
                (limit,),
            )
        return [dict(r) for r in rows]


def target_stats(target, window_s=86400):
    since = time.time() - window_s
    with get_conn() as c:
        r = c.execute(
            "SELECT COUNT(*) n, SUM(up) ups, AVG(CASE WHEN up=1 THEN latency_ms END) lat "
            "FROM checks WHERE target=? AND ts>=?",
            (target, since),
        ).fetchone()
        last = c.execute(
            "SELECT up, latency_ms, error, ts FROM checks WHERE target=? "
            "ORDER BY ts DESC, id DESC LIMIT 1",
            (target,),
        ).fetchone()
        inc = c.execute(
            "SELECT type FROM incidents WHERE target=? AND status!='resolved' "
            "ORDER BY opened_at DESC LIMIT 1",
            (target,),
        ).fetchone()
    n = r["n"] or 0
    return {
        "checks": n,
        "uptime_pct": round(100.0 * (r["ups"] or 0) / n, 2) if n else None,
        "avg_latency_ms": round(r["lat"], 1) if r["lat"] is not None else None,
        "current_up": bool(last["up"]) if last else None,
        "last_latency_ms": round(last["latency_ms"], 1)
        if last and last["latency_ms"] is not None
        else None,
        "last_error": last["error"] if last else None,
        "last_checked_at": last["ts"] if last else None,
        "incident_type": inc["type"] if inc else None,
    }


def target_history(target, limit=30):
    with get_conn() as c:
        rows = c.execute(
            "SELECT ts, up, latency_ms, error FROM checks WHERE target=? "
            "ORDER BY ts DESC, id DESC LIMIT ?",
            (target, limit),
        ).fetchall()
    return [
        {
            "ts": r["ts"],
            "up": bool(r["up"]),
            "latency_ms": round(r["latency_ms"], 1)
            if r["latency_ms"] is not None
            else None,
            "error": r["error"],
        }
        for r in reversed(rows)
    ]


def mttr_seconds():
    with get_conn() as c:
        r = c.execute(
            "SELECT AVG(closed_at-opened_at) m FROM incidents WHERE status='resolved'"
        ).fetchone()
    return round(r["m"], 1) if r["m"] is not None else None


def open_count():
    with get_conn() as c:
        return c.execute(
            "SELECT COUNT(*) FROM incidents WHERE status!='resolved'"
        ).fetchone()[0]


def add_alert(target, itype, severity, channel, status, detail=""):
    with get_conn() as c:
        c.execute(
            "INSERT INTO alerts(ts,target,type,severity,channel,status,detail) "
            "VALUES(?,?,?,?,?,?,?)",
            (time.time(), target, itype, severity, channel, status, detail),
        )


def recent_alerts(limit=50):
    with get_conn() as c:
        return [
            dict(r)
            for r in c.execute(
                "SELECT * FROM alerts ORDER BY ts DESC, id DESC LIMIT ?", (limit,)
            )
        ]
