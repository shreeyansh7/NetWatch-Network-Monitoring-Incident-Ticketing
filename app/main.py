from contextlib import asynccontextmanager
from pathlib import Path
import threading
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse

from . import db, monitor

STATIC = Path(__file__).parent / "static"


@asynccontextmanager
async def lifespan(app):
    db.init()
    stop = threading.Event()
    t = threading.Thread(target=monitor.loop, args=(stop,), daemon=True)
    t.start()
    try:
        yield
    finally:
        stop.set()
        t.join(timeout=3)


app = FastAPI(title="NetWatch", lifespan=lifespan)


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/api/summary")
def summary():
    try:
        raw_targets = monitor.load_targets()
    except Exception as e:
        raise HTTPException(500, f"Failed to load targets: {e}") from e
    targets = [
        {
            "name": t["name"],
            "kind": t["type"],
            **db.target_stats(t["name"]),
            "history": db.target_history(t["name"], limit=20),
        }
        for t in raw_targets
    ]
    return {
        "targets": targets,
        "open_incidents": db.open_count(),
        "mttr_seconds": db.mttr_seconds(),
    }


@app.get("/api/targets/{target_name}/history")
def target_history(target_name: str, limit: int = Query(50, ge=1, le=500)):
    return {"target": target_name, "history": db.target_history(target_name, limit=limit)}


@app.get("/api/incidents")
def list_incidents(
    limit: int = Query(50, ge=1, le=500),
    status: Optional[str] = Query(None, pattern="^(open|acknowledged|resolved|active|unresolved)$"),
):
    return db.incidents(limit=limit, status=status)


@app.post("/api/incidents/{incident_id}/ack")
def ack(incident_id: int):
    if not db.ack_incident(incident_id):
        raise HTTPException(404, "Incident not found or not open")
    return {"ok": True}


@app.get("/api/alerts")
def list_alerts(limit: int = Query(50, ge=1, le=500)):
    return db.recent_alerts(limit=limit)
