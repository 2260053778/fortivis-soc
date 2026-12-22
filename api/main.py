import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from pydantic import BaseModel, Field

PROJECT_ROOT = Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import get_database_path

DB = get_database_path()
app = FastAPI(title="Fortivis SOC API", version="0.2.0")


@app.on_event("startup")
def startup_seed_demo_data():
    conn = sqlite3.connect(DB)
    conn.execute("""
        INSERT OR IGNORE INTO organizations (id, name, slug, plan, status)
        VALUES (1, 'Default Organization', 'default', 'free', 'active')
    """)
    count = conn.execute("SELECT count(*) FROM alerts WHERE organization_id=1").fetchone()[0]
    if count == 0:
        conn.executemany("""
            INSERT INTO alerts
              (organization_id, timestamp, source, severity, title, description,
               correlated, mitre_technique, mitre_tactic, risk_score)
            VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, [
            ("2026-12-22 09:10", "Suricata", "CRITICAL", "Malware Traffic", "Known malware C2 communication", 1, "T1071", "Command and Control", 100),
            ("2026-12-22 09:15", "Zeek", "HIGH", "Suspicious DNS", "DNS query to suspicious domain", 0, "T1568", "Command and Control", 85),
            ("2026-12-22 09:20", "osquery", "MEDIUM", "Suspicious Process", "PowerShell encoded command detected", 1, "T1059", "Execution", 70),
            ("2026-12-22 09:30", "Firewall", "LOW", "Port Scan", "Multiple ports scanned from one source", 0, "", "", 20),
        ])
    conn.commit()
    conn.close()


class AlertCreate(BaseModel):
    timestamp: str
    source: str = Field(min_length=1)
    severity: str = Field(min_length=1)
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    mitre_technique: str = ""
    mitre_tactic: str = ""


def get_db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def authenticate(
    authorization: Optional[str] = Header(default=None),
    conn: sqlite3.Connection = Depends(get_db),
):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer API key")

    api_key = authorization.removeprefix("Bearer ").strip()
    if not api_key:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer API key")

    key_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    key = conn.execute(
        """
        SELECT organization_id, role, name
        FROM api_keys
        WHERE key_hash=? AND status='active'
        """,
        (key_hash,),
    ).fetchone()
    if not key:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")

    conn.execute(
        "UPDATE api_keys SET last_used_at=datetime('now') WHERE key_hash=?",
        (key_hash,),
    )
    conn.commit()
    return {"organization_id": key["organization_id"], "role": key["role"], "actor": key["name"]}


def audit(conn: sqlite3.Connection, actor: dict, action: str, target_type: str, target_id: int = None, metadata: dict = None):
    conn.execute(
        """
        INSERT INTO audit_logs
          (organization_id, actor, action, target_type, target_id, metadata)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            actor["organization_id"],
            actor["actor"],
            action,
            target_type,
            target_id,
            json.dumps(metadata or {}, ensure_ascii=False),
        ),
    )


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/api/v1/alerts")
def list_alerts(
    severity: Optional[str] = Query(default=None),
    actor: dict = Depends(authenticate),
    conn: sqlite3.Connection = Depends(get_db),
):
    sql = """
        SELECT id, timestamp, source, severity, title, description,
               COALESCE(mitre_technique, '') AS mitre_technique,
               COALESCE(mitre_tactic, '') AS mitre_tactic,
               COALESCE(correlated, 0) AS correlated,
               COALESCE(risk_score, 0) AS risk_score,
               COALESCE(risk_factors, '') AS risk_factors,
               incident_id
        FROM alerts
        WHERE organization_id=?
    """
    params = [actor["organization_id"]]
    if severity:
        sql += " AND upper(severity)=upper(?)"
        params.append(severity)
    sql += " ORDER BY risk_score DESC, id DESC"

    rows = conn.execute(sql, params).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        try:
            item["risk_factors"] = json.loads(item["risk_factors"] or "[]")
        except json.JSONDecodeError:
            item["risk_factors"] = [item["risk_factors"]] if item["risk_factors"] else []
        result.append(item)
    return {"items": result, "count": len(result)}


@app.get("/api/v1/alerts/{alert_id}")
def get_alert(
    alert_id: int,
    actor: dict = Depends(authenticate),
    conn: sqlite3.Connection = Depends(get_db),
):
    row = conn.execute(
        "SELECT * FROM alerts WHERE id=? AND organization_id=?",
        (alert_id, actor["organization_id"]),
    ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Alert not found")
    return dict(row)


@app.post("/api/v1/alerts", status_code=201)
def create_alert(
    payload: AlertCreate,
    actor: dict = Depends(authenticate),
    conn: sqlite3.Connection = Depends(get_db),
):
    if actor["role"] not in ("admin", "analyst"):
        raise HTTPException(status_code=403, detail="Insufficient role")

    cursor = conn.execute(
        """
        INSERT INTO alerts
          (organization_id, timestamp, source, severity, title, description,
           mitre_technique, mitre_tactic)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            actor["organization_id"], payload.timestamp, payload.source,
            payload.severity.upper(), payload.title, payload.description,
            payload.mitre_technique, payload.mitre_tactic,
        ),
    )
    alert_id = cursor.lastrowid
    audit(conn, actor, "alert.created", "alert", alert_id, {"source": payload.source})
    conn.commit()
    return {"id": alert_id, "organization_id": actor["organization_id"]}


@app.get("/api/v1/incidents")
def list_incidents(
    actor: dict = Depends(authenticate),
    conn: sqlite3.Connection = Depends(get_db),
):
    rows = conn.execute(
        """
        SELECT id, created_at, source, mitre_tactic, severity,
               COALESCE(max_risk_score, 0) AS max_risk_score,
               COALESCE(alert_count, 0) AS alert_count,
               COALESCE(status, 'open') AS status
        FROM incidents
        WHERE organization_id=?
        ORDER BY max_risk_score DESC, id DESC
        """,
        (actor["organization_id"],),
    ).fetchall()
    return {"items": [dict(row) for row in rows], "count": len(rows)}


@app.get("/api/v1/dashboard/metrics")
def dashboard_metrics(
    actor: dict = Depends(authenticate),
    conn: sqlite3.Connection = Depends(get_db),
):
    organization_id = actor["organization_id"]
    total = conn.execute("SELECT count(*) FROM alerts WHERE organization_id=?", (organization_id,)).fetchone()[0]
    critical = conn.execute("SELECT count(*) FROM alerts WHERE organization_id=? AND upper(severity)='CRITICAL'", (organization_id,)).fetchone()[0]
    high = conn.execute("SELECT count(*) FROM alerts WHERE organization_id=? AND upper(severity)='HIGH'", (organization_id,)).fetchone()[0]
    open_incidents = conn.execute("SELECT count(*) FROM incidents WHERE organization_id=? AND status='open'", (organization_id,)).fetchone()[0]
    return {"total_alerts": total, "critical": critical, "high": high, "open_incidents": open_incidents}
