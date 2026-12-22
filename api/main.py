import hashlib
import json
import sys
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from db.database import get_db, init_database
from db.models import Alert, ApiKey, AuditLog, Incident, Organization


app = FastAPI(title="Fortivis SOC API", version="0.2.0")


@app.on_event("startup")
def startup_seed_demo_data():
    init_database()
    db = next(get_db())
    try:
        if db.get(Organization, 1) is None:
            db.add(Organization(id=1, name="Default Organization", slug="default", plan="free", status="active"))
            db.flush()

        from config.settings import get_api_key
        api_key = get_api_key()
        key_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
        if db.query(ApiKey).filter(ApiKey.key_hash == key_hash).first() is None:
            db.add(ApiKey(organization_id=1, key_prefix=api_key[:8], key_hash=key_hash,
                          name="Development API Key", role="admin", status="active"))

        count = db.scalar(select(func.count()).select_from(Alert).where(Alert.organization_id == 1))
        if count == 0:
            db.add_all([
                Alert(organization_id=1, timestamp="2026-12-22 09:10", source="Suricata", severity="CRITICAL", title="Malware Traffic", description="Known malware C2 communication", correlated=1, mitre_technique="T1071", mitre_tactic="Command and Control", risk_score=100),
                Alert(organization_id=1, timestamp="2026-12-22 09:15", source="Zeek", severity="HIGH", title="Suspicious DNS", description="DNS query to suspicious domain", correlated=0, mitre_technique="T1568", mitre_tactic="Command and Control", risk_score=85),
                Alert(organization_id=1, timestamp="2026-12-22 09:20", source="osquery", severity="MEDIUM", title="Suspicious Process", description="PowerShell encoded command detected", correlated=1, mitre_technique="T1059", mitre_tactic="Execution", risk_score=70),
                Alert(organization_id=1, timestamp="2026-12-22 09:30", source="Firewall", severity="LOW", title="Port Scan", description="Multiple ports scanned from one source", correlated=0, mitre_technique="", mitre_tactic="", risk_score=20),
            ])
        db.commit()
    finally:
        db.close()


class AlertCreate(BaseModel):
    timestamp: str
    source: str = Field(min_length=1)
    severity: str = Field(min_length=1)
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    mitre_technique: str = ""
    mitre_tactic: str = ""


def authenticate(
    authorization: Optional[str] = Header(default=None),
    conn: Session = Depends(get_db),
):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer API key")

    api_key = authorization.removeprefix("Bearer ").strip()
    if not api_key:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer API key")

    key_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    key = conn.query(ApiKey).filter(ApiKey.key_hash == key_hash, ApiKey.status == "active").first()
    if not key:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")

    key.last_used_at = func.now()
    conn.commit()
    return {"organization_id": key.organization_id, "role": key.role, "actor": key.name}


def audit(conn: Session, actor: dict, action: str, target_type: str, target_id: int = None, metadata: dict = None):
    conn.add(AuditLog(
        organization_id=actor["organization_id"],
        actor=actor["actor"],
        action=action,
        target_type=target_type,
        target_id=target_id,
        metadata_json=json.dumps(metadata or {}, ensure_ascii=False),
    ))


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/api/v1/alerts")
def list_alerts(
    severity: Optional[str] = Query(default=None),
    actor: dict = Depends(authenticate),
    conn: Session = Depends(get_db),
):
    stmt = select(
        Alert.id, Alert.timestamp, Alert.source, Alert.severity, Alert.title, Alert.description,
        func.coalesce(Alert.mitre_technique, "").label("mitre_technique"),
        func.coalesce(Alert.mitre_tactic, "").label("mitre_tactic"),
        func.coalesce(Alert.correlated, 0).label("correlated"),
        func.coalesce(Alert.risk_score, 0).label("risk_score"),
        func.coalesce(Alert.risk_factors, "").label("risk_factors"),
        Alert.incident_id,
    ).where(Alert.organization_id == actor["organization_id"])

    if severity:
        stmt = stmt.where(func.upper(Alert.severity) == func.upper(severity))

    stmt = stmt.order_by(Alert.risk_score.desc(), Alert.id.desc())

    rows = conn.execute(stmt).fetchall()
    result = []
    for row in rows:
        item = dict(row._mapping)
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
    conn: Session = Depends(get_db),
):
    row = conn.query(Alert).filter(Alert.id == alert_id, Alert.organization_id == actor["organization_id"]).first()
    if not row:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {
        "id": row.id,
        "organization_id": row.organization_id,
        "timestamp": row.timestamp,
        "source": row.source,
        "severity": row.severity,
        "title": row.title,
        "description": row.description,
        "mitre_technique": row.mitre_technique,
        "mitre_tactic": row.mitre_tactic,
        "correlated": row.correlated,
        "risk_score": row.risk_score,
        "risk_factors": row.risk_factors,
        "incident_id": row.incident_id,
    }


@app.post("/api/v1/alerts", status_code=201)
def create_alert(
    payload: AlertCreate,
    actor: dict = Depends(authenticate),
    conn: Session = Depends(get_db),
):
    if actor["role"] not in ("admin", "analyst"):
        raise HTTPException(status_code=403, detail="Insufficient role")

    alert = Alert(
        organization_id=actor["organization_id"],
        timestamp=payload.timestamp,
        source=payload.source,
        severity=payload.severity.upper(),
        title=payload.title,
        description=payload.description,
        mitre_technique=payload.mitre_technique,
        mitre_tactic=payload.mitre_tactic,
    )
    conn.add(alert)
    conn.flush()
    alert_id = alert.id
    audit(conn, actor, "alert.created", "alert", alert_id, {"source": payload.source})
    conn.commit()
    return {"id": alert_id, "organization_id": actor["organization_id"]}


@app.get("/api/v1/incidents")
def list_incidents(
    actor: dict = Depends(authenticate),
    conn: Session = Depends(get_db),
):
    rows = conn.query(Incident).filter(
        Incident.organization_id == actor["organization_id"]
    ).order_by(Incident.max_risk_score.desc(), Incident.id.desc()).all()
    items = [{
        "id": row.id,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "source": row.source,
        "mitre_tactic": row.mitre_tactic,
        "severity": row.severity,
        "max_risk_score": row.max_risk_score,
        "alert_count": row.alert_count,
        "status": row.status,
    } for row in rows]
    return {"items": items, "count": len(items)}


@app.get("/api/v1/dashboard/metrics")
def dashboard_metrics(
    actor: dict = Depends(authenticate),
    conn: Session = Depends(get_db),
):
    organization_id = actor["organization_id"]
    total = conn.scalar(select(func.count()).select_from(Alert).where(Alert.organization_id == organization_id))
    critical = conn.scalar(select(func.count()).select_from(Alert).where(Alert.organization_id == organization_id, func.upper(Alert.severity) == "CRITICAL"))
    high = conn.scalar(select(func.count()).select_from(Alert).where(Alert.organization_id == organization_id, func.upper(Alert.severity) == "HIGH"))
    open_incidents = conn.scalar(select(func.count()).select_from(Incident).where(Incident.organization_id == organization_id, Incident.status == "open"))
    return {"total_alerts": total, "critical": critical, "high": high, "open_incidents": open_incidents}
