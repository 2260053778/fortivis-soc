import json
import sqlite3
import sys
from pathlib import Path

import httpx
import pandas as pd
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import get_api_base_url, get_api_key, get_database_path, get_organization_id

ORGANIZATION_ID = get_organization_id()
API_BASE_URL = get_api_base_url()

st.set_page_config(page_title="SOC Monitoring Dashboard", layout="wide")
st.title("🛡️ SOC Monitoring Dashboard")

DB = get_database_path()
conn = None
cur = None

if not API_BASE_URL:
    if not DB.exists():
        st.error(f"⚠️ soc.db not found in: {DB}")
        st.stop()

    conn = sqlite3.connect(DB)
    cur = conn.cursor()

    organization = cur.execute(
        "SELECT name, slug, plan FROM organizations WHERE id=?",
        (ORGANIZATION_ID,),
    ).fetchone()
    if organization:
        st.caption(f"Organization: {organization[0]} ({organization[1]}) · Plan: {organization[2]}")
    else:
        st.error("The configured organization does not exist.")
        st.stop()

    # Ensure incidents table exists
    cur.execute("""
    CREATE TABLE IF NOT EXISTS incidents (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      organization_id INTEGER NOT NULL DEFAULT 1,
      created_at TEXT DEFAULT (datetime('now')),
      source TEXT,
      mitre_tactic TEXT,
      severity TEXT,
      max_risk_score INTEGER,
      alert_count INTEGER,
      status TEXT DEFAULT 'open'
    )
    """)

    # Ensure incident_id column exists on alerts (SQLite doesn't support IF NOT EXISTS for columns)
    try:
        cur.execute("ALTER TABLE alerts ADD COLUMN incident_id INTEGER")
    except Exception:
        pass

    conn.commit()


if API_BASE_URL:
    headers = {"Authorization": f"Bearer {get_api_key()}"}
    try:
        alert_response = httpx.get(f"{API_BASE_URL}/api/v1/alerts", headers=headers, timeout=10)
        alert_response.raise_for_status()
        alerts = pd.DataFrame(alert_response.json()["items"])
        alert_columns = [
            "id", "timestamp", "source", "severity", "title", "description",
            "mitre_technique", "mitre_tactic", "correlated", "risk_score",
            "risk_factors", "incident_id",
        ]
        for column in alert_columns:
            if column not in alerts.columns:
                alerts[column] = "" if column in ("timestamp", "source", "severity", "title", "description", "mitre_technique", "mitre_tactic", "risk_factors") else 0

        incident_response = httpx.get(f"{API_BASE_URL}/api/v1/incidents", headers=headers, timeout=10)
        incident_response.raise_for_status()
        incidents = pd.DataFrame(incident_response.json()["items"])
        for column in ("id", "created_at", "source", "mitre_tactic", "severity", "max_risk_score", "alert_count", "status"):
            if column not in incidents.columns:
                incidents[column] = "" if column not in ("id", "max_risk_score", "alert_count") else 0

        st.caption("Data source: FastAPI")
    except (httpx.HTTPError, KeyError) as exc:
        st.warning(f"API unavailable: {exc}")
        if DB.exists():
            conn = sqlite3.connect(DB)
            alerts = pd.read_sql_query("""
                SELECT id, timestamp, source, severity, title, description,
                       COALESCE(mitre_technique, '') AS mitre_technique,
                       COALESCE(mitre_tactic, '') AS mitre_tactic,
                       COALESCE(correlated, 0) AS correlated,
                       COALESCE(risk_score, 0) AS risk_score,
                       COALESCE(risk_factors, '') AS risk_factors
                FROM alerts WHERE organization_id=?
                ORDER BY risk_score DESC, id DESC
            """, conn, params=(ORGANIZATION_ID,))
            incidents = pd.read_sql_query("SELECT * FROM incidents WHERE organization_id=?", conn, params=(ORGANIZATION_ID,))
        else:
            st.error("No API or local database is available.")
            st.stop()
else:
    alerts = pd.read_sql_query("""
        SELECT id, timestamp, source, severity, title, description,
               COALESCE(mitre_technique, '') AS mitre_technique,
               COALESCE(mitre_tactic, '') AS mitre_tactic,
               COALESCE(correlated, 0) AS correlated,
               COALESCE(risk_score, 0) AS risk_score,
               COALESCE(risk_factors, '') AS risk_factors
        FROM alerts WHERE organization_id=?
        ORDER BY risk_score DESC, id DESC
    """, conn, params=(ORGANIZATION_ID,))
    incidents = pd.read_sql_query("SELECT * FROM incidents WHERE organization_id=?", conn, params=(ORGANIZATION_ID,))


# KPIs
c1, c2, c3, c4 = st.columns(4)
c1.metric("Total Alerts", len(alerts))
c2.metric("Critical", int((alerts["severity"] == "CRITICAL").sum()))
c3.metric("High", int((alerts["severity"] == "HIGH").sum()))
c4.metric("Medium", int((alerts["severity"] == "MEDIUM").sum()))

st.divider()

# Filters
st.subheader("🔎 Filters")
f1, f2 = st.columns(2)
sev = f1.selectbox("Severity", ["All"] + sorted(alerts["severity"].dropna().unique().tolist()))
src = f2.selectbox("Source", ["All"] + sorted(alerts["source"].dropna().unique().tolist()))

filtered = alerts.copy()
if sev != "All":
    filtered = filtered[filtered["severity"] == sev]
if src != "All":
    filtered = filtered[filtered["source"] == src]

st.subheader("🚨 Security Alerts (sorted by risk_score)")
st.dataframe(
    filtered.drop(columns=["risk_factors"]),
    use_container_width=True,
    hide_index=True
)

st.divider()

st.subheader("📌 Alert Details")
if len(filtered) > 0:
    aid = st.selectbox("Select Alert ID", filtered["id"].tolist())
    row = alerts[alerts["id"] == aid].iloc[0].to_dict()

    # parse risk_factors JSON string
    try:
        row["risk_factors"] = json.loads(row.get("risk_factors") or "[]")
    except:
        pass

    st.json(row)
else:
    st.info("No alerts match current filters.")

if conn is not None:
    conn.close()
