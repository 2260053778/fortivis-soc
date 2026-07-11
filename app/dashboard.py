
import json
import sqlite3
from pathlib import Path

import pandas as pd
import streamlit as st

st.set_page_config(page_title="SOC Monitoring Dashboard", layout="wide")
st.title("🛡️ SOC Monitoring Dashboard")

DB = Path(__file__).resolve().parents[1] / "db" / "soc.db"
if not DB.exists():
    st.error(f"⚠️ soc.db not found in: {DB}")
    st.stop()

conn = sqlite3.connect(DB)

cur = conn.cursor()

# Ensure incidents table exists
cur.execute("""
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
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


alerts = pd.read_sql_query("""
    SELECT id, timestamp, source, severity, title, description,
           COALESCE(mitre_technique, '') AS mitre_technique,
           COALESCE(mitre_tactic, '') AS mitre_tactic,
           COALESCE(correlated, 0) AS correlated,
           COALESCE(risk_score, 0) AS risk_score,
           COALESCE(risk_factors, '') AS risk_factors
    FROM alerts
    ORDER BY risk_score DESC, id DESC
""", conn)

incidents = pd.read_sql_query("""
    SELECT id, created_at, source, mitre_tactic,
           COALESCE(max_risk_score, 0) AS max_risk_score,
           COALESCE(alert_count, 0) AS alert_count,
           COALESCE(status, 'open') AS status
    FROM incidents
    ORDER BY max_risk_score DESC, id DESC
""", conn)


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

conn.close()
