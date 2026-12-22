import json
import sqlite3
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import get_database_path, get_organization_id

DB = get_database_path()
ORGANIZATION_ID = get_organization_id()

SEVERITY_BASE = {
    "CRITICAL": 90,
    "HIGH": 70,
    "MEDIUM": 45,
    "LOW": 20,
}

TACTIC_BONUS = {
    "Command and Control": 25,
    "Execution": 20,
    "Persistence": 15,
    "Privilege Escalation": 15,
    "Defense Evasion": 15,
    "Lateral Movement": 15,
    "Credential Access": 20,
    "Exfiltration": 25,
}

def clamp(x, lo=0, hi=100):
    return max(lo, min(hi, x))

def score_one(row):
    # row: (id, severity, correlated, mitre_tactic, mitre_technique, title, description)
    _id, sev, corr, tactic, tech, title, desc = row

    factors = []
    score = SEVERITY_BASE.get((sev or "").upper(), 30)
    factors.append(f"Base severity={score} ({sev})")

    if corr == 1:
        score += 15
        factors.append("Correlated +15")

    tactic = (tactic or "").strip()
    if tactic:
        bonus = TACTIC_BONUS.get(tactic, 10)
        score += bonus
        factors.append(f"MITRE tactic '{tactic}' +{bonus}")

    tech = (tech or "").strip()
    if tech:
        score += 5
        factors.append(f"MITRE technique '{tech}' +5")

    # Keyword bump مثال بسيط
    text = f"{title} {desc}".lower()
    if "powershell" in text or "encoded" in text:
        score += 10
        factors.append("Keyword (PowerShell/encoded) +10")
    if "c2" in text or "command and control" in text:
        score += 10
        factors.append("Keyword (C2/CnC) +10")

    return clamp(score), json.dumps(factors, ensure_ascii=False)

def main():
    conn = sqlite3.connect(DB)
    cur = conn.cursor()

    cur.execute("""
        SELECT id, severity, correlated, mitre_tactic, mitre_technique, title, description
        FROM alerts
        WHERE organization_id = ?
    """, (ORGANIZATION_ID,))
    rows = cur.fetchall()

    updates = []
    for r in rows:
        risk_score, risk_factors = score_one(r)
        updates.append((risk_score, risk_factors, r[0]))

    cur.executemany(
        "UPDATE alerts SET risk_score=?, risk_factors=? WHERE id=? AND organization_id=?",
        [(risk_score, factors, alert_id, ORGANIZATION_ID) for risk_score, factors, alert_id in updates],
    )
    conn.commit()
    conn.close()

    print(f"✅ Risk scoring updated for {len(updates)} alerts.")

if __name__ == "__main__":
    main()
