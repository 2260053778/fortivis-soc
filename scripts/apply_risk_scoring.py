import sqlite3
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import get_database_path, get_organization_id
from core.risk_engine import calculate_risk

DB = get_database_path()
ORGANIZATION_ID = get_organization_id()

def main():
    if not DB.exists():
        print(f"❌ DB not found: {DB}")
        return

    conn = sqlite3.connect(DB)
    cur = conn.cursor()

    # اقرأ التنبيهات
    rows = cur.execute("""
        SELECT id, timestamp, source, severity, title, description,
               COALESCE(mitre_technique, '') AS mitre_technique,
               COALESCE(mitre_tactic, '') AS mitre_tactic,
               COALESCE(correlated, 0) AS correlated
        FROM alerts
        WHERE organization_id = ?
    """, (ORGANIZATION_ID,)).fetchall()

    updated = 0
    for r in rows:
        alert = {
            "id": r[0],
            "timestamp": r[1],
            "source": r[2],
            "severity": r[3],
            "title": r[4],
            "description": r[5],
            "mitre_technique": r[6],
            "mitre_tactic": r[7],
            "correlated": r[8],
        }

        score, factors = calculate_risk(alert)

        cur.execute("""
            UPDATE alerts
            SET risk_score = ?,
                risk_factors = ?
            WHERE id = ? AND organization_id = ?
        """, (int(score), json.dumps(factors, ensure_ascii=False), alert["id"], ORGANIZATION_ID))
        updated += 1

    conn.commit()
    conn.close()
    print(f"✅ Risk scoring applied. Updated {updated} alerts.")

if __name__ == "__main__":
    main()
