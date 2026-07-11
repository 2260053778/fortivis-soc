
import sqlite3
import json
from pathlib import Path

import sys
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1]))

from core.risk_engine import calculate_risk

DB = Path(__file__).resolve().parents[1] / "db" / "soc.db"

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
    """).fetchall()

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
            WHERE id = ?
        """, (int(score), json.dumps(factors, ensure_ascii=False), alert["id"]))
        updated += 1

    conn.commit()
    conn.close()
    print(f"✅ Risk scoring applied. Updated {updated} alerts.")

if __name__ == "__main__":
    main()
