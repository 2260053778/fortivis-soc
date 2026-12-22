# scripts/correlate_alerts.py
import json
import sqlite3
from pathlib import Path
from datetime import datetime, timedelta
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import get_database_path, get_organization_id

DB_PATH = get_database_path()
ORGANIZATION_ID = get_organization_id()

WINDOW_MINUTES = 5          # نافذة الترابط
CORR_SCORE_BONUS = 20       # زيادة على risk_score عند الترابط
MAX_SCORE = 100             # سقف

def parse_ts(ts: str) -> datetime:
    # يتوقع "YYYY-MM-DD HH:MM" أو "YYYY-MM-DD HH:MM:SS"
    ts = (ts or "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return datetime.strptime(ts, fmt)
        except ValueError:
            pass
    raise ValueError(f"Unrecognized timestamp format: {ts}")

def load_factors(raw: str):
    if raw is None:
        return []
    raw = str(raw).strip()
    if not raw:
        return []
    # غالباً مخزن JSON list
    try:
        data = json.loads(raw)
        if isinstance(data, list):
            return data
        if isinstance(data, str):
            return [data]
        return [str(data)]
    except Exception:
        # لو مخزن نص عادي
        return [raw]

def save_factors(factors):
    # نخزنها دائماً JSON list
    return json.dumps(factors, ensure_ascii=False)

def cap_score(x: int) -> int:
    return max(0, min(MAX_SCORE, int(x)))

def main():
    if not DB_PATH.exists():
        print(f"❌ DB not found: {DB_PATH}")
        return

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    # نقرأ الأعمدة المطلوبة
    rows = cur.execute("""
        SELECT id, timestamp, source,
               COALESCE(mitre_tactic,'') AS mitre_tactic,
               COALESCE(risk_score,0) AS risk_score,
               COALESCE(risk_factors,'') AS risk_factors,
               COALESCE(correlated,0) AS correlated
        FROM alerts
        WHERE organization_id = ?
        ORDER BY timestamp ASC, id ASC
    """, (ORGANIZATION_ID,)).fetchall()

    if not rows:
        print("ℹ️ No alerts found.")
        conn.close()
        return

    # نحولها لقائمة dict مع datetime
    alerts = []
    for r in rows:
        try:
            dt = parse_ts(r["timestamp"])
        except Exception:
            # إذا timestamp فيه مشكلة، نتجاهله
            continue

        alerts.append({
            "id": r["id"],
            "dt": dt,
            "timestamp": r["timestamp"],
            "source": (r["source"] or "").strip(),
            "mitre_tactic": (r["mitre_tactic"] or "").strip(),
            "risk_score": int(r["risk_score"] or 0),
            "risk_factors": r["risk_factors"] or "",
            "correlated": int(r["correlated"] or 0),
        })

    window = timedelta(minutes=WINDOW_MINUTES)

    # ✅ Rule: نفس (source + mitre_tactic) داخل 5 دقائق وعددها >= 2
    updated = 0
    affected_ids_total = set()

    # grouping keys
    keys = {}
    for a in alerts:
        key = (a["source"], a["mitre_tactic"])
        keys.setdefault(key, []).append(a)

    for key, group in keys.items():
        if not group:
            continue

        # Sliding window
        start = 0
        for end in range(len(group)):
            while group[end]["dt"] - group[start]["dt"] > window:
                start += 1

            slice_group = group[start:end+1]
            if len(slice_group) >= 2:
                ids = [x["id"] for x in slice_group]
                affected_ids_total.update(ids)

    if not affected_ids_total:
        print("✅ No correlations found (based on current rules).")
        conn.close()
        return

    # نحدّث كل Alert متأثر
    affected_ids = sorted(list(affected_ids_total))
    # نكتب factor موحد
    # (نضيف عدد المجموعة بشكل مبسط: نكتب "Correlated alert (+20)" لتجنب تعقيد الحساب)
    corr_factor = f"Correlated within {WINDOW_MINUTES} min (+{CORR_SCORE_BONUS})"

    for alert_id in affected_ids:
        r = cur.execute("""
            SELECT id, COALESCE(risk_score,0) AS risk_score,
                   COALESCE(risk_factors,'') AS risk_factors,
                   COALESCE(correlated,0) AS correlated
            FROM alerts WHERE id=? AND organization_id=?
        """, (alert_id, ORGANIZATION_ID)).fetchone()

        if not r:
            continue

        current_score = int(r["risk_score"] or 0)
        factors = load_factors(r["risk_factors"])

        # ما نكرر نفس السبب
        if corr_factor not in factors:
            factors.append(corr_factor)

        new_score = cap_score(current_score + CORR_SCORE_BONUS)

        cur.execute("""
            UPDATE alerts
            SET correlated = 1,
                risk_score = ?,
                risk_factors = ?
            WHERE id = ? AND organization_id = ?
        """, (new_score, save_factors(factors), alert_id, ORGANIZATION_ID))

        updated += 1

    conn.commit()
    conn.close()

    print(f"✅ Correlation applied. Updated {updated} alerts.")
    print(f"ℹ️ Affected IDs: {affected_ids}")

if __name__ == "__main__":
    main()
