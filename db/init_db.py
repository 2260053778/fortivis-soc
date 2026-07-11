
import sqlite3
from pathlib import Path

DB = Path(__file__).resolve().parents[1] / "db" / "soc.db"
DB.parent.mkdir(parents=True, exist_ok=True)

schema = """
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  timestamp TEXT NOT NULL,
  source TEXT NOT NULL,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,

  correlated INTEGER DEFAULT 0,
  mitre_technique TEXT DEFAULT '',
  mitre_tactic TEXT DEFAULT '',

  risk_score INTEGER DEFAULT 0,
  risk_factors TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  timestamp TEXT NOT NULL,
  event_type TEXT NOT NULL,
  data TEXT NOT NULL
);
"""

def main():
    conn = sqlite3.connect(DB)
    conn.executescript(schema)
    conn.commit()
    conn.close()
    print(f"✅ DB initialized: {DB}")

if __name__ == "__main__":
    main()
