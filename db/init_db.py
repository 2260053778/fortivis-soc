import hashlib
import sqlite3
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import get_api_key, get_database_path, get_database_url

DB = get_database_path()
DB.parent.mkdir(parents=True, exist_ok=True)

schema = """
CREATE TABLE IF NOT EXISTS organizations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  slug TEXT NOT NULL UNIQUE,
  plan TEXT NOT NULL DEFAULT 'free',
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  external_id TEXT UNIQUE,
  email TEXT NOT NULL UNIQUE,
  display_name TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS organization_members (
  organization_id INTEGER NOT NULL,
  user_id INTEGER NOT NULL,
  role TEXT NOT NULL DEFAULT 'analyst',
  created_at TEXT DEFAULT (datetime('now')),
  PRIMARY KEY (organization_id, user_id),
  FOREIGN KEY (organization_id) REFERENCES organizations(id),
  FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  organization_id INTEGER NOT NULL DEFAULT 1,
  timestamp TEXT NOT NULL,
  source TEXT NOT NULL,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  correlated INTEGER DEFAULT 0,
  mitre_technique TEXT DEFAULT '',
  mitre_tactic TEXT DEFAULT '',
  risk_score INTEGER DEFAULT 0,
  risk_factors TEXT DEFAULT '',
  incident_id INTEGER,
  FOREIGN KEY (organization_id) REFERENCES organizations(id)
);

CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  organization_id INTEGER NOT NULL DEFAULT 1,
  created_at TEXT DEFAULT (datetime('now')),
  source TEXT,
  mitre_tactic TEXT,
  severity TEXT,
  max_risk_score INTEGER,
  alert_count INTEGER,
  status TEXT DEFAULT 'open',
  FOREIGN KEY (organization_id) REFERENCES organizations(id)
);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  organization_id INTEGER NOT NULL DEFAULT 1,
  timestamp TEXT NOT NULL,
  event_type TEXT NOT NULL,
  data TEXT NOT NULL,
  FOREIGN KEY (organization_id) REFERENCES organizations(id)
);

CREATE TABLE IF NOT EXISTS api_keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  organization_id INTEGER NOT NULL,
  key_prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'analyst',
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT DEFAULT (datetime('now')),
  last_used_at TEXT,
  FOREIGN KEY (organization_id) REFERENCES organizations(id)
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  organization_id INTEGER NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target_type TEXT,
  target_id INTEGER,
  metadata TEXT DEFAULT '{}',
  created_at TEXT DEFAULT (datetime('now')),
  FOREIGN KEY (organization_id) REFERENCES organizations(id)
);

CREATE INDEX IF NOT EXISTS idx_alerts_org ON alerts(organization_id);
CREATE INDEX IF NOT EXISTS idx_alerts_org_risk ON alerts(organization_id, risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_org ON incidents(organization_id);
CREATE INDEX IF NOT EXISTS idx_events_org ON events(organization_id);
"""

def column_exists(cur, table: str, column: str) -> bool:
    return any(row[1] == column for row in cur.execute(f"PRAGMA table_info({table})"))


def main():
    if get_database_url():
        from db.database import SessionLocal, init_database
        from db.models import ApiKey, Organization

        init_database()
        db = SessionLocal()
        try:
            organization = db.get(Organization, 1)
            if organization is None:
                organization = Organization(
                    id=1,
                    name="Default Organization",
                    slug="default",
                    plan="free",
                    status="active",
                )
                db.add(organization)
                db.flush()

            api_key = get_api_key()
            key_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
            existing = db.query(ApiKey).filter(ApiKey.key_hash == key_hash).first()
            if existing is None:
                db.add(ApiKey(
                    organization_id=1,
                    key_prefix=api_key[:8],
                    key_hash=key_hash,
                    name="Development API Key",
                    role="admin",
                    status="active",
                ))
            db.commit()
        finally:
            db.close()
        print("✅ Database initialized with PostgreSQL")
        return

    conn = sqlite3.connect(DB)
    conn.executescript(schema)
    cur = conn.cursor()

    cur.execute("""
        INSERT OR IGNORE INTO organizations (id, name, slug, plan, status)
        VALUES (1, 'Default Organization', 'default', 'free', 'active')
    """)

    api_key = get_api_key()
    key_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    cur.execute("""
        INSERT OR IGNORE INTO api_keys
          (organization_id, key_prefix, key_hash, name, role, status)
        VALUES (1, ?, ?, 'Development API Key', 'admin', 'active')
    """, (api_key[:8], key_hash))

    for table in ("alerts", "events", "incidents"):
        cur.execute(f"SELECT 1 FROM sqlite_master WHERE type='table' AND name='{table}'")
        if cur.fetchone() and not column_exists(cur, table, "organization_id"):
            cur.execute(f"ALTER TABLE {table} ADD COLUMN organization_id INTEGER NOT NULL DEFAULT 1")

        cur.execute(f"UPDATE {table} SET organization_id=1 WHERE organization_id IS NULL")

    if not column_exists(cur, "alerts", "incident_id"):
        cur.execute("ALTER TABLE alerts ADD COLUMN incident_id INTEGER")

    conn.commit()
    conn.close()
    print(f"✅ DB initialized: {DB}")

if __name__ == "__main__":
    main()
