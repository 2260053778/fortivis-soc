import sqlite3
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import get_database_path, get_organization_id

DB = get_database_path()
ORGANIZATION_ID = get_organization_id()

SAMPLE_ALERTS = [
    ("2026-01-08 09:10", "Suricata", "CRITICAL", "Malware Traffic", "Known malware C2 communication", 1, "T1071", "Command and Control"),
    ("2026-01-08 09:15", "Zeek",     "HIGH",     "Suspicious DNS",  "DNS query to suspicious domain", 0, "T1568", "Command and Control"),
    ("2026-01-08 09:20", "osquery",  "MEDIUM",   "Suspicious Proc", "PowerShell encoded command detected", 1, "T1059", "Execution"),
    ("2026-01-08 09:30", "Firewall", "LOW",      "Port Scan",       "Multiple ports scanned from same IP", 0, "", ""),
]

def main():
    conn = sqlite3.connect(DB)
    conn.executemany("""
        INSERT INTO alerts (organization_id, timestamp, source, severity, title, description, correlated, mitre_technique, mitre_tactic)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, [(ORGANIZATION_ID, *alert) for alert in SAMPLE_ALERTS])
    conn.commit()
    conn.close()
    print("✅ Seeded alerts.")

if __name__ == "__main__":
    main()
