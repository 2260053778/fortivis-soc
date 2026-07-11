
import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DB_FILE = ROOT / "db" / "soc.db"

def run(cmd: list[str]):
    print("▶", " ".join(cmd))
    subprocess.check_call(cmd)

def ensure_db():
    if not DB_FILE.exists():
        print("ℹ DB not found. Initializing...")
        run([sys.executable, str(ROOT / "db" / "init_db.py")])

def reset_db():
    if DB_FILE.exists():
        print("🧹 Resetting DB...")
        DB_FILE.unlink()
    run([sys.executable, str(ROOT / "db" / "init_db.py")])

def seed():
    run([sys.executable, str(ROOT / "scripts" / "seed_alerts.py")])

def score():
    # شغّل اللي عندك حسب الملفات الموجودة
    apply = ROOT / "scripts" / "apply_risk_scoring.py"
    compute = ROOT / "scripts" / "compute_risk.py"

    if compute.exists():
        run([sys.executable, str(compute)])

    if apply.exists():
        run([sys.executable, str(apply)])
    else:
        print("⚠ apply_risk_scoring.py not found - skipping")

def dashboard(port: int):
    run([sys.executable, "-m", "streamlit", "run", str(ROOT / "app" / "dashboard.py"),
         "--server.port", str(port)])

def main():
    p = argparse.ArgumentParser(description="Fortivis SOC Runner")
    p.add_argument("--reset", action="store_true", help="Delete db/soc.db and recreate it")
    p.add_argument("--seed", action="store_true", help="Insert demo alerts")
    p.add_argument("--score", action="store_true", help="Compute/apply risk scoring")
    p.add_argument("--dashboard", action="store_true", help="Run Streamlit dashboard")
    p.add_argument("--port", type=int, default=8501, help="Dashboard port (default 8501)")

    args = p.parse_args()

    if args.reset:
        reset_db()
    else:
        ensure_db()

    if args.seed:
        seed()

    if args.score:
        score()

    if args.dashboard:
        dashboard(args.port)

if __name__ == "__main__":
    main()
