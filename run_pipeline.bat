@echo off
setlocal

cd /d "%~dp0"

echo ==============================
echo Fortivis SOC - Pipeline Runner
echo ==============================

REM 1) Ensure DB exists (create if missing)
if not exist "db\soc.db" (
  echo [*] DB not found. Initializing...
  py db\init_db.py
)

REM 2) Seed demo alerts (optional)
echo [*] Seeding alerts (demo)...
py scripts\seed_alerts.py

REM 3) Correlate alerts
echo [*] Correlating alerts...
py scripts\correlate_alerts.py

REM 4) Risk scoring
echo [*] Running risk scoring...
py scripts\compute_risk.py
py scripts\apply_risk_scoring.py

REM 5) Start dashboard
echo [*] Starting dashboard...
py -m streamlit run app\dashboard.py --server.port 8501

endlocal
