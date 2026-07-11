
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

REM 3) MITRE mapping
echo [*] Running MITRE mapper...
py scripts\mitre_mapper.py

REM 4) Risk scoring
echo [*] Running risk scoring...
py scripts\risk_scoring.py

REM 5) Start dashboard
echo [*] Starting dashboard...
py -m streamlit run app\dashboard.py --server.port 8501

endlocal
