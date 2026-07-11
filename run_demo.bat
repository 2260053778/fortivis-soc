
@echo off
echo 🔹 Running Fortivis SOC - DEMO MODE

call .venv\Scripts\activate

py scripts\seed_alerts.py
py scripts\compute_risk.py
py scripts\apply_risk_scoring.py

streamlit run app\dashboard.py

pause
