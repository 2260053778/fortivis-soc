
@echo off
echo 🔹 Running Fortivis SOC - PRODUCTION MODE

call .venv\Scripts\activate

py scripts\compute_risk.py
py scripts\apply_risk_scoring.py

streamlit run app\dashboard.py

pause
