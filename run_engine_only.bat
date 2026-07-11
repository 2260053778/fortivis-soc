
@echo off
echo 🔹 Running Risk Scoring Engine only

call .venv\Scripts\activate

py scripts\compute_risk.py
py scripts\apply_risk_scoring.py

pause
