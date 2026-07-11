
# Fortivis SOC – Risk Scoring Engine & Monitoring Dashboard

Fortivis SOC is a lightweight SOC prototype that demonstrates how security alerts
can be enriched, scored, and visualized using a simple risk scoring engine.

## Features
- 🔐 SOC Monitoring Dashboard (Streamlit)
- ⚠️ Risk Scoring Engine
- 🧠 MITRE ATT&CK enrichment
- 📊 Risk-based alert prioritization
- 🧪 Demo & Production modes

## Project Structure
fortivis-soc/
├─ app/                # Streamlit dashboard
├─ db/                 # SQLite database
├─ scripts/            # Risk engine & utilities
│  ├─ seed_alerts.py
│  ├─ compute_risk.py
│  └─ apply_risk_scoring.py
├─ run_demo.bat
├─ run_prod.bat
└─ README.md
