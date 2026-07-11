
# Fortivis SOC – Project Status

## 1. Overview
Fortivis SOC is a lightweight SOC prototype built using Python that demonstrates:
- Alert ingestion
- Risk scoring
- Correlation
- Visualization
- Real-time notifications (Telegram)

The goal is to simulate **real SOC operational workflows** in a simple, extensible architecture.

---

## 2. Current Architecture

### Core Components
- **SQLite Database**
  - alerts
  - events
  - notifications_sent

- **Risk Scoring Engine**
  - Severity-based base score
  - MITRE tactic weighting
  - Correlation bonus
  - Risk factors stored as JSON list

- **Correlation Engine**
  - Rule-based correlation
  - Same source + MITRE tactic
  - 5-minute time window
  - Marks alerts as correlated
  - Increases risk score (+20)

- **Dashboard (Streamlit)**
  - Alert table sorted by risk_score
  - KPIs (Total alerts, Critical, High)
  - Alert details with MITRE + risk factors

- **Notification Engine**
  - Telegram alerts for high-risk events
  - Threshold-based (default: risk_score >= 100)
  - De-duplication using notifications_sent table
  - Polling-based (interval configurable)

---

## 3. Project Structure

fortivis-soc/
├─ app/
│ └─ dashboard.py
├─ core/
│ └─ risk_engine.py
├─ db/
│ └─ soc.db
│ └─ init_db.py
├─ scripts/
│ ├─ seed_alerts.py
│ ├─ apply_risk_scoring.py
│ ├─ correlate_alerts.py
│ └─ notifier.py
├─ main.py
├─ .env
└─ docs/
└─ PROJECT_STATUS.md

---

## 4. Data Flow (SOC Pipeline)

1. Alerts are inserted into `alerts` table (seed or collectors).
2. Risk Scoring Engine calculates:
   - risk_score
   - risk_factors (JSON list).
3. Correlation Engine:
   - Identifies related alerts.
   - Updates correlated flag and risk score.
4. Dashboard:
   - Reads from SQLite.
   - Sorts alerts by risk_score.
5. Notifier:
   - Polls DB every N seconds.
   - Sends Telegram alerts for high-risk alerts.
   - Records sent notifications to avoid duplicates.

---

## 5. Operational Commands

### Initialize / Reset Database
```bash
py db/init_db.py


Seed Demo Alerts
py scripts/seed_alerts.py


Apply Risk Scoring
py -m scripts.apply_risk_scoring


Run Correlation
py scripts/correlate_alerts.py


Run Dashboard
py main.py --dashboard --port 8501


Run Telegram Notifier
py scripts/notifier.py --threshold 100 --interval 30

6. Key Design Decisions

SQLite chosen for simplicity and portability.

Rule-based logic preferred initially over ML.

Risk factors stored as JSON for explainability.

Telegram chosen as first notification channel for speed and ease.

Separation between:

Scoring

Correlation

Notification

Visualization

7. What Is Complete (✅)

Risk scoring engine

Correlation logic

Dashboard visualization

Telegram notifications

Stable end-to-end pipeline

8. Planned Next Phases (⏭)
Phase 3 – Incident Management

Incident ID generation

Group alerts into incidents

Incident timeline

Phase 4 – Enrichment

MITRE ATT&CK descriptions in UI

IP reputation (VirusTotal / AbuseIPDB)

Host / user context

Phase 5 – Visualization Enhancements

Alert timeline charts

Risk score gauges

Risk factor tags

Phase 6 – Productization

Config-driven rules

REST API

Auth & roles

Deployment (Docker)

9. Project Philosophy

This project prioritizes:

Explainability over complexity

SOC analyst usability

Incremental, stable improvements

Real-world SOC logic, not demos

---

## 🧠 ماذا فعلنا الآن؟
- نقلنا **المعرفة من المحادثة إلى المشروع**
- صار عندك وثيقة ترجع لها بعد شهر وتفهم كل شيء
- لو توقف أي شيء (إنترنت / حساب / جهاز) → مشروعك محفوظ

---

## نصيحتي الأخيرة اليوم
🔒 **اقفل هنا**
- خذ نسخة احتياطية من المشروع
- Commit في Git (إن أمكن)
- ارتاح

بكرا نكمل من:
> **Phase 3 – Incident Management**

وأنت الآن تبني SOC حقيقي، مو مجرد تجربة 👑

