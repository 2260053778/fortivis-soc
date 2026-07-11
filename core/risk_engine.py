
def calculate_risk(alert: dict):
    score = 0
    factors = []

    # 1️⃣ Severity base score
    severity_map = {
        "CRITICAL": 70,
        "HIGH": 50,
        "MEDIUM": 30,
        "LOW": 10
    }

    sev = alert.get("severity", "").upper()
    base = severity_map.get(sev, 0)
    score += base
    factors.append(f"Severity {sev} → +{base}")

    # 2️⃣ MITRE tactic weight
    tactic_weights = {
        "Command and Control": 25,
        "Lateral Movement": 25,
        "Execution": 15,
        "Persistence": 15,
        "Discovery": 10
    }

    tactic = alert.get("mitre_tactic", "")
    tactic_score = tactic_weights.get(tactic, 5)
    score += tactic_score
    factors.append(f"MITRE tactic {tactic} → +{tactic_score}")

    # 3️⃣ Correlation bonus
    if alert.get("correlated", 0) == 1:
        score += 20
        factors.append("Correlated alerts detected → +20")

    # 4️⃣ Cap at 100
    score = min(score, 100)

    return score, factors
