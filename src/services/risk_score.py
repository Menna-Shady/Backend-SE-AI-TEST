def calculate_risk(ml_result, external_results, blacklist_hit=False):
    """
    Combines ML prediction + external APIs + blacklist to compute risk score and category.
    """
    score = 0

    # ML contribution
    if ml_result["risk"] == "dangerous":
        score += 70
    elif ml_result["risk"] == "suspicious":
        score += 40
    else:
        score += 10

    # External APIs contribution
    for _, res in external_results.items():
        if res.get("malicious"):
            score += 15

    # Blacklist
    if blacklist_hit:
        score = 100

    # Final category
    if score >= 70:
        category = "dangerous"
    elif score >= 40:
        category = "suspicious"
    else:
        category = "safe"

    return {
        "risk_score": min(score, 100),
        "category": category
    }


def get_user_guidance(risk_level):
    """Return dynamic guidance based on risk"""
    if risk_level == "dangerous":
        return "⚠️ This link is dangerous! Do NOT click. Report to admin."
    elif risk_level == "suspicious":
        return "❗ This link looks suspicious. Check carefully before proceeding."
    else:
        return "✅ This link seems safe. You can proceed, but stay cautious."


