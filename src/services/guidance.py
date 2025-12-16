def get_guidance(result: str) -> str:
    """
    Returns appropriate instructions to the user based on the check result.
    """
    if result == "safe":
        return "✅ This URL seems safe. No action required."
    elif result == "suspicious":
        return "⚠️ This URL may be risky. Be careful before clicking."
    elif result == "dangerous":
        return "🚨 This URL is dangerous! Do NOT click."
    else:
        return "ℹ️ Unknown result. Please review manually."
