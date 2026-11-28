"""
risk_engine.py - The scoring brain of Phish Guard.

The scanners (email, URL, message) only FIND suspicious indicators.
This module decides how many points each indicator is worth, adds them up,
turns the total into a category, and builds the final result dictionary.

How scoring works (simple version):
    1. Every indicator has a weight (points) in INDICATOR_WEIGHTS.
    2. The same indicator is counted only ONCE (no duplicates).
    3. Points are added together and capped at 100.
    4. The score is compared with THRESHOLDS to get LOW / MEDIUM / HIGH.

The weights and thresholds are plain dictionaries, so they are easy to change.
"""

# Maximum possible score
MAX_SCORE = 100

# Points for each indicator (heuristic values chosen by us, not scientific)
INDICATOR_WEIGHTS = {
    # --- text indicators (email + message) ---
    "urgent_language": 15,
    "threat_language": 15,
    "password_request": 25,
    "account_verification": 15,
    "reward_offer": 15,
    "financial_info_request": 25,
    "phishing_phrase": 10,
    "suspicious_link": 20,
    "otp_request": 25,
    "payment_request": 15,
    "bank_impersonation": 15,
    "fake_job": 20,
    # --- URL indicators ---
    "ip_url": 20,
    "at_symbol": 15,
    "no_https": 10,
    "many_subdomains": 10,
    "long_url": 10,
    "suspicious_words": 15,
    "suspicious_symbols": 10,
    "punycode": 15,
    "url_shortener": 10,
    "brand_misleading": 20,
}

# Short readable names shown in the interface
INDICATOR_LABELS = {
    "urgent_language": "Urgent language",
    "threat_language": "Threatening language",
    "password_request": "Password / PIN request",
    "account_verification": "Account verification request",
    "reward_offer": "Suspicious reward offer",
    "financial_info_request": "Financial information request",
    "phishing_phrase": "Common phishing phrase",
    "suspicious_link": "Suspicious link",
    "otp_request": "OTP / code request",
    "payment_request": "Urgent payment request",
    "bank_impersonation": "Possible bank impersonation",
    "fake_job": "Fake job offer pattern",
    "ip_url": "IP address instead of domain",
    "at_symbol": "@ symbol in URL",
    "no_https": "Not using HTTPS",
    "many_subdomains": "Too many subdomains",
    "long_url": "Unusually long URL",
    "suspicious_words": "Suspicious words in URL",
    "suspicious_symbols": "Suspicious symbols in URL",
    "punycode": "Look-alike (punycode) domain",
    "url_shortener": "Shortened link",
    "brand_misleading": "Brand name used misleadingly",
}

# Category limits. Score <= low_max is LOW, <= medium_max is MEDIUM, else HIGH.
# These are initial heuristic values and can be changed here (or passed in).
THRESHOLDS = {"low_max": 29, "medium_max": 59}

CATEGORY_NAMES = {
    "low": "SAFE / LOW RISK",
    "medium": "SUSPICIOUS / MEDIUM RISK",
    "high": "HIGH RISK",
}

# Green, orange, red
CATEGORY_COLORS = {
    "low": "#22c55e",
    "medium": "#f59e0b",
    "high": "#ef4444",
}

DISCLAIMER = (
    "Phish Guard uses simple rule-based heuristics. A low-risk result does NOT "
    "guarantee that content is genuine, and a high-risk result is a warning, "
    "not proof. Always verify through the official website or phone number."
)


def make_indicator(key, explanation):
    """Create one indicator dictionary: key, label, points, explanation."""
    return {
        "key": key,
        "label": INDICATOR_LABELS.get(key, key),
        "points": INDICATOR_WEIGHTS.get(key, 5),
        "explanation": explanation,
    }


def remove_duplicates(indicators):
    """Keep only the first indicator of each key (stops double counting)."""
    unique = []
    seen_keys = []
    for indicator in indicators:
        if indicator["key"] not in seen_keys:
            seen_keys.append(indicator["key"])
            unique.append(indicator)
    return unique


def calculate_score(indicators):
    """Add up the points of the unique indicators and cap the total at 100."""
    total = 0
    for indicator in remove_duplicates(indicators):
        total = total + indicator["points"]
    if total > MAX_SCORE:
        total = MAX_SCORE
    return total


def classify(score, thresholds=None):
    """Turn a score into 'low', 'medium' or 'high'."""
    if thresholds is None:
        thresholds = THRESHOLDS
    if score <= thresholds["low_max"]:
        return "low"
    elif score <= thresholds["medium_max"]:
        return "medium"
    else:
        return "high"


def get_recommendations(level, input_type):
    """Return a list of safety tips that match the risk level."""
    if level == "high":
        tips = [
            "Do NOT click any links, open attachments, or reply.",
            "Never share passwords, PINs, OTP codes or card details.",
            "Contact the organisation using the official website or phone "
            "number (not the one in the message).",
            "Report or delete the " + input_type.lower() + ".",
        ]
    elif level == "medium":
        tips = [
            "Be careful: do not click links or share information yet.",
            "Verify the sender through an official channel first.",
            "Check the web address carefully before logging in anywhere.",
        ]
    else:
        tips = [
            "No strong warning signs were found, but stay alert.",
            "Never share passwords or OTP codes, even if the "
            + input_type.lower() + " looks genuine.",
            "If anything feels unusual, verify with the official source.",
        ]
    return tips


def build_result(input_type, indicators, thresholds=None):
    """Combine everything into one result dictionary used by the interface."""
    unique = remove_duplicates(indicators)
    score = calculate_score(unique)
    level = classify(score, thresholds)
    return {
        "valid": True,
        "error": "",
        "input_type": input_type,
        "score": score,
        "level": level,
        "category": CATEGORY_NAMES[level],
        "color": CATEGORY_COLORS[level],
        "indicators": unique,
        "recommendations": get_recommendations(level, input_type),
        "disclaimer": DISCLAIMER,
    }


def error_result(message):
    """Result returned when the input is empty or invalid (no crash)."""
    return {
        "valid": False,
        "error": message,
        "input_type": "",
        "score": 0,
        "level": "low",
        "category": "",
        "color": "",
        "indicators": [],
        "recommendations": [],
        "disclaimer": DISCLAIMER,
    }
