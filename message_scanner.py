"""
message_scanner.py - Analyses SMS / WhatsApp-style messages for scam signs.

It works like the email scanner but with extra checks for typical message
scams: OTP requests, fake prizes, bank impersonation, fake jobs and payment
requests.
"""

import keywords
import risk_engine
import url_checker
import utils

MAX_MESSAGE_LENGTH = 5000

MESSAGE_RULES = [
    ("urgent_language", keywords.URGENT_PHRASES,
     "The message pressures you to act quickly."),
    ("threat_language", keywords.THREAT_PHRASES,
     "The message threatens a bad outcome to scare you."),
    ("account_verification", keywords.ACCOUNT_VERIFICATION_PHRASES,
     "The message asks you to verify or update an account."),
    ("password_request", keywords.PASSWORD_PHRASES,
     "The message mentions your password or PIN."),
    ("reward_offer", keywords.REWARD_PHRASES,
     "The message announces a prize or reward (fake prize announcements are very common)."),
    ("otp_request", keywords.OTP_REQUEST_PHRASES,
     "The message asks you to share an OTP/code. Nobody genuine will ever ask for it."),
    ("payment_request", keywords.PAYMENT_REQUEST_PHRASES,
     "The message asks for a fee or payment, a typical advance-fee scam pattern."),
    ("financial_info_request", keywords.FINANCIAL_INFO_PHRASES,
     "The message refers to sensitive financial or identity details."),
]


def analyze_message(message):
    """Analyse a text message and return the result dictionary."""
    text = utils.clean_text(message)

    if text == "":
        return risk_engine.error_result("Please paste a message to analyse.")

    text = text[:MAX_MESSAGE_LENGTH]

    indicators = utils.run_phrase_rules(text, MESSAGE_RULES)
    keys_found = []
    for indicator in indicators:
        keys_found.append(indicator["key"])

    # Link check
    flagged_links = url_checker.get_suspicious_links(text)
    if len(flagged_links) > 0:
        first = flagged_links[0]
        indicators.append(risk_engine.make_indicator(
            "suspicious_link",
            "The message contains a suspicious link: " + first["url"]
            + " (" + ", ".join(first["reasons"][:3]) + ")."))

    # Bank impersonation: a bank name PLUS another warning sign.
    # (A bank name alone is normal, e.g. "your HBL account was credited".)
    bank_words = utils.find_phrases(text, keywords.BANK_TERMS)
    has_other_warning = (
        "urgent_language" in keys_found
        or "threat_language" in keys_found
        or "account_verification" in keys_found
        or len(flagged_links) > 0
    )
    if len(bank_words) > 0 and has_other_warning:
        indicators.append(risk_engine.make_indicator(
            "bank_impersonation",
            "The message mentions a bank/payment service (" + bank_words[0]
            + ") together with other warning signs. Scammers often pretend to be banks."))

    # Fake job offer: needs at least TWO job-scam phrases to avoid false alarms
    job_words = utils.find_phrases(text, keywords.JOB_SCAM_PHRASES)
    if len(job_words) >= 2:
        indicators.append(risk_engine.make_indicator(
            "fake_job",
            "The message looks like a too-good-to-be-true job offer. Found: "
            + ", ".join('"' + word + '"' for word in job_words[:3]) + "."))

    return risk_engine.build_result("Message", indicators)
