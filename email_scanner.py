"""
email_scanner.py - Analyses an email (subject + body) for phishing signs.

Steps:
    1. Clean the input and reject empty input.
    2. Check the text against the phrase rules (urgent words, passwords, ...).
    3. Check any links inside the email using url_checker.
    4. Send all indicators to risk_engine to get the score and category.
"""

import keywords
import risk_engine
import url_checker
import utils

MAX_EMAIL_LENGTH = 20000  # only the first 20,000 characters are analysed

# Each rule: (indicator key, phrase list, explanation shown to the user)
EMAIL_RULES = [
    ("urgent_language", keywords.URGENT_PHRASES,
     "The email pushes you to act quickly. Scammers create pressure so you do not think."),
    ("threat_language", keywords.THREAT_PHRASES,
     "The email threatens a bad outcome (such as suspension) to scare you."),
    ("password_request", keywords.PASSWORD_PHRASES,
     "The email mentions your password or PIN. Real companies never ask for these by email."),
    ("account_verification", keywords.ACCOUNT_VERIFICATION_PHRASES,
     "The email asks you to verify or update your account, a very common phishing trick."),
    ("reward_offer", keywords.REWARD_PHRASES,
     "The email offers a prize or reward you did not ask for."),
    ("financial_info_request", keywords.FINANCIAL_INFO_PHRASES,
     "The email refers to sensitive financial details such as card or account numbers."),
    ("phishing_phrase", keywords.COMMON_PHISHING_PHRASES,
     "The email uses wording that is typical in mass phishing messages."),
]


def analyze_email(subject, body):
    """Analyse an email and return the result dictionary."""
    subject = utils.clean_text(subject)
    body = utils.clean_text(body)

    if subject == "" and body == "":
        return risk_engine.error_result("Please enter an email subject or body to analyse.")

    text = subject + "\n" + body
    text = text[:MAX_EMAIL_LENGTH]

    # Phrase-based indicators
    indicators = utils.run_phrase_rules(text, EMAIL_RULES)

    # Link-based indicator
    flagged_links = url_checker.get_suspicious_links(text)
    if len(flagged_links) > 0:
        first = flagged_links[0]
        indicators.append(risk_engine.make_indicator(
            "suspicious_link",
            str(len(flagged_links)) + " suspicious link(s) found. Example: " + first["url"]
            + " (" + ", ".join(first["reasons"][:3]) + ")."))

    return risk_engine.build_result("Email", indicators)
