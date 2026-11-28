"""
keywords.py - All the word lists used by the detection modules.

Why a separate file?
Keeping the lists here means we can add or remove a suspicious phrase
without touching any detection logic (this is "modular programming").

All phrases are written in lowercase because the scanners convert the
text to lowercase before searching.
"""

# ---------------------------------------------------------------------------
# Text (email + message) phrase lists. Each one is a Python list of strings.
# ---------------------------------------------------------------------------

URGENT_PHRASES = [
    "urgent", "immediately", "act now", "right away", "within 24 hours",
    "within 24 hrs", "last warning", "final notice", "expires today",
    "limited time", "respond today", "hurry",
]

THREAT_PHRASES = [
    "account will be suspended", "account will be closed",
    "account has been suspended", "account has been locked",
    "account will be blocked", "legal action", "permanently deleted",
    "unauthorized login", "unusual activity", "suspicious activity",
    "will be terminated", "you will be arrested",
]

PASSWORD_PHRASES = [
    "your password", "enter your password", "send your password",
    "confirm your password", "login details", "login credentials",
    "your pin", "share your pin", "send your pin",
]

ACCOUNT_VERIFICATION_PHRASES = [
    "verify your account", "verify your identity", "confirm your identity",
    "confirm your account", "update your account", "update your details",
    "validate your account", "reactivate your account",
    "re-activate your account", "verify your email", "verify your details",
]

REWARD_PHRASES = [
    "you have won", "you won", "congratulations", "lucky draw", "prize",
    "free gift", "claim your", "winner", "lottery", "cash reward",
    "gift card", "jackpot",
]

FINANCIAL_INFO_PHRASES = [
    "credit card", "card number", "bank account number", "account number",
    "cvv", "iban", "social security", "cnic", "debit card",
    "expiry date", "routing number",
]

COMMON_PHISHING_PHRASES = [
    "click here", "click the link below", "dear customer", "dear user",
    "dear account holder", "security alert", "log in to confirm",
    "failed to verify",
]

# ---------------------------------------------------------------------------
# Message-only phrase lists (SMS / WhatsApp style scams)
# ---------------------------------------------------------------------------

OTP_REQUEST_PHRASES = [
    "share your otp", "send your otp", "send otp", "share otp", "give otp",
    "tell me your otp", "reply with the code", "share the code",
    "send the code", "share your verification code",
    "send your verification code",
]

PAYMENT_REQUEST_PHRASES = [
    "processing fee", "registration fee", "joining fee", "pay now",
    "send money", "transfer money", "western union", "send payment",
    "pay the fee", "deposit rs",
]

BANK_TERMS = [
    "hbl", "ubl", "meezan bank", "allied bank", "bank alfalah",
    "state bank", "easypaisa", "jazzcash", "your bank", "your hbl",
    "your ubl", "atm card",
]

JOB_SCAM_PHRASES = [
    "work from home", "earn rs", "earn up to", "earn $", "per day",
    "no experience needed", "no experience required", "registration fee",
    "joining fee", "hiring now", "part time job", "daily payment",
    "guaranteed income", "easy money", "limited seats",
]

# ---------------------------------------------------------------------------
# URL lists
# ---------------------------------------------------------------------------

SUSPICIOUS_URL_WORDS = [
    "login", "signin", "verify", "secure", "account", "update", "bank",
    "confirm", "password", "wallet", "webscr", "free", "bonus", "winner",
    "claim", "suspend",
]

URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at",
]

# Well-known brands that scammers like to imitate inside a fake domain
KNOWN_BRANDS = [
    "paypal", "google", "facebook", "microsoft", "apple", "amazon",
    "hbl", "ubl", "meezan", "easypaisa", "jazzcash", "netflix",
    "instagram", "whatsapp",
]

# Endings like "com.pk" or "co.uk" - the real domain then has 3 parts
SECOND_LEVEL_DOMAINS = ["com", "co", "org", "net", "gov", "edu"]

# Dangerous "schemes" we refuse to analyse at all
UNSAFE_SCHEMES = ["javascript:", "data:", "file:", "vbscript:"]
