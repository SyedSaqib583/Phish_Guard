"""
samples.py - Ready-made examples so the teacher can test the app in one click.

All examples are invented for demonstration. The suspicious domains use the
reserved ".example" ending and a documentation IP address (203.0.113.x),
so they cannot point to a real website.
"""

EMAIL_SAMPLES = {
    "Genuine email": {
        "subject": "Meeting notes for Thursday's project discussion",
        "body": (
            "Hi team,\n\n"
            "Please find the notes from today's meeting below. We agreed to share "
            "the first draft on Thursday and review it together at 2 pm in the "
            "library.\n\nRegards,\nAyesha"
        ),
    },
    "Fake bank email": {
        "subject": "URGENT: Your account will be suspended",
        "body": (
            "Dear Customer,\n\n"
            "We noticed unusual activity on your account. Your account will be "
            "suspended within 24 hours. Verify your account and confirm your "
            "password and card number immediately:\n\n"
            "http://secure-hbl-login.com.verify-user.example/login\n\n"
            "Security Team"
        ),
    },
}

MESSAGE_SAMPLES = {
    "Suspicious prize message": (
        "CONGRATULATIONS! You have won Rs 5,000,000 in the Lucky Draw. Claim "
        "your prize now, offer expires today! Send your CNIC and bank account "
        "number to claim: bit.ly/claim-prize-now"
    ),
    "Normal text message": (
        "Hey! Are we still meeting at 6 pm for the group study session? "
        "I'll bring my notes."
    ),
}

URL_SAMPLES = {
    "Normal HTTPS URL": "https://www.python.org/downloads/",
    "Suspicious IP-based URL": "http://paypal.com@203.0.113.45/secure/login/verify",
}
