"""
app.py - PHISH GUARD main application (Streamlit web interface).

Run with:   streamlit run app.py

This file only builds the screens. All detection work is done by the other
modules (email_scanner, url_checker, message_scanner, risk_engine).
"""

import html
from datetime import datetime

import pandas as pd
import streamlit as st

import email_scanner
import message_scanner
import risk_engine
import samples
import url_checker

st.set_page_config(page_title="Phish Guard", page_icon="🛡️", layout="wide")

PAGES = [
    "Home Dashboard",
    "Email Scanner",
    "URL Checker",
    "Message Scanner",
    "Analysis History",
    "About Project",
]

TEAM = [
    ("Muhammad Khurram Siddiqui", "Group Leader", "F26BAI042"),
    ("Ibad Ur Rehaman Khan", "Member", "F26BAI049"),
    ("Syed Saqib", "Member", "F26BAI039"),
]

# ---------------------------------------------------------------------------
# Styling (dark navy / black / cyan theme)
# ---------------------------------------------------------------------------
CSS = """
<style>
.stApp { background: linear-gradient(180deg, #070b17 0%, #0a1226 100%); }
[data-testid="stSidebar"] { background: #050810; border-right: 1px solid #16224a; }
h1, h2, h3, h4 { color: #e6edf7; letter-spacing: 0.2px; }
.pg-title { font-size: 2.2rem; font-weight: 800; color: #e6edf7; margin: 0; }
.pg-title span { color: #22d3ee; }
.pg-tag { color: #7dd3fc; font-size: 1rem; margin-bottom: 1rem; }
.pg-muted { color: #8da2c8; font-size: 0.8rem; letter-spacing: 1.5px; }
.pg-card { background: #0f1a33; border: 1px solid #1e2d52; border-radius: 14px;
           padding: 18px 20px; margin-bottom: 12px; }
.pg-card h4 { margin: 0 0 6px 0; color: #22d3ee; }
.pg-card p { margin: 0; color: #c3d0e8; font-size: 0.92rem; }
.pg-score { font-size: 3.4rem; font-weight: 800; line-height: 1.1; }
.pg-score span { font-size: 1.1rem; color: #8da2c8; font-weight: 500; }
.pg-badge { display: inline-block; padding: 4px 12px; border-radius: 999px;
            font-weight: 700; font-size: 0.85rem; margin-top: 6px; }
.pg-ind { background: #0c1630; border: 1px solid #1e2d52; border-left: 4px solid #22d3ee;
          border-radius: 10px; padding: 10px 14px; margin-bottom: 8px; }
.pg-ind b { color: #e6edf7; }
.pg-ind .pts { float: right; color: #22d3ee; font-weight: 700; }
.pg-ind p { margin: 4px 0 0 0; color: #b8c6e0; font-size: 0.88rem; }
.pg-stat { text-align: center; }
.pg-stat .n { font-size: 2rem; font-weight: 800; }
.stButton > button { border-radius: 10px; border: 1px solid #22d3ee55; }
.stButton > button:hover { border-color: #22d3ee; color: #22d3ee; }
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Session state (memory that lasts while the browser tab is open)
# ---------------------------------------------------------------------------
if "history" not in st.session_state:
    st.session_state["history"] = []
if "page" not in st.session_state:
    st.session_state["page"] = PAGES[0]


def go_to(page_name):
    """Callback: switch to another page."""
    st.session_state["page"] = page_name


def load_email_sample(name):
    """Callback: put a sample email into the email form and open that page."""
    sample = samples.EMAIL_SAMPLES[name]
    st.session_state["email_subject"] = sample["subject"]
    st.session_state["email_body"] = sample["body"]
    st.session_state["last_email"] = None
    st.session_state["page"] = "Email Scanner"


def load_message_sample(name):
    st.session_state["message_text"] = samples.MESSAGE_SAMPLES[name]
    st.session_state["last_message"] = None
    st.session_state["page"] = "Message Scanner"


def load_url_sample(name):
    st.session_state["url_text"] = samples.URL_SAMPLES[name]
    st.session_state["last_url"] = None
    st.session_state["page"] = "URL Checker"


def clear_email_form():
    st.session_state["email_subject"] = ""
    st.session_state["email_body"] = ""
    st.session_state["last_email"] = None


def clear_message_form():
    st.session_state["message_text"] = ""
    st.session_state["last_message"] = None


def clear_url_form():
    st.session_state["url_text"] = ""
    st.session_state["last_url"] = None


def clear_history():
    st.session_state["history"] = []


def record_history(result):
    """Save ONLY the summary (never the email/message text) in the history."""
    if not result["valid"]:
        return
    st.session_state["history"].append({
        "Date and time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "Input type": result["input_type"],
        "Risk score": result["score"],
        "Risk category": result["category"],
    })


# ---------------------------------------------------------------------------
# Reusable display pieces
# ---------------------------------------------------------------------------
def page_header(title, subtitle):
    st.markdown("<p class='pg-title'>" + html.escape(title) + "</p>", unsafe_allow_html=True)
    st.markdown("<p class='pg-tag'>" + html.escape(subtitle) + "</p>", unsafe_allow_html=True)


def info_card(title, text):
    st.markdown(
        "<div class='pg-card'><h4>" + html.escape(title) + "</h4><p>"
        + html.escape(text) + "</p></div>",
        unsafe_allow_html=True)


def show_result(result):
    """Draw the analysis result: score, category, reasons, tips, disclaimer."""
    if not result["valid"]:
        st.warning(result["error"])
        return

    color = result["color"]
    left, right = st.columns([1, 2])

    with left:
        st.markdown(
            "<div class='pg-card' style='border-left:6px solid " + color + "'>"
            "<div class='pg-muted'>RISK SCORE</div>"
            "<div class='pg-score' style='color:" + color + "'>" + str(result["score"])
            + "<span> / 100</span></div>"
            "<div class='pg-badge' style='color:" + color + ";background:" + color
            + "22;border:1px solid " + color + "'>"
            + html.escape(result["category"]) + "</div></div>",
            unsafe_allow_html=True)
        st.progress(result["score"] / 100)

    with right:
        st.markdown("#### Why this result?")
        if len(result["indicators"]) == 0:
            st.info("No suspicious indicators were found by Phish Guard's rules.")
        for indicator in result["indicators"]:
            st.markdown(
                "<div class='pg-ind'><span class='pts'>+" + str(indicator["points"])
                + "</span><b>" + html.escape(indicator["label"]) + "</b><p>"
                + html.escape(indicator["explanation"]) + "</p></div>",
                unsafe_allow_html=True)

    if "details" in result:
        with st.expander("URL details (parsed, never visited)"):
            for name, value in result["details"].items():
                st.write("**" + name + ":** " + str(value))

    st.markdown("#### Safety recommendations")
    for tip in result["recommendations"]:
        st.markdown("- " + tip)
    st.caption(result["disclaimer"])


def count_by_category(history):
    """Count how many scans fell into each risk category."""
    counts = {"low": 0, "medium": 0, "high": 0}
    for row in history:
        for level, name in risk_engine.CATEGORY_NAMES.items():
            if row["Risk category"] == name:
                counts[level] = counts[level] + 1
    return counts


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------
def page_home():
    page_header("PHISH GUARD", "Detect Threats. Stay Protected.")
    st.markdown(
        "Welcome! Phish Guard checks **emails, text messages and web links** for "
        "common phishing and scam warning signs, gives a risk score out of 100, and "
        "explains *why*. It is a learning project using simple rules, so it cannot "
        "catch every scam.")

    # Three scanner cards
    c1, c2, c3 = st.columns(3)
    with c1:
        info_card("Email Scanner", "Check an email subject and body for urgent language, "
                  "password requests and suspicious links.")
        st.button("Open Email Scanner", key="home_email", on_click=go_to, args=("Email Scanner",))
    with c2:
        info_card("URL Checker", "Inspect a web address for IP addresses, @ tricks, "
                  "too many subdomains and more. The link is never opened.")
        st.button("Open URL Checker", key="home_url", on_click=go_to, args=("URL Checker",))
    with c3:
        info_card("Message Scanner", "Check SMS / WhatsApp messages for fake prizes, "
                  "OTP requests and bank impersonation.")
        st.button("Open Message Scanner", key="home_msg", on_click=go_to, args=("Message Scanner",))

    # Counters
    st.markdown("### Scan overview (this session)")
    history = st.session_state["history"]
    counts = count_by_category(history)
    s1, s2, s3, s4 = st.columns(4)
    stats = [
        (s1, "TOTAL SCANS", len(history), "#22d3ee"),
        (s2, "SAFE / LOW", counts["low"], risk_engine.CATEGORY_COLORS["low"]),
        (s3, "SUSPICIOUS", counts["medium"], risk_engine.CATEGORY_COLORS["medium"]),
        (s4, "HIGH RISK", counts["high"], risk_engine.CATEGORY_COLORS["high"]),
    ]
    for column, label, number, color in stats:
        with column:
            st.markdown(
                "<div class='pg-card pg-stat'><div class='pg-muted'>" + label
                + "</div><div class='n' style='color:" + color + "'>" + str(number)
                + "</div></div>", unsafe_allow_html=True)

    # Quick samples
    st.markdown("### Quick sample testing")
    st.caption("One click loads an example into the matching scanner.")
    q1, q2, q3 = st.columns(3)
    with q1:
        for name in samples.EMAIL_SAMPLES:
            st.button("Email: " + name, key="q_email_" + name,
                      on_click=load_email_sample, args=(name,))
    with q2:
        for name in samples.MESSAGE_SAMPLES:
            st.button("Message: " + name, key="q_msg_" + name,
                      on_click=load_message_sample, args=(name,))
    with q3:
        for name in samples.URL_SAMPLES:
            st.button("URL: " + name, key="q_url_" + name,
                      on_click=load_url_sample, args=(name,))


def page_email():
    page_header("Email Scanner", "Paste an email to check it for phishing signs.")
    st.text_input("Email subject", key="email_subject")
    st.text_area("Email body", height=220, key="email_body")

    b1, b2 = st.columns([1, 1])
    analyze = b1.button("Analyze email", type="primary", key="btn_email")
    b2.button("Clear", key="clear_email", on_click=clear_email_form)

    st.caption("Samples:")
    sample_columns = st.columns(len(samples.EMAIL_SAMPLES))
    for column, name in zip(sample_columns, samples.EMAIL_SAMPLES):
        column.button(name, key="s_email_" + name, on_click=load_email_sample, args=(name,))

    if analyze:
        result = email_scanner.analyze_email(
            st.session_state.get("email_subject", ""),
            st.session_state.get("email_body", ""))
        st.session_state["last_email"] = result
        record_history(result)

    if st.session_state.get("last_email") is not None:
        st.divider()
        show_result(st.session_state["last_email"])


def page_url():
    page_header("URL Checker", "Check a web address. The link is analysed as text and never opened.")
    st.text_input("Website URL", key="url_text", placeholder="https://www.example.com/page")

    b1, b2 = st.columns([1, 1])
    analyze = b1.button("Check URL", type="primary", key="btn_url")
    b2.button("Clear", key="clear_url", on_click=clear_url_form)

    st.caption("Samples:")
    sample_columns = st.columns(len(samples.URL_SAMPLES))
    for column, name in zip(sample_columns, samples.URL_SAMPLES):
        column.button(name, key="s_url_" + name, on_click=load_url_sample, args=(name,))

    st.info("Note: HTTPS alone does not guarantee a site is safe, and HTTP alone does not "
            "prove phishing.")

    if analyze:
        result = url_checker.analyze_url(st.session_state.get("url_text", ""))
        st.session_state["last_url"] = result
        record_history(result)

    if st.session_state.get("last_url") is not None:
        st.divider()
        show_result(st.session_state["last_url"])


def page_message():
    page_header("Message Scanner", "Paste an SMS or WhatsApp-style message.")
    st.text_area("Message text", height=180, key="message_text")

    b1, b2 = st.columns([1, 1])
    analyze = b1.button("Analyze message", type="primary", key="btn_msg")
    b2.button("Clear", key="clear_msg", on_click=clear_message_form)

    st.caption("Samples:")
    sample_columns = st.columns(len(samples.MESSAGE_SAMPLES))
    for column, name in zip(sample_columns, samples.MESSAGE_SAMPLES):
        column.button(name, key="s_msg_" + name, on_click=load_message_sample, args=(name,))

    if analyze:
        result = message_scanner.analyze_message(st.session_state.get("message_text", ""))
        st.session_state["last_message"] = result
        record_history(result)

    if st.session_state.get("last_message") is not None:
        st.divider()
        show_result(st.session_state["last_message"])


def page_history():
    page_header("Analysis History", "Results from this session only. Message contents are never stored.")
    history = st.session_state["history"]

    if len(history) == 0:
        st.info("No scans yet. Run a scan and it will appear here.")
        return

    table = pd.DataFrame(history)
    st.dataframe(table)

    c1, c2 = st.columns([1, 1])
    c1.download_button("Download summary (CSV)", table.to_csv(index=False),
                       file_name="phish_guard_history.csv", mime="text/csv")
    c2.button("Clear history", key="clear_history", on_click=clear_history)


def show_ml_section():
    """Optional machine learning experiment. Hidden if scikit-learn is missing."""
    with st.expander("Optional: machine learning experiment"):
        try:
            import ml_model
        except ImportError:
            st.info("scikit-learn is not installed, so the optional ML part is disabled. "
                    "The rule-based system works without it.")
            return

        st.write("Trains a TF-IDF + Naive Bayes model on `dataset/sample_data.csv` and "
                 "measures it on a held-out test set.")
        if st.button("Train and evaluate", key="train_ml"):
            outcome = ml_model.train_and_evaluate()
            if not outcome["ok"]:
                st.error(outcome["error"])
                return
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Accuracy", "{:.2f}".format(outcome["accuracy"]))
            m2.metric("Precision", "{:.2f}".format(outcome["precision"]))
            m3.metric("Recall", "{:.2f}".format(outcome["recall"]))
            m4.metric("F1-score", "{:.2f}".format(outcome["f1"]))
            st.write("Confusion matrix (rows = actual, columns = predicted):")
            matrix = pd.DataFrame(outcome["confusion_matrix"],
                                  index=["actual safe", "actual scam"],
                                  columns=["predicted safe", "predicted scam"])
            st.dataframe(matrix)
            st.caption("Trained on " + str(outcome["train_size"]) + " and tested on "
                       + str(outcome["test_size"]) + " examples. The dataset is a tiny "
                       "hand-written demo, so these numbers do NOT show real-world accuracy.")


def page_about():
    page_header("About Project", "Phish Guard – Scam and Phishing Detection System")
    st.markdown(
        "**Course:** Programming Fundamentals  \n"
        "**Language:** Python (Streamlit, pandas, regular expressions, urllib.parse, "
        "optional scikit-learn)")

    st.markdown("### Group members")
    team_table = pd.DataFrame(TEAM, columns=["Name", "Role", "Student ID"])
    st.dataframe(team_table, hide_index=True)

    st.markdown("### How it works")
    st.markdown(
        "1. A scanner looks for suspicious indicators (words, links, URL patterns).\n"
        "2. The risk engine gives each indicator points (no duplicates, maximum 100).\n"
        "3. The score becomes a category: 0-29 low, 30-59 medium, 60-100 high "
        "(thresholds are configurable in `risk_engine.py`).\n"
        "4. Every indicator is explained to the user.")

    st.markdown("### Limitations")
    st.warning(risk_engine.DISCLAIMER)
    st.markdown(
        "- Detection is keyword and pattern based, so new or cleverly written scams can be missed.\n"
        "- Genuine messages that use words like \"urgent\" may be flagged by mistake.\n"
        "- Links are never visited, so the real content of a website is not checked.")

    show_ml_section()


# ---------------------------------------------------------------------------
# Sidebar navigation + page routing
# ---------------------------------------------------------------------------
with st.sidebar:
    st.markdown("<p class='pg-title' style='font-size:1.6rem'>PHISH <span>GUARD</span></p>",
                unsafe_allow_html=True)
    st.markdown("<p class='pg-tag'>Detect Threats. Stay Protected.</p>", unsafe_allow_html=True)
    st.radio("Navigation", PAGES, key="page")
    st.caption("Session history is kept only in memory and cleared when you close the tab.")

current_page = st.session_state["page"]
if current_page == "Home Dashboard":
    page_home()
elif current_page == "Email Scanner":
    page_email()
elif current_page == "URL Checker":
    page_url()
elif current_page == "Message Scanner":
    page_message()
elif current_page == "Analysis History":
    page_history()
else:
    page_about()
