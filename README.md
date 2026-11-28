# PHISH GUARD – Scam and Phishing Detection System
*Detect Threats. Stay Protected.*

Programming Fundamentals semester project (Python + Streamlit).

| Member | Role | Student ID |
|---|---|---|
| Muhammad Khurram Siddiqui | Group Leader | F26BAI042 |
| Ibad Ur Rehaman Khan | Member | F26BAI049 |
| Syed Saqib | Member | F26BAI039 |

Phish Guard checks **emails, text messages and URLs** for common phishing/scam warning signs, gives a **risk score out of 100**, a **category** (Low / Medium / High) and **explains every reason**. It uses simple rule-based heuristics, so it **cannot catch every scam**; a low score never guarantees that something is genuine. URLs are analysed as text only and are **never opened**.

## Run it (VS Code)
1. Install Python 3.10+ and open the `Phish_Guard` folder in VS Code.
2. Open a terminal (Ctrl + `) and create a virtual environment (recommended):
   - Windows: `python -m venv venv` then `venv\Scripts\activate`
   - Mac/Linux: `python3 -m venv venv` then `source venv/bin/activate`
3. Install packages: `pip install -r requirements.txt`
4. Start the app: `streamlit run app.py` (it opens in your browser at http://localhost:8501)
5. Run the automated tests: `python -m pytest tests -v`

## Folder structure
```
Phish_Guard/
├── app.py              Streamlit interface (6 pages)
├── email_scanner.py    Email analysis
├── url_checker.py      URL validation + analysis (urllib.parse, regex)
├── message_scanner.py  SMS / WhatsApp message analysis
├── risk_engine.py      Weights, score, categories, recommendations
├── keywords.py         All phrase/word lists
├── utils.py            Shared helpers (text cleaning, CSV reading)
├── samples.py          One-click test samples
├── ml_model.py         OPTIONAL TF-IDF + Naive Bayes experiment
├── requirements.txt
├── .streamlit/config.toml   Dark theme colours
├── dataset/sample_data.csv  Small hand-written demo dataset
├── tests/test_detection.py  Automated tests (pytest)
├── assets/
└── docs/               Report, flowchart, architecture, slides, viva, code guide
```

## How scoring works
Each indicator has points in `risk_engine.INDICATOR_WEIGHTS` (e.g. urgent language 15, password request 25, IP-based URL 20). Each indicator counts **once**, the total is capped at **100**, then: 0–29 SAFE/LOW, 30–59 SUSPICIOUS/MEDIUM, 60–100 HIGH. Weights and `THRESHOLDS` are plain dictionaries – easy to change.

## Privacy
History stores only: input type, score, category, date/time – **never** the email or message text – and lives only in the browser session.

## Optional machine learning
`ml_model.py` trains TF-IDF + Naive Bayes on `dataset/sample_data.csv` (train/test split; accuracy, precision, recall, F1, confusion matrix). The included dataset is a **tiny hand-written demo**, so the numbers do **not** represent real-world accuracy. For a real evaluation, use a properly sourced public dataset with `text` and `label` (`safe`/`scam`) columns and cite it. The app works without scikit-learn.

## Honest limitations
Keyword rules can miss new scams and can flag genuine urgent emails. Links are never visited, so website content is not checked.
