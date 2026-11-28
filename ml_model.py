"""
ml_model.py - OPTIONAL basic machine learning classifier.

The main Phish Guard system is rule-based and does NOT need this file.
If scikit-learn is not installed, importing this file raises ImportError and
the app simply hides the ML section.

Method (beginner friendly):
    1. Load a CSV with two important columns: text, label ("safe" or "scam").
    2. Split the data into a training part and a testing part.
    3. TF-IDF turns each text into numbers (how important each word is).
    4. Naive Bayes learns from the training part.
    5. We measure accuracy, precision, recall, F1 and the confusion matrix
       on the testing part (data the model has never seen).

IMPORTANT: results depend completely on the dataset. The included
dataset/sample_data.csv is a tiny hand-written demo file, so its numbers are
NOT a real measure of accuracy. For real results, replace it with a proper,
properly sourced dataset (same column names) and cite the source.
"""

import os

import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score)
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB

DEFAULT_DATASET = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "dataset", "sample_data.csv")
POSITIVE_LABEL = "scam"


def train_and_evaluate(csv_path=DEFAULT_DATASET, test_size=0.3, seed=42):
    """
    Train the model and return a dictionary with the metrics.

    On any problem we return {"ok": False, "error": "..."} instead of crashing.
    """
    try:
        data = pd.read_csv(csv_path)
    except FileNotFoundError:
        return {"ok": False, "error": "Dataset file not found: " + str(csv_path)}
    except (pd.errors.ParserError, pd.errors.EmptyDataError, UnicodeDecodeError) as error:
        return {"ok": False, "error": "Could not read the dataset: " + str(error)}

    if "text" not in data.columns or "label" not in data.columns:
        return {"ok": False, "error": "The CSV needs 'text' and 'label' columns."}

    data = data.dropna(subset=["text", "label"])
    data["label"] = data["label"].astype(str).str.strip().str.lower()

    counts = data["label"].value_counts()
    if len(counts) < 2 or counts.min() < 4:
        return {"ok": False,
                "error": "Need at least 4 examples of both 'safe' and 'scam' to train."}

    x_train, x_test, y_train, y_test = train_test_split(
        data["text"], data["label"], test_size=test_size,
        random_state=seed, stratify=data["label"])

    vectorizer = TfidfVectorizer(lowercase=True, stop_words="english")
    x_train_numbers = vectorizer.fit_transform(x_train)
    x_test_numbers = vectorizer.transform(x_test)

    model = MultinomialNB()
    model.fit(x_train_numbers, y_train)
    predictions = model.predict(x_test_numbers)

    labels = ["safe", POSITIVE_LABEL]
    matrix = confusion_matrix(y_test, predictions, labels=labels)

    return {
        "ok": True,
        "error": "",
        "model": model,
        "vectorizer": vectorizer,
        "train_size": len(x_train),
        "test_size": len(x_test),
        "accuracy": accuracy_score(y_test, predictions),
        "precision": precision_score(y_test, predictions, pos_label=POSITIVE_LABEL, zero_division=0),
        "recall": recall_score(y_test, predictions, pos_label=POSITIVE_LABEL, zero_division=0),
        "f1": f1_score(y_test, predictions, pos_label=POSITIVE_LABEL, zero_division=0),
        "confusion_matrix": matrix.tolist(),
        "labels": labels,
    }


def predict_text(model, vectorizer, text):
    """Predict 'safe' or 'scam' for one text using a trained model."""
    numbers = vectorizer.transform([text])
    return str(model.predict(numbers)[0])
