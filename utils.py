"""
utils.py - Small helper functions shared by several modules.

Contains:
    clean_text()       - makes any input a safe, trimmed string
    find_phrases()     - finds which phrases from a list appear in a text
    run_phrase_rules() - checks a text against a list of rules
    load_csv_rows()    - reads a CSV file (file handling + exception handling)
"""

import csv

import risk_engine


def clean_text(value):
    """Return a trimmed string. None or non-text values become ''."""
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    return value.strip()


def find_phrases(text, phrases):
    """Return the list of phrases (from 'phrases') found inside 'text'."""
    found = []
    lowered = text.lower()
    for phrase in phrases:
        if phrase in lowered:
            found.append(phrase)
    return found


def run_phrase_rules(text, rules):
    """
    Check the text against many rules.

    Each rule is a tuple: (indicator_key, list_of_phrases, explanation).
    For every rule that matches, one indicator is created.
    """
    indicators = []
    for key, phrases, explanation in rules:
        matches = find_phrases(text, phrases)
        if matches:
            shown = ", ".join('"' + word + '"' for word in matches[:3])
            indicators.append(
                risk_engine.make_indicator(key, explanation + " Found: " + shown + ".")
            )
    return indicators


def load_csv_rows(path):
    """
    Read a CSV file and return (rows, error_message).

    rows is a list of dictionaries (one per line). If the file is missing or
    broken we return an empty list and a message instead of crashing.
    """
    rows = []
    try:
        with open(path, newline="", encoding="utf-8") as file:
            reader = csv.DictReader(file)
            for row in reader:
                rows.append(row)
    except FileNotFoundError:
        return [], "File not found: " + str(path)
    except (OSError, csv.Error, UnicodeDecodeError) as error:
        return [], "Could not read file: " + str(error)
    return rows, ""
