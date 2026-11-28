"""
url_checker.py - Analyses a web address (URL) for suspicious patterns.

IMPORTANT SAFETY RULE: this module NEVER opens, downloads or visits a URL.
It only looks at the TEXT of the address using urllib.parse and regular
expressions.

Also remember: HTTPS alone does not prove a site is safe, and HTTP alone does
not prove it is phishing. That is why "no_https" is only worth a few points.
"""

import re
from urllib.parse import urlparse

import keywords
import risk_engine
import utils

# Regular expression: four numbers separated by dots, e.g. 192.168.1.1
IP_PATTERN = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

# Regular expression to find links inside a longer text
URL_PATTERN = re.compile(r"(https?://[^\s<>\"']+|www\.[^\s<>\"']+)", re.IGNORECASE)

MAX_URL_INPUT = 2048      # refuse absurdly long input
LONG_URL_LIMIT = 75       # URLs longer than this get a warning
SUBDOMAIN_LIMIT = 3       # this many subdomains (or more) get a warning

# Indicators that are serious enough to flag a link found inside a text
SERIOUS_KEYS = [
    "ip_url", "at_symbol", "url_shortener", "brand_misleading",
    "punycode", "suspicious_words", "many_subdomains",
]


def find_urls(text):
    """Find all links inside a piece of text and return them as a list."""
    urls = []
    for match in URL_PATTERN.findall(text):
        url = match.rstrip(".,;:!?)]}")
        if url != "" and url not in urls:
            urls.append(url)

    # Short links are often written without "http://", e.g. bit.ly/abc
    for shortener in keywords.URL_SHORTENERS:
        pattern = re.escape(shortener) + r"/[^\s<>\"']+"
        for match in re.findall(pattern, text, re.IGNORECASE):
            url = match.rstrip(".,;:!?)]}")
            already_found = False
            for existing in urls:
                if url in existing:
                    already_found = True
            if not already_found:
                urls.append(url)
    return urls


def validate_url(raw_url):
    """
    Check that the input really looks like a URL.

    Returns (ok, error_message, info). 'info' is a dictionary with the
    parts of the URL when ok is True.
    """
    url = utils.clean_text(raw_url)

    if url == "":
        return False, "Please enter a URL.", {}
    if len(url) > MAX_URL_INPUT:
        return False, "The URL is too long to analyse.", {}
    if " " in url or "\n" in url or "\t" in url:
        return False, "A URL cannot contain spaces or line breaks.", {}

    lowered = url.lower()
    for scheme in keywords.UNSAFE_SCHEMES:
        if lowered.startswith(scheme):
            return False, "This is not a normal web address (unsafe type: " + scheme + ").", {}

    # If the user forgot "https://", add it ONLY for parsing purposes
    had_scheme = "://" in url
    if had_scheme:
        parse_target = url
    else:
        parse_target = "https://" + url

    try:
        parsed = urlparse(parse_target)
        host = parsed.hostname
        parsed.port  # reading the port raises ValueError if it is invalid
    except ValueError:
        return False, "This does not look like a valid URL.", {}

    if parsed.scheme not in ("http", "https", "ftp"):
        return False, "Only http, https and ftp addresses are supported.", {}
    if host is None or host == "":
        return False, "No website name (domain) was found in the URL.", {}
    if "." not in host or ".." in host or host.startswith(".") or host.endswith("."):
        return False, "The website name does not look valid (example: www.example.com).", {}
    if re.match(r"^[\w.-]+$", host) is None:
        return False, "The website name contains invalid characters.", {}

    path_and_query = parsed.path
    if parsed.query != "":
        path_and_query = path_and_query + "?" + parsed.query

    info = {
        "url": url,
        "scheme": parsed.scheme if had_scheme else "(not given)",
        "had_scheme": had_scheme,
        "netloc": parsed.netloc,
        "host": host.lower(),
        "path": path_and_query,
        "length": len(url),
    }
    return True, "", info


def get_registered_domain(host):
    """
    Return the main domain part: 'login.paypal.com' -> 'paypal.com'.
    Endings such as com.pk need three parts: 'www.hbl.com.pk' -> 'hbl.com.pk'.
    """
    labels = host.split(".")
    if len(labels) >= 3 and labels[-2] in keywords.SECOND_LEVEL_DOMAINS and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def check_url_indicators(info):
    """Look for suspicious signs in the URL parts. Returns a list of indicators."""
    indicators = []
    host = info["host"]
    is_ip = IP_PATTERN.match(host) is not None

    # 1. IP address instead of a domain name
    if is_ip:
        indicators.append(risk_engine.make_indicator(
            "ip_url",
            "The address uses an IP number (" + host + ") instead of a normal domain "
            "name. Genuine companies almost always use their own domain."))

    # 2. @ symbol before the host: the real destination is AFTER the @
    if "@" in info["netloc"]:
        indicators.append(risk_engine.make_indicator(
            "at_symbol",
            "The address contains '@'. Everything before the @ is ignored by the "
            "browser, so it can be used to disguise the real website."))

    # 3. HTTP instead of HTTPS (only if the user typed the scheme)
    if info["scheme"] == "http":
        indicators.append(risk_engine.make_indicator(
            "no_https",
            "The connection is plain HTTP (not encrypted). This alone does not prove "
            "phishing, but sensitive pages should use HTTPS."))

    if not is_ip:
        # 4. Too many subdomains (ignore a leading 'www')
        labels = host.split(".")
        subdomains = labels[:-2]
        if "www" in subdomains:
            subdomains.remove("www")
        if len(subdomains) >= SUBDOMAIN_LIMIT:
            indicators.append(risk_engine.make_indicator(
                "many_subdomains",
                "The address has " + str(len(subdomains)) + " subdomains. Scammers pile up "
                "subdomains to hide the real domain."))

        # 5. Punycode (look-alike characters)
        if "xn--" in host:
            indicators.append(risk_engine.make_indicator(
                "punycode",
                "The domain uses punycode (xn--), which can hide look-alike "
                "characters that imitate a real website."))

        # 6. Well-known brand inside the host but NOT the real domain
        registered = get_registered_domain(host)
        for brand in keywords.KNOWN_BRANDS:
            if brand in host and brand not in registered:
                indicators.append(risk_engine.make_indicator(
                    "brand_misleading",
                    "The name '" + brand + "' appears in the address, but the real "
                    "domain is '" + registered + "'. This is a common impersonation trick."))
                break

    # 7. URL shortener
    if host in keywords.URL_SHORTENERS:
        indicators.append(risk_engine.make_indicator(
            "url_shortener",
            "This is a shortened link, so the real destination is hidden."))

    # 8. Unusual length
    if info["length"] > LONG_URL_LIMIT:
        indicators.append(risk_engine.make_indicator(
            "long_url",
            "The URL is " + str(info["length"]) + " characters long. Very long URLs "
            "are often used to hide the real destination."))

    # 9. Suspicious words in the host or the path
    search_text = (host + info["path"]).lower()
    words_found = utils.find_phrases(search_text, keywords.SUSPICIOUS_URL_WORDS)
    if words_found:
        shown = ", ".join('"' + word + '"' for word in words_found[:4])
        indicators.append(risk_engine.make_indicator(
            "suspicious_words",
            "The address contains words often used in phishing pages: " + shown + "."))

    # 10. Suspicious symbols
    symbol_problems = []
    if host.count("-") >= 3:
        symbol_problems.append("many hyphens in the domain")
    if info["url"].count("%") >= 3:
        symbol_problems.append("lots of encoded (%) characters")
    if "//" in info["path"]:
        symbol_problems.append("double slashes in the path")
    if symbol_problems:
        indicators.append(risk_engine.make_indicator(
            "suspicious_symbols",
            "The address has unusual symbols: " + ", ".join(symbol_problems) + "."))

    return indicators


def analyze_url(raw_url):
    """Main function: validate the URL, check it, and return the result."""
    ok, error, info = validate_url(raw_url)
    if not ok:
        return risk_engine.error_result(error)

    indicators = check_url_indicators(info)
    result = risk_engine.build_result("URL", indicators)
    result["details"] = {
        "Scheme": info["scheme"],
        "Domain / host": info["host"],
        "Path and query": info["path"] if info["path"] != "" else "(none)",
        "Length": info["length"],
    }
    return result


def get_suspicious_links(text):
    """
    Find links inside an email/message and return the suspicious ones.

    Each item is a dictionary: url, score, reasons (list of readable names).
    """
    flagged = []
    for url in find_urls(text):
        result = analyze_url(url)
        if not result["valid"]:
            continue
        reasons = []
        serious = False
        for indicator in result["indicators"]:
            reasons.append(indicator["label"])
            if indicator["key"] in SERIOUS_KEYS:
                serious = True
        if serious or result["score"] >= 25:
            flagged.append({"url": url, "score": result["score"], "reasons": reasons})
    return flagged
