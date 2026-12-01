"""PhishGuard analyzer: phishing URL classification and .eml forensics.

Public API
----------
analyze_url(url, model_path=None) -> dict
analyze_eml(source, file_name=None, model_path=None) -> dict
load_model(model_path=None) -> dict        # trains on first run if the file is missing
extract_url_features(url) -> dict          # the numeric vector fed to the model

Both analyzers return:
    {"target", "target_type", "scan_time_ms", "verdict", "confidence_pct",
     "risk_score", "model_note", "features": [{"name","value","status","reason"}],
     "extracted_urls": [...]}
Email results also carry "meta" and "attachments".

Honesty note: the baseline model is trained on a synthetic seed dataset that is
generated in this file. It demonstrates the pipeline. It has not been validated
against real-world phishing traffic.
"""
from __future__ import annotations

import ipaddress
import math
import random
import re
import threading
import time
from collections import Counter
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

from .errors import PhishScanError

__all__ = ["analyze_url", "analyze_eml", "load_model", "extract_url_features",
           "generate_seed_dataset", "FEATURE_NAMES", "DEFAULT_MODEL_PATH"]

DEFAULT_MODEL_PATH = Path(__file__).resolve().parent.parent / "data" / "phish_model.joblib"
MODEL_VERSION = 2
MAX_URL_LENGTH = 2048
MAX_EML_BYTES = 10 * 1024 * 1024
MAX_EMAIL_URLS = 40

# Verdict bands on the phishing probability (as a 0-100 risk score).
SAFE_BELOW = 35
PHISHING_FROM = 65
EMAIL_SAFE_BELOW = 25
EMAIL_PHISHING_FROM = 55

FEATURE_NAMES = [
    "url_length", "entropy", "ip_host", "subdomain_count", "at_symbol", "hyphen_density",
    "keyword_count", "https", "digit_ratio", "risky_tld", "brand_mismatch",
]

# --------------------------------------------------------------------------- #
# Pre-compiled regexes and lookup tables (built once at import time)
# --------------------------------------------------------------------------- #
_RE_WHITESPACE = re.compile(r"\s")
_RE_SCHEME = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):")
_RE_HOST_PORT_ONLY = re.compile(r"^[^/:?#]+:\d+(?:[/?#]|$)")
_RE_HOST_CHARS = re.compile(r"^[a-z0-9_\-.]+$")
_RE_NUMERIC_IP = re.compile(r"^(?:\d{8,10}|0x[0-9a-f]{6,8})$")
_RE_KEYWORDS = re.compile(
    r"login|log-in|signin|sign-in|verify|verification|secure|security|account|update|confirm|"
    r"banking|password|wallet|suspend|unlock|authenticate|billing|invoice|validate|recover|"
    r"credential|alert|kyc|otp"
)
_RE_URL_IN_TEXT = re.compile(r"https?://[^\s<>\"'\\^`{}|]+", re.I)
_RE_DOMAIN_IN_TEXT = re.compile(r"(?:https?://)?((?:[a-z0-9\-]+\.)+[a-z]{2,})", re.I)
_RE_AUTH_RESULT = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)
_RE_RECEIVED_SPF = re.compile(r"^\s*(pass|fail|softfail|neutral|none|permerror|temperror)", re.I)
_RE_TRAILING_PUNCT = re.compile(r"[.,;:!?)\]>]+$")

_URGENCY_TERMS = [
    "urgent", "immediately", "act now", "within 24 hours", "within 48 hours", "final notice",
    "last warning", "account will be suspended", "will be suspended", "will be closed",
    "unusual activity", "suspicious activity", "verify now", "expires today", "limited time",
    "immediate action", "failure to comply", "permanently locked", "unauthorized login",
]
_CREDENTIAL_TERMS = [
    "verify your account", "confirm your identity", "enter your password", "your password",
    "login credentials", "social security", "card number", "cvv", "one-time password", "otp",
    "pin number", "update your payment", "billing information", "bank account", "account number",
    "debit card", "net banking", "kyc", "sign in to your account", "click the link below",
    "re-enter", "security details",
]
_RE_URGENCY = re.compile("|".join(re.escape(t) for t in _URGENCY_TERMS), re.I)
_RE_CREDENTIAL = re.compile("|".join(r"\b" + re.escape(t) + r"\b" for t in _CREDENTIAL_TERMS), re.I)

_RISKY_TLDS = frozenset({
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "link", "zip", "work", "support",
    "loan", "icu", "buzz", "rest", "cam", "monster", "sbs", "cyou", "cfd",
})
_TWO_LABEL_SUFFIXES = frozenset({
    "co.in", "org.in", "net.in", "ac.in", "gov.in", "nic.in", "edu.in", "res.in",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp",
    "com.br", "com.cn", "com.cy", "co.za", "com.sg", "com.hk", "com.tr", "com.mx",
})
# brand token -> registrable second-level names that are genuinely that brand
_BRANDS = {
    "paypal": {"paypal"}, "google": {"google", "gmail", "youtube"}, "microsoft": {"microsoft", "live", "office", "outlook", "msn"},
    "apple": {"apple", "icloud"}, "amazon": {"amazon", "amazonaws", "amzn"}, "netflix": {"netflix"},
    "facebook": {"facebook", "fb", "meta"}, "instagram": {"instagram"}, "whatsapp": {"whatsapp"},
    "linkedin": {"linkedin"}, "dropbox": {"dropbox"}, "sbi": {"sbi"}, "hdfc": {"hdfcbank", "hdfc"},
    "hdfcbank": {"hdfcbank"}, "icici": {"icicibank", "icici"}, "icicibank": {"icicibank"},
    "paytm": {"paytm"}, "flipkart": {"flipkart"}, "irctc": {"irctc"}, "axisbank": {"axisbank"},
}
_BRAND_SUFFIXES = (r"secure|login|support|id|verify|account|online|pay|care|help|service|services|security|"
                   r"bank|banking|alert|alerts|update")
_BRAND_PATTERNS = {
    brand: re.compile(rf"^(?:{brand}(?:{_BRAND_SUFFIXES})?|(?:secure|my|login|verify|support|online|account|update){brand})\d*$")
    for brand in _BRANDS
}
_RISKY_ATTACHMENTS = frozenset({
    ".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".jar", ".lnk", ".iso", ".msi", ".ps1",
    ".html", ".htm", ".docm", ".xlsm", ".pptm", ".hta", ".com", ".pif",
})

_MODEL_LOCK = threading.Lock()
_MODEL_CACHE: dict[str, dict] = {}


# --------------------------------------------------------------------------- #
# URL parsing and feature extraction
# --------------------------------------------------------------------------- #
def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in Counter(text).values())


def registrable_domain(host: str) -> str:
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in _TWO_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return bool(_RE_NUMERIC_IP.match(host))


def _parse_url(raw) -> tuple[str, str, str, bool]:
    """Validate and normalize. Returns (normalized_url, host, scheme, scheme_was_assumed)."""
    if not isinstance(raw, str):
        raise PhishScanError("The URL must be text.")
    url = raw.strip()
    if not url:
        raise PhishScanError("Enter a URL to analyze.")
    if len(url) > MAX_URL_LENGTH:
        raise PhishScanError(f"The URL is longer than {MAX_URL_LENGTH} characters, which is too long to analyze.")
    if _RE_WHITESPACE.search(url):
        raise PhishScanError("The URL contains spaces or line breaks. Paste a single complete link.")

    assumed = False
    if url.startswith("//"):
        url = "http:" + url
        assumed = True
    elif "://" in url:
        scheme = url.split("://", 1)[0].lower()
        if scheme not in ("http", "https"):
            raise PhishScanError(f"Only http and https links can be analyzed (found '{scheme}').")
    else:
        m = _RE_SCHEME.match(url)
        if m and not _RE_HOST_PORT_ONLY.match(url):
            raise PhishScanError(f"Only http and https links can be analyzed (found '{m.group(1).lower()}:').")
        url = "http://" + url
        assumed = True

    try:
        parts = urlsplit(url)
        _ = parts.port  # raises ValueError on an invalid port
    except ValueError:
        raise PhishScanError("This URL is malformed. Check the address, brackets and port number.") from None

    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise PhishScanError("The URL has no hostname. Include a domain such as example.com.")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise PhishScanError("The hostname contains characters that cannot be used in a domain name.") from None
    if not _is_ip(host):
        if not _RE_HOST_CHARS.match(host) or ".." in host or host.startswith((".", "-")):
            raise PhishScanError(f"The hostname '{host}' is not valid.")
        if "." not in host:
            raise PhishScanError(f"The hostname '{host}' is not complete because it has no domain extension such as .com.")
    return url, host, parts.scheme.lower(), assumed


def _brand_mismatch(host: str) -> tuple[int, str]:
    if _is_ip(host):
        return 0, ""
    sld = registrable_domain(host).split(".")[0]
    tokens = [t for t in re.split(r"[.\-]", host) if t]
    for brand, legit_slds in _BRANDS.items():
        pattern = _BRAND_PATTERNS[brand]
        if any(pattern.match(t) for t in tokens) and sld not in legit_slds:
            return 1, brand
    return 0, ""


def _compute_features(url: str, host: str, scheme: str) -> dict[str, float]:
    parts = urlsplit(url)
    no_scheme = url.split("://", 1)[-1]
    ip_host = _is_ip(host)
    labels = host.split(".")
    if ip_host:
        subdomains = 0
    else:
        base = 3 if ".".join(labels[-2:]) in _TWO_LABEL_SUFFIXES else 2
        subdomains = max(0, len(labels) - base)
    host_len = max(len(host), 1)
    searchable = (host + parts.path + "?" + parts.query).lower()
    keywords = len(set(_RE_KEYWORDS.findall(searchable)))
    digits = sum(ch.isdigit() for ch in no_scheme)
    mismatch, _ = _brand_mismatch(host)
    return {
        "url_length": float(len(no_scheme)),
        "entropy": round(_shannon_entropy(no_scheme), 4),
        "ip_host": float(ip_host),
        "subdomain_count": float(subdomains),
        "at_symbol": float("@" in url),
        "hyphen_density": round(host.count("-") / host_len, 4),
        "keyword_count": float(keywords),
        "https": float(scheme == "https"),
        "digit_ratio": round(digits / max(len(no_scheme), 1), 4),
        "risky_tld": float(labels[-1] in _RISKY_TLDS and not ip_host),
        "brand_mismatch": float(mismatch),
    }


def extract_url_features(url: str) -> dict[str, float]:
    """Return the numeric feature vector for a URL. Raises PhishScanError on invalid input."""
    normalized, host, scheme, _ = _parse_url(url)
    return _compute_features(normalized, host, scheme)


def _explain(features: dict[str, float], host: str, assumed_scheme: bool) -> list[dict]:
    f = features
    brand = _brand_mismatch(host)[1]
    rows = []

    def add(name, value, status, reason):
        rows.append({"name": name, "value": value, "status": status, "reason": reason})

    n = int(f["url_length"])
    add("URL length", n, "ok" if n <= 54 else "warn" if n <= 75 else "danger",
        f"{n} characters. " + ("Within the normal range." if n <= 54 else
                               "Longer than most legitimate links." if n <= 75 else
                               "Very long. Attackers pad URLs to hide the real domain."))
    e = f["entropy"]
    add("Shannon entropy", round(e, 2), "ok" if e <= 4.0 else "warn" if e <= 4.6 else "danger",
        f"{e:.2f} bits per character. " + ("Looks like readable text." if e <= 4.0 else
                                          "Somewhat random." if e <= 4.6 else
                                          "Highly random, typical of generated tracking strings or throwaway domains."))
    add("IP address as host", bool(f["ip_host"]), "danger" if f["ip_host"] else "ok",
        "The link points to a raw IP address, so there is no brand or domain to verify." if f["ip_host"]
        else "The link uses a domain name.")
    s = int(f["subdomain_count"])
    add("Subdomain count", s, "ok" if s <= 1 else "warn" if s == 2 else "danger",
        f"{s} subdomain level(s). " + ("Normal." if s <= 1 else "Extra levels are sometimes used to place a trusted name in front of the real domain."
                                       if s == 2 else "Deep nesting is a common trick to push the real domain out of view."))
    add("At symbol in URL", bool(f["at_symbol"]), "danger" if f["at_symbol"] else "ok",
        "Browsers ignore everything before @, so the visible text can hide the real destination." if f["at_symbol"]
        else "No @ symbol present.")
    h = f["hyphen_density"]
    add("Hyphen density in host", round(h, 3), "ok" if h <= 0.05 else "warn" if h <= 0.12 else "danger",
        f"{h * 100:.1f}% of the hostname is hyphens. " + ("Normal." if h <= 0.05 else
                                                          "Several hyphens, often used to imitate a brand name." if h <= 0.12 else
                                                          "Heavy hyphenation, a common pattern in lookalike domains."))
    k = int(f["keyword_count"])
    add("Suspicious keywords", k, "ok" if k == 0 else "warn" if k == 1 else "danger",
        f"{k} sensitive word(s) such as login, verify or account found in the address. " +
        ("None found." if k == 0 else "One is common on real sites." if k == 1 else "Several together suggest an attempt to look like a security page."))
    https = bool(f["https"])
    add("HTTPS", https, "ok" if https else "warn",
        ("Encrypted connection. Note that many phishing sites also use HTTPS, so this alone does not mean the site is safe."
         if https else "No encryption" + (" (no scheme was given, so http was assumed)." if assumed_scheme else ".")
         + " Legitimate login pages almost always use HTTPS."))
    d = f["digit_ratio"]
    add("Digit ratio", round(d, 3), "ok" if d <= 0.10 else "warn" if d <= 0.25 else "danger",
        f"{d * 100:.1f}% of characters are digits. " + ("Normal." if d <= 0.10 else "Elevated." if d <= 0.25 else "Unusually high, typical of generated addresses."))
    tld = host.rsplit(".", 1)[-1]
    add("Risky top-level domain", bool(f["risky_tld"]), "warn" if f["risky_tld"] else "ok",
        f".{tld} is frequently abused because registration is cheap or free." if f["risky_tld"]
        else f".{tld} is not on the list of commonly abused extensions.")
    add("Brand name in unrelated domain", bool(f["brand_mismatch"]), "danger" if f["brand_mismatch"] else "ok",
        f"The hostname contains '{brand}' but the registered domain ({registrable_domain(host)}) does not belong to that brand."
        if f["brand_mismatch"] else "No well-known brand is imitated in the hostname.")
    return rows


# --------------------------------------------------------------------------- #
# Synthetic seed dataset
# --------------------------------------------------------------------------- #
_LEGIT_DOMAINS = [
    "google.com", "github.com", "wikipedia.org", "python.org", "stackoverflow.com", "microsoft.com", "apple.com",
    "amazon.com", "amazon.in", "bbc.co.uk", "nytimes.com", "reddit.com", "linkedin.com", "dropbox.com", "paypal.com",
    "netflix.com", "mozilla.org", "cloudflare.com", "medium.com", "npmjs.com", "pypi.org", "sbi.co.in", "hdfcbank.com",
    "icicibank.com", "irctc.co.in", "flipkart.com", "paytm.com", "gov.in", "nic.in", "iitb.ac.in", "gnauniversity.edu.in",
    "bbc.com", "theguardian.com", "who.int", "un.org", "zoom.us", "slack.com", "notion.so", "figma.com", "canva.com",
    "stripe.com", "shopify.com", "my-company.com", "open-source-guides.org", "real-estate-india.com", "state-bank-alumni.org",
    "tata.com", "infosys.com", "wipro.com", "coursera.org", "udemy.com", "khanacademy.org", "docker.com", "kubernetes.io",
    "aws.amazon.com", "cloud.google.com", "azure.microsoft.com", "developer.mozilla.org", "flask.palletsprojects.com",
]
_SUBS = ["www", "www", "www", "docs", "mail", "support", "blog", "accounts", "developer", "help", "m", "shop", "api", "news"]
_WORDS = ["about", "products", "pricing", "docs", "guide", "news", "article", "learn", "tutorial", "community",
          "events", "careers", "contact", "download", "release", "notes", "reference", "library", "stories",
          "design", "research", "papers", "courses", "team", "help-center", "getting-started", "how-to-install"]
_LEGIT_LOGIN_PATHS = ["login", "signin", "accounts/signin", "account/settings", "myaccount/login", "sign-in", "security/overview"]
_PHISH_KW = ["login", "signin", "verify", "secure", "account", "update", "confirm", "banking", "password", "wallet",
             "suspend", "unlock", "authenticate", "billing", "validate", "recover", "kyc", "alert"]
_PHISH_BRANDS = ["paypal", "sbi", "hdfcbank", "icici", "amazon", "microsoft", "apple", "netflix", "google", "facebook",
                 "instagram", "paytm", "flipkart", "linkedin", "irctc", "dropbox", "whatsapp"]
_PHISH_TLDS = ["xyz", "top", "tk", "ml", "ga", "click", "link", "work", "support", "icu", "buzz", "cam", "com", "net", "info", "online", "site", "in"]
_ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789"


def _rand_str(rng: random.Random, n: int, alphabet: str = _ALNUM) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def _legit_url(rng: random.Random) -> str:
    domain = rng.choice(_LEGIT_DOMAINS)
    add_sub = registrable_domain(domain) == domain and rng.random() < 0.7
    host = f"{rng.choice(_SUBS)}.{domain}" if add_sub else domain
    scheme = "https" if rng.random() < 0.92 else "http"
    roll = rng.random()
    if roll < 0.12:
        path = "/" + rng.choice(_LEGIT_LOGIN_PATHS)
    elif roll < 0.25:
        path = "/" + "/".join(rng.choice(_WORDS) for _ in range(rng.randint(3, 4))) + "-" + "-".join(rng.choice(_WORDS) for _ in range(3))
    elif roll < 0.4:
        path = ""
    else:
        path = "/" + "/".join(rng.choice(_WORDS) for _ in range(rng.randint(1, 3)))
        if rng.random() < 0.2:
            path += "/" + str(rng.randint(1, 99999))
        if rng.random() < 0.2:
            path += rng.choice([".html", ".php", ".aspx", ".pdf"])
    query = ""
    q = rng.random()
    if q < 0.15:
        query = f"?utm_source={rng.choice(['email', 'newsletter', 'twitter'])}&utm_campaign={_rand_str(rng, rng.randint(4, 10))}"
    elif q < 0.25:
        query = f"?id={rng.randint(1, 999999)}"
    elif q < 0.32:
        query = f"?token={_rand_str(rng, rng.randint(16, 32))}"
    elif q < 0.36:
        query = f"?q={rng.choice(_WORDS)}+{rng.choice(_WORDS)}&page={rng.randint(1, 20)}"
    return f"{scheme}://{host}{path}{query}"


def _phish_url(rng: random.Random) -> str:
    brand = rng.choice(_PHISH_BRANDS)
    kw1, kw2 = rng.choice(_PHISH_KW), rng.choice(_PHISH_KW)
    tld = rng.choice(_PHISH_TLDS)
    scheme = "https" if rng.random() < 0.35 else "http"
    evil = _rand_str(rng, rng.randint(5, 12), "abcdefghijklmnopqrstuvwxyz")
    tail = rng.choice(["", f"/{kw1}", f"/{kw1}/{kw2}.php", f"/{kw1}.html", f"/{brand}/{kw1}.php",
                       f"/{kw1}?session={_rand_str(rng, rng.randint(10, 32))}", f"/{kw1}/index.php?id={rng.randint(1000, 999999)}&token={_rand_str(rng, 20)}"])
    pattern = rng.randint(0, 8)
    if pattern == 0:
        return f"{scheme}://{kw1}-{brand}-{kw2}.{tld}{tail}"
    if pattern == 1:
        return f"{scheme}://{brand}.com.{evil}.{tld}{tail}"
    if pattern == 2:
        ip = ".".join(str(rng.randint(1, 254)) for _ in range(4))
        return f"http://{ip}{rng.choice(['', ':8080', ':8000'])}/{brand}/{kw1}.php"
    if pattern == 3:
        return f"{scheme}://{brand}.com@{evil}-{kw1}.{tld}{tail}"
    if pattern == 4:
        return f"{scheme}://{_rand_str(rng, rng.randint(8, 16))}.{tld}{tail or '/' + kw1 + '/' + kw2 + '.php'}"
    if pattern == 5:
        return f"{scheme}://{kw1}.{kw2}.{brand}.{evil}.{tld}{tail}"
    if pattern == 6:
        typo = brand.replace("a", "4", 1) if "a" in brand else brand.replace("o", "0", 1)
        return f"{scheme}://{typo}-{kw1}.{tld}{tail}"
    if pattern == 7:
        return f"{scheme}://secure-{brand}{rng.randint(1, 99)}.{tld}{tail}"
    return f"{scheme}://{brand}{kw1}.{evil}.{tld}{tail}"


def generate_seed_dataset(n_per_class: int = 1600, seed: int = 42) -> tuple[list[str], list[int]]:
    """Return (urls, labels) with label 1 for phishing. Entirely synthetic."""
    rng = random.Random(seed)
    urls = [_legit_url(rng) for _ in range(n_per_class)] + [_phish_url(rng) for _ in range(n_per_class)]
    labels = [0] * n_per_class + [1] * n_per_class
    return urls, labels


# --------------------------------------------------------------------------- #
# Model training, persistence and caching
# --------------------------------------------------------------------------- #
def _vectorize(urls: list[str]) -> np.ndarray:
    return np.array([[extract_url_features(u)[name] for name in FEATURE_NAMES] for u in urls], dtype=float)


def _train_model() -> dict:
    urls, labels = generate_seed_dataset()
    X, y = _vectorize(urls), np.array(labels)
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    holdout = RandomForestClassifier(n_estimators=120, min_samples_leaf=2, random_state=42, n_jobs=1, class_weight="balanced")
    holdout.fit(X_train, y_train)
    accuracy = float(holdout.score(X_test, y_test))
    final = RandomForestClassifier(n_estimators=120, min_samples_leaf=2, random_state=42, n_jobs=1, class_weight="balanced")
    final.fit(X, y)
    return {
        "version": MODEL_VERSION,
        "model": final,
        "feature_names": list(FEATURE_NAMES),
        "n_samples": int(len(y)),
        "synthetic_holdout_accuracy": round(accuracy * 100, 1),
        "dataset": "synthetic seed",
    }


def load_model(model_path: str | Path | None = None) -> dict:
    """Return the cached model bundle, loading or training it if needed (thread safe)."""
    path = Path(model_path) if model_path else DEFAULT_MODEL_PATH
    key = str(path.resolve())
    with _MODEL_LOCK:
        if key in _MODEL_CACHE:
            return _MODEL_CACHE[key]
        bundle = None
        if path.exists():
            try:
                candidate = joblib.load(path)
                if candidate.get("version") == MODEL_VERSION and candidate.get("feature_names") == FEATURE_NAMES:
                    bundle = candidate
            except Exception:
                bundle = None  # corrupt or incompatible file: retrain below
        if bundle is None:
            bundle = _train_model()
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                joblib.dump(bundle, path)
            except OSError:
                pass  # read-only location: keep the in-memory model
        _MODEL_CACHE[key] = bundle
        return bundle


def _model_note(bundle: dict) -> str:
    return (f"Baseline model: RandomForest trained on a synthetic seed dataset of {bundle['n_samples']} generated URLs "
            f"(accuracy {bundle['synthetic_holdout_accuracy']}% on a held-out part of that same synthetic data). "
            "It has not been validated on real-world phishing traffic, so treat the verdict as an indicator, not proof.")


def _verdict(risk: int, safe_below: int, phishing_from: int) -> str:
    return "Safe" if risk < safe_below else "Phishing" if risk >= phishing_from else "Suspicious"


def _confidence(risk: int) -> float:
    """Strength of the evidence for the leaning side, capped at 99 so the UI never claims certainty."""
    return round(float(min(99, max(risk, 100 - risk))), 1)


# --------------------------------------------------------------------------- #
# URL analysis
# --------------------------------------------------------------------------- #
def analyze_url(url: str, model_path: str | Path | None = None) -> dict:
    """Classify a URL. Model loading or first-run training is excluded from scan_time_ms."""
    normalized, host, scheme, assumed = _parse_url(url)
    bundle = load_model(model_path)
    started = time.perf_counter()
    features = _compute_features(normalized, host, scheme)
    vector = np.array([[features[name] for name in FEATURE_NAMES]], dtype=float)
    model = bundle["model"]
    phishing_index = list(model.classes_).index(1)
    probability = float(model.predict_proba(vector)[0][phishing_index])
    risk = int(round(probability * 100))
    explained = _explain(features, host, assumed)
    elapsed = (time.perf_counter() - started) * 1000.0
    return {
        "target": url.strip(),
        "target_type": "url",
        "scan_time_ms": round(elapsed, 3),
        "verdict": _verdict(risk, SAFE_BELOW, PHISHING_FROM),
        "confidence_pct": _confidence(risk),
        "risk_score": risk,
        "model_note": _model_note(bundle),
        "features": explained,
        "extracted_urls": [],
    }


# --------------------------------------------------------------------------- #
# Email analysis
# --------------------------------------------------------------------------- #
class _LinkCollector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self._href = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href.strip(), " ".join("".join(self._text).split())))
            self._href = None


def _header(msg, name: str) -> str:
    try:
        return " ".join(str(msg.get(name, "") or "").split())
    except Exception:
        return ""


def _addr_domain(header_value: str) -> tuple[str, str]:
    """Return (display_name, domain) of the first address in a header value."""
    try:
        pairs = getaddresses([header_value])
    except Exception:
        return "", ""
    for name, addr in pairs:
        if "@" in addr:
            return name.strip(), addr.rsplit("@", 1)[1].strip().lower().strip(">")
    return "", ""


def _part_text(part) -> str:
    try:
        return part.get_content()
    except Exception:
        try:
            payload = part.get_payload(decode=True) or b""
            return payload.decode(part.get_content_charset() or "utf-8", errors="replace")
        except Exception:
            return ""


def _read_source(source, file_name) -> tuple[bytes, str]:
    if isinstance(source, (bytes, bytearray)):
        if len(source) > MAX_EML_BYTES:
            raise PhishScanError("The email data is larger than 10 MB. Choose a smaller .eml file.")
        return bytes(source), file_name or "uploaded.eml"
    if isinstance(source, (str, Path)):
        path = Path(source)
        if not path.exists() or not path.is_file():
            raise PhishScanError(f"The file '{path.name}' could not be found.")
        if path.stat().st_size > MAX_EML_BYTES:
            raise PhishScanError("The email file is larger than 10 MB. Choose a smaller .eml file.")
        try:
            return path.read_bytes(), file_name or path.name
        except OSError as exc:
            raise PhishScanError(f"The file '{path.name}' could not be read: {exc.strerror or 'unknown error'}.") from None
    raise PhishScanError("Choose a .eml file to analyze.")


def _auth_results(msg) -> dict[str, str]:
    found: dict[str, list[str]] = {}
    for value in msg.get_all("Authentication-Results", []) or []:
        for mech, result in _RE_AUTH_RESULT.findall(str(value)):
            found.setdefault(mech.lower(), []).append(result.lower())
    results = {m: ("pass" if "pass" in r else r[0]) for m, r in found.items()}
    if "spf" not in results:
        m = _RE_RECEIVED_SPF.match(_header(msg, "Received-SPF"))
        if m:
            results["spf"] = m.group(1).lower()
    return results


def _guess_text_domain(text: str) -> str:
    m = _RE_DOMAIN_IN_TEXT.search(text or "")
    return m.group(1).lower() if m else ""


def analyze_eml(source, file_name: str | None = None, model_path: str | Path | None = None) -> dict:
    """Analyze an .eml file (path or raw bytes) and return the structured result."""
    raw, name = _read_source(source, file_name)
    if not raw.strip():
        raise PhishScanError("The email file is empty.")
    if b"\x00" in raw[:4096]:
        raise PhishScanError("This looks like a binary file, not a .eml email message.")
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw)
    except Exception:
        raise PhishScanError("The file could not be parsed as an email message.") from None
    if not any(msg.get(h) for h in ("From", "Subject", "Received", "Message-ID", "Date")):
        raise PhishScanError("This file is not a valid .eml message because no email headers (From, Subject, Date) were found.")

    bundle = load_model(model_path)
    started = time.perf_counter()
    features: list[dict] = []
    points = 0

    def add(name, value, status, reason, pts=0):
        nonlocal points
        features.append({"name": name, "value": value, "status": status, "reason": reason})
        points += pts

    from_header, reply_header, return_header = _header(msg, "From"), _header(msg, "Reply-To"), _header(msg, "Return-Path")
    from_name, from_domain = _addr_domain(from_header)
    _, reply_domain = _addr_domain(reply_header)
    _, return_domain = _addr_domain(return_header)
    from_reg = registrable_domain(from_domain) if from_domain else ""

    # 1. From vs Reply-To
    if not from_domain:
        add("From address", from_header or "missing", "warn", "The From header is missing or has no valid address.", 8)
    if not reply_domain:
        add("From vs Reply-To", "no Reply-To header", "ok", "Replies go back to the sender address.")
    elif registrable_domain(reply_domain) == from_reg:
        add("From vs Reply-To", f"{from_domain} / {reply_domain}", "ok", "Both addresses belong to the same domain.")
    else:
        add("From vs Reply-To", f"{from_domain} / {reply_domain}", "danger",
            "Replies would go to a different domain than the one shown as sender, a classic sign of spoofing.", 25)

    # 2. Return-Path
    if not return_header:
        add("Return-Path", "missing", "warn", "No Return-Path header was found, which is unusual for delivered mail.", 3)
    elif return_header.strip("<> ") == "":
        add("Return-Path", "<>", "ok", "Empty return path, which is normal for automated notices.")
    elif not return_domain:
        add("Return-Path", return_header, "warn", "The Return-Path is not a valid address.", 8)
    elif from_reg and registrable_domain(return_domain) != from_reg:
        add("Return-Path", return_domain, "warn",
            f"The bounce address domain ({return_domain}) differs from the sender domain ({from_domain}). "
            "Bulk-mail services do this legitimately, but spoofed mail does too.", 8)
    else:
        add("Return-Path", return_domain, "ok", "Return-Path belongs to the same registered domain as the sender.")

    # 3. Display name impersonation
    impersonated = ""
    lowered_name = from_name.lower()
    for brand, legit in _BRANDS.items():
        if re.search(rf"\b{brand}", lowered_name) and from_domain and from_reg.split(".")[0] not in legit:
            impersonated = brand
            break
    name_domain = _guess_text_domain(from_name)
    if impersonated:
        add("Display name", from_name, "danger",
            f"The display name mentions '{impersonated}' but the address domain is {from_domain}, which does not belong to that brand.", 15)
    elif name_domain and from_reg and registrable_domain(name_domain) != from_reg:
        add("Display name", from_name, "danger", f"The display name shows {name_domain} but the address is on {from_domain}.", 15)
    else:
        add("Display name", from_name or "none", "ok", "The display name does not imitate another brand or domain.")

    # 4. Authentication results
    auth = _auth_results(msg)
    auth_points = {"pass": 0, "fail": 15, "softfail": 8}
    for mech in ("spf", "dkim", "dmarc"):
        result = auth.get(mech)
        label = mech.upper()
        if result is None:
            add(label, "not reported", "warn", f"No {label} result is recorded in the headers, so the sender could not be verified.", 5)
        elif result == "pass":
            add(label, "pass", "ok", f"{label} passed, so the receiving server verified this check.")
        elif result in ("fail", "softfail"):
            add(label, result, "danger" if result == "fail" else "warn",
                f"{label} {result}ed. The message was not authorized by the domain it claims to come from." if result == "fail"
                else f"{label} softfail. The domain owner marked this sending source as not preferred.", auth_points[result])
        else:
            add(label, result, "warn", f"{label} returned '{result}', which does not confirm the sender.", 5)

    # 5. Body text, keywords, links, attachments
    subject = _header(msg, "Subject")
    text_chunks, link_pairs, attachments = [subject], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        if filename:
            ext = Path(str(filename)).suffix.lower()
            attachments.append({"name": str(filename), "risky": ext in _RISKY_ATTACHMENTS})
            continue
        ctype = part.get_content_type()
        if ctype in ("text/plain", "text/html"):
            body = _part_text(part)
            if ctype == "text/html":
                collector = _LinkCollector()
                try:
                    collector.feed(body)
                except Exception:
                    pass
                link_pairs.extend(collector.links)
                body = re.sub(r"<[^>]+>", " ", body)
            else:
                link_pairs.extend((u, "") for u in _RE_URL_IN_TEXT.findall(body))
            text_chunks.append(body)
    full_text = " ".join(text_chunks)

    urgency = sorted({m.lower() for m in _RE_URGENCY.findall(full_text)})
    cred = sorted({m.lower() for m in _RE_CREDENTIAL.findall(full_text)})
    add("Urgency language", len(urgency), "ok" if not urgency else "warn" if len(urgency) < 3 else "danger",
        "No pressure tactics found." if not urgency else "Found: " + ", ".join(urgency[:5]) + ". Phishing relies on urgency to stop people thinking.",
        min(15, 5 * len(urgency)))
    add("Credential harvesting language", len(cred), "ok" if not cred else "warn" if len(cred) < 3 else "danger",
        "No requests for sensitive details found." if not cred else "Found: " + ", ".join(cred[:5]) + ". Legitimate services do not ask for these by email.",
        min(20, 6 * len(cred)))

    risky_attachments = [a["name"] for a in attachments if a["risky"]]
    add("Attachments", len(attachments), "danger" if risky_attachments else "ok",
        "Executable or script-capable attachment: " + ", ".join(risky_attachments) + "." if risky_attachments
        else ("No attachments." if not attachments else "Attachments have ordinary file types."),
        20 if risky_attachments else 0)

    # 6. Links
    cleaned, seen = [], {}
    for href, text in link_pairs:
        href = _RE_TRAILING_PUNCT.sub("", href.strip())
        if not href.lower().startswith(("http://", "https://")):
            continue
        if href not in seen:
            seen[href] = []
            cleaned.append(href)
        if text and text not in seen[href]:
            seen[href].append(text)
    extracted, mismatches, max_url_risk = [], 0, 0
    for href in cleaned[:MAX_EMAIL_URLS]:
        texts = seen[href]
        try:
            result = analyze_url(href, model_path)
            verdict, risk, conf, note = result["verdict"], result["risk_score"], result["confidence_pct"], ""
            flagged = [f["name"] for f in result["features"] if f["status"] == "danger"]
            if verdict != "Safe" and flagged:
                note = "Flagged: " + ", ".join(flagged[:3])
        except PhishScanError as exc:
            verdict, risk, conf, note = "Unparseable", 0, 0.0, str(exc)
        mismatch, shown_domain = False, ""
        try:
            link_reg = registrable_domain(_parse_url(href)[1])
            for text in texts:
                text_domain = _guess_text_domain(text)
                if text_domain and registrable_domain(text_domain) != link_reg:
                    mismatch, shown_domain = True, text_domain
                    break
        except PhishScanError:
            pass
        if mismatch:
            mismatches += 1
            note = (note + "; " if note else "") + f"Link text shows {shown_domain} but the link goes elsewhere"
        max_url_risk = max(max_url_risk, risk)
        text = texts[0] if texts else ""
        extracted.append({"url": href, "anchor_text": text, "verdict": verdict, "risk_score": risk,
                          "confidence_pct": conf, "text_mismatch": mismatch, "notes": note})

    add("Links in message", len(extracted), "ok" if max_url_risk < SAFE_BELOW else "danger" if max_url_risk >= PHISHING_FROM else "warn",
        "No web links found." if not extracted else f"{len(extracted)} unique link(s) found. Highest URL risk score: {max_url_risk}.",
        round(0.35 * max_url_risk))
    add("Link text matches destination", mismatches == 0, "danger" if mismatches else "ok",
        f"{mismatches} link(s) display one address but open another." if mismatches else "Displayed link text agrees with where each link goes.",
        min(20, 20 * mismatches))

    risk_score = int(min(100, points))
    elapsed = (time.perf_counter() - started) * 1000.0
    return {
        "target": name,
        "target_type": "email",
        "scan_time_ms": round(elapsed, 3),
        "verdict": _verdict(risk_score, EMAIL_SAFE_BELOW, EMAIL_PHISHING_FROM),
        "confidence_pct": _confidence(risk_score),
        "risk_score": risk_score,
        "model_note": ("Email verdict comes from rule-based header and content scoring. Links inside the email are scored by the baseline "
                       "URL model, which is trained on a synthetic seed dataset and has not been validated on real-world phishing traffic."),
        "features": features,
        "extracted_urls": extracted,
        "meta": {"from": from_header, "reply_to": reply_header, "return_path": return_header,
                 "subject": subject, "date": _header(msg, "Date"), "to": _header(msg, "To")},
        "attachments": attachments,
    }
