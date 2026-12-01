"""Tests for core/phish_analyzer.py: model lifecycle, URL verdicts, .eml analysis and invalid inputs."""
from email.message import EmailMessage
from pathlib import Path

import joblib
import numpy as np
import pytest

from core import phish_analyzer as pa
from core.errors import PhishScanError, ScanError
from core.phish_analyzer import analyze_eml, analyze_url, extract_url_features, load_model

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
RESULT_KEYS = {"target", "target_type", "scan_time_ms", "verdict", "confidence_pct", "risk_score",
               "model_note", "features", "extracted_urls"}
VERDICTS = {"Safe", "Suspicious", "Phishing"}

SAFE_URLS = [
    "https://www.google.com/",
    "https://github.com/pallets/flask",
    "https://docs.python.org/3/library/email.html",
    "https://accounts.google.com/signin",
    "https://www.sbi.co.in/web/personal-banking",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://www.amazon.in/gp/css/order-history?ref=nav_youraccount_orders",
    "https://stackoverflow.com/questions/11227809/why-is-processing-a-sorted-array-faster",
    "https://www.paypal.com/signin",
    "https://mail.google.com/mail/u/0/#inbox",
    "https://www.irctc.co.in/nget/train-search",
    "https://learn.microsoft.com/en-us/azure/active-directory/",
]
PHISHING_URLS = [
    "http://secure-sbi-login-verify.top/account/update.php?session=a8f3k2j9d0s1",
    "http://203.0.113.45/paypal/login.php",
    "http://paypal.com@evil-site.xyz/verify",
    "https://paypal.com.account-verify.tk/signin",
    "http://hdfcbank-netbanking-kyc-update.xyz/login",
    "https://amazon-billing-alert.icu/confirm?id=88271",
    "http://paypa1-secure.top/",
    "https://login.microsoft.com.security-check.work/auth/validate",
    "http://apple-id-unlock-support.click/verify/account",
    "http://192.168.4.12:8080/icici/kyc.php",
    "https://netflix-account-update.online/billing/validate.html",
    "http://bit.ly-secure.xyz/g8x2",
]


@pytest.fixture(scope="session")
def model_path(tmp_path_factory):
    """One trained model for the whole session, stored outside the project's data folder."""
    path = tmp_path_factory.mktemp("model") / "phish_model.joblib"
    load_model(path)
    return path


# --------------------------------------------------------------------------- #
# Model lifecycle
# --------------------------------------------------------------------------- #
def test_model_is_trained_and_saved_when_missing(tmp_path):
    path = tmp_path / "nested" / "phish_model.joblib"
    assert not path.exists()
    bundle = load_model(path)
    assert path.exists()
    assert bundle["feature_names"] == pa.FEATURE_NAMES
    assert bundle["dataset"] == "synthetic seed"
    assert bundle["n_samples"] == 3200


def test_model_is_cached_in_memory_after_first_load(tmp_path):
    path = tmp_path / "m.joblib"
    first = load_model(path)
    path.unlink()  # a cache hit must not need the file again
    assert load_model(path) is first
    assert not path.exists()


def test_saved_model_is_reused_on_a_fresh_process(tmp_path):
    path = tmp_path / "m.joblib"
    bundle = load_model(path)
    pa._MODEL_CACHE.clear()  # simulate a restart
    reloaded = load_model(path)
    assert reloaded is not bundle
    assert reloaded["n_samples"] == bundle["n_samples"]
    sample = np.array([[60.0, 4.8, 0.0, 3.0, 0.0, 0.2, 3.0, 0.0, 0.1, 1.0, 1.0]])
    assert np.allclose(reloaded["model"].predict_proba(sample), bundle["model"].predict_proba(sample))


def test_corrupt_model_file_triggers_retraining(tmp_path):
    path = tmp_path / "m.joblib"
    path.write_bytes(b"this is not a joblib file")
    bundle = load_model(path)
    assert bundle["n_samples"] == 3200
    assert joblib.load(path)["version"] == pa.MODEL_VERSION  # overwritten with a valid model


def test_model_note_discloses_synthetic_training_data(model_path):
    note = analyze_url("https://www.google.com/", model_path)["model_note"].lower()
    assert "synthetic" in note and "not been validated" in note


# --------------------------------------------------------------------------- #
# URL analysis
# --------------------------------------------------------------------------- #
def test_url_result_matches_contract(model_path):
    result = analyze_url("http://secure-login-verify.top/account", model_path)
    assert set(result) == RESULT_KEYS
    assert result["target"] == "http://secure-login-verify.top/account"
    assert result["target_type"] == "url"
    assert result["verdict"] in VERDICTS
    assert 0 <= result["risk_score"] <= 100
    assert 50.0 <= result["confidence_pct"] <= 99.0
    assert result["scan_time_ms"] > 0
    assert result["extracted_urls"] == []
    assert len(result["features"]) == len(pa.FEATURE_NAMES)
    for row in result["features"]:
        assert set(row) == {"name", "value", "status", "reason"}
        assert row["status"] in {"ok", "warn", "danger"}
        assert row["reason"]


@pytest.mark.parametrize("url", SAFE_URLS)
def test_known_safe_urls(url, model_path):
    result = analyze_url(url, model_path)
    assert result["verdict"] == "Safe", f"{url} scored {result['risk_score']}"


@pytest.mark.parametrize("url", PHISHING_URLS)
def test_known_phishing_urls(url, model_path):
    result = analyze_url(url, model_path)
    assert result["verdict"] == "Phishing", f"{url} scored {result['risk_score']}"


def test_accuracy_on_fresh_synthetic_data_with_a_different_seed(model_path):
    """Generalization inside the synthetic distribution only. It says nothing about real traffic."""
    urls, labels = pa.generate_seed_dataset(n_per_class=300, seed=7)
    model = load_model(model_path)["model"]
    predictions = model.predict(pa._vectorize(urls))
    accuracy = float(np.mean(predictions == np.array(labels)))
    assert accuracy >= 0.95, f"accuracy was {accuracy:.3f}"


def test_phishing_scores_higher_than_safe_for_every_pair(model_path):
    safe_max = max(analyze_url(u, model_path)["risk_score"] for u in SAFE_URLS)
    phish_min = min(analyze_url(u, model_path)["risk_score"] for u in PHISHING_URLS)
    assert phish_min > safe_max


def test_breakdown_explains_why_a_url_was_flagged(model_path):
    rows = {r["name"]: r for r in analyze_url("http://paypal.com@evil-site.xyz/verify", model_path)["features"]}
    assert rows["At symbol in URL"]["status"] == "danger"
    assert rows["HTTPS"]["status"] == "warn"
    assert rows["Risky top-level domain"]["status"] == "warn"
    assert rows["Suspicious keywords"]["value"] == 1


def test_repeat_scans_are_fast_after_model_is_loaded(model_path):
    analyze_url("https://www.google.com/", model_path)
    times = sorted(analyze_url("https://www.google.com/", model_path)["scan_time_ms"] for _ in range(20))
    assert times[len(times) // 2] < 50.0


def test_url_without_scheme_is_analyzed_and_noted(model_path):
    result = analyze_url("secure-login-verify.top/account", model_path)
    https_row = next(r for r in result["features"] if r["name"] == "HTTPS")
    assert https_row["value"] is False and "http was assumed" in https_row["reason"]


def test_surrounding_whitespace_is_ignored(model_path):
    assert analyze_url("  https://www.google.com/  \n", model_path)["verdict"] == "Safe"


# --------------------------------------------------------------------------- #
# Feature extraction
# --------------------------------------------------------------------------- #
def test_shannon_entropy_values():
    assert pa._shannon_entropy("aaaa") == 0.0
    assert pa._shannon_entropy("abcd") == pytest.approx(2.0)
    assert pa._shannon_entropy("") == 0.0
    assert pa._shannon_entropy("x9Kq2Zp7Wm") > pa._shannon_entropy("aaaaabbbbb")


def test_feature_values_for_a_known_url():
    f = extract_url_features("http://login.secure.paypal-verify.example.tk/signin")
    assert f["https"] == 0.0 and f["at_symbol"] == 0.0 and f["ip_host"] == 0.0
    assert f["subdomain_count"] == 3.0
    assert f["risky_tld"] == 1.0
    assert f["keyword_count"] == 4.0  # login, secure, verify, signin
    assert f["hyphen_density"] == pytest.approx(1 / len("login.secure.paypal-verify.example.tk"), abs=1e-3)


@pytest.mark.parametrize("url,expected", [
    ("http://192.168.0.1/login", 1.0), ("http://[2001:db8::1]/a", 1.0), ("http://3232235777/x", 1.0),
    ("https://example.com", 0.0),
])
def test_ip_as_host_detection(url, expected):
    assert extract_url_features(url)["ip_host"] == expected


@pytest.mark.parametrize("url,expected", [
    ("https://example.com", 0.0), ("https://www.example.com", 1.0), ("https://a.b.c.example.com", 3.0),
    ("https://example.co.in", 0.0), ("https://www.example.co.in", 1.0), ("http://10.0.0.1", 0.0),
])
def test_subdomain_counting_handles_two_label_suffixes(url, expected):
    assert extract_url_features(url)["subdomain_count"] == expected


def test_userinfo_does_not_hide_the_real_host():
    f = extract_url_features("https://www.paypal.com@evil.example.xyz/")
    assert f["at_symbol"] == 1.0 and f["risky_tld"] == 1.0 and f["brand_mismatch"] == 0.0


def test_brand_mismatch_flags_lookalikes_but_not_real_brands():
    assert extract_url_features("https://paypal-login.example.tk/")["brand_mismatch"] == 1.0
    assert extract_url_features("https://paypal.com.evil.tk/")["brand_mismatch"] == 1.0
    assert extract_url_features("https://www.paypal.com/signin")["brand_mismatch"] == 0.0
    assert extract_url_features("https://www.sbi.co.in/")["brand_mismatch"] == 0.0
    assert extract_url_features("https://pineapple.com/")["brand_mismatch"] == 0.0


def test_regexes_are_compiled_once_at_import_time():
    import re
    for name in ("_RE_KEYWORDS", "_RE_URL_IN_TEXT", "_RE_AUTH_RESULT", "_RE_URGENCY", "_RE_CREDENTIAL", "_RE_HOST_CHARS"):
        assert isinstance(getattr(pa, name), re.Pattern)


# --------------------------------------------------------------------------- #
# Invalid URL input
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("bad", [
    "", "   ", None, 123, "http://", "https:///path", "http://exa mple.com", "http://example.com/a b",
    "javascript:alert(1)", "ftp://example.com/file", "mailto:someone@example.com", "data:text/html,<h1>x</h1>",
    "http://localhost", "http://.com", "http://-bad-.com", "http://[::1", "http://example.com:99999",
    "http://exa$mple.com", "x" * 3000,
])
def test_invalid_urls_raise_plain_english_errors(bad, model_path):
    with pytest.raises(PhishScanError) as excinfo:
        analyze_url(bad, model_path)
    message = str(excinfo.value)
    assert message and message[0].isupper() and message.endswith((".", "?"))
    assert "Traceback" not in message and "Error(" not in message


def test_phish_scan_error_is_a_scan_error():
    assert issubclass(PhishScanError, ScanError)


# --------------------------------------------------------------------------- #
# .eml analysis: the two sample messages
# --------------------------------------------------------------------------- #
def _status(result, name):
    return next(r for r in result["features"] if r["name"] == name)["status"]


def test_phishing_sample_email(model_path):
    result = analyze_eml(SAMPLES / "phishing_bank_alert.eml", model_path=model_path)
    assert set(result) >= RESULT_KEYS and result["target_type"] == "email"
    assert result["target"] == "phishing_bank_alert.eml"
    assert result["verdict"] == "Phishing" and result["risk_score"] >= 55
    for check in ("From vs Reply-To", "Display name", "SPF", "DMARC", "Urgency language",
                  "Credential harvesting language", "Link text matches destination"):
        assert _status(result, check) == "danger", check
    assert _status(result, "DKIM") == "warn"
    assert len(result["extracted_urls"]) == 2
    assert all(u["verdict"] == "Phishing" for u in result["extracted_urls"])
    assert any(u["text_mismatch"] for u in result["extracted_urls"])
    assert result["meta"]["subject"].startswith("URGENT")
    assert "synthetic" in result["model_note"].lower()


def test_legitimate_newsletter_email(model_path):
    result = analyze_eml(SAMPLES / "legit_newsletter.eml", model_path=model_path)
    assert result["verdict"] == "Safe" and result["risk_score"] < 25
    assert all(r["status"] == "ok" for r in result["features"]), [r for r in result["features"] if r["status"] != "ok"]
    assert len(result["extracted_urls"]) == 4
    assert all(u["verdict"] == "Safe" and not u["text_mismatch"] for u in result["extracted_urls"])
    assert result["attachments"] == []


def test_email_accepts_raw_bytes_and_custom_name(model_path):
    raw = (SAMPLES / "legit_newsletter.eml").read_bytes()
    result = analyze_eml(raw, file_name="forwarded.eml", model_path=model_path)
    assert result["target"] == "forwarded.eml" and result["verdict"] == "Safe"


def test_phishing_email_scores_higher_than_legit_email(model_path):
    bad = analyze_eml(SAMPLES / "phishing_bank_alert.eml", model_path=model_path)["risk_score"]
    good = analyze_eml(SAMPLES / "legit_newsletter.eml", model_path=model_path)["risk_score"]
    assert bad - good >= 50


# --------------------------------------------------------------------------- #
# .eml analysis: constructed messages for individual checks
# --------------------------------------------------------------------------- #
def make_eml(text="Hello.", html=None, attachments=(), **headers) -> bytes:
    msg = EmailMessage()
    defaults = {"From": "Alice <alice@example.com>", "To": "bob@example.net", "Subject": "Hello", "Date": "Mon, 16 Nov 2026 10:00:00 +0000"}
    for key, value in {**defaults, **headers}.items():
        if value is not None:
            msg[key.replace("_", "-")] = value
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")
    for name, data in attachments:
        msg.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return msg.as_bytes()


def test_minimal_message_without_links_or_auth_is_handled(model_path):
    result = analyze_eml(make_eml(), model_path=model_path)
    assert result["extracted_urls"] == []
    assert _status(result, "SPF") == "warn"  # not reported is a caution, not a crash
    assert result["verdict"] in VERDICTS


def test_reply_to_mismatch_is_detected(model_path):
    result = analyze_eml(make_eml(Reply_To="helpdesk@totally-different.org"), model_path=model_path)
    assert _status(result, "From vs Reply-To") == "danger"
    same = analyze_eml(make_eml(Reply_To="support@mail.example.com"), model_path=model_path)
    assert _status(same, "From vs Reply-To") == "ok"


def test_return_path_anomaly_is_a_caution_not_a_verdict_on_its_own(model_path):
    result = analyze_eml(make_eml(Return_Path="<bounce@mailer.other-domain.net>"), model_path=model_path)
    assert _status(result, "Return-Path") == "warn"
    assert _status(analyze_eml(make_eml(Return_Path="<>"), model_path=model_path), "Return-Path") == "ok"


@pytest.mark.parametrize("results,expected", [
    ("mx.example.net; spf=pass; dkim=pass; dmarc=pass", ("ok", "ok", "ok")),
    ("mx.example.net; spf=fail; dkim=fail; dmarc=fail", ("danger", "danger", "danger")),
    ("mx.example.net; spf=softfail; dkim=neutral; dmarc=none", ("warn", "warn", "warn")),
])
def test_authentication_results_are_parsed(results, expected, model_path):
    result = analyze_eml(make_eml(Authentication_Results=results), model_path=model_path)
    assert (_status(result, "SPF"), _status(result, "DKIM"), _status(result, "DMARC")) == expected


def test_display_name_impersonation(model_path):
    result = analyze_eml(make_eml(From='"PayPal Support" <help@random-mail.example.org>'), model_path=model_path)
    assert _status(result, "Display name") == "danger"
    genuine = analyze_eml(make_eml(From='"PayPal" <service@paypal.com>'), model_path=model_path)
    assert _status(genuine, "Display name") == "ok"


def test_html_link_text_that_lies_is_detected(model_path):
    html = '<p><a href="http://evil.example.tk/login">https://www.paypal.com/myaccount</a></p>'
    result = analyze_eml(make_eml(html=html), model_path=model_path)
    assert _status(result, "Link text matches destination") == "danger"
    assert result["extracted_urls"][0]["text_mismatch"] is True


def test_risky_attachment_is_flagged(model_path):
    result = analyze_eml(make_eml(attachments=[("invoice.pdf.exe", b"MZ..."), ("notes.txt", b"hello")]), model_path=model_path)
    assert _status(result, "Attachments") == "danger"
    assert {a["name"]: a["risky"] for a in result["attachments"]} == {"invoice.pdf.exe": True, "notes.txt": False}


def test_duplicate_links_are_reported_once(model_path):
    text = "See https://docs.python.org/3/ and again https://docs.python.org/3/."
    assert len(analyze_eml(make_eml(text=text), model_path=model_path)["extracted_urls"]) == 1


def test_non_web_links_are_ignored(model_path):
    html = '<a href="mailto:a@example.com">mail</a> <a href="tel:+911234567890">call</a> <a href="https://docs.python.org/3/">docs</a>'
    urls = analyze_eml(make_eml(html=html), model_path=model_path)["extracted_urls"]
    assert [u["url"] for u in urls] == ["https://docs.python.org/3/"]


def test_risk_score_is_capped_at_100(model_path):
    result = analyze_eml((SAMPLES / "phishing_bank_alert.eml").read_bytes() + b"", model_path=model_path)
    assert result["risk_score"] <= 100


# --------------------------------------------------------------------------- #
# Invalid .eml input
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("raw,fragment", [
    (b"", "empty"),
    (b"   \n\n  ", "empty"),
    (b"\x00\x01\x02\x03binary\xff\xfe" * 50, "binary"),
    (b"hello, this is just a plain sentence and not an email at all", "no email headers"),
    (b"<html><body>not an eml</body></html>", "no email headers"),
])
def test_malformed_eml_bytes_raise_plain_english_errors(raw, fragment, model_path):
    with pytest.raises(PhishScanError, match=fragment):
        analyze_eml(raw, model_path=model_path)


def test_eml_path_errors(tmp_path, model_path):
    with pytest.raises(PhishScanError, match="could not be found"):
        analyze_eml(tmp_path / "missing.eml", model_path=model_path)
    with pytest.raises(PhishScanError, match="could not be found"):
        analyze_eml(tmp_path, model_path=model_path)  # a directory
    empty = tmp_path / "empty.eml"
    empty.write_bytes(b"")
    with pytest.raises(PhishScanError, match="empty"):
        analyze_eml(empty, model_path=model_path)


def test_eml_wrong_input_type_and_size_limit(model_path):
    with pytest.raises(PhishScanError, match="Choose a .eml file"):
        analyze_eml(12345, model_path=model_path)  # type: ignore[arg-type]
    with pytest.raises(PhishScanError, match="10 MB"):
        analyze_eml(b"From: a@b.co\n\n" + b"x" * (10 * 1024 * 1024 + 1), model_path=model_path)


def test_headers_only_message_does_not_crash(model_path):
    result = analyze_eml(b"From: a@example.com\nSubject: hi\n\n", model_path=model_path)
    assert result["verdict"] in VERDICTS
