"""Secret masking used by the scanner and the PDF reporter.

Reports and on-screen snippets must never reproduce a live credential, so
values are masked at the point a snippet is created and again at export time.
"""
import re

_AWS_KEY = re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")
_TOKEN = re.compile(
    r"\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|sk_live_[A-Za-z0-9]{16,}|"
    r"xox[abp]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_\-]{35})\b"
)
_URL_CRED = re.compile(r"(\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s:/@]+:)([^\s@/]+)(@)")
_KV_SECRET = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|PWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY)[A-Z0-9_]*)"
    r"(\s*[=:]\s*|\s+)([\"']?)([^\s\"']+)\3"
)
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S)


def _mask_value(value: str) -> str:
    if len(value) <= 4:
        return "*" * len(value)
    return value[:2] + "*" * min(len(value) - 2, 10)


def mask_secrets(text: str) -> str:
    """Return text with credential-looking values replaced by asterisks."""
    if not text:
        return text
    text = _PRIVATE_KEY.sub("-----BEGIN PRIVATE KEY----- [masked]", text)
    text = _AWS_KEY.sub(lambda m: m.group(0)[:4] + "*" * 16, text)
    text = _TOKEN.sub(lambda m: m.group(0)[:6] + "*" * 10, text)
    text = _URL_CRED.sub(lambda m: m.group(1) + "*****" + m.group(3), text)

    def _kv(m: re.Match) -> str:
        value = m.group(4)
        if "*" in value:  # already masked by an earlier pass
            return m.group(0)
        return f"{m.group(1)}{m.group(2)}{m.group(3)}{_mask_value(value)}{m.group(3)}"

    return _KV_SECRET.sub(_kv, text)
