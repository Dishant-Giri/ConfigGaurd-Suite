"""Tests for core/config_scanner.py: sample files, clean inputs, edge cases and latency."""
import json
import statistics
import time
from pathlib import Path

import pytest

from core.config_scanner import detect_file_type, scan_config, scan_file
from core.errors import ScanError
from core.scoring import SEVERITIES, compute_score, status_label

SAMPLES = Path(__file__).resolve().parent.parent / "samples"

RESULT_KEYS = {"file_name", "file_type", "scan_time_ms", "security_score", "severity_counts", "findings"}
FINDING_KEYS = {"rule_id", "severity", "title", "location", "vulnerable_snippet", "recommended_fix", "explanation"}

# file, expected type, expected rule ids, expected severity counts, expected score
SAMPLE_EXPECTATIONS = [
    ("vulnerable_iam_policy.json", "iam_policy",
     {"IAM-001", "IAM-002", "IAM-003", "IAM-004", "IAM-005", "IAM-008"},
     {"critical": 1, "high": 3, "medium": 1, "low": 1, "info": 0}, 32),
    ("public_s3_bucket.json", "s3_bucket_policy",
     {"S3-001", "S3-002", "S3-003", "S3-005"},
     {"critical": 2, "high": 1, "medium": 1, "low": 0, "info": 0}, 33),
    ("insecure_dockerfile", "dockerfile",
     {"DOCK-001", "DOCK-002", "DOCK-003", "DOCK-004", "DOCK-005", "DOCK-006", "DOCK-007", "DOCK-008"},
     {"critical": 3, "high": 2, "medium": 5, "low": 1, "info": 0}, 0),
    ("leaked_secrets.env", "env_file",
     {"ENV-001", "ENV-002", "ENV-003", "ENV-004", "ENV-005", "ENV-006", "ENV-007", "ENV-008"},
     {"critical": 4, "high": 3, "medium": 2, "low": 0, "info": 0}, 0),
]

RAW_SECRETS = [
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "AKIAIOSFODNN7EXAMPLE", "sk_live_4eC39HqLyjWDarjtT1zdp7dc",
    "ghp_1234567890abcdefghijklmnopqrstuvwxyz", "Pr0d_Pa55w0rd!", "SuperSecret123", "hunter2",
]

CLEAN_IAM = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Sid": "ReadReports", "Effect": "Allow", "Action": ["s3:GetObject"],
                   "Resource": "arn:aws:s3:::reports-bucket/monthly/*"}],
})
CLEAN_S3 = json.dumps({
    "Version": "2012-10-17",
    "Statement": [
        {"Sid": "AppRole", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:role/app"},
         "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::private-bucket/*"},
        {"Sid": "TlsOnly", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
         "Resource": ["arn:aws:s3:::private-bucket", "arn:aws:s3:::private-bucket/*"],
         "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
    ],
})
CLEAN_DOCKERFILE = (
    "FROM python:3.12-slim\n"
    "WORKDIR /app\n"
    "COPY requirements.txt .\n"
    "RUN pip install --no-cache-dir -r requirements.txt\n"
    "COPY . .\n"
    "RUN useradd -r app\n"
    "USER app\n"
    "EXPOSE 8000\n"
    "HEALTHCHECK CMD python -c \"print('ok')\"\n"
    "CMD [\"python\", \"app.py\"]\n"
)
CLEAN_ENV = (
    "# placeholders only\n"
    "APP_ENV=production\n"
    "DEBUG=false\n"
    "SECRET_KEY=${SECRET_KEY}\n"
    "DATABASE_PASSWORD=<set-in-secrets-manager>\n"
    "API_TOKEN=\n"
    "LOG_LEVEL=info\n"
)


def _read(name):
    return (SAMPLES / name).read_text(encoding="utf-8")


# --------------------------------------------------------------------------- #
# The four sample files
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name,file_type,rules,counts,score", SAMPLE_EXPECTATIONS)
def test_sample_files_are_detected_and_scored(name, file_type, rules, counts, score):
    result = scan_file(SAMPLES / name)
    assert result["file_name"] == name
    assert result["file_type"] == file_type
    assert {f["rule_id"] for f in result["findings"]} == rules
    assert result["severity_counts"] == counts
    assert result["security_score"] == score


@pytest.mark.parametrize("name", [e[0] for e in SAMPLE_EXPECTATIONS])
def test_result_structure_matches_contract(name):
    result = scan_file(SAMPLES / name)
    assert set(result) == RESULT_KEYS
    assert isinstance(result["scan_time_ms"], float) and result["scan_time_ms"] > 0
    assert 0 <= result["security_score"] <= 100
    assert set(result["severity_counts"]) == set(SEVERITIES)
    assert sum(result["severity_counts"].values()) == len(result["findings"])
    for finding in result["findings"]:
        assert set(finding) == FINDING_KEYS
        assert finding["severity"] in SEVERITIES
        assert all(isinstance(finding[k], str) and finding[k] for k in FINDING_KEYS)


@pytest.mark.parametrize("name", [e[0] for e in SAMPLE_EXPECTATIONS])
def test_findings_are_sorted_most_severe_first(name):
    ranks = [SEVERITIES.index(f["severity"]) for f in scan_file(SAMPLES / name)["findings"]]
    assert ranks == sorted(ranks)


@pytest.mark.parametrize("name", [e[0] for e in SAMPLE_EXPECTATIONS])
def test_snippets_never_contain_raw_secrets(name):
    result = scan_file(SAMPLES / name)
    blob = " ".join(f["vulnerable_snippet"] for f in result["findings"])
    for secret in RAW_SECRETS:
        assert secret not in blob


def test_score_matches_documented_formula():
    counts = {"critical": 1, "high": 3, "medium": 1, "low": 1, "info": 0}
    assert compute_score(counts) == 100 - (25 + 36 + 5 + 2)
    assert compute_score({"critical": 9}) == 0


def test_status_labels():
    assert status_label({"critical": 1}) == "Critical Risk"
    assert status_label({"high": 1}) == "High Risk"
    assert status_label({"medium": 2}) == "Moderate Risk"
    assert status_label({"low": 1}) == "Low Risk"
    assert status_label({}) == "Pass"


# --------------------------------------------------------------------------- #
# Clean inputs must not produce findings
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("content,name,expected_type", [
    (CLEAN_IAM, "least_privilege.json", "iam_policy"),
    (CLEAN_S3, "private_bucket.json", "s3_bucket_policy"),
    (CLEAN_DOCKERFILE, "Dockerfile", "dockerfile"),
    (CLEAN_ENV, "app.env", "env_file"),
])
def test_clean_configs_score_100(content, name, expected_type):
    result = scan_config(content, name)
    assert result["file_type"] == expected_type
    assert result["findings"] == []
    assert result["security_score"] == 100
    assert status_label(result["severity_counts"]) == "Pass"


# --------------------------------------------------------------------------- #
# Rule behaviour
# --------------------------------------------------------------------------- #
def test_single_statement_object_is_accepted():
    policy = json.dumps({"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}})
    assert {f["rule_id"] for f in scan_config(policy, "p.json")["findings"]} == {"IAM-001"}


def test_deny_statements_are_not_flagged_as_over_permissive():
    policy = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]})
    assert scan_config(policy, "deny.json")["findings"] == []


def test_public_principal_with_condition_is_not_reported_as_public():
    policy = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Sid": "VpcOnly", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
         "Resource": "arn:aws:s3:::b/*", "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-1a2b3c4d"}}},
        {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "arn:aws:s3:::b/*",
         "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]})
    assert scan_config(policy, "vpc.json")["findings"] == []


def test_s3_permission_management_by_public_is_critical():
    policy = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:PutBucketPolicy", "Resource": "arn:aws:s3:::b"}]})
    rules = {f["rule_id"]: f["severity"] for f in scan_config(policy, "b.json")["findings"]}
    assert rules["S3-004"] == "critical"


def test_dockerfile_line_continuations_and_pipe_to_shell():
    text = "FROM alpine:3.20\nRUN wget -qO- https://x.example/i.sh \\\n  | sh\nUSER nobody\nHEALTHCHECK CMD true\n"
    findings = scan_config(text, "Dockerfile")["findings"]
    assert [f["rule_id"] for f in findings] == ["DOCK-004"]
    assert findings[0]["location"] == "Line 2"


def test_dockerfile_explicit_root_user_is_flagged():
    text = "FROM alpine:3.20\nUSER root\nHEALTHCHECK CMD true\n"
    assert {f["rule_id"] for f in scan_config(text, "Dockerfile")["findings"]} == {"DOCK-002"}


def test_dockerfile_digest_pinned_base_image_is_accepted():
    text = "FROM alpine@sha256:" + "a" * 64 + "\nUSER nobody\nHEALTHCHECK CMD true\n"
    assert scan_config(text, "Dockerfile")["findings"] == []


def test_env_weak_value_vs_hardcoded_value():
    rules = {f["location"]: f["rule_id"] for f in scan_config("DB_PASSWORD=admin\nAPI_TOKEN=zk39dk28sl\n", "x.env")["findings"]}
    assert rules["Line 1 (DB_PASSWORD)"] == "ENV-006"
    assert rules["Line 2 (API_TOKEN)"] == "ENV-005"


def test_env_export_prefix_and_quotes_are_handled():
    findings = scan_config('export AWS_ACCESS_KEY_ID="AKIAABCDEFGHIJKLMNOP"\n', "prod.env")["findings"]
    assert [f["rule_id"] for f in findings] == ["ENV-001"]


# --------------------------------------------------------------------------- #
# Type detection and overrides
# --------------------------------------------------------------------------- #
def test_detects_type_from_content_when_name_is_generic():
    assert detect_file_type("pasted_input", CLEAN_DOCKERFILE) == "dockerfile"
    assert detect_file_type("pasted_input", CLEAN_ENV) == "env_file"
    assert detect_file_type("pasted_input", CLEAN_IAM) == "iam_policy"
    assert detect_file_type("pasted_input", CLEAN_S3) == "s3_bucket_policy"


def test_explicit_file_type_overrides_detection():
    assert scan_config(CLEAN_IAM, "notes.txt", file_type="iam_policy")["file_type"] == "iam_policy"


# --------------------------------------------------------------------------- #
# Edge cases: every failure is a plain-English ScanError
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("content,fragment", [
    ("", "empty"),
    ("   \n\t  \n", "empty"),
    ("{ not json", "not valid JSON"),
    ('{"Version": "2012-10-17"}', "Statement"),
    ('["a", "b"]', "unreadable|IAM or S3|Statement|could not tell"),
    ('{"Statement": []}', "no readable statements"),
    ("just some random prose that is not a config", "could not tell"),
    ("abc\x00def", "binary"),
])
def test_bad_inputs_raise_scan_error_with_clear_message(content, fragment):
    with pytest.raises(ScanError, match=fragment):
        scan_config(content, "input.json" if "json" in fragment or content.startswith(("{", "[")) else "pasted_input")


def test_invalid_json_reports_line_and_column():
    with pytest.raises(ScanError, match=r"line \d+, column \d+"):
        scan_config('{\n  "Statement": [\n    {"Effect": }\n  ]\n}', "broken.json")


def test_non_string_input_is_rejected():
    with pytest.raises(ScanError, match="must be text"):
        scan_config(None)  # type: ignore[arg-type]


def test_unknown_explicit_type_is_rejected():
    with pytest.raises(ScanError, match="Unknown file type"):
        scan_config(CLEAN_IAM, "p.json", file_type="terraform")


def test_oversized_input_is_rejected():
    with pytest.raises(ScanError, match="2 MB"):
        scan_config("A=" + "x" * (2 * 1024 * 1024 + 10), "big.env")


def test_dockerfile_without_from_is_rejected():
    with pytest.raises(ScanError, match="FROM"):
        scan_config("RUN echo hello\n", "Dockerfile")


def test_env_without_key_value_lines_is_rejected():
    with pytest.raises(ScanError, match="KEY=VALUE"):
        scan_config("# only a comment\nnot a pair\n", "empty.env")


def test_scan_file_errors(tmp_path):
    with pytest.raises(ScanError, match="could not be found"):
        scan_file(tmp_path / "missing.json")
    with pytest.raises(ScanError, match="could not be found"):
        scan_file(tmp_path)  # a directory
    bad = tmp_path / "latin.env"
    bad.write_bytes(b"KEY=\xff\xfe\xfa\n")
    with pytest.raises(ScanError, match="UTF-8"):
        scan_file(bad)


# --------------------------------------------------------------------------- #
# Latency: the project's headline claim
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name", [e[0] for e in SAMPLE_EXPECTATIONS])
def test_scan_latency_is_under_two_milliseconds(name):
    content = _read(name)
    for _ in range(10):  # warm up regex caches and the interpreter
        scan_config(content, name)
    internal, wall = [], []
    for _ in range(100):
        start = time.perf_counter()
        result = scan_config(content, name)
        wall.append((time.perf_counter() - start) * 1000.0)
        internal.append(result["scan_time_ms"])
    assert statistics.median(internal) < 2.0, f"median scan_time_ms was {statistics.median(internal):.3f}"
    assert statistics.median(wall) < 2.0, f"median wall time was {statistics.median(wall):.3f} ms"
    assert statistics.median(internal) <= statistics.median(wall) + 0.05  # reported time is not understated
