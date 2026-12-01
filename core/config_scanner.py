"""ConfigGuard scanner: IAM policies, S3 bucket policies, Dockerfiles and .env files.

Public API
----------
scan_config(content, file_name, file_type=None) -> dict
scan_file(path) -> dict

Both return:
    {
      "file_name", "file_type", "scan_time_ms", "security_score",
      "severity_counts": {"critical", "high", "medium", "low", "info"},
      "findings": [{"rule_id", "severity", "title", "location",
                    "vulnerable_snippet", "recommended_fix", "explanation"}],
    }

Note on legacy code: the original ConfigGuard modules were not available when
this file was written, so the rules below are self-contained. To reuse the
original engine, add a function to LEGACY_ADAPTERS that returns findings in
the dict shape above; its output is merged with the rules here.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Callable

from .errors import ScanError
from .masking import mask_secrets
from .scoring import SEVERITY_RANK, compute_score, count_severities

MAX_INPUT_BYTES = 2 * 1024 * 1024

FILE_TYPES = ("iam_policy", "s3_bucket_policy", "dockerfile", "env_file")

# Hook for the original ConfigGuard engine: {file_type: callable(content) -> list[finding]}
LEGACY_ADAPTERS: dict[str, Callable[[str], list[dict]]] = {}

# --------------------------------------------------------------------------- #
# Pre-compiled patterns
# --------------------------------------------------------------------------- #
_RE_AWS_KEY_ID = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_RE_PROVIDER_TOKEN = re.compile(
    r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|sk_live_[A-Za-z0-9]{16,}|"
    r"xox[abp]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_\-]{35})\b"
)
_RE_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_RE_URL_CREDENTIALS = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s:/@]+:[^\s@/]+@")
_RE_SECRET_NAME = re.compile(r"(?i)(SECRET|TOKEN|PASSWORD|PASSWD|PWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY)")
_RE_AWS_SECRET_VALUE = re.compile(r"^[A-Za-z0-9/+=]{40}$")
_RE_PLACEHOLDER = re.compile(r"(?i)^(\$\{.*\}|\$[A-Z_]+|<.*>|your[_\-].*|x{3,}|\*{3,}|none|null|todo|example|changeme_?here)$")
_RE_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(.*?)\s*$")
_RE_DOCKER_FROM = re.compile(r"(?i)^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+\S+)?\s*$")
_RE_DOCKER_ENV_ARG = re.compile(r"(?i)^(ENV|ARG)\s+(.*)$")
_RE_PIPE_TO_SHELL = re.compile(r"(?i)\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b")
_RE_ADD_REMOTE = re.compile(r"(?i)^ADD\s+(?:--\S+\s+)*https?://")
_RE_CHMOD_WORLD = re.compile(r"(?i)\bchmod\b[^\n]*\b(?:-R\s+)?(?:777|a\+rwx|o\+w)\b")
_RE_EXPOSE = re.compile(r"(?i)^EXPOSE\s+(.*)$")
_RE_SSH_INSTALL = re.compile(r"(?i)\b(?:openssh-server|sshd)\b")
_RE_READ_ONLY_ACTION = re.compile(r"(?i)^[a-z0-9\-]+:(?:get|list|describe|head|batchget)")
_RE_SERVICE_WILDCARD = re.compile(r"^[A-Za-z0-9\-]+:\*$")

_WEAK_VALUES = {
    "admin", "password", "pass", "123456", "12345678", "root", "changeme", "change_me", "test",
    "secret", "qwerty", "letmein", "default", "admin123", "password1", "p@ssw0rd",
}

_PRIV_ESC_ACTIONS = {
    "iam:passrole", "iam:createaccesskey", "iam:attachuserpolicy", "iam:attachrolepolicy",
    "iam:putuserpolicy", "iam:putrolepolicy", "iam:createpolicyversion",
    "iam:updateassumerolepolicy", "iam:createloginprofile", "iam:updateloginprofile",
}
_S3_WRITE = ("s3:put", "s3:delete", "s3:*", "s3:abort", "s3:restore", "s3:replicate")
_S3_PERMISSION_MGMT = ("s3:putbucketpolicy", "s3:putbucketacl", "s3:putobjectacl", "s3:putobjectversionacl",
                       "s3:deletebucketpolicy", "s3:putaccesspoint", "s3:*")


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _finding(rule_id, severity, title, location, snippet, fix, explanation) -> dict:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "location": location,
        "vulnerable_snippet": mask_secrets(snippet),
        "recommended_fix": fix,
        "explanation": explanation,
    }


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _statements(policy: dict) -> list[dict]:
    raw = policy.get("Statement")
    stmts = [s for s in _as_list(raw) if isinstance(s, dict)]
    return stmts


def _is_public_principal(principal) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        return any("*" in [str(item) for item in _as_list(value)] for value in principal.values())
    return False


def _fmt(stmt: dict) -> str:
    return json.dumps(stmt, indent=2)


# --------------------------------------------------------------------------- #
# Type detection
# --------------------------------------------------------------------------- #
def detect_file_type(file_name: str, content: str) -> str:
    name = (file_name or "").lower().rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    if "dockerfile" in name or name.endswith(".dockerfile") or name.startswith("containerfile"):
        return "dockerfile"
    if name == ".env" or name.endswith(".env") or name.startswith(".env."):
        return "env_file"
    stripped = content.lstrip()
    if stripped.startswith("{"):
        try:
            policy = json.loads(content)
        except json.JSONDecodeError:
            return "iam_policy"  # parse error is reported by the scanner itself
        return _classify_policy(policy)
    first_code = next((ln.strip() for ln in content.splitlines() if ln.strip() and not ln.strip().startswith("#")), "")
    if re.match(r"(?i)^FROM\s+\S+", first_code):
        return "dockerfile"
    if _RE_ENV_LINE.match(first_code):
        return "env_file"
    raise ScanError(
        "ConfigGuard could not tell what kind of file this is. Supported inputs are AWS IAM policies (JSON), "
        "S3 bucket policies (JSON), Dockerfiles and .env files."
    )


def _classify_policy(policy) -> str:
    if not isinstance(policy, dict):
        return "iam_policy"
    has_principal = False
    mentions_s3 = False
    for stmt in _statements(policy):
        if "Principal" in stmt or "NotPrincipal" in stmt:
            has_principal = True
        blob = json.dumps([stmt.get("Action"), stmt.get("NotAction"), stmt.get("Resource")]).lower()
        if "s3:" in blob or "arn:aws:s3" in blob:
            mentions_s3 = True
    return "s3_bucket_policy" if has_principal and mentions_s3 else "iam_policy"


# --------------------------------------------------------------------------- #
# IAM and S3 rules
# --------------------------------------------------------------------------- #
def _load_policy(content: str) -> dict:
    try:
        policy = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ScanError(
            f"The file is not valid JSON (line {exc.lineno}, column {exc.colno}): {exc.msg}. "
            "Fix the syntax and scan again."
        ) from None
    if not isinstance(policy, dict) or "Statement" not in policy:
        raise ScanError(
            "This JSON does not look like an IAM or S3 policy because it has no \"Statement\" section."
        )
    if not _statements(policy):
        raise ScanError("The policy has a \"Statement\" section but it contains no readable statements.")
    return policy


def _scan_iam(content: str) -> list[dict]:
    policy = _load_policy(content)
    findings: list[dict] = []
    if policy.get("Version") != "2012-10-17":
        findings.append(_finding(
            "IAM-008", "low", "Policy version is missing or outdated", "Version",
            f'"Version": {json.dumps(policy.get("Version"))}',
            'Set "Version": "2012-10-17".',
            "Only the 2012-10-17 version supports policy variables and current policy features. "
            "Older or missing versions can change how conditions are evaluated.",
        ))
    for idx, stmt in enumerate(_statements(policy)):
        loc = f"Statement[{idx}]" + (f" (Sid: {stmt['Sid']})" if "Sid" in stmt else "")
        if stmt.get("Effect") != "Allow":
            continue
        actions = [str(a) for a in _as_list(stmt.get("Action"))]
        resources = [str(r) for r in _as_list(stmt.get("Resource"))]
        wildcard_resource = "*" in resources
        flagged_wildcard_action = False

        if "*" in actions and wildcard_resource:
            flagged_wildcard_action = True
            findings.append(_finding(
                "IAM-001", "critical", "Full administrative access granted", loc, _fmt(stmt),
                "Replace \"Action\": \"*\" and \"Resource\": \"*\" with the specific actions and resource ARNs this identity needs.",
                "Allowing every action on every resource gives the identity complete control of the account. "
                "A single leaked credential becomes a full account takeover.",
            ))
        elif any(_RE_SERVICE_WILDCARD.match(a) for a in actions) or "*" in actions:
            flagged_wildcard_action = True
            wild = [a for a in actions if a == "*" or _RE_SERVICE_WILDCARD.match(a)]
            findings.append(_finding(
                "IAM-002", "high", f"Wildcard action ({', '.join(wild)})", loc, _fmt(stmt),
                "List only the individual API calls required, for example s3:GetObject and s3:PutObject instead of s3:*.",
                "Service-wide wildcards include destructive and permission-changing calls the workload does not need. "
                "Least privilege limits the damage of a compromised role.",
            ))

        escalation = [a for a in actions if a.lower() in _PRIV_ESC_ACTIONS]
        if escalation and wildcard_resource:
            findings.append(_finding(
                "IAM-003", "high", "Privilege escalation actions allowed on all resources", loc, _fmt(stmt),
                "Restrict these actions to specific role or user ARNs and add a condition such as iam:PassedToService.",
                f"{', '.join(escalation)} lets a caller grant itself or others more access than intended, "
                "which defeats every other restriction in the account.",
            ))

        if "NotAction" in stmt:
            findings.append(_finding(
                "IAM-005", "high", "Allow statement uses NotAction", loc, _fmt(stmt),
                "Rewrite the statement with an explicit Action list, or move the exclusions into a separate Deny statement.",
                "Allow plus NotAction grants every action except the ones listed, including services added in the future.",
            ))

        if wildcard_resource and not flagged_wildcard_action:
            if any(not _RE_READ_ONLY_ACTION.match(a) for a in actions) and "NotAction" not in stmt:
                findings.append(_finding(
                    "IAM-004", "medium", "Actions apply to every resource", loc, _fmt(stmt),
                    "Scope \"Resource\" to the exact ARNs (or ARN prefixes) the workload uses.",
                    "A wildcard resource means the permission applies to every current and future resource of that type.",
                ))

        if "Principal" in stmt and _is_public_principal(stmt["Principal"]) and "Condition" not in stmt:
            findings.append(_finding(
                "IAM-007", "critical", "Policy allows any principal", loc, _fmt(stmt),
                "Name the exact account, role or service in Principal, or add a Condition that restricts the caller.",
                "A wildcard principal lets anyone on the internet, including unauthenticated users, use this permission.",
            ))
    return findings


def _scan_s3(content: str) -> list[dict]:
    policy = _load_policy(content)
    findings: list[dict] = []
    enforces_tls = False
    for idx, stmt in enumerate(_statements(policy)):
        loc = f"Statement[{idx}]" + (f" (Sid: {stmt['Sid']})" if "Sid" in stmt else "")
        effect = stmt.get("Effect")
        cond = json.dumps(stmt.get("Condition", {})).lower()
        if effect == "Deny" and "securetransport" in cond and "false" in cond:
            enforces_tls = True
        if effect != "Allow":
            continue
        actions = [str(a).lower() for a in _as_list(stmt.get("Action"))]
        resources = [str(r) for r in _as_list(stmt.get("Resource"))]
        public = _is_public_principal(stmt.get("Principal"))
        has_condition = "Condition" in stmt

        if "NotPrincipal" in stmt:
            findings.append(_finding(
                "S3-007", "high", "Allow statement uses NotPrincipal", loc, _fmt(stmt),
                "Use an explicit Principal list instead of NotPrincipal on Allow statements.",
                "NotPrincipal with Allow grants access to everyone except the listed principals, which is almost never intended.",
            ))
        if any(r in ("*", "arn:aws:s3:::*") for r in resources):
            findings.append(_finding(
                "S3-008", "medium", "Statement covers every bucket", loc, _fmt(stmt),
                "Replace the wildcard with the ARN of this bucket and its objects.",
                "A bucket policy should only describe its own bucket. A wildcard resource widens the blast radius.",
            ))

        if public and not has_condition:
            if any(a.startswith(_S3_PERMISSION_MGMT) for a in actions):
                findings.append(_finding(
                    "S3-004", "critical", "Public principal can change bucket policy or ACLs", loc, _fmt(stmt),
                    "Remove the public principal. Grant permission-management actions only to named administrator roles.",
                    "Anyone could rewrite the bucket's access rules and lock out the owner or expose all data.",
                ))
            elif any(a.startswith(_S3_WRITE) for a in actions):
                findings.append(_finding(
                    "S3-002", "critical", "Anyone can write or delete objects", loc, _fmt(stmt),
                    "Remove the wildcard principal. Use pre-signed URLs or a named IAM role for uploads.",
                    "Public write access allows data tampering, malware hosting and storage cost abuse.",
                ))
            elif any(a in ("s3:getobject", "s3:get*", "s3:getobjectversion") for a in actions):
                findings.append(_finding(
                    "S3-001", "critical", "Objects are publicly readable", loc, _fmt(stmt),
                    "Remove the wildcard principal, enable S3 Block Public Access, and serve public content through CloudFront with an origin access control.",
                    "Any person on the internet can download every object that matches the resource. "
                    "Public buckets are a leading cause of data breaches.",
                ))
            if any(a in ("s3:listbucket", "s3:listbucketversions", "s3:list*") for a in actions):
                findings.append(_finding(
                    "S3-003", "high", "Anyone can list bucket contents", loc, _fmt(stmt),
                    "Remove s3:ListBucket for public principals so object names cannot be enumerated.",
                    "Listing lets attackers discover file names, including ones that were never meant to be linked.",
                ))
        elif public and has_condition:
            continue
        elif "s3:*" in actions:
            findings.append(_finding(
                "S3-006", "medium", "s3:* granted to a named principal", loc, _fmt(stmt),
                "Grant only the object and bucket actions this principal needs.",
                "Full S3 access includes deleting the bucket and changing its policy.",
            ))

    if not enforces_tls:
        findings.append(_finding(
            "S3-005", "medium", "Policy does not require HTTPS", "Policy (all statements)",
            "(no Deny statement with aws:SecureTransport = false)",
            'Add a Deny statement for Principal "*" with Condition {"Bool": {"aws:SecureTransport": "false"}}.',
            "Without it, clients can read and write objects over plain HTTP where traffic can be intercepted.",
        ))
    return findings


# --------------------------------------------------------------------------- #
# Dockerfile rules
# --------------------------------------------------------------------------- #
def _docker_instructions(content: str) -> list[tuple[int, str]]:
    """Return (starting line number, full instruction text) with continuations joined."""
    result: list[tuple[int, str]] = []
    buffer = ""
    start = 0
    for number, raw in enumerate(content.splitlines(), start=1):
        line = raw.rstrip()
        if not buffer and (not line.strip() or line.lstrip().startswith("#")):
            continue
        if not buffer:
            start = number
        if line.endswith("\\"):
            buffer += line[:-1].strip() + " "
            continue
        buffer += line.strip()
        result.append((start, buffer))
        buffer = ""
    if buffer:
        result.append((start, buffer.strip()))
    return result


def _scan_dockerfile(content: str) -> list[dict]:
    instructions = _docker_instructions(content)
    if not any(re.match(r"(?i)^FROM\b", text) for _, text in instructions):
        raise ScanError("This does not look like a Dockerfile because it has no FROM instruction.")
    findings: list[dict] = []
    last_user = None
    has_healthcheck = False

    for line_no, text in instructions:
        loc = f"Line {line_no}"
        keyword = text.split(None, 1)[0].upper()

        if keyword == "FROM":
            m = _RE_DOCKER_FROM.match(text)
            if m:
                image = m.group(1)
                if image.lower() != "scratch" and "@sha256:" not in image:
                    tag = image.rsplit(":", 1)[1] if ":" in image.rsplit("/", 1)[-1] else ""
                    if tag in ("", "latest"):
                        findings.append(_finding(
                            "DOCK-003", "medium", "Base image is not pinned to a version", loc, text,
                            "Pin an explicit version tag, or better a digest, for example python:3.12-slim.",
                            "The latest tag changes without notice, so builds are not reproducible and can pull in new vulnerabilities.",
                        ))
        elif keyword in ("ENV", "ARG"):
            m = _RE_DOCKER_ENV_ARG.match(text)
            body = m.group(2) if m else ""
            hit = _RE_SECRET_NAME.search(body.split("=", 1)[0].split(None, 1)[0] if body else "") or \
                _RE_AWS_KEY_ID.search(body) or _RE_PROVIDER_TOKEN.search(body)
            value_part = body.split("=", 1)[1] if "=" in body else (body.split(None, 1)[1] if len(body.split(None, 1)) > 1 else "")
            if hit and value_part.strip() and not _RE_PLACEHOLDER.match(value_part.strip().strip("\"'")):
                findings.append(_finding(
                    "DOCK-001", "critical", f"Secret stored in {keyword} instruction", loc, text,
                    "Remove the value from the image. Use BuildKit secrets (RUN --mount=type=secret) at build time and runtime secrets from your orchestrator.",
                    "ENV and ARG values are saved in image layers and visible to anyone who can pull the image through docker history or inspect.",
                ))
        elif keyword == "USER":
            last_user = text.split(None, 1)[1].strip().lower() if len(text.split(None, 1)) > 1 else ""
        elif keyword == "HEALTHCHECK":
            has_healthcheck = True
        elif keyword == "EXPOSE":
            m = _RE_EXPOSE.match(text)
            ports = re.findall(r"\d+", m.group(1)) if m else []
            risky = [p for p in ports if p in ("22", "23", "3389")]
            if risky:
                findings.append(_finding(
                    "DOCK-007", "medium", f"Remote administration port exposed ({', '.join(risky)})", loc, text,
                    "Do not run SSH, Telnet or RDP inside containers. Use docker exec or your orchestrator for access.",
                    "A remote login service in a container adds an attack surface and usually means credentials are baked into the image.",
                ))
        elif keyword == "ADD" and _RE_ADD_REMOTE.match(text):
            findings.append(_finding(
                "DOCK-005", "medium", "ADD downloads a remote file", loc, text,
                "Use RUN curl with a pinned URL and verify a checksum, or COPY a file you have already verified.",
                "ADD with a URL has no integrity check. If the remote file changes or is compromised, the image changes with it.",
            ))
        elif keyword == "RUN":
            if _RE_PIPE_TO_SHELL.search(text):
                findings.append(_finding(
                    "DOCK-004", "high", "Remote script piped into a shell", loc, text,
                    "Download the script, verify its checksum or signature, then run it in a separate step.",
                    "Executing unverified remote code at build time lets whoever controls that URL run commands inside your image.",
                ))
            if _RE_CHMOD_WORLD.search(text):
                findings.append(_finding(
                    "DOCK-006", "medium", "World-writable permissions set", loc, text,
                    "Use the minimum mode needed, for example chmod 755 for directories and 644 for files, and chown to the runtime user.",
                    "Mode 777 lets any user or process in the container modify the files, which helps an attacker persist or tamper with code.",
                ))
            if _RE_SSH_INSTALL.search(text):
                findings.append(_finding(
                    "DOCK-007", "medium", "SSH server installed in the image", loc, text,
                    "Remove openssh-server. Containers should be managed through the container runtime.",
                    "An SSH daemon adds an attack surface and encourages password or key handling inside the image.",
                ))

    if last_user is None or last_user in ("root", "0", "root:root", "0:0"):
        findings.append(_finding(
            "DOCK-002", "high", "Container runs as root",
            "Whole file" if last_user is None else "USER instruction",
            "(no USER instruction)" if last_user is None else f"USER {last_user}",
            "Create an unprivileged user (RUN useradd -r app) and switch with USER app before CMD.",
            "If an attacker gets code execution in a root container, a kernel or runtime flaw gives them a much shorter path to the host.",
        ))
    if not has_healthcheck:
        findings.append(_finding(
            "DOCK-008", "low", "No HEALTHCHECK defined", "Whole file", "(no HEALTHCHECK instruction)",
            "Add a HEALTHCHECK that calls a lightweight endpoint or command of the application.",
            "Without a health check the orchestrator cannot tell a hung service from a healthy one, which delays recovery.",
        ))
    return findings


# --------------------------------------------------------------------------- #
# .env rules
# --------------------------------------------------------------------------- #
def _scan_env(content: str) -> list[dict]:
    findings: list[dict] = []
    parsed_any = False
    for line_no, raw in enumerate(content.splitlines(), start=1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        m = _RE_ENV_LINE.match(raw)
        if not m:
            continue
        parsed_any = True
        key, value = m.group(1), m.group(2).strip().strip("\"'")
        loc = f"Line {line_no} ({key})"
        if not value or _RE_PLACEHOLDER.match(value):
            continue
        upper_key = key.upper()
        done = False

        if _RE_AWS_KEY_ID.search(value):
            findings.append(_finding(
                "ENV-001", "critical", "AWS access key ID committed", loc, raw,
                "Revoke and rotate this key in IAM now. Load credentials from an IAM role, AWS SSO or a secrets manager.",
                "AWS keys in files are harvested by automated scanners within minutes of being pushed to a public repository.",
            ))
            done = True
        elif _RE_AWS_SECRET_VALUE.match(value) and "SECRET" in upper_key:
            findings.append(_finding(
                "ENV-002", "critical", "AWS secret access key committed", loc, raw,
                "Deactivate and rotate the key pair. Store it in AWS Secrets Manager or use an IAM role instead.",
                "The secret key together with its key ID gives full programmatic access with the permissions of that IAM user.",
            ))
            done = True
        elif _RE_PROVIDER_TOKEN.search(value) or _RE_PRIVATE_KEY.search(value):
            findings.append(_finding(
                "ENV-003", "critical", "Live API token or private key present", loc, raw,
                "Revoke the token with the provider, issue a new one, and inject it at runtime from a secrets manager.",
                "These token formats are recognized and abused by automated scanners. Payment and source-control tokens carry direct financial or code-integrity risk.",
            ))
            done = True
        elif _RE_URL_CREDENTIALS.search(value):
            findings.append(_finding(
                "ENV-004", "high", "Connection string contains an embedded password", loc, raw,
                "Split the password into its own secret, or use IAM database authentication, and build the URL at runtime.",
                "Credentials inside a URL are copied into logs, error messages and monitoring tools along with the URL.",
            ))
            done = True

        if not done and _RE_SECRET_NAME.search(key):
            if value.lower() in _WEAK_VALUES:
                findings.append(_finding(
                    "ENV-006", "high", "Weak or default credential value", loc, raw,
                    "Generate a random value of at least 32 characters (for example with openssl rand -hex 32) and rotate it.",
                    "Default values such as admin, changeme or secret appear in every password-guessing wordlist.",
                ))
            else:
                findings.append(_finding(
                    "ENV-005", "high", "Hardcoded credential in file", loc, raw,
                    "Keep real secrets out of files that can be committed. Inject them from a secrets manager and commit only a .env.example with placeholders.",
                    "Anyone with read access to the file, the repository history or a backup gets the credential.",
                ))
            done = True

        if not done:
            if upper_key in ("DEBUG", "FLASK_DEBUG", "DJANGO_DEBUG", "APP_DEBUG") and value.lower() in ("1", "true", "yes", "on"):
                findings.append(_finding(
                    "ENV-007", "medium", "Debug mode enabled", loc, raw,
                    f"Set {key}=false in production.",
                    "Debug mode exposes stack traces, environment details and sometimes an interactive console to users.",
                ))
            elif upper_key in ("ALLOWED_HOSTS", "CORS_ORIGIN", "CORS_ALLOWED_ORIGINS", "ALLOWED_ORIGINS") and value == "*":
                findings.append(_finding(
                    "ENV-008", "medium", "Wildcard host or origin allowed", loc, raw,
                    "List the exact hostnames or origins that should be accepted.",
                    "A wildcard disables host-header and cross-origin protections.",
                ))
    if not parsed_any:
        raise ScanError("No KEY=VALUE lines were found, so this does not look like a .env file.")
    return findings


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #
_SCANNERS: dict[str, Callable[[str], list[dict]]] = {
    "iam_policy": _scan_iam,
    "s3_bucket_policy": _scan_s3,
    "dockerfile": _scan_dockerfile,
    "env_file": _scan_env,
}


def scan_config(content: str, file_name: str = "pasted_input", file_type: str | None = None) -> dict:
    """Scan configuration text and return the structured result dictionary."""
    if not isinstance(content, str):
        raise ScanError("The input must be text.")
    if "\x00" in content:
        raise ScanError("This looks like a binary file. Choose a text-based IAM policy, Dockerfile or .env file.")
    if not content.strip():
        raise ScanError("The input is empty. Paste a policy, Dockerfile or .env contents, or choose a file.")
    if len(content.encode("utf-8", errors="ignore")) > MAX_INPUT_BYTES:
        raise ScanError("The input is larger than 2 MB. Scan a smaller file.")
    if file_type is not None and file_type not in FILE_TYPES:
        raise ScanError(f"Unknown file type '{file_type}'. Use one of: {', '.join(FILE_TYPES)}.")

    started = time.perf_counter()
    resolved = file_type or detect_file_type(file_name, content)
    findings = _SCANNERS[resolved](content)
    adapter = LEGACY_ADAPTERS.get(resolved)
    if adapter:
        findings.extend(adapter(content))
    findings.sort(key=lambda f: (SEVERITY_RANK[f["severity"]], f["rule_id"]))
    counts = count_severities(findings)
    elapsed_ms = (time.perf_counter() - started) * 1000.0

    return {
        "file_name": file_name,
        "file_type": resolved,
        "scan_time_ms": round(elapsed_ms, 3),
        "security_score": compute_score(counts),
        "severity_counts": counts,
        "findings": findings,
    }


def scan_file(path: str | Path) -> dict:
    """Read a file from disk and scan it."""
    path = Path(path)
    if not path.exists() or not path.is_file():
        raise ScanError(f"The file '{path.name}' could not be found.")
    if path.stat().st_size > MAX_INPUT_BYTES:
        raise ScanError("The file is larger than 2 MB. Scan a smaller file.")
    try:
        content = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise ScanError(f"The file '{path.name}' is not a UTF-8 text file.") from None
    except OSError as exc:
        raise ScanError(f"The file '{path.name}' could not be read: {exc.strerror or 'unknown error'}.") from None
    return scan_config(content, file_name=path.name)
