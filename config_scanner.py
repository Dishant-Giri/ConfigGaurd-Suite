from __future__ import annotations

import json
import re
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from core.scoring import SEVERITY_RANK, summarize

IAM_POLICY = "AWS IAM Policy"
S3_POLICY = "S3 Bucket Policy"
DOCKERFILE = "Dockerfile"
ENV_FILE = ".env File"

MAX_BYTES = 2 * 1024 * 1024


class ScanError(ValueError):
    """Raised for input we cannot scan. The message is safe to show to the user."""


@dataclass(slots=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    location: str
    vulnerable_snippet: str
    recommended_fix: str
    explanation: str


# ---------------------------------------------------------------------------
# Pre-compiled patterns
# ---------------------------------------------------------------------------

_FROM_RE = re.compile(r"^\s*FROM\s+\S+", re.I | re.M)
_ENV_SNIFF_RE = re.compile(r"^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.]*\s*=", re.M)
_ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(.*?)\s*$")

_AWS_KEY_ID_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_AWS_SECRET_RE = re.compile(r"[A-Za-z0-9/+=]{40}")
_TOKEN_FORMATS_RE = re.compile(
    r"ghp_[A-Za-z0-9]{36}|github_pat_\w{40,}|sk_live_[0-9A-Za-z]{16,}"
    r"|xox[abprs]-[0-9A-Za-z-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|AIza[0-9A-Za-z_\-]{35}"
)
_CONN_STRING_RE = re.compile(r"[a-z][a-z0-9+.\-]*://[^\s:/@]+:[^\s/@]+@", re.I)
_CONN_PASSWORD_RE = re.compile(r"(://[^\s:/@]+:)[^\s/@]+(@)")
_JWT_KEY_RE = re.compile(r"JWT|SIGNING_KEY|SECRET_KEY|SESSION_SECRET|APP_SECRET", re.I)
_DB_PASS_KEY_RE = re.compile(r"(DB|DATABASE|POSTGRES|PG|MYSQL|MARIADB|MONGO|REDIS)\w*(PASS|PWD)", re.I)
_GENERIC_SECRET_KEY_RE = re.compile(r"PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY", re.I)
_DEBUG_KEY_RE = re.compile(r"^(APP_|FLASK_|DJANGO_)?DEBUG$", re.I)
_PLACEHOLDER_RE = re.compile(
    r"^(<.*>|\$\{?\w+\}?|your[_\- ].*|x{3,}|\*{3,}|changeme|change_me|replace_?me|todo|example\w*|none|null)$",
    re.I,
)

_INSTR_RE = re.compile(r"^([A-Za-z]+)(?:\s+(.*))?$")
_KV_RE = re.compile(r"""([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|'[^']*'|\S+)""")
_DOCKER_SECRET_NAME_RE = re.compile(
    r"PASS(WORD|WD)?|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIAL", re.I
)
_PIPE_TO_SHELL_RE = re.compile(r"\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", re.I)
_CHMOD_777_RE = re.compile(r"\bchmod\s+(?:-[a-zA-Z]+\s+)?(?:0?777|a\+rwx)\b")
_REMOTE_URL_RE = re.compile(r"^https?://", re.I)

_SERVICE_WILDCARD_RE = re.compile(r"^[a-z0-9-]+:\*$", re.I)
# Actions that let a caller grant themselves more access. Dangerous on Resource "*".
_PRIV_ESC_RE = re.compile(
    r"^(iam:(\*|PassRole|CreateAccessKey|AttachUserPolicy|AttachRolePolicy|PutUserPolicy"
    r"|PutRolePolicy|CreatePolicyVersion|UpdateAssumeRolePolicy)|sts:AssumeRole)$",
    re.I,
)
_S3_WRITE_RE = re.compile(r"^(\*|s3:\*|s3:(put|delete|replicate|restore|abort)\w*)$", re.I)
_ARCHIVE_EXTS = (".tar", ".tar.gz", ".tgz", ".tar.xz", ".tar.bz2")

_EXAMPLE_ACTIONS = ["s3:GetObject", "s3:ListBucket"]
_EXAMPLE_RESOURCES = ["arn:aws:s3:::my-app-bucket", "arn:aws:s3:::my-app-bucket/*"]
_EXAMPLE_ROLE = "arn:aws:iam::123456789012:role/app-reader"


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _strings(value: Any) -> list[str]:
    return [v for v in _as_list(value) if isinstance(v, str)]


def _dump(obj: Any) -> str:
    return json.dumps(obj, indent=2)


def _with(statement: dict[str, Any], **changes: Any) -> str:
    fixed = dict(statement)
    fixed.update(changes)
    return _dump(fixed)


def _stmt_label(index: int, statement: dict[str, Any]) -> str:
    sid = statement.get("Sid")
    return f"Statement[{index}]" + (f" (Sid: {sid})" if sid else "")


def _mask(value: str) -> str:
    # Show just enough to recognise the secret, never the whole thing.
    return value[:4] + "********" if len(value) > 8 else "********"


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------

def _detect(file_name: str, text: str) -> str:
    base = Path(file_name).name.lower()
    if base.endswith(".json") or text.lstrip().startswith(("{", "[")):
        return "json"
    if base == "dockerfile" or base.startswith("dockerfile.") or base.endswith(".dockerfile"):
        return DOCKERFILE
    if base == ".env" or base.startswith(".env.") or base.endswith(".env"):
        return ENV_FILE
    if _FROM_RE.search(text):
        return DOCKERFILE
    if _ENV_SNIFF_RE.search(text):
        return ENV_FILE
    raise ScanError(
        "Could not tell what this is. ConfigGuard reads AWS IAM policies, S3 bucket policies "
        "(JSON), Dockerfiles and .env files."
    )


def _parse_policy(text: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScanError(f"Malformed JSON: {exc.msg} (line {exc.lineno}, column {exc.colno}).") from None
    if not isinstance(doc, dict) or "Statement" not in doc:
        raise ScanError('The JSON is valid, but it has no top-level "Statement" key, so it is not an IAM or S3 policy.')
    statements = [s for s in _as_list(doc["Statement"]) if isinstance(s, dict)]
    if not statements:
        raise ScanError('The policy has a "Statement" key but no usable statements inside it.')
    return doc, statements


def _looks_like_bucket_policy(statements: list[dict[str, Any]]) -> bool:
    # Bucket policies carry a Principal and point at s3 ARNs. Identity policies have no Principal.
    return any(
        "Principal" in st and any(r.startswith("arn:aws:s3") for r in _strings(st.get("Resource")))
        for st in statements
    )


# ---------------------------------------------------------------------------
# AWS IAM rules
# ---------------------------------------------------------------------------

def _is_public(principal: Any) -> bool:
    if principal == "*":
        return True
    return isinstance(principal, dict) and "*" in _as_list(principal.get("AWS"))


def _scan_iam(doc: dict[str, Any], statements: list[dict[str, Any]]) -> list[Finding]:
    found: list[Finding] = []

    version = doc.get("Version")
    if version != "2012-10-17":
        found.append(Finding(
            "IAM009", "Low", "Policy version is missing or outdated", "Policy root",
            f'"Version": "{version}"' if version else "No Version field",
            '"Version": "2012-10-17"',
            "Without the 2012-10-17 version, policy variables such as ${aws:username} are not "
            "evaluated, so a statement can match something different from what you intended.",
        ))

    for i, st in enumerate(statements):
        if st.get("Effect") != "Allow":
            continue
        loc, snippet = _stmt_label(i, st), _dump(st)
        actions = _strings(st.get("Action"))
        resources = _strings(st.get("Resource"))
        has_condition = bool(st.get("Condition"))
        wide_resource = "*" in resources
        full_wildcard = "*" in actions
        service_wildcards = [a for a in actions if _SERVICE_WILDCARD_RE.match(a) and not a.lower().startswith("iam:")]

        if full_wildcard and wide_resource:
            found.append(Finding(
                "IAM001", "Critical", "Full admin access (Action * on Resource *)", loc, snippet,
                _with(st, Action=_EXAMPLE_ACTIONS, Resource=_EXAMPLE_RESOURCES),
                "This statement lets the principal do anything to everything in the account. If these "
                "credentials leak, the attacker owns the account. The fix shows an example; swap in the "
                "actions and ARNs your workload really needs.",
            ))
        elif full_wildcard:
            found.append(Finding(
                "IAM002", "High", "Wildcard action (Action *)", loc, snippet,
                _with(st, Action=_EXAMPLE_ACTIONS),
                "Every API call is allowed here, including ones added to AWS after this policy was written. "
                "List the specific actions the workload needs instead.",
            ))

        if "NotAction" in st:
            found.append(Finding(
                "IAM007", "High", "Allow with NotAction grants everything except a short list", loc, snippet,
                _with({k: v for k, v in st.items() if k != "NotAction"}, Action=_EXAMPLE_ACTIONS),
                "Allow plus NotAction means every action not named is permitted, which is almost always "
                "wider than intended. Name the allowed actions directly.",
            ))

        for action in service_wildcards:
            svc = action.split(":")[0]
            changes: dict[str, Any] = {"Action": [f"{svc}:<SpecificAction>"]}
            if wide_resource:
                changes["Resource"] = f"arn:aws:{svc}:region:123456789012:resource/name"
            found.append(Finding(
                "IAM003", "High" if wide_resource else "Medium",
                f"Service-wide wildcard ({action})", loc, snippet, _with(st, **changes),
                f"{action} includes destructive and permission-changing calls, not just the ones you use. "
                "Replace it with the individual actions your code calls.",
            ))

        if wide_resource and any(_PRIV_ESC_RE.match(a) for a in actions):
            found.append(Finding(
                "IAM004", "High", "Privilege escalation path on Resource *", loc, snippet,
                _with(st, Resource="arn:aws:iam::123456789012:role/app-*"),
                "Actions like iam:PassRole, iam:CreateAccessKey and iam:AttachUserPolicy let a user "
                "hand themselves or others more power. On Resource * they work on any role or user, "
                "including admins. Limit them to the exact roles involved.",
            ))

        if wide_resource and not full_wildcard and not service_wildcards:
            found.append(Finding(
                "IAM005", "Medium", "Resource is * for specific actions", loc, snippet,
                _with(st, Resource="arn:aws:service:region:123456789012:resource/name"),
                "The actions are narrow but they apply to every resource of that type in the account. "
                "Scope Resource to the ARNs this workload owns.",
            ))

        if "*" in _as_list(st.get("Principal")) or _is_public(st.get("Principal")):
            found.append(Finding(
                "IAM006", "Medium" if has_condition else "Critical",
                "Anyone can assume this role (Principal *)", loc, snippet,
                _with(st, Principal={"AWS": "arn:aws:iam::123456789012:root"}),
                "A trust policy with Principal * lets any AWS account try to use the role. Name the exact "
                "account or role that should be allowed, and keep any Condition you already have.",
            ))

        if (full_wildcard or service_wildcards or wide_resource) and not has_condition:
            found.append(Finding(
                "IAM008", "Low", "Broad permissions with no Condition", loc, snippet,
                _with(st, Condition={"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}),
                "A Condition is a cheap second lock. Pick the one that fits: source IP, region, MFA, or "
                "a VPC endpoint. The example restricts calls to one network range.",
            ))
    return found


# ---------------------------------------------------------------------------
# S3 bucket policy rules
# ---------------------------------------------------------------------------

def _bucket_arn(statements: list[dict[str, Any]]) -> str:
    for st in statements:
        for resource in _strings(st.get("Resource")):
            if resource.startswith("arn:aws:s3:::"):
                return resource.split("/", 1)[0]
    return "arn:aws:s3:::my-app-bucket"


def _denies_plain_http(statements: list[dict[str, Any]]) -> bool:
    return any(
        st.get("Effect") == "Deny" and "securetransport" in json.dumps(st.get("Condition", {})).lower()
        for st in statements
    )


def _scan_s3(statements: list[dict[str, Any]]) -> list[Finding]:
    found: list[Finding] = []
    for i, st in enumerate(statements):
        if st.get("Effect") != "Allow":
            continue
        loc, snippet = _stmt_label(i, st), _dump(st)
        actions = _strings(st.get("Action"))
        public = _is_public(st.get("Principal"))
        has_condition = bool(st.get("Condition"))

        if public and not has_condition:
            if any(_S3_WRITE_RE.match(a) for a in actions):
                found.append(Finding(
                    "S3001", "Critical", "Bucket allows public write or delete access", loc, snippet,
                    _with(st, Principal={"AWS": _EXAMPLE_ROLE}, Action=["s3:GetObject"]),
                    "Principal * with no Condition means anyone on the internet can use these actions. "
                    "With write or delete access they can overwrite your files, host malware, or wipe the bucket.",
                ))
            else:
                found.append(Finding(
                    "S3002", "High", "Bucket contents are readable by anyone", loc, snippet,
                    _with(st, Principal={"AWS": _EXAMPLE_ROLE}),
                    "Principal * with no Condition makes the objects public. If this is a static site, put "
                    "CloudFront in front and grant access to it only. Otherwise name the roles that need to read.",
                ))
        elif not public and any(a.lower() in ("*", "s3:*") for a in actions):
            found.append(Finding(
                "S3004", "Medium", "Full S3 access granted (s3:*)", loc, snippet,
                _with(st, Action=_EXAMPLE_ACTIONS),
                "s3:* includes deleting the bucket policy and the bucket itself. Grant only the object "
                "actions this principal uses.",
            ))

    if not _denies_plain_http(statements):
        bucket = _bucket_arn(statements)
        deny = {
            "Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
            "Resource": [bucket, f"{bucket}/*"],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        }
        found.append(Finding(
            "S3005", "Medium", "Plain HTTP requests are not blocked", "Policy level",
            "No statement denies requests where aws:SecureTransport is false", _dump(deny),
            "Without an explicit deny, clients can talk to the bucket over unencrypted HTTP, which "
            "exposes data and credentials on the wire. This deny statement forces TLS.",
        ))
    return found


# ---------------------------------------------------------------------------
# Dockerfile rules
# ---------------------------------------------------------------------------

def _docker_instructions(text: str) -> list[tuple[int, str, str]]:
    """Join continuation lines and return (first_line_no, INSTRUCTION, args)."""
    out: list[tuple[int, str, str]] = []
    buf, start = "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if line.startswith("#") or (not line and not buf):
            continue
        if not buf:
            start = n
        if line.endswith("\\"):
            buf += line[:-1].strip() + " "
            continue
        buf += line
        m = _INSTR_RE.match(buf.strip())
        if m:
            out.append((start, m.group(1).upper(), (m.group(2) or "").strip()))
        buf = ""
    if buf.strip():
        m = _INSTR_RE.match(buf.strip())
        if m:
            out.append((start, m.group(1).upper(), (m.group(2) or "").strip()))
    return out


def _image_tag_issue(image: str, stage_names: set[str]) -> str | None:
    if image.lower() == "scratch" or image.lower() in stage_names or "$" in image or "@sha256:" in image:
        return None
    name = image.rsplit("/", 1)[-1]
    if ":" not in name:
        return "untagged"
    return "latest" if name.rsplit(":", 1)[1].lower() == "latest" else None


def _docker_env_pairs(args: str) -> list[tuple[str, str]]:
    pairs = [(m.group(1), m.group(2).strip("\"'")) for m in _KV_RE.finditer(args)]
    if pairs:
        return pairs
    parts = args.split(None, 1)  # legacy "ENV KEY value" form
    return [(parts[0], parts[1].strip("\"'"))] if len(parts) == 2 else []


_NON_ROOT_FIX = "RUN addgroup --system app && adduser --system --ingroup app app\nUSER app"


def _scan_dockerfile(text: str) -> list[Finding]:
    found: list[Finding] = []
    instructions = _docker_instructions(text)
    stage_names: set[str] = set()
    last_from: tuple[int, str] | None = None
    last_user: tuple[int, str] | None = None
    has_healthcheck = False

    for line_no, ins, args in instructions:
        loc = f"Line {line_no}"

        if ins == "FROM":
            tokens = [t for t in args.split() if not t.startswith("--")]
            if not tokens:
                continue
            image = tokens[0]
            issue = _image_tag_issue(image, stage_names)
            if issue:
                pinned = args.replace(image, f"{image.split(':')[0]}:<pinned-version>", 1)
                found.append(Finding(
                    "DKR002", "Medium",
                    "Base image has no tag" if issue == "untagged" else "Base image uses the latest tag",
                    loc, f"FROM {args}", f"FROM {pinned}",
                    "The latest tag moves under you, so two builds of the same Dockerfile can ship different "
                    "code and different vulnerabilities. Pin a version, or better, a digest.",
                ))
            if "as" in [t.lower() for t in tokens[1:]]:
                stage_names.add(tokens[-1].lower())
            last_from, last_user = (line_no, f"FROM {args}"), None  # only the final stage ships

        elif ins == "USER" and args:
            last_user = (line_no, f"USER {args}")

        elif ins in ("ENV", "ARG"):
            for key, value in _docker_env_pairs(args):
                if not value or value.startswith("$") or _PLACEHOLDER_RE.match(value):
                    continue
                if not _DOCKER_SECRET_NAME_RE.search(key) and not _AWS_KEY_ID_RE.search(value):
                    continue
                masked = f"{ins} {key}={_mask(value)}"
                if _AWS_KEY_ID_RE.search(value):
                    severity, title = "Critical", f"AWS access key baked into the image ({key})"
                else:
                    severity = "High" if ins == "ENV" else "Medium"
                    title = f"Hardcoded secret in {ins} ({key})"
                fix = (
                    f"# Do not bake {key} into the image. Pass it at run time:\n# docker run -e {key} ..."
                    if ins == "ENV" else
                    f"# Build args are saved in image history. Use a BuildKit secret instead:\n"
                    f"RUN --mount=type=secret,id={key.lower()} <command that needs it>"
                )
                found.append(Finding(
                    "DKR003", severity, title, loc, masked, fix,
                    "Anyone who can pull the image can read this value with docker history or docker inspect, "
                    "even if you delete it in a later layer. Rotate it now and inject it when the container starts.",
                ))

        elif ins == "RUN":
            if _PIPE_TO_SHELL_RE.search(args):
                found.append(Finding(
                    "DKR004", "High", "Remote script piped straight into a shell", loc, f"RUN {args}",
                    "RUN curl -fsSLO https://example.com/install.sh \\\n"
                    " && echo \"<expected-sha256>  install.sh\" | sha256sum -c - \\\n"
                    " && sh install.sh",
                    "If the download host is compromised or the connection is tampered with, the build runs "
                    "the attacker's code. Download first, check a known checksum, then run it.",
                ))
            if _CHMOD_777_RE.search(args):
                found.append(Finding(
                    "DKR007", "Medium", "World-writable permissions (chmod 777)", loc, f"RUN {args}",
                    f"RUN {_CHMOD_777_RE.sub('chmod 755', args)}",
                    "Any process in the container, including a compromised one, can modify these files. "
                    "Give write access only to the user that needs it.",
                ))

        elif ins == "ADD" and args:
            sources = [t for t in args.split() if not t.startswith("--")]
            src = sources[0] if sources else ""
            if _REMOTE_URL_RE.match(src):
                fname = src.rsplit("/", 1)[-1] or "download"
                found.append(Finding(
                    "DKR005", "Medium", "ADD pulls a file from a remote URL", loc, f"ADD {args}",
                    f"RUN curl -fsSLO {src} \\\n && echo \"<expected-sha256>  {fname}\" | sha256sum -c -",
                    "ADD fetches the URL with no integrity check. Download it in a RUN step and verify "
                    "a checksum so a swapped file fails the build.",
                ))
            elif src and not src.lower().endswith(_ARCHIVE_EXTS):
                found.append(Finding(
                    "DKR006", "Low", "ADD used where COPY would do", loc, f"ADD {args}", f"COPY {args}",
                    "ADD quietly unpacks archives and fetches URLs. For plain local files COPY does exactly "
                    "what it says and nothing more.",
                ))

        elif ins == "EXPOSE" and any(tok.split("/")[0] == "22" for tok in args.split()):
            found.append(Finding(
                "DKR008", "Medium", "SSH port 22 is exposed", loc, f"EXPOSE {args}",
                "# Remove EXPOSE 22. Use docker exec or your orchestrator for shell access.",
                "An SSH daemon inside a container is one more thing to patch and one more way in. "
                "Containers should be reached through the runtime, not their own login service.",
            ))

        elif ins == "HEALTHCHECK" and args.upper() != "NONE":
            has_healthcheck = True

    if last_from is not None:
        if last_user is None:
            found.append(Finding(
                "DKR001", "High", "Container runs as root (no USER instruction)", f"Line {last_from[0]}",
                f"{last_from[1]}\n# no USER instruction follows", _NON_ROOT_FIX,
                "With no USER set, the app runs as root inside the container. A bug in the app then "
                "gives an attacker root, which makes container escapes far easier.",
            ))
        else:
            user = last_user[1].split(None, 1)[1].split()[0].lower()
            if user in ("root", "0") or user.startswith(("root:", "0:")):
                found.append(Finding(
                    "DKR001", "High", "Container explicitly runs as root", f"Line {last_user[0]}",
                    last_user[1], _NON_ROOT_FIX,
                    "The final stage switches to root. Create an unprivileged user and switch to it before CMD.",
                ))

    if instructions and not has_healthcheck:
        found.append(Finding(
            "DKR009", "Low", "No HEALTHCHECK defined", "Whole file", "No HEALTHCHECK instruction",
            "HEALTHCHECK --interval=30s --timeout=3s CMD curl -f http://localhost:8080/health || exit 1",
            "Without a health check, the runtime cannot tell a hung container from a working one, so "
            "it keeps sending traffic to it. Point this at a real endpoint in your app.",
        ))
    return found


# ---------------------------------------------------------------------------
# .env rules
# ---------------------------------------------------------------------------

def _clean_env_value(raw: str) -> str:
    raw = raw.strip()
    if raw and raw[0] in "\"'":
        end = raw.find(raw[0], 1)
        return raw[1:end] if end != -1 else raw[1:]
    return re.split(r"\s+#", raw, maxsplit=1)[0].strip()


def _scan_env(text: str) -> list[Finding]:
    found: list[Finding] = []
    for n, raw in enumerate(text.splitlines(), 1):
        m = _ENV_LINE_RE.match(raw)
        if not m or raw.lstrip().startswith("#"):
            continue
        key, value = m.group(1), _clean_env_value(m.group(2))
        if not value or _PLACEHOLDER_RE.match(value):
            continue

        upper, loc = key.upper(), f"Line {n}"
        masked = f"{key}={_mask(value)}"
        removed = f"{key}=   # removed. Load it from a secrets manager or the deploy environment"
        rotate = " Treat it as compromised: rotate it, then keep the new one out of version control."

        if _DEBUG_KEY_RE.match(key):
            if value.lower() in ("true", "1", "yes", "on"):
                found.append(Finding(
                    "ENV008", "Medium", "Debug mode is switched on", loc, raw.strip(), f"{key}=false",
                    "Debug mode often shows stack traces, config values and interactive consoles to anyone "
                    "who triggers an error. Turn it off outside local development.",
                ))
            continue

        if _AWS_KEY_ID_RE.search(value):
            found.append(Finding(
                "ENV001", "Critical", "AWS access key ID in plaintext", loc, masked, removed,
                "Access key IDs starting with AKIA or ASIA are live AWS credentials when paired with "
                "their secret. Bots scan public repos for exactly this pattern." + rotate,
            ))
        elif "AWS" in upper and "SECRET" in upper and _AWS_SECRET_RE.fullmatch(value):
            found.append(Finding(
                "ENV002", "Critical", "AWS secret access key in plaintext", loc, masked, removed,
                "This is the half of the AWS credential pair that signs requests. Anyone holding it can "
                "act as your IAM user." + rotate,
            ))
        elif _TOKEN_FORMATS_RE.search(value):
            found.append(Finding(
                "ENV007", "Critical", "Known token or private key format", loc, masked, removed,
                "The value matches the format of a GitHub, Stripe, Slack or Google key, or a PEM private "
                "key. These grant direct access to the service." + rotate,
            ))
        elif _CONN_STRING_RE.search(value):
            hidden = _CONN_PASSWORD_RE.sub(r"\1****\2", value)
            found.append(Finding(
                "ENV005", "High", "Credentials embedded in a connection string", loc, f"{key}={hidden}",
                f"{key}=   # removed. Build the URL at runtime from secrets",
                "The username and password sit inside the URL, which also tends to end up in logs and "
                "error messages." + rotate,
            ))
        elif _JWT_KEY_RE.search(upper):
            weak = " It is also short enough to brute force." if len(value) < 32 else ""
            found.append(Finding(
                "ENV003", "High", "Signing secret stored in plaintext", loc, masked, removed,
                "Whoever knows this secret can forge valid login tokens for any user." + weak + rotate,
            ))
        elif _DB_PASS_KEY_RE.search(key):
            found.append(Finding(
                "ENV004", "High", "Database password in plaintext", loc, masked, removed,
                "A committed or shared .env file hands out direct database access." + rotate,
            ))
        elif _GENERIC_SECRET_KEY_RE.search(key):
            found.append(Finding(
                "ENV006", "High", "Secret value in plaintext", loc, masked, removed,
                "The variable name suggests a credential and the value looks real, not a placeholder." + rotate,
            ))
    return found


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def scan_text(text: str, file_name: str = "pasted_input") -> dict[str, Any]:
    """Scan config text and return the result dict. Raises ScanError on unusable input."""
    started = time.perf_counter()
    if not text or not text.strip():
        raise ScanError("Nothing to scan. The input is empty.")

    kind = _detect(file_name, text)
    if kind == "json":
        doc, statements = _parse_policy(text)
        if _looks_like_bucket_policy(statements):
            file_type, findings = S3_POLICY, _scan_s3(statements)
        else:
            file_type, findings = IAM_POLICY, _scan_iam(doc, statements)
    elif kind == DOCKERFILE:
        file_type, findings = DOCKERFILE, _scan_dockerfile(text)
    else:
        file_type, findings = ENV_FILE, _scan_env(text)

    findings.sort(key=lambda f: SEVERITY_RANK[f.severity])  # stable: file order kept within a severity
    as_dicts = [asdict(f) for f in findings]
    score, counts = summarize(as_dicts)
    return {
        "file_name": file_name,
        "file_type": file_type,
        "scan_time_ms": round((time.perf_counter() - started) * 1000, 3),
        "security_score": score,
        "severity_counts": counts,
        "findings": as_dicts,
    }


def scan_file(path: str | Path) -> dict[str, Any]:
    """Read a file from disk and scan it. Rejects binary, oversized and non-UTF-8 files."""
    path = Path(path)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ScanError(f"Could not read {path.name}: {exc.strerror or exc}") from None
    if len(raw) > MAX_BYTES:
        raise ScanError(f"{path.name} is larger than 2 MB. Config files are normally much smaller.")
    if b"\x00" in raw[:8192]:
        raise ScanError(f"{path.name} looks like a binary file. ConfigGuard only scans text configs.")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ScanError(f"{path.name} is not valid UTF-8 text.") from None
    return scan_text(text, path.name)
