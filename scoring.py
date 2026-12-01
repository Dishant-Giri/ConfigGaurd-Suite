from __future__ import annotations

from typing import Iterable, Mapping

SEVERITIES = ("Critical", "High", "Medium", "Low")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}

# One Critical finding costs as much as three Mediums plus a Low. That is
# deliberate: a single open admin policy should hurt more than a pile of nits.
PENALTIES = {"Critical": 25, "High": 15, "Medium": 8, "Low": 3}


def severity_counts(findings: Iterable[Mapping[str, object]]) -> dict[str, int]:
    """Count findings per severity. Unknown severities are ignored."""
    counts = dict.fromkeys(SEVERITIES, 0)
    for finding in findings:
        severity = finding.get("severity")
        if severity in counts:
            counts[severity] += 1
    return counts


def score_from_counts(counts: Mapping[str, int]) -> int:
    penalty = sum(PENALTIES[name] * counts.get(name, 0) for name in SEVERITIES)
    return max(0, 100 - penalty)


def security_score(findings: Iterable[Mapping[str, object]]) -> int:
    return score_from_counts(severity_counts(findings))


def summarize(findings: Iterable[Mapping[str, object]]) -> tuple[int, dict[str, int]]:
    """Return (security_score, severity_counts) from one pass over the findings."""
    counts = severity_counts(findings)
    return score_from_counts(counts), counts


def rating(score: int) -> str:
    """Plain-language label for a 0-100 security score."""
    if score >= 90:
        return "Good"
    if score >= 70:
        return "Fair"
    if score >= 40:
        return "Poor"
    return "Critical risk"
