"""Security score and severity bookkeeping for ConfigGuard results."""

SEVERITIES = ("critical", "high", "medium", "low", "info")

# Points deducted from 100 for each finding of that severity.
SEVERITY_WEIGHTS = {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}

SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}


def count_severities(findings: list[dict]) -> dict[str, int]:
    counts = {name: 0 for name in SEVERITIES}
    for finding in findings:
        counts[finding["severity"]] += 1
    return counts


def compute_score(counts: dict[str, int]) -> int:
    """100 minus weighted deductions, floored at 0. Simple enough to explain in a viva."""
    penalty = sum(SEVERITY_WEIGHTS[name] * counts.get(name, 0) for name in SEVERITIES)
    return max(0, 100 - penalty)


def status_label(counts: dict[str, int]) -> str:
    if counts.get("critical"):
        return "Critical Risk"
    if counts.get("high"):
        return "High Risk"
    if counts.get("medium"):
        return "Moderate Risk"
    if counts.get("low"):
        return "Low Risk"
    return "Pass"
