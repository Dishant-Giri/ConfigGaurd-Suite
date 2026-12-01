"""Formal PDF reports for ConfigGuard audits and PhishGuard forensic scans.

    export_configguard_pdf(result: dict, output_path: Path) -> Path
    export_phishguard_pdf(result: dict, output_path: Path) -> Path

Pure Python (ReportLab Platypus). Vulnerable snippets are masked a second time
at export so a report never contains a live credential.
"""
from __future__ import annotations

import textwrap
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.graphics.shapes import Drawing, Line, Polygon, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (HRFlowable, KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table,
                                TableStyle, Preformatted)

from .errors import ScanError
from .masking import mask_secrets
from .scoring import SEVERITIES, SEVERITY_RANK, status_label

NAVY = colors.HexColor("#1B365D")
SLATE = colors.HexColor("#475569")
SLATE_LIGHT = colors.HexColor("#F1F5F9")
BORDER = colors.HexColor("#CBD5E1")
BLACK = colors.HexColor("#0F172A")
WHITE = colors.white

SEVERITY_COLORS = {
    "critical": colors.HexColor("#8B1A1A"), "high": colors.HexColor("#B34700"),
    "medium": colors.HexColor("#8A6D00"), "low": colors.HexColor("#3D5A80"), "info": colors.HexColor("#64748B"),
}
STATUS_COLORS = {"ok": colors.HexColor("#1E6B3A"), "warn": colors.HexColor("#8A6D00"), "danger": colors.HexColor("#8B1A1A")}
STATUS_LABELS = {"ok": "OK", "warn": "Caution", "danger": "Risk"}
VERDICT_COLORS = {"Safe": colors.HexColor("#1E6B3A"), "Suspicious": colors.HexColor("#8A6D00"), "Phishing": colors.HexColor("#8B1A1A")}

FILE_TYPE_LABELS = {
    "iam_policy": "AWS IAM policy", "s3_bucket_policy": "S3 bucket policy",
    "dockerfile": "Dockerfile", "env_file": ".env file",
}

PAGE_WIDTH, PAGE_HEIGHT = A4
MARGIN = 18 * mm
CONTENT_WIDTH = PAGE_WIDTH - 2 * MARGIN

_BASE = dict(fontName="Helvetica", textColor=BLACK, alignment=TA_LEFT)
STYLES = {
    "title": ParagraphStyle("title", fontName="Helvetica-Bold", fontSize=19, leading=23, textColor=NAVY, spaceAfter=2),
    "subtitle": ParagraphStyle("subtitle", fontName="Helvetica", fontSize=9.5, leading=13, textColor=SLATE, spaceAfter=8),
    "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=11.5, leading=15, textColor=NAVY, spaceBefore=12, spaceAfter=3),
    "body": ParagraphStyle("body", fontSize=9, leading=12.5, **_BASE),
    "small": ParagraphStyle("small", fontName="Helvetica", fontSize=8, leading=10.5, textColor=SLATE),
    "label": ParagraphStyle("label", fontName="Helvetica-Bold", fontSize=8, leading=10.5, textColor=SLATE),
    "cell": ParagraphStyle("cell", fontSize=8.5, leading=11, **_BASE),
    "cell_url": ParagraphStyle("cell_url", fontName="Helvetica", fontSize=8, leading=10, textColor=BLACK, wordWrap="CJK"),
    "head": ParagraphStyle("head", fontName="Helvetica-Bold", fontSize=8.5, leading=11, textColor=WHITE),
    "big": ParagraphStyle("big", fontName="Helvetica-Bold", fontSize=20, leading=24, textColor=NAVY),
    "caption": ParagraphStyle("caption", fontName="Helvetica", fontSize=7.5, leading=10, textColor=SLATE),
}
_CODE_STYLE = ParagraphStyle("code", fontName="Courier", fontSize=7.5, leading=9.5, textColor=BLACK)


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #
def _clean(text) -> str:
    """Make text safe for the built-in PDF fonts: no dashes beyond '-', no unsupported glyphs."""
    text = str(text if text is not None else "")
    text = text.replace("\u2014", "-").replace("\u2013", "-").replace("\u2192", "->")
    return text.encode("cp1252", errors="replace").decode("cp1252")


def _p(text, style="body") -> Paragraph:
    return Paragraph(escape(_clean(text)), STYLES[style])


def _rich(markup: str, style="body") -> Paragraph:
    """Paragraph from trusted markup (callers escape their own values)."""
    return Paragraph(markup, STYLES[style])


def _fmt_value(value) -> str:
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, float):
        return f"{value:g}"
    return str(value)


def _section(title: str) -> list:
    rule = HRFlowable(width="100%", thickness=0.75, color=BORDER, spaceBefore=0, spaceAfter=5)
    rule.keepWithNext = 1
    heading = Paragraph(escape(_clean(title)), STYLES["h2"])
    heading.keepWithNext = 1
    return [heading, rule]


def _code_block(snippet: str, width: float) -> Table:
    snippet = mask_secrets(snippet or "")
    lines: list[str] = []
    for raw in snippet.splitlines() or [""]:
        lines.extend(textwrap.wrap(_clean(raw), 82, subsequent_indent="    ", break_long_words=True) or [""])
    if len(lines) > 16:
        lines = lines[:16] + ["... (truncated)"]
    block = Preformatted("\n".join(lines), _CODE_STYLE)
    table = Table([[block]], colWidths=[width])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), SLATE_LIGHT), ("BOX", (0, 0), (-1, -1), 0.75, BORDER),
        ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    return table


def _scorecard(cells: list[tuple[str, str, colors.Color]]) -> Table:
    """cells: (caption, big value, value color). Renders a one-row KPI strip."""
    width = CONTENT_WIDTH / len(cells)
    row = []
    for caption, value, color in cells:
        size = 20 if len(value) <= 9 else 14
        big = ParagraphStyle("bigc", parent=STYLES["big"], textColor=color, fontSize=size, leading=size + 4)
        row.append([Paragraph(escape(_clean(caption)).upper(), STYLES["label"]), Paragraph(escape(_clean(value)), big)])
    table = Table([row], colWidths=[width] * len(cells))
    table.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.75, BORDER), ("INNERGRID", (0, 0), (-1, -1), 0.75, BORDER),
        ("LINEABOVE", (0, 0), (-1, 0), 2.5, NAVY), ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8), ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    return table


def _kv_table(rows: list[tuple[str, str]], url_style: bool = False) -> Table:
    style = "cell_url" if url_style else "cell"
    data = [[_p(k, "label"), Paragraph(escape(_clean(v)), STYLES[style])] for k, v in rows]
    table = Table(data, colWidths=[38 * mm, CONTENT_WIDTH - 38 * mm])
    table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, BORDER), ("BACKGROUND", (0, 0), (0, -1), SLATE_LIGHT),
        ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    return table


def _grid_table(header: list[str], rows: list[list], col_widths: list[float]) -> Table:
    data = [[Paragraph(escape(_clean(h)), STYLES["head"]) for h in header]] + rows
    table = Table(data, colWidths=col_widths, repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY), ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, SLATE_LIGHT]),
    ]))
    return table


def _colored(text: str, color: colors.Color, bold: bool = True) -> Paragraph:
    font = "Helvetica-Bold" if bold else "Helvetica"
    style = ParagraphStyle("c", fontName=font, fontSize=8.5, leading=11, textColor=color)
    return Paragraph(escape(_clean(text)), style)


def _bar(value: float, maximum: float, color: colors.Color, width: float = 120, height: float = 9) -> Drawing:
    drawing = Drawing(width, height)
    drawing.add(Rect(0, 0, width, height, fillColor=SLATE_LIGHT, strokeColor=BORDER, strokeWidth=0.5))
    if maximum > 0 and value > 0:
        drawing.add(Rect(0, 0, width * value / maximum, height, fillColor=color, strokeColor=None))
    return drawing


def _risk_meter(score: int, width: float = CONTENT_WIDTH, height: float = 34) -> Drawing:
    drawing = Drawing(width, height)
    bar_y, bar_h = 12, 12
    zones = [(0, 35, "#DDEBE1", "Safe"), (35, 65, "#F3E9C6", "Suspicious"), (65, 100, "#F0D4D4", "Phishing")]
    for start, end, fill, label in zones:
        x0, x1 = width * start / 100, width * end / 100
        drawing.add(Rect(x0, bar_y, x1 - x0, bar_h, fillColor=colors.HexColor(fill), strokeColor=BORDER, strokeWidth=0.5))
        drawing.add(String((x0 + x1) / 2, 2, label, fontName="Helvetica", fontSize=7.5, fillColor=SLATE, textAnchor="middle"))
    x = min(max(width * max(0, min(100, score)) / 100, 4), width - 4)
    drawing.add(Line(x, bar_y - 3, x, bar_y + bar_h + 3, strokeColor=NAVY, strokeWidth=2))
    drawing.add(Polygon([x - 4, bar_y + bar_h + 8, x + 4, bar_y + bar_h + 8, x, bar_y + bar_h + 2], fillColor=NAVY, strokeColor=NAVY))
    return drawing


def _page_decorator(left_label: str, right_label: str):
    def draw(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(NAVY)
        canvas.rect(0, PAGE_HEIGHT - 15 * mm, PAGE_WIDTH, 15 * mm, stroke=0, fill=1)
        canvas.setFillColor(WHITE)
        canvas.setFont("Helvetica-Bold", 10.5)
        canvas.drawString(MARGIN, PAGE_HEIGHT - 9.5 * mm, _clean(left_label))
        canvas.setFont("Helvetica", 9)
        canvas.drawRightString(PAGE_WIDTH - MARGIN, PAGE_HEIGHT - 9.5 * mm, _clean(right_label))
        canvas.setStrokeColor(BORDER)
        canvas.setLineWidth(0.75)
        canvas.line(MARGIN, 13 * mm, PAGE_WIDTH - MARGIN, 13 * mm)
        canvas.setFillColor(SLATE)
        canvas.setFont("Helvetica", 7.5)
        canvas.drawString(MARGIN, 8.5 * mm, "Automated analysis. Review findings before acting on them.")
        canvas.drawRightString(PAGE_WIDTH - MARGIN, 8.5 * mm, f"Page {doc.page}")
        canvas.restoreState()
    return draw


def _build(story: list, output_path, title: str, left_label: str, right_label: str) -> Path:
    output_path = Path(output_path)
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        doc = SimpleDocTemplate(str(output_path), pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN,
                                topMargin=22 * mm, bottomMargin=18 * mm, title=_clean(title), author="ConfigGuard Studio")
        decorate = _page_decorator(left_label, right_label)
        doc.build(story, onFirstPage=decorate, onLaterPages=decorate)
    except OSError as exc:
        raise ScanError(f"The report could not be saved to '{output_path}': {exc.strerror or 'unknown error'}.") from None
    return output_path


def _require(result, keys: tuple[str, ...], what: str) -> None:
    if not isinstance(result, dict) or any(k not in result for k in keys):
        raise ScanError(f"The {what} result is incomplete, so a report cannot be created. Run the scan again.")


def _timestamp() -> str:
    return datetime.now().strftime("%d %b %Y, %H:%M")


# --------------------------------------------------------------------------- #
# ConfigGuard report
# --------------------------------------------------------------------------- #
def export_configguard_pdf(result: dict, output_path: Path) -> Path:
    _require(result, ("file_name", "file_type", "scan_time_ms", "security_score", "severity_counts", "findings"), "ConfigGuard scan")
    counts, findings = result["severity_counts"], result["findings"]
    findings = sorted(findings, key=lambda f: SEVERITY_RANK.get(f["severity"], 99))
    status = status_label(counts)
    score = int(result["security_score"])
    score_color = VERDICT_COLORS["Safe"] if score >= 80 else VERDICT_COLORS["Suspicious"] if score >= 50 else VERDICT_COLORS["Phishing"]

    story: list = [_p("Configuration Security Audit", "title"),
                   _p(f"Audit of {result['file_name']}", "subtitle")]
    story += _section("Executive scorecard")
    story.append(_scorecard([
        ("Security score", f"{score} / 100", score_color),
        ("Status", status, SEVERITY_COLORS["critical"] if counts.get("critical") else NAVY),
        ("Critical and high", str(counts.get("critical", 0) + counts.get("high", 0)), NAVY),
        ("Scan latency", f"{float(result['scan_time_ms']):.2f} ms", NAVY),
    ]))
    story.append(Spacer(1, 6))
    story.append(_kv_table([
        ("Target", result["file_name"]), ("Configuration type", FILE_TYPE_LABELS.get(result["file_type"], result["file_type"])),
        ("Total findings", str(len(findings))), ("Report generated", _timestamp()),
        ("Scoring method", "100 minus deductions per finding: critical 25, high 12, medium 5, low 2. The score never drops below 0."),
    ]))

    story += _section("Severity breakdown")
    peak = max([counts.get(s, 0) for s in SEVERITIES] + [1])
    rows = [[_colored(s.capitalize(), SEVERITY_COLORS[s]), _p(str(counts.get(s, 0)), "cell"), _bar(counts.get(s, 0), peak, SEVERITY_COLORS[s])]
            for s in SEVERITIES]
    story.append(_grid_table(["Severity", "Findings", "Distribution"], rows, [40 * mm, 25 * mm, CONTENT_WIDTH - 65 * mm]))

    story += _section("Findings summary")
    if findings:
        rows = [[_colored(f["severity"].capitalize(), SEVERITY_COLORS[f["severity"]]), _p(f["rule_id"], "cell"),
                 _p(f["title"], "cell"), _p(f["location"], "cell")] for f in findings]
        story.append(_grid_table(["Severity", "Rule", "Issue", "Location"], rows,
                                 [24 * mm, 22 * mm, CONTENT_WIDTH - 24 * mm - 22 * mm - 52 * mm, 52 * mm]))
    else:
        story.append(_p("No findings were detected by the current rule set.", "body"))

    if findings:
        detail_heading = _section("Detailed findings")
        label_w = 30 * mm
        detail_w = CONTENT_WIDTH - label_w
        for index, f in enumerate(findings, start=1):
            head = Table([[_colored(f["severity"].upper(), WHITE),
                           Paragraph(f"<b>{escape(_clean(f['rule_id']))}</b>  {escape(_clean(f['title']))}",
                                     ParagraphStyle("fh", fontName="Helvetica", fontSize=9, leading=12, textColor=BLACK))]],
                         colWidths=[24 * mm, CONTENT_WIDTH - 24 * mm])
            head.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (0, 0), SEVERITY_COLORS[f["severity"]]), ("BACKGROUND", (1, 0), (1, 0), SLATE_LIGHT),
                ("BOX", (0, 0), (-1, -1), 0.75, BORDER), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]))
            body = Table([
                [_p("Location", "label"), _p(f["location"], "cell")],
                [_p("Why it matters", "label"), _p(f["explanation"], "cell")],
                [_p("Vulnerable snippet", "label"), _code_block(f["vulnerable_snippet"], detail_w - 12)],
                [_p("Recommended fix", "label"), _p(f["recommended_fix"], "cell")],
            ], colWidths=[label_w, detail_w])
            body.setStyle(TableStyle([
                ("BOX", (0, 0), (-1, -1), 0.75, BORDER), ("LINEBELOW", (0, 0), (-1, -2), 0.5, BORDER),
                ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]))
            block = [head, body, Spacer(1, 9)]
            story.append(KeepTogether((detail_heading + block) if index == 1 else block))

        story += _section("Remediation plan")
        story.append(_p("Work through the items in this order. Critical issues expose credentials or full control and should be fixed first.", "small"))
        story.append(Spacer(1, 4))
        steps = [[_p(str(i), "cell"), _colored(f["severity"].capitalize(), SEVERITY_COLORS[f["severity"]]),
                  _rich(f"<b>{escape(_clean(f['rule_id']))}</b> ({escape(_clean(f['location']))}): {escape(_clean(f['recommended_fix']))}", "cell")]
                 for i, f in enumerate(findings, start=1)]
        story.append(_grid_table(["Step", "Priority", "Action"], steps, [14 * mm, 22 * mm, CONTENT_WIDTH - 36 * mm]))
    else:
        story += _section("Remediation plan")
        story.append(_p("No remediation is required for the issues this scanner checks. A clean result does not prove a configuration is secure.", "body"))

    return _build(story, output_path, f"ConfigGuard audit: {result['file_name']}", "ConfigGuard Studio", "Security Audit Report")


# --------------------------------------------------------------------------- #
# PhishGuard report
# --------------------------------------------------------------------------- #
_ACTIONS = {
    "Phishing": [
        "Do not open the links, scan QR codes or reply to this message.",
        "If any link was opened or details were entered, change that account password immediately and enable multi-factor authentication.",
        "Contact the real organization through its official website or the phone number printed on your card, never through details in the message.",
        "Report it to your IT or security team and block the sender. In India, phishing can also be reported at cybercrime.gov.in.",
        "Keep the original .eml file as evidence and delete the message from the inbox after it has been reported.",
    ],
    "Suspicious": [
        "Do not enter credentials until the sender is confirmed through a separate, trusted channel.",
        "Type the organization's address into the browser yourself instead of using the link.",
        "Check the flagged items in the breakdown above and ask your IT or security team for a second opinion.",
    ],
    "Safe": [
        "No strong phishing indicators were found. Stay cautious with unexpected requests for credentials or payments.",
        "Because the model is a synthetic-data baseline, confirm anything high-value through an official channel.",
    ],
}


def export_phishguard_pdf(result: dict, output_path: Path) -> Path:
    _require(result, ("target", "target_type", "scan_time_ms", "verdict", "confidence_pct", "risk_score", "features"), "PhishGuard scan")
    verdict = result["verdict"]
    is_email = result["target_type"] == "email"
    vcolor = VERDICT_COLORS.get(verdict, NAVY)
    risk = int(result["risk_score"])

    story: list = [_p("Phishing Forensic Report", "title"),
                   _p(("Email analysis of " if is_email else "URL analysis of ") + str(result["target"]), "subtitle")]
    story += _section("Executive scorecard")
    story.append(_scorecard([
        ("Verdict", verdict, vcolor), ("Risk score", f"{risk} / 100", vcolor),
        ("Confidence", f"{float(result['confidence_pct']):.0f}%", NAVY),
        ("Scan time", f"{float(result['scan_time_ms']):.1f} ms", NAVY),
    ]))
    story.append(Spacer(1, 6))
    story.append(_risk_meter(risk))
    story.append(Spacer(1, 4))

    meta_rows = [("Target type", "Email (.eml)" if is_email else "URL"), ("Target", result["target"])]
    meta = result.get("meta") or {}
    if is_email:
        for label, key in (("From", "from"), ("Reply-To", "reply_to"), ("Return-Path", "return_path"), ("Subject", "subject"), ("Date", "date")):
            meta_rows.append((label, meta.get(key) or "not present"))
    meta_rows.append(("Report generated", _timestamp()))
    story.append(_kv_table(meta_rows, url_style=True))

    story += _section("Email header and content checks" if is_email else "Feature-by-feature breakdown")
    rows = [[_p(f["name"], "cell"), Paragraph(escape(_clean(_fmt_value(f["value"]))), STYLES["cell_url"]),
             _colored(STATUS_LABELS.get(f["status"], f["status"]), STATUS_COLORS.get(f["status"], SLATE)), _p(f["reason"], "cell")]
            for f in result["features"]]
    story.append(_grid_table(["Check", "Value", "Status", "Reasoning"], rows, [38 * mm, 32 * mm, 18 * mm, CONTENT_WIDTH - 88 * mm]))

    if is_email:
        story += _section("Links extracted from the message")
        urls = result.get("extracted_urls") or []
        if urls:
            rows = [[Paragraph(escape(_clean(u["url"])), STYLES["cell_url"]), _colored(u["verdict"], VERDICT_COLORS.get(u["verdict"], SLATE)),
                     _p(str(u["risk_score"]), "cell"), _p(u.get("notes") or "No flags", "cell")] for u in urls]
            story.append(_grid_table(["URL", "Verdict", "Risk", "Notes"], rows, [66 * mm, 22 * mm, 13 * mm, CONTENT_WIDTH - 101 * mm]))
        else:
            story.append(_p("The message contains no web links.", "body"))
        attachments = result.get("attachments") or []
        if attachments:
            story += _section("Attachments")
            rows = [[_p(a["name"], "cell"), _colored("Risky type" if a.get("risky") else "Ordinary", STATUS_COLORS["danger" if a.get("risky") else "ok"])]
                    for a in attachments]
            story.append(_grid_table(["File name", "Assessment"], rows, [CONTENT_WIDTH - 40 * mm, 40 * mm]))

    story += _section("Recommended actions")
    for step in _ACTIONS.get(verdict, _ACTIONS["Suspicious"]):
        story.append(_rich(f"&bull;&nbsp;&nbsp;{escape(_clean(step))}", "body"))
        story.append(Spacer(1, 2))

    story += _section("Methodology and model disclosure")
    box = Table([[_p(result.get("model_note") or "No model note was provided.", "body")]], colWidths=[CONTENT_WIDTH])
    box.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.75, NAVY), ("BACKGROUND", (0, 0), (-1, -1), SLATE_LIGHT),
        ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(box)
    story.append(Spacer(1, 5))
    verdict_rule = ("Email verdict bands on the rule score: Safe below 25, Suspicious 25 to 54, Phishing 55 and above." if is_email
                    else "URL verdict bands on the model's phishing probability: Safe below 35, Suspicious 35 to 64, Phishing 65 and above.")
    story.append(_p(verdict_rule + " Confidence shows how strongly the score leans to one side and is capped at 99%.", "small"))

    return _build(story, output_path, f"PhishGuard report: {result['target']}", "PhishGuard Desktop", "Forensic Report")
