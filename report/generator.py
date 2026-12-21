"""Aggregate findings into an AuditReport and render it as text, JSON, or HTML.

Any scanned-page content that ends up in a Finding's evidence/description
(header values, HTML comments, form actions) is untrusted input from the
target site. Every render path HTML-escapes it before embedding, so a
malicious target can't stored-XSS the generated report.
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone

from core.models import AuditReport, Finding, Severity

_SEVERITY_ORDER = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)

_SEVERITY_COLORS = {
    Severity.CRITICAL: "#7f1d1d",
    Severity.HIGH: "#b91c1c",
    Severity.MEDIUM: "#c2410c",
    Severity.LOW: "#a16207",
    Severity.INFO: "#1d4ed8",
}


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str]] = set()
    result = []
    for finding in findings:
        key = (finding.check_id, finding.url, finding.evidence)
        if key in seen:
            continue
        seen.add(key)
        result.append(finding)
    return result


def build_report(target: str, pages_scanned: int, findings: list[Finding]) -> AuditReport:
    deduped = _dedupe(findings)
    ordered = sorted(deduped, key=lambda f: (-f.severity.rank, f.category, f.url, f.check_id))
    return AuditReport(target=target, pages_scanned=pages_scanned, findings=ordered)


def render_json(report: AuditReport) -> str:
    return json.dumps(report.to_dict(), indent=2, sort_keys=False)


def render_text(report: AuditReport) -> str:
    lines = [
        f"webaudit report for {report.target}",
        f"pages scanned: {report.pages_scanned}",
        f"findings: {len(report.findings)}",
        "",
    ]
    summary = report.summary()
    lines.append(
        "summary: " + ", ".join(f"{sev.value}={summary[sev.value]}" for sev in _SEVERITY_ORDER)
    )
    lines.append("")

    for finding in report.findings:
        lines.append(f"[{finding.severity.value.upper()}] {finding.title}")
        lines.append(f"  category: {finding.category}  owasp: {finding.owasp_ref}")
        lines.append(f"  url: {finding.url}")
        lines.append(f"  {finding.description}")
        if finding.evidence:
            lines.append(f"  evidence: {finding.evidence}")
        if finding.remediation:
            lines.append(f"  fix: {finding.remediation}")
        lines.append("")

    if not report.findings:
        lines.append("No findings.")

    return "\n".join(lines)


def render_html(report: AuditReport) -> str:
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    summary = report.summary()
    target = html.escape(report.target)

    summary_html = "".join(
        f'<span class="badge" style="background:{_SEVERITY_COLORS[sev]}">'
        f"{html.escape(sev.value)}: {summary[sev.value]}</span>"
        for sev in _SEVERITY_ORDER
    )

    rows = []
    for finding in report.findings:
        color = _SEVERITY_COLORS[finding.severity]
        rows.append(
            "<tr>"
            f'<td><span class="sev" style="background:{color}">{html.escape(finding.severity.value)}</span></td>'
            f"<td>{html.escape(finding.title)}"
            f'<div class="meta">{html.escape(finding.category)} &middot; {html.escape(finding.owasp_ref)}</div>'
            f'<div class="desc">{html.escape(finding.description)}</div>'
            + (
                f'<div class="evidence">evidence: {html.escape(finding.evidence)}</div>'
                if finding.evidence
                else ""
            )
            + (
                f'<div class="fix">fix: {html.escape(finding.remediation)}</div>'
                if finding.remediation
                else ""
            )
            + "</td>"
            f'<td class="url">{html.escape(finding.url)}</td>'
            "</tr>"
        )
    rows_html = "\n".join(rows) if rows else '<tr><td colspan="3">No findings.</td></tr>'

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>webaudit report - {target}</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, sans-serif; margin: 2rem; background: #0b0f19; color: #e5e7eb; }}
  h1 {{ font-size: 1.4rem; }}
  .meta-line {{ color: #9ca3af; margin-bottom: 1rem; }}
  .badge {{ display: inline-block; padding: 0.2rem 0.6rem; border-radius: 999px; color: white;
            font-size: 0.8rem; margin-right: 0.4rem; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 1rem; }}
  td {{ vertical-align: top; padding: 0.6rem; border-bottom: 1px solid #1f2937; }}
  .sev {{ display: inline-block; padding: 0.15rem 0.5rem; border-radius: 4px; color: white;
          font-size: 0.75rem; text-transform: uppercase; white-space: nowrap; }}
  .meta {{ color: #9ca3af; font-size: 0.8rem; margin-top: 0.2rem; }}
  .desc {{ margin-top: 0.4rem; }}
  .evidence, .fix {{ margin-top: 0.3rem; font-size: 0.85rem; color: #93c5fd; word-break: break-all; }}
  .fix {{ color: #86efac; }}
  .url {{ font-size: 0.8rem; color: #9ca3af; word-break: break-all; }}
</style>
</head>
<body>
<h1>webaudit report for {target}</h1>
<div class="meta-line">generated {generated_at} &middot; {report.pages_scanned} page(s) scanned &middot; {len(report.findings)} finding(s)</div>
<div>{summary_html}</div>
<table>
<thead><tr><th>severity</th><th>finding</th><th>url</th></tr></thead>
<tbody>
{rows_html}
</tbody>
</table>
</body>
</html>
"""


def render(report: AuditReport, fmt: str) -> str:
    if fmt == "json":
        return render_json(report)
    if fmt == "html":
        return render_html(report)
    if fmt == "text":
        return render_text(report)
    raise ValueError(f"unknown format: {fmt!r}")
