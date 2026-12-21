import json

from core.models import Finding, Severity
from report.generator import build_report, render_html, render_json, render_text


def _finding(
    check_id="a",
    url="https://example.test/",
    severity=Severity.HIGH,
    evidence="",
    category="headers",
):
    return Finding(
        check_id=check_id,
        category=category,
        severity=severity,
        title=f"title {check_id}",
        description="description",
        url=url,
        evidence=evidence,
        remediation="fix it",
        owasp_ref="A05:2021",
    )


def test_build_report_dedupes_identical_findings():
    findings = [_finding("a"), _finding("a"), _finding("b")]
    report = build_report("https://example.test/", 1, findings)
    assert len(report.findings) == 2


def test_build_report_sorts_by_severity_descending():
    findings = [
        _finding("low1", severity=Severity.LOW),
        _finding("crit1", severity=Severity.CRITICAL),
        _finding("med1", severity=Severity.MEDIUM),
    ]
    report = build_report("https://example.test/", 1, findings)
    assert [f.check_id for f in report.findings] == ["crit1", "med1", "low1"]


def test_render_json_is_valid_and_matches_report():
    findings = [_finding("a", severity=Severity.HIGH)]
    report = build_report("https://example.test/", 3, findings)
    parsed = json.loads(render_json(report))
    assert parsed["target"] == "https://example.test/"
    assert parsed["pages_scanned"] == 3
    assert parsed["summary"]["high"] == 1
    assert len(parsed["findings"]) == 1


def test_render_text_includes_target_and_titles():
    report = build_report("https://example.test/", 1, [_finding("a")])
    text = render_text(report)
    assert "https://example.test/" in text
    assert "title a" in text


def test_render_text_no_findings_message():
    report = build_report("https://example.test/", 1, [])
    assert "No findings." in render_text(report)


def test_render_html_escapes_evidence_to_prevent_stored_xss():
    malicious = "<script>alert(1)</script>"
    report = build_report("https://example.test/", 1, [_finding("a", evidence=malicious)])
    html_out = render_html(report)
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;" in html_out


def test_render_html_escapes_target_url():
    report = build_report('https://example.test/"><img src=x onerror=alert(1)>', 1, [])
    html_out = render_html(report)
    assert "<img src=x" not in html_out


def test_render_html_contains_severity_badges():
    report = build_report("https://example.test/", 1, [_finding("a", severity=Severity.CRITICAL)])
    html_out = render_html(report)
    assert "critical" in html_out.lower()
