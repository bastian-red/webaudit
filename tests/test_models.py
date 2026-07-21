from core.models import AuditReport, Finding, Severity


def test_severity_rank_orders_critical_highest():
    assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.MEDIUM.rank
    assert Severity.MEDIUM.rank > Severity.LOW.rank > Severity.INFO.rank


def test_finding_to_dict_roundtrips_fields():
    finding = Finding(
        check_id="x.y",
        category="headers",
        severity=Severity.HIGH,
        title="t",
        description="d",
        url="https://example.test/",
        evidence="ev",
        remediation="fix it",
        owasp_ref="A05:2021",
    )
    d = finding.to_dict()
    assert d["severity"] == "high"
    assert d["check_id"] == "x.y"
    assert d["owasp_ref"] == "A05:2021"


def test_audit_report_summary_counts_by_severity():
    findings = [
        Finding("a", "headers", Severity.HIGH, "t1", "d", "u"),
        Finding("b", "headers", Severity.HIGH, "t2", "d", "u"),
        Finding("c", "cookies", Severity.LOW, "t3", "d", "u"),
    ]
    report = AuditReport(target="https://example.test/", pages_scanned=1, findings=findings)
    summary = report.summary()
    assert summary["high"] == 2
    assert summary["low"] == 1
    assert summary["critical"] == 0


def test_audit_report_worst_severity_none_when_empty():
    report = AuditReport(target="u", pages_scanned=0, findings=[])
    assert report.worst_severity() is None


def test_audit_report_worst_severity_picks_max():
    findings = [
        Finding("a", "headers", Severity.LOW, "t1", "d", "u"),
        Finding("b", "headers", Severity.CRITICAL, "t2", "d", "u"),
        Finding("c", "cookies", Severity.MEDIUM, "t3", "d", "u"),
    ]
    report = AuditReport(target="u", pages_scanned=1, findings=findings)
    assert report.worst_severity() == Severity.CRITICAL
