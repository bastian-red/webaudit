import json
from unittest.mock import patch

from cli import build_parser, main
from core.models import AuditReport, Finding, Severity
from offensive.guard import LabGuardError


def _report(findings=None):
    return AuditReport(target="http://127.0.0.1:5000/", pages_scanned=1, findings=findings or [])


def _finding(severity=Severity.HIGH):
    return Finding(
        check_id="headers.csp-missing",
        category="headers",
        severity=severity,
        title="Missing CSP",
        description="d",
        url="http://127.0.0.1:5000/",
    )


def test_build_parser_scan_defaults():
    parser = build_parser()
    args = parser.parse_args(["scan", "http://127.0.0.1:5000/"])
    assert args.max_pages == 20
    assert args.format == "text"
    assert args.active_probes is False
    assert args.fail_on is None


def test_main_scan_prints_text_report(capsys):
    with patch("cli.WebAuditor") as MockAuditor:
        MockAuditor.return_value.run.return_value = _report([_finding()])
        exit_code = main(["scan", "http://127.0.0.1:5000/"])
    out = capsys.readouterr().out
    assert exit_code == 0
    assert "Missing CSP" in out


def test_main_scan_json_format_is_valid(capsys):
    with patch("cli.WebAuditor") as MockAuditor:
        MockAuditor.return_value.run.return_value = _report([_finding()])
        main(["scan", "http://127.0.0.1:5000/", "--format", "json"])
    out = capsys.readouterr().out
    parsed = json.loads(out)
    assert parsed["target"] == "http://127.0.0.1:5000/"


def test_main_scan_writes_output_file(tmp_path):
    output_path = tmp_path / "reports" / "demo.html"
    with patch("cli.WebAuditor") as MockAuditor:
        MockAuditor.return_value.run.return_value = _report([_finding()])
        main(["scan", "http://127.0.0.1:5000/", "--format", "html", "--output", str(output_path)])
    assert output_path.exists()
    assert "Missing CSP" in output_path.read_text()


def test_main_scan_fail_on_triggers_nonzero_exit():
    with patch("cli.WebAuditor") as MockAuditor:
        MockAuditor.return_value.run.return_value = _report([_finding(Severity.HIGH)])
        exit_code = main(["scan", "http://127.0.0.1:5000/", "--fail-on", "high"])
    assert exit_code == 1


def test_main_scan_fail_on_passes_when_below_threshold():
    with patch("cli.WebAuditor") as MockAuditor:
        MockAuditor.return_value.run.return_value = _report([_finding(Severity.LOW)])
        exit_code = main(["scan", "http://127.0.0.1:5000/", "--fail-on", "critical"])
    assert exit_code == 0


def test_main_scan_lab_guard_error_exits_2(capsys):
    with patch("cli.WebAuditor") as MockAuditor:
        MockAuditor.return_value.run.side_effect = LabGuardError("not a lab target")
        exit_code = main(["scan", "http://8.8.8.8/"])
    assert exit_code == 2
    assert "not a lab target" in capsys.readouterr().err
