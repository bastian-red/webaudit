import re
import threading

import pytest
import responses

from core.models import AuditConfig
from offensive.guard import LabGuardError
from offensive.path_probe import SENSITIVE_PATHS
from webaudit import WebAuditor, build_config

_ROBOTS_ALLOW_ALL = "User-agent: *\nAllow: /\n"
_ORIGIN = "http://example.test/"
_BASELINE_RE = re.compile(r"http://example\.test/__webaudit_probe_.*")


def _config(**overrides) -> AuditConfig:
    defaults = dict(
        max_pages=20, max_depth=2, timeout=5.0, respect_robots=True, i_understand_lab=False
    )
    defaults.update(overrides)
    return AuditConfig(**defaults)


class _Args:
    def __init__(self, **kwargs):
        self.max_pages = 20
        self.max_depth = 2
        self.timeout = 10.0
        self.user_agent = "webaudit-test"
        self.no_robots = False
        self.active_probes = False
        self.i_understand_lab = False
        self.fail_on = None
        for key, value in kwargs.items():
            setattr(self, key, value)


def test_build_config_maps_args_to_audit_config():
    args = _Args(fail_on="high")
    config = build_config(args)
    assert config.max_pages == 20
    assert config.fail_on.value == "high"
    assert config.respect_robots is True


@responses.activate
def test_webaudit_run_aggregates_findings_across_checks():
    responses.add(
        responses.GET, "http://example.test/robots.txt", body=_ROBOTS_ALLOW_ALL, status=200
    )
    responses.add(
        responses.GET,
        _ORIGIN,
        body="<html><head></head><body>no forms</body></html>",
        status=200,
        headers=[("Set-Cookie", "sessionid=abc; Path=/")],
    )

    report = WebAuditor(_config()).run(_ORIGIN)

    assert report.pages_scanned == 1
    categories = {f.category for f in report.findings}
    assert "headers" in categories
    assert "cookies" in categories


@responses.activate
def test_webaudit_run_calls_on_page_callback():
    responses.add(
        responses.GET, "http://example.test/robots.txt", body=_ROBOTS_ALLOW_ALL, status=200
    )
    responses.add(responses.GET, _ORIGIN, body="<html></html>", status=200)

    seen = []
    WebAuditor(_config()).run(_ORIGIN, on_page=seen.append)
    assert len(seen) == 1


def test_webaudit_run_raises_for_non_lab_target_without_override():
    with pytest.raises(LabGuardError):
        WebAuditor(_config(i_understand_lab=False)).run("http://8.8.8.8/")


@responses.activate
def test_webaudit_run_with_active_probes_includes_offensive_findings():
    responses.add(
        responses.GET, "http://example.test/robots.txt", body=_ROBOTS_ALLOW_ALL, status=200
    )
    responses.add(responses.GET, _ORIGIN, body="<html></html>", status=200)
    responses.add(responses.GET, _BASELINE_RE, body="Not Found", status=404)
    for path in SENSITIVE_PATHS:
        if path == ".env":
            continue
        responses.add(responses.GET, _ORIGIN + path, body="Not Found", status=404)
    responses.add(responses.GET, _ORIGIN + ".env", body="SECRET=leaked\n" * 3, status=200)

    report = WebAuditor(_config(active_probes=True)).run(_ORIGIN)

    assert any(f.category == "offensive" for f in report.findings)


# --- Real end-to-end test against samples/vulnerable_app.py -----------------


@pytest.fixture
def vulnerable_app_url():
    from werkzeug.serving import make_server

    from samples.vulnerable_app import app

    server = make_server("127.0.0.1", 0, app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/"
    finally:
        server.shutdown()
        thread.join(timeout=5)


def test_end_to_end_scan_finds_every_planted_issue(vulnerable_app_url):
    config = AuditConfig(max_pages=10, max_depth=1, timeout=5.0, active_probes=True)
    report = WebAuditor(config).run(vulnerable_app_url)

    check_ids = {f.check_id for f in report.findings}

    # headers.py: no security headers set anywhere on the demo app.
    assert "headers.csp-missing" in check_ids
    assert "headers.clickjacking" in check_ids

    # cookies.py: sessionid cookie has no flags at all.
    assert "cookies.missing-httponly" in check_ids
    assert "cookies.missing-samesite" in check_ids

    # forms.py: login form action is an absolute http:// URL with a password field.
    assert "forms.http-action" in check_ids

    # exposure.py: version-leaking Server/X-Powered-By headers, generator meta, HTML comment.
    assert "exposure.server-version" in check_ids
    assert "exposure.x-powered-by" in check_ids
    assert "exposure.generator-meta" in check_ids
    assert "exposure.html-comment-version" in check_ids

    # offensive/path_probe.py: /.env and /.git/HEAD are really served.
    exposed_urls = {f.url for f in report.findings if f.category == "offensive"}
    assert any(u.endswith("/.env") for u in exposed_urls)
    assert any(u.endswith("/.git/HEAD") for u in exposed_urls)
