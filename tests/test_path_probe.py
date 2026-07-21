import re

import pytest
import responses

from core.models import AuditConfig
from offensive.guard import LabGuardError
from offensive.path_probe import SENSITIVE_PATHS, PathProbe

_BASELINE_RE = re.compile(r"http://example\.test/__webaudit_probe_.*")
_ORIGIN = "http://example.test/"


def _config(**overrides) -> AuditConfig:
    defaults = dict(timeout=5.0, i_understand_lab=False)
    defaults.update(overrides)
    return AuditConfig(**defaults)


def _register_all_404():
    responses.add(responses.GET, _BASELINE_RE, body="Not Found", status=404)
    for path in SENSITIVE_PATHS:
        responses.add(responses.GET, _ORIGIN + path, body="Not Found", status=404)


@responses.activate
def test_probe_finds_real_exposed_files():
    responses.add(responses.GET, _BASELINE_RE, body="Not Found", status=404)
    for path in SENSITIVE_PATHS:
        if path in (".env", ".git/HEAD"):
            continue
        responses.add(responses.GET, _ORIGIN + path, body="Not Found", status=404)
    responses.add(responses.GET, _ORIGIN + ".env", body="DATABASE_URL=postgres://demo\nSECRET_KEY=x\n", status=200)
    responses.add(responses.GET, _ORIGIN + ".git/HEAD", body="ref: refs/heads/main\n", status=200)

    probe = PathProbe(_config())
    findings = probe.probe(_ORIGIN)

    exposed = {f.url for f in findings}
    assert _ORIGIN + ".env" in exposed
    assert _ORIGIN + ".git/HEAD" in exposed
    assert len(findings) == 2


@responses.activate
def test_probe_severities_git_and_env_are_critical():
    responses.add(responses.GET, _BASELINE_RE, body="Not Found", status=404)
    for path in SENSITIVE_PATHS:
        if path in (".env", "backup.zip"):
            continue
        responses.add(responses.GET, _ORIGIN + path, body="Not Found", status=404)
    responses.add(responses.GET, _ORIGIN + ".env", body="SECRET=x\n" * 5, status=200)
    responses.add(responses.GET, _ORIGIN + "backup.zip", body=b"PK\x03\x04" + b"0" * 200, status=200)

    probe = PathProbe(_config())
    findings = probe.probe(_ORIGIN)

    by_path = {f.url.rsplit("/", 1)[-1] or f.url: f for f in findings}
    env_finding = next(f for f in findings if f.url.endswith(".env"))
    backup_finding = next(f for f in findings if f.url.endswith("backup.zip"))
    assert env_finding.severity.value == "critical"
    assert backup_finding.severity.value == "high"


@responses.activate
def test_probe_ignores_soft_404_that_returns_200_for_everything():
    soft_404_body = "<html><body>Oops, page not found</body></html>"
    responses.add(responses.GET, _BASELINE_RE, body=soft_404_body, status=200)
    for path in SENSITIVE_PATHS:
        responses.add(responses.GET, _ORIGIN + path, body=soft_404_body, status=200)

    probe = PathProbe(_config())
    findings = probe.probe(_ORIGIN)

    assert findings == []


@responses.activate
def test_probe_ignores_non_200_status():
    _register_all_404()
    probe = PathProbe(_config())
    assert probe.probe(_ORIGIN) == []


def test_probe_requires_lab_target_without_override():
    probe = PathProbe(_config(i_understand_lab=False))
    with pytest.raises(LabGuardError):
        probe.probe("http://8.8.8.8/")


@responses.activate
def test_probe_allows_non_lab_target_with_override():
    responses.add(responses.GET, _BASELINE_RE, body="Not Found", status=404)
    for path in SENSITIVE_PATHS:
        responses.add(responses.GET, f"http://8.8.8.8/{path}", body="Not Found", status=404)

    probe = PathProbe(_config(i_understand_lab=True))
    findings = probe.probe("http://8.8.8.8/")
    assert findings == []
