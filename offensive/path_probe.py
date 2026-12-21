"""Active probing for commonly-exposed sensitive files. OWASP A05:2021 / A01:2021.

Opt-in only (``--active-probes``) and always guarded to lab/own targets via
:mod:`offensive.guard`, since unlike the passive checks this issues extra
requests looking for files that should never be served.
"""

from __future__ import annotations

import uuid
from urllib.parse import urljoin

import requests

from core.models import AuditConfig, Finding, Severity
from offensive.guard import require_lab_target

_OWASP_REF = "A05:2021 / A01:2021 - Security Misconfiguration / Broken Access Control"

SENSITIVE_PATHS: tuple[str, ...] = (
    ".git/HEAD",
    ".git/config",
    ".env",
    ".env.local",
    "wp-config.php.bak",
    "config.php.bak",
    ".DS_Store",
    "backup.zip",
    "backup.tar.gz",
    "database.sql",
    "dump.sql",
    "id_rsa",
    ".ssh/id_rsa",
    "web.config",
    ".htpasswd",
)


def _severity_for(path: str) -> Severity:
    if path.startswith(".git") or path in (
        ".env",
        ".env.local",
        "id_rsa",
        ".ssh/id_rsa",
        ".htpasswd",
    ):
        return Severity.CRITICAL
    return Severity.HIGH


class PathProbe:
    """Requests a fixed list of well-known sensitive paths against a target origin."""

    def __init__(self, config: AuditConfig, session: requests.Session | None = None) -> None:
        self.config = config
        self.session = session or requests.Session()
        self.session.headers["User-Agent"] = config.user_agent

    def probe(self, base_url: str) -> list[Finding]:
        require_lab_target(base_url, allow_override=self.config.i_understand_lab)

        origin = base_url if base_url.endswith("/") else base_url + "/"
        baseline = self._get(urljoin(origin, f"__webaudit_probe_{uuid.uuid4().hex}__"))

        findings: list[Finding] = []
        for path in SENSITIVE_PATHS:
            url = urljoin(origin, path)
            resp = self._get(url)
            if resp is None or resp.status_code != 200:
                continue
            if self._matches_baseline(resp, baseline):
                continue
            findings.append(
                Finding(
                    check_id=f"offensive.exposed-path.{path}",
                    category="offensive",
                    severity=_severity_for(path),
                    title=f"Sensitive path exposed: /{path}",
                    description=f"GET {url} returned HTTP 200, exposing a file that should never be publicly reachable.",
                    url=url,
                    evidence=f"status={resp.status_code} content-length={len(resp.content)}",
                    remediation="Remove the file from the web root or block it at the server/reverse-proxy config.",
                    owasp_ref=_OWASP_REF,
                )
            )
        return findings

    def _get(self, url: str) -> requests.Response | None:
        try:
            return self.session.get(url, timeout=self.config.timeout, allow_redirects=True)
        except requests.RequestException:
            return None

    @staticmethod
    def _matches_baseline(resp: requests.Response, baseline: requests.Response | None) -> bool:
        """True if ``resp`` looks like the server's generic not-found response
        (a "soft 404" that returns HTTP 200 for anything), not a real file."""
        if baseline is None or baseline.status_code != 200:
            return False
        return abs(len(resp.content) - len(baseline.content)) < 32
