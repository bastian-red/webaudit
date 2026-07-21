"""Data contracts shared by every module: severities, findings, pages, config, reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


@dataclass(frozen=True)
class Finding:
    check_id: str
    category: str
    severity: Severity
    title: str
    description: str
    url: str
    evidence: str = ""
    remediation: str = ""
    owasp_ref: str = ""

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "category": self.category,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "url": self.url,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "owasp_ref": self.owasp_ref,
        }


@dataclass
class PageResult:
    """Everything a check function needs about one crawled or probed page."""

    url: str
    status_code: int
    headers: dict[str, str]
    text: str
    cookies: list[str] = field(default_factory=list)
    """Raw ``Set-Cookie`` header values, one entry per cookie."""
    history: list[str] = field(default_factory=list)
    """URLs of any redirects followed to reach ``url``, in order."""
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "status_code": self.status_code,
            "headers": self.headers,
            "cookies": self.cookies,
            "history": self.history,
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass
class AuditConfig:
    max_pages: int = 20
    max_depth: int = 2
    timeout: float = 10.0
    user_agent: str = "webaudit/1.0 (+educational security scanner)"
    respect_robots: bool = True
    active_probes: bool = False
    i_understand_lab: bool = False
    fail_on: Severity | None = None


@dataclass
class AuditReport:
    target: str
    pages_scanned: int
    findings: list[Finding]

    def summary(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def worst_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "pages_scanned": self.pages_scanned,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
        }
