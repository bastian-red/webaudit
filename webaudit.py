"""Engine assembly: build_config() + the WebAuditor class wiring crawler, checks,
optional active-probing, and the report generator into a single scan pipeline.

Both cli.py and the tests import this module so there is exactly one engine
implementation, mirroring the sibling projects' netwatch.py pattern.
"""

from __future__ import annotations

from collections.abc import Callable

import requests

from checks import ALL_CHECKS
from core.models import AuditConfig, AuditReport, Finding, PageResult, Severity
from crawler.crawl import Crawler
from offensive.guard import require_lab_target
from offensive.path_probe import PathProbe
from report.generator import build_report


def build_config(args) -> AuditConfig:
    return AuditConfig(
        max_pages=args.max_pages,
        max_depth=args.max_depth,
        timeout=args.timeout,
        user_agent=args.user_agent,
        respect_robots=not args.no_robots,
        active_probes=args.active_probes,
        i_understand_lab=args.i_understand_lab,
        fail_on=Severity(args.fail_on) if args.fail_on else None,
    )


class WebAuditor:
    """Wires the crawler, check modules, and optional active path probe together."""

    def __init__(
        self,
        config: AuditConfig,
        session: requests.Session | None = None,
        crawler: Crawler | None = None,
        checks: tuple[Callable[[PageResult], list], ...] | None = None,
        path_probe: PathProbe | None = None,
    ) -> None:
        self.config = config
        self.session = session or requests.Session()
        self.crawler = crawler or Crawler(config, session=self.session)
        self.checks = checks if checks is not None else ALL_CHECKS
        self.path_probe = path_probe or PathProbe(config, session=self.session)

    def run(
        self,
        target_url: str,
        on_page: Callable[[PageResult], None] | None = None,
    ) -> AuditReport:
        require_lab_target(target_url, allow_override=self.config.i_understand_lab)

        findings: list[Finding] = []
        pages_scanned = 0
        for page in self.crawler.crawl(target_url, on_page=on_page):
            pages_scanned += 1
            for check_fn in self.checks:
                findings.extend(check_fn(page))

        if self.config.active_probes:
            findings.extend(self.path_probe.probe(target_url))

        return build_report(target_url, pages_scanned, findings)
