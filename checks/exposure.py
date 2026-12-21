"""Version/technology disclosure checks. OWASP A06:2021 - Vulnerable and Outdated Components."""

from __future__ import annotations

import re

from bs4 import BeautifulSoup, Comment

from core.html import attr
from core.models import Finding, PageResult, Severity

_OWASP_REF = "A06:2021 - Vulnerable and Outdated Components"
_VERSION_RE = re.compile(r"\d+\.\d+(\.\d+)?")


def _get(headers: dict[str, str], name: str) -> str | None:
    lowered = {k.lower(): v for k, v in headers.items()}
    return lowered.get(name.lower())


def check(page: PageResult) -> list[Finding]:
    findings: list[Finding] = []

    server = _get(page.headers, "Server")
    if server and _VERSION_RE.search(server):
        findings.append(
            Finding(
                check_id="exposure.server-version",
                category="exposure",
                severity=Severity.INFO,
                title="Server header discloses software version",
                description="The Server header reveals a specific software version, aiding vulnerability targeting.",
                url=page.url,
                evidence=server,
                remediation="Suppress or generalize the Server header at the reverse proxy/server config.",
                owasp_ref=_OWASP_REF,
            )
        )

    powered_by = _get(page.headers, "X-Powered-By")
    if powered_by:
        findings.append(
            Finding(
                check_id="exposure.x-powered-by",
                category="exposure",
                severity=Severity.INFO,
                title="X-Powered-By header discloses backend technology",
                description="This header reveals the backend framework/language, aiding reconnaissance.",
                url=page.url,
                evidence=powered_by,
                remediation="Disable the X-Powered-By header.",
                owasp_ref=_OWASP_REF,
            )
        )

    soup = BeautifulSoup(page.text, "html.parser")
    generator = soup.find("meta", attrs={"name": re.compile("^generator$", re.IGNORECASE)})
    generator_content = attr(generator, "content")
    if generator_content:
        findings.append(
            Finding(
                check_id="exposure.generator-meta",
                category="exposure",
                severity=Severity.INFO,
                title="HTML generator meta tag discloses CMS/framework",
                description='A <meta name="generator"> tag reveals the CMS or framework in use.',
                url=page.url,
                evidence=generator_content,
                remediation="Remove the generator meta tag from the page template.",
                owasp_ref=_OWASP_REF,
            )
        )

    comments = soup.find_all(string=lambda text: isinstance(text, Comment))
    for comment in comments:
        if _VERSION_RE.search(str(comment)):
            findings.append(
                Finding(
                    check_id="exposure.html-comment-version",
                    category="exposure",
                    severity=Severity.INFO,
                    title="HTML comment discloses version information",
                    description="An HTML comment left in the shipped page contains a version-like string.",
                    url=page.url,
                    evidence=str(comment).strip()[:200],
                    remediation="Strip developer comments from production HTML.",
                    owasp_ref=_OWASP_REF,
                )
            )
            break

    return findings
