"""Form/transport checks: HTTP form actions and mixed content. OWASP A02:2021 - Cryptographic Failures."""

from __future__ import annotations

from urllib.parse import urljoin

from bs4 import BeautifulSoup, Tag

from core.html import attr
from core.models import Finding, PageResult, Severity

_OWASP_REF = "A02:2021 - Cryptographic Failures"

_MIXED_CONTENT_TAGS = (("script", "src"), ("img", "src"), ("link", "href"), ("iframe", "src"))


def check(page: PageResult) -> list[Finding]:
    findings: list[Finding] = []
    is_https_page = page.url.startswith("https://")
    soup = BeautifulSoup(page.text, "html.parser")

    for form in soup.find_all("form"):
        if not isinstance(form, Tag):
            continue
        action = attr(form, "action") or page.url
        absolute_action = urljoin(page.url, action)
        has_password = form.find("input", attrs={"type": "password"}) is not None

        if absolute_action.startswith("http://"):
            findings.append(
                Finding(
                    check_id="forms.http-action",
                    category="forms",
                    severity=Severity.HIGH if has_password else Severity.MEDIUM,
                    title="Form submits over plain HTTP",
                    description=(
                        "This form's action URL uses http://, so submitted data "
                        "(including any password field) travels unencrypted."
                    ),
                    url=page.url,
                    evidence=absolute_action,
                    remediation="Serve the form action over HTTPS.",
                    owasp_ref=_OWASP_REF,
                )
            )

    if not is_https_page:
        findings.append(
            Finding(
                check_id="forms.page-not-https",
                category="forms",
                severity=Severity.HIGH,
                title="Page served over plain HTTP",
                description="The page itself (and any form on it) is served without TLS.",
                url=page.url,
                remediation="Serve the site over HTTPS and redirect HTTP to HTTPS.",
                owasp_ref=_OWASP_REF,
            )
        )
    else:
        mixed: list[str] = []
        for tag_name, attr_name in _MIXED_CONTENT_TAGS:
            for tag in soup.find_all(tag_name):
                value = attr(tag, attr_name)
                if value and urljoin(page.url, value).startswith("http://"):
                    mixed.append(urljoin(page.url, value))
        if mixed:
            findings.append(
                Finding(
                    check_id="forms.mixed-content",
                    category="forms",
                    severity=Severity.HIGH,
                    title="Mixed content: HTTPS page loads HTTP resources",
                    description="Active mixed content can be tampered with by a network attacker despite the page's own TLS.",
                    url=page.url,
                    evidence=", ".join(mixed[:5]),
                    remediation="Serve all subresources over HTTPS.",
                    owasp_ref=_OWASP_REF,
                )
            )

    return findings
