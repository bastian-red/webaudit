"""Security-header checks. OWASP A05:2021 - Security Misconfiguration."""

from __future__ import annotations

from core.models import Finding, PageResult, Severity

_OWASP_REF = "A05:2021 - Security Misconfiguration"


def _get(headers: dict[str, str], name: str) -> str | None:
    lowered = {k.lower(): v for k, v in headers.items()}
    return lowered.get(name.lower())


def check(page: PageResult) -> list[Finding]:
    findings: list[Finding] = []
    is_https = page.url.startswith("https://")

    if is_https:
        hsts = _get(page.headers, "Strict-Transport-Security")
        if not hsts:
            findings.append(
                Finding(
                    check_id="headers.hsts-missing",
                    category="headers",
                    severity=Severity.HIGH,
                    title="Missing Strict-Transport-Security header",
                    description=(
                        "The page is served over HTTPS but does not send an "
                        "HSTS header, so browsers won't enforce TLS on future visits."
                    ),
                    url=page.url,
                    remediation="Send `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
                    owasp_ref=_OWASP_REF,
                )
            )
        elif "max-age=0" in hsts.lower().replace(" ", ""):
            findings.append(
                Finding(
                    check_id="headers.hsts-disabled",
                    category="headers",
                    severity=Severity.HIGH,
                    title="Strict-Transport-Security disabled (max-age=0)",
                    description="HSTS is present but max-age=0 tells browsers to stop enforcing TLS.",
                    url=page.url,
                    evidence=hsts,
                    remediation="Set a positive max-age, e.g. `max-age=31536000; includeSubDomains`.",
                    owasp_ref=_OWASP_REF,
                )
            )

    csp = _get(page.headers, "Content-Security-Policy")
    if not csp:
        findings.append(
            Finding(
                check_id="headers.csp-missing",
                category="headers",
                severity=Severity.MEDIUM,
                title="Missing Content-Security-Policy header",
                description="No CSP means the browser has no policy limiting script/style/frame sources.",
                url=page.url,
                remediation="Define a restrictive CSP, e.g. `default-src 'self'`.",
                owasp_ref=_OWASP_REF,
            )
        )
    elif "unsafe-inline" in csp.lower() or "unsafe-eval" in csp.lower():
        findings.append(
            Finding(
                check_id="headers.csp-unsafe",
                category="headers",
                severity=Severity.LOW,
                title="Content-Security-Policy allows unsafe-inline/unsafe-eval",
                description="The CSP weakens XSS protection by allowing inline or eval'd script.",
                url=page.url,
                evidence=csp,
                remediation="Remove 'unsafe-inline'/'unsafe-eval'; use nonces or hashes instead.",
                owasp_ref=_OWASP_REF,
            )
        )

    xfo = _get(page.headers, "X-Frame-Options")
    frame_ancestors = bool(csp and "frame-ancestors" in csp.lower())
    if not xfo and not frame_ancestors:
        findings.append(
            Finding(
                check_id="headers.clickjacking",
                category="headers",
                severity=Severity.MEDIUM,
                title="No clickjacking protection (X-Frame-Options or CSP frame-ancestors)",
                description="The page can be embedded in a hostile <iframe> for clickjacking attacks.",
                url=page.url,
                remediation="Send `X-Frame-Options: DENY` or a CSP `frame-ancestors 'none'` directive.",
                owasp_ref=_OWASP_REF,
            )
        )

    xcto = _get(page.headers, "X-Content-Type-Options")
    if not xcto or xcto.strip().lower() != "nosniff":
        findings.append(
            Finding(
                check_id="headers.nosniff-missing",
                category="headers",
                severity=Severity.LOW,
                title="Missing or incorrect X-Content-Type-Options header",
                description="Without `nosniff`, browsers may MIME-sniff responses and execute unintended content.",
                url=page.url,
                evidence=xcto or "(absent)",
                remediation="Send `X-Content-Type-Options: nosniff`.",
                owasp_ref=_OWASP_REF,
            )
        )

    if not _get(page.headers, "Referrer-Policy"):
        findings.append(
            Finding(
                check_id="headers.referrer-policy-missing",
                category="headers",
                severity=Severity.LOW,
                title="Missing Referrer-Policy header",
                description="Full URLs (possibly containing tokens) may leak to third parties via the Referer header.",
                url=page.url,
                remediation="Send `Referrer-Policy: strict-origin-when-cross-origin` (or stricter).",
                owasp_ref=_OWASP_REF,
            )
        )

    if not _get(page.headers, "Permissions-Policy"):
        findings.append(
            Finding(
                check_id="headers.permissions-policy-missing",
                category="headers",
                severity=Severity.LOW,
                title="Missing Permissions-Policy header",
                description="No policy restricts access to powerful browser features (camera, geolocation, etc.).",
                url=page.url,
                remediation="Send a `Permissions-Policy` header disabling unused features.",
                owasp_ref=_OWASP_REF,
            )
        )

    return findings
