"""Cookie-flag checks. OWASP A05:2021 / A07:2021 - Identification and Authentication Failures."""

from __future__ import annotations

from core.models import Finding, PageResult, Severity

_OWASP_REF = "A05:2021 / A07:2021 - Security Misconfiguration / Auth Failures"

_SENSITIVE_HINTS = (
    "session",
    "sess",
    "auth",
    "token",
    "sid",
    "login",
    "jsessionid",
    "phpsessid",
    "connect.sid",
)


def _looks_sensitive(name: str) -> bool:
    lowered = name.lower()
    return any(hint in lowered for hint in _SENSITIVE_HINTS)


def _parse_cookie(raw: str) -> tuple[str, dict[str, str | bool]]:
    parts = [p.strip() for p in raw.split(";") if p.strip()]
    if not parts:
        return "", {}
    name = parts[0].split("=", 1)[0].strip()
    attrs: dict[str, str | bool] = {}
    for part in parts[1:]:
        if "=" in part:
            key, value = part.split("=", 1)
            attrs[key.strip().lower()] = value.strip()
        else:
            attrs[part.strip().lower()] = True
    return name, attrs


def check(page: PageResult) -> list[Finding]:
    findings: list[Finding] = []
    is_https = page.url.startswith("https://")

    for raw in page.cookies:
        name, attrs = _parse_cookie(raw)
        if not name:
            continue
        sensitive = _looks_sensitive(name)
        has_secure = "secure" in attrs
        has_httponly = "httponly" in attrs
        samesite = attrs.get("samesite")

        if is_https and not has_secure:
            findings.append(
                Finding(
                    check_id="cookies.missing-secure",
                    category="cookies",
                    severity=Severity.HIGH if sensitive else Severity.MEDIUM,
                    title=f"Cookie '{name}' missing Secure flag",
                    description="Served over HTTPS without Secure, so the cookie could still leak over a downgraded HTTP connection.",
                    url=page.url,
                    evidence=raw,
                    remediation="Add the `Secure` attribute to the cookie.",
                    owasp_ref=_OWASP_REF,
                )
            )

        if not has_httponly:
            findings.append(
                Finding(
                    check_id="cookies.missing-httponly",
                    category="cookies",
                    severity=Severity.HIGH if sensitive else Severity.MEDIUM,
                    title=f"Cookie '{name}' missing HttpOnly flag",
                    description="Without HttpOnly, JavaScript (and any injected XSS payload) can read this cookie.",
                    url=page.url,
                    evidence=raw,
                    remediation="Add the `HttpOnly` attribute to the cookie.",
                    owasp_ref=_OWASP_REF,
                )
            )

        if samesite is None:
            findings.append(
                Finding(
                    check_id="cookies.missing-samesite",
                    category="cookies",
                    severity=Severity.LOW,
                    title=f"Cookie '{name}' missing SameSite attribute",
                    description="Without SameSite, the cookie is sent on cross-site requests, aiding CSRF.",
                    url=page.url,
                    evidence=raw,
                    remediation="Set `SameSite=Lax` or `SameSite=Strict`.",
                    owasp_ref=_OWASP_REF,
                )
            )
        elif isinstance(samesite, str):
            samesite_value = samesite.strip().lower()
            if samesite_value not in ("strict", "lax", "none"):
                findings.append(
                    Finding(
                        check_id="cookies.invalid-samesite",
                        category="cookies",
                        severity=Severity.LOW,
                        title=f"Cookie '{name}' has an invalid SameSite value",
                        description=f"SameSite={samesite} is not a recognized value.",
                        url=page.url,
                        evidence=raw,
                        remediation="Use `Strict`, `Lax`, or `None` (with Secure).",
                        owasp_ref=_OWASP_REF,
                    )
                )
            elif samesite_value == "none" and not has_secure:
                findings.append(
                    Finding(
                        check_id="cookies.samesite-none-insecure",
                        category="cookies",
                        severity=Severity.HIGH,
                        title=f"Cookie '{name}' uses SameSite=None without Secure",
                        description="SameSite=None requires Secure; modern browsers reject the cookie otherwise, and dropping it is unsafe.",
                        url=page.url,
                        evidence=raw,
                        remediation="Add the `Secure` attribute whenever SameSite=None is used.",
                        owasp_ref=_OWASP_REF,
                    )
                )

    return findings
