"""Seeded synthetic PageResult corpora with ground-truth secure/insecure labels.

Each generator builds cases along the same axes the corresponding check
module inspects, mixing purely random combinations with fixed adversarial
edge cases (HTTP-vs-HTTPS boundary, relative form actions, SameSite=None).
Every generator is ``random.Random(seed)``-seeded for reproducibility.
"""

from __future__ import annotations

import random

from core.models import PageResult

_REQUIRED_HEADERS_HTTPS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=()",
}
_REQUIRED_HEADERS_HTTP = {
    k: v for k, v in _REQUIRED_HEADERS_HTTPS.items() if k != "Strict-Transport-Security"
}


def generate_header_cases(seed: int, n: int) -> list[tuple[PageResult, bool]]:
    rng = random.Random(seed)
    cases: list[tuple[PageResult, bool]] = []

    for i in range(n):
        is_https = rng.random() < 0.7
        url = f"{'https' if is_https else 'http'}://synthetic.test/headers/{i}"
        required = dict(_REQUIRED_HEADERS_HTTPS if is_https else _REQUIRED_HEADERS_HTTP)

        is_secure = rng.random() < 0.5
        headers = dict(required)
        if not is_secure:
            missing_count = rng.randint(1, len(required))
            for key in rng.sample(list(required), missing_count):
                del headers[key]

        cases.append(
            (PageResult(url=url, status_code=200, headers=headers, text="<html></html>"), is_secure)
        )

    # Adversarial edge cases.
    cases.append(
        (
            PageResult(
                url="https://synthetic.test/headers/edge-hsts-zero",
                status_code=200,
                headers={**_REQUIRED_HEADERS_HTTPS, "Strict-Transport-Security": "max-age=0"},
                text="<html></html>",
            ),
            False,
        )
    )
    cases.append(
        (
            PageResult(
                url="http://synthetic.test/headers/edge-http-no-hsts-needed",
                status_code=200,
                headers=_REQUIRED_HEADERS_HTTP,
                text="<html></html>",
            ),
            True,
        )
    )
    return cases


def generate_cookie_cases(seed: int, n: int) -> list[tuple[PageResult, bool]]:
    rng = random.Random(seed)
    cases: list[tuple[PageResult, bool]] = []

    for i in range(n):
        name = rng.choice(["sessionid", "auth_token", "theme", "csrftoken", "user_pref"])
        is_secure = rng.random() < 0.5
        if is_secure:
            samesite = rng.choice(["Strict", "Lax"])
            cookie = f"{name}=v; Secure; HttpOnly; SameSite={samesite}"
        else:
            flags = []
            if rng.random() < 0.5:
                flags.append("Secure")
            if rng.random() < 0.5:
                flags.append("HttpOnly")
            if rng.random() < 0.3:
                flags.append("SameSite=Lax")
            cookie = f"{name}=v" + ("; " + "; ".join(flags) if flags else "")
            if "Secure" in flags and "HttpOnly" in flags and "SameSite=Lax" in flags:
                is_secure = True  # accidentally generated a secure cookie; relabel

        url = f"https://synthetic.test/cookies/{i}"
        cases.append(
            (
                PageResult(
                    url=url, status_code=200, headers={}, text="<html></html>", cookies=[cookie]
                ),
                is_secure,
            )
        )

    # Adversarial: SameSite=None without Secure must be flagged even if HttpOnly is set.
    cases.append(
        (
            PageResult(
                url="https://synthetic.test/cookies/edge-samesite-none",
                status_code=200,
                headers={},
                text="<html></html>",
                cookies=["sessionid=v; HttpOnly; SameSite=None"],
            ),
            False,
        )
    )
    # Adversarial: SameSite=None with Secure is fine.
    cases.append(
        (
            PageResult(
                url="https://synthetic.test/cookies/edge-samesite-none-secure",
                status_code=200,
                headers={},
                text="<html></html>",
                cookies=["sessionid=v; Secure; HttpOnly; SameSite=None"],
            ),
            True,
        )
    )
    return cases


def generate_form_cases(seed: int, n: int) -> list[tuple[PageResult, bool]]:
    rng = random.Random(seed)
    cases: list[tuple[PageResult, bool]] = []

    for i in range(n):
        is_https_page = rng.random() < 0.7
        scheme = "https" if is_https_page else "http"
        page_url = f"{scheme}://synthetic.test/forms/{i}"

        is_secure = is_https_page and rng.random() < 0.5
        if is_secure:
            html = f'<html><body><form action="{page_url}"><input type="password" name="p"></form></body></html>'
        elif not is_https_page:
            html = "<html><body>plain http page, no forms needed to be insecure</body></html>"
        else:
            html = (
                '<html><body><form action="http://synthetic.test/login">'
                '<input type="password" name="p"></form></body></html>'
            )

        cases.append((PageResult(url=page_url, status_code=200, headers={}, text=html), is_secure))

    # Adversarial: relative action on an HTTPS page inherits HTTPS -> secure.
    cases.append(
        (
            PageResult(
                url="https://synthetic.test/forms/edge-relative",
                status_code=200,
                headers={},
                text='<html><body><form action="/login"><input type="password" name="p"></form></body></html>',
            ),
            True,
        )
    )
    # Adversarial: HTTPS page loading an HTTP script is mixed content -> insecure.
    cases.append(
        (
            PageResult(
                url="https://synthetic.test/forms/edge-mixed-content",
                status_code=200,
                headers={},
                text='<html><head><script src="http://cdn.synthetic.test/lib.js"></script></head><body></body></html>',
            ),
            False,
        )
    )
    return cases


def generate_exposure_cases(seed: int, n: int) -> list[tuple[PageResult, bool]]:
    rng = random.Random(seed)
    cases: list[tuple[PageResult, bool]] = []

    for i in range(n):
        is_secure = rng.random() < 0.5
        headers: dict[str, str] = {}
        html = "<html><head></head><body>content</body></html>"
        if not is_secure:
            signal = rng.choice(["server", "x-powered-by", "generator", "comment"])
            if signal == "server":
                headers["Server"] = "nginx/1.18.0"
            elif signal == "x-powered-by":
                headers["X-Powered-By"] = "PHP/8.2.4"
            elif signal == "generator":
                html = '<html><head><meta name="generator" content="WordPress 6.4"></head><body></body></html>'
            else:
                html = "<html><body><!-- build v2.1.0 --></body></html>"

        url = f"https://synthetic.test/exposure/{i}"
        cases.append((PageResult(url=url, status_code=200, headers=headers, text=html), is_secure))

    # Adversarial: version-less Server header should not be flagged.
    cases.append(
        (
            PageResult(
                url="https://synthetic.test/exposure/edge-no-version",
                status_code=200,
                headers={"Server": "nginx"},
                text="<html></html>",
            ),
            True,
        )
    )
    return cases
