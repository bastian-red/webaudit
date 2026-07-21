from checks.headers import check
from tests._helpers import make_page


def _ids(findings):
    return {f.check_id for f in findings}


def test_https_page_with_no_headers_flags_everything():
    page = make_page(url="https://example.test/", headers={})
    findings = check(page)
    ids = _ids(findings)
    assert "headers.hsts-missing" in ids
    assert "headers.csp-missing" in ids
    assert "headers.clickjacking" in ids
    assert "headers.nosniff-missing" in ids
    assert "headers.referrer-policy-missing" in ids
    assert "headers.permissions-policy-missing" in ids


def test_http_page_does_not_require_hsts():
    page = make_page(url="http://example.test/", headers={})
    ids = _ids(check(page))
    assert "headers.hsts-missing" not in ids


def test_hsts_max_age_zero_flagged_as_disabled():
    page = make_page(
        url="https://example.test/",
        headers={"Strict-Transport-Security": "max-age=0"},
    )
    ids = _ids(check(page))
    assert "headers.hsts-disabled" in ids
    assert "headers.hsts-missing" not in ids


def test_csp_with_unsafe_inline_flagged():
    page = make_page(
        url="https://example.test/",
        headers={"Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'"},
    )
    ids = _ids(check(page))
    assert "headers.csp-unsafe" in ids
    assert "headers.csp-missing" not in ids


def test_csp_frame_ancestors_satisfies_clickjacking_check():
    page = make_page(
        url="https://example.test/",
        headers={"Content-Security-Policy": "frame-ancestors 'none'"},
    )
    ids = _ids(check(page))
    assert "headers.clickjacking" not in ids


def test_all_headers_present_and_correct_yields_no_findings():
    page = make_page(
        url="https://example.test/",
        headers={
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "geolocation=()",
        },
    )
    assert check(page) == []


def test_header_lookup_is_case_insensitive():
    page = make_page(
        url="https://example.test/",
        headers={
            "strict-transport-security": "max-age=31536000",
            "content-security-policy": "default-src 'self'",
            "x-frame-options": "DENY",
            "x-content-type-options": "NoSniff",
            "referrer-policy": "no-referrer",
            "permissions-policy": "geolocation=()",
        },
    )
    assert check(page) == []
