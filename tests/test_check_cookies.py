from checks.cookies import check
from tests._helpers import make_page


def _ids(findings):
    return {f.check_id for f in findings}


def test_session_cookie_missing_all_flags_on_https_is_high():
    page = make_page(url="https://example.test/", cookies=["sessionid=abc123; Path=/"])
    findings = check(page)
    ids = _ids(findings)
    assert "cookies.missing-secure" in ids
    assert "cookies.missing-httponly" in ids
    assert "cookies.missing-samesite" in ids
    for f in findings:
        if f.check_id in ("cookies.missing-secure", "cookies.missing-httponly"):
            assert f.severity.value == "high"


def test_non_sensitive_cookie_missing_flags_is_medium():
    page = make_page(url="https://example.test/", cookies=["theme=dark; Path=/"])
    findings = check(page)
    severities = {f.check_id: f.severity.value for f in findings}
    assert severities["cookies.missing-secure"] == "medium"
    assert severities["cookies.missing-httponly"] == "medium"


def test_fully_flagged_cookie_yields_no_findings():
    page = make_page(
        url="https://example.test/",
        cookies=["sessionid=abc123; Path=/; Secure; HttpOnly; SameSite=Strict"],
    )
    assert check(page) == []


def test_http_page_does_not_require_secure_flag():
    page = make_page(
        url="http://example.test/", cookies=["sessionid=abc123; HttpOnly; SameSite=Lax"]
    )
    ids = _ids(check(page))
    assert "cookies.missing-secure" not in ids


def test_samesite_none_without_secure_is_high():
    page = make_page(
        url="https://example.test/",
        cookies=["sessionid=abc123; HttpOnly; SameSite=None"],
    )
    ids = _ids(check(page))
    assert "cookies.samesite-none-insecure" in ids


def test_samesite_none_with_secure_does_not_trigger_insecure_finding():
    page = make_page(
        url="https://example.test/",
        cookies=["sessionid=abc123; Secure; HttpOnly; SameSite=None"],
    )
    ids = _ids(check(page))
    assert "cookies.samesite-none-insecure" not in ids


def test_invalid_samesite_value_flagged():
    page = make_page(
        url="https://example.test/",
        cookies=["sessionid=abc123; Secure; HttpOnly; SameSite=Bogus"],
    )
    ids = _ids(check(page))
    assert "cookies.invalid-samesite" in ids


def test_no_cookies_yields_no_findings():
    page = make_page(url="https://example.test/", cookies=[])
    assert check(page) == []
