from checks.forms import check
from tests._helpers import make_page


def _ids(findings):
    return {f.check_id for f in findings}


def test_https_page_no_forms_no_mixed_content_clean():
    page = make_page(url="https://example.test/", text="<html><body>no forms here</body></html>")
    assert check(page) == []


def test_form_with_http_action_and_password_is_high():
    html = """
    <html><body>
    <form action="http://example.test/login" method="post">
      <input type="text" name="user">
      <input type="password" name="pass">
    </form>
    </body></html>
    """
    page = make_page(url="https://example.test/", text=html)
    findings = check(page)
    matches = [f for f in findings if f.check_id == "forms.http-action"]
    assert len(matches) == 1
    assert matches[0].severity.value == "high"


def test_form_with_http_action_no_password_is_medium():
    html = """
    <html><body>
    <form action="http://example.test/search" method="get">
      <input type="text" name="q">
    </form>
    </body></html>
    """
    page = make_page(url="https://example.test/", text=html)
    findings = [f for f in check(page) if f.check_id == "forms.http-action"]
    assert findings[0].severity.value == "medium"


def test_form_with_relative_action_inherits_page_scheme():
    html = '<html><body><form action="/login"><input type="password" name="p"></form></body></html>'
    page = make_page(url="https://example.test/account", text=html)
    ids = _ids(check(page))
    assert "forms.http-action" not in ids


def test_http_page_flagged_regardless_of_forms():
    page = make_page(url="http://example.test/", text="<html><body>plain page</body></html>")
    ids = _ids(check(page))
    assert "forms.page-not-https" in ids


def test_https_page_with_http_script_is_mixed_content():
    html = '<html><head><script src="http://cdn.example.com/lib.js"></script></head><body></body></html>'
    page = make_page(url="https://example.test/", text=html)
    ids = _ids(check(page))
    assert "forms.mixed-content" in ids


def test_https_page_with_https_resources_is_clean():
    html = '<html><head><script src="https://cdn.example.com/lib.js"></script></head><body></body></html>'
    page = make_page(url="https://example.test/", text=html)
    ids = _ids(check(page))
    assert "forms.mixed-content" not in ids
