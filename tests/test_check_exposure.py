from checks.exposure import check
from tests._helpers import make_page


def _ids(findings):
    return {f.check_id for f in findings}


def test_server_header_with_version_flagged():
    page = make_page(headers={"Server": "nginx/1.18.0"})
    ids = _ids(check(page))
    assert "exposure.server-version" in ids


def test_server_header_without_version_not_flagged():
    page = make_page(headers={"Server": "nginx"})
    ids = _ids(check(page))
    assert "exposure.server-version" not in ids


def test_x_powered_by_always_flagged():
    page = make_page(headers={"X-Powered-By": "PHP/8.2.4"})
    ids = _ids(check(page))
    assert "exposure.x-powered-by" in ids


def test_generator_meta_tag_flagged():
    page = make_page(
        text='<html><head><meta name="generator" content="WordPress 6.4"></head></html>'
    )
    ids = _ids(check(page))
    assert "exposure.generator-meta" in ids


def test_html_comment_with_version_flagged():
    page = make_page(text="<html><body><!-- build: acme-portal v1.4.2 --></body></html>")
    ids = _ids(check(page))
    assert "exposure.html-comment-version" in ids


def test_html_comment_without_version_not_flagged():
    page = make_page(text="<html><body><!-- TODO: fix layout --></body></html>")
    ids = _ids(check(page))
    assert "exposure.html-comment-version" not in ids


def test_clean_page_yields_no_findings():
    page = make_page(headers={"Content-Type": "text/html"}, text="<html><body>clean</body></html>")
    assert check(page) == []
