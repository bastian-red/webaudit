import responses

from core.models import AuditConfig
from crawler.crawl import Crawler

_ROBOTS_ALLOW_ALL = "User-agent: *\nAllow: /\n"
_ROBOTS_DISALLOW_PRIVATE = "User-agent: *\nDisallow: /private\n"


def _config(**overrides) -> AuditConfig:
    defaults = dict(max_pages=20, max_depth=2, timeout=5.0, respect_robots=True)
    defaults.update(overrides)
    return AuditConfig(**defaults)


@responses.activate
def test_crawl_follows_same_origin_links():
    responses.add(
        responses.GET, "http://example.test/robots.txt", body=_ROBOTS_ALLOW_ALL, status=200
    )
    responses.add(
        responses.GET,
        "http://example.test/",
        body='<html><body><a href="/page1">p1</a><a href="https://other.test/x">external</a></body></html>',
        status=200,
    )
    responses.add(
        responses.GET,
        "http://example.test/page1",
        body="<html><body>page1</body></html>",
        status=200,
    )

    pages = list(Crawler(_config()).crawl("http://example.test/"))
    urls = {p.url for p in pages}
    assert urls == {"http://example.test/", "http://example.test/page1"}


@responses.activate
def test_crawl_respects_max_pages():
    responses.add(
        responses.GET, "http://example.test/robots.txt", body=_ROBOTS_ALLOW_ALL, status=200
    )
    responses.add(
        responses.GET,
        "http://example.test/",
        body='<html><body><a href="/a">a</a><a href="/b">b</a><a href="/c">c</a></body></html>',
        status=200,
    )
    for path in ("a", "b", "c"):
        responses.add(
            responses.GET, f"http://example.test/{path}", body="<html></html>", status=200
        )

    pages = list(Crawler(_config(max_pages=2)).crawl("http://example.test/"))
    assert len(pages) == 2


@responses.activate
def test_crawl_respects_max_depth_zero_only_fetches_seed():
    responses.add(
        responses.GET, "http://example.test/robots.txt", body=_ROBOTS_ALLOW_ALL, status=200
    )
    responses.add(
        responses.GET,
        "http://example.test/",
        body='<html><body><a href="/page1">p1</a></body></html>',
        status=200,
    )

    pages = list(Crawler(_config(max_depth=0)).crawl("http://example.test/"))
    assert [p.url for p in pages] == ["http://example.test/"]


@responses.activate
def test_crawl_respects_robots_disallow():
    responses.add(
        responses.GET, "http://example.test/robots.txt", body=_ROBOTS_DISALLOW_PRIVATE, status=200
    )
    responses.add(
        responses.GET,
        "http://example.test/",
        body='<html><body><a href="/private/secret">s</a><a href="/public">pub</a></body></html>',
        status=200,
    )
    responses.add(responses.GET, "http://example.test/public", body="<html></html>", status=200)

    pages = list(Crawler(_config()).crawl("http://example.test/"))
    urls = {p.url for p in pages}
    assert "http://example.test/private/secret" not in urls
    assert "http://example.test/public" in urls


@responses.activate
def test_crawl_ignores_robots_when_disabled():
    responses.add(
        responses.GET,
        "http://example.test/",
        body='<html><body><a href="/private/secret">s</a></body></html>',
        status=200,
    )
    responses.add(
        responses.GET, "http://example.test/private/secret", body="<html></html>", status=200
    )

    pages = list(Crawler(_config(respect_robots=False)).crawl("http://example.test/"))
    urls = {p.url for p in pages}
    assert "http://example.test/private/secret" in urls


@responses.activate
def test_crawl_captures_multiple_set_cookie_headers():
    responses.add(
        responses.GET, "http://example.test/robots.txt", body=_ROBOTS_ALLOW_ALL, status=200
    )
    responses.add(
        responses.GET,
        "http://example.test/",
        body="<html></html>",
        status=200,
        headers=[("Set-Cookie", "a=1; Path=/"), ("Set-Cookie", "b=2; Path=/")],
    )

    pages = list(Crawler(_config()).crawl("http://example.test/"))
    assert pages[0].cookies == ["a=1; Path=/", "b=2; Path=/"]


@responses.activate
def test_crawl_skips_unreachable_pages_without_raising():
    responses.add(
        responses.GET, "http://example.test/robots.txt", body=_ROBOTS_ALLOW_ALL, status=200
    )
    responses.add(responses.GET, "http://example.test/", body="<html></html>", status=500)

    pages = list(Crawler(_config()).crawl("http://example.test/"))
    assert len(pages) == 1
    assert pages[0].status_code == 500


@responses.activate
def test_on_page_callback_invoked_per_page():
    responses.add(
        responses.GET, "http://example.test/robots.txt", body=_ROBOTS_ALLOW_ALL, status=200
    )
    responses.add(responses.GET, "http://example.test/", body="<html></html>", status=200)

    seen = []
    list(Crawler(_config()).crawl("http://example.test/", on_page=seen.append))
    assert len(seen) == 1
    assert seen[0].url == "http://example.test/"
