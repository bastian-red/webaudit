"""Bounded, same-origin, breadth-first crawler built on requests + BeautifulSoup."""

from __future__ import annotations

import time
import urllib.robotparser
from collections import deque
from collections.abc import Callable, Iterator
from urllib.parse import urldefrag, urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from core.html import attr
from core.models import AuditConfig, PageResult

_LINK_TAGS = {
    "a": "href",
    "link": "href",
    "script": "src",
    "img": "src",
    "form": "action",
}


def _same_origin(a: str, b: str) -> bool:
    pa, pb = urlparse(a), urlparse(b)
    return (pa.scheme, pa.netloc) == (pb.scheme, pb.netloc)


def _normalize(url: str) -> str:
    url, _fragment = urldefrag(url)
    return url


def _fetch_robots(
    session: requests.Session, base_url: str, timeout: float
) -> urllib.robotparser.RobotFileParser:
    parsed = urlparse(base_url)
    robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    parser = urllib.robotparser.RobotFileParser()
    parser.set_url(robots_url)
    try:
        resp = session.get(robots_url, timeout=timeout)
        if resp.status_code >= 400:
            parser.parse([])
        else:
            parser.parse(resp.text.splitlines())
    except requests.RequestException:
        parser.parse([])
    return parser


class Crawler:
    """Breadth-first, same-origin crawl of a target starting from ``base_url``.

    Yields one :class:`PageResult` per successfully fetched page, bounded by
    ``config.max_pages`` and ``config.max_depth``.
    """

    def __init__(self, config: AuditConfig, session: requests.Session | None = None) -> None:
        self.config = config
        self.session = session or requests.Session()
        self.session.headers["User-Agent"] = config.user_agent

    def crawl(
        self,
        base_url: str,
        on_page: Callable[[PageResult], None] | None = None,
    ) -> Iterator[PageResult]:
        base_url = _normalize(base_url)
        robots = None
        if self.config.respect_robots:
            robots = _fetch_robots(self.session, base_url, self.config.timeout)

        visited: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(base_url, 0)])

        while queue and len(visited) < self.config.max_pages:
            url, depth = queue.popleft()
            if url in visited:
                continue
            if robots is not None and not robots.can_fetch(self.config.user_agent, url):
                continue
            visited.add(url)

            page = self._fetch(url)
            if page is None:
                continue
            if on_page is not None:
                on_page(page)
            yield page

            if depth >= self.config.max_depth:
                continue
            for link in self._extract_links(page.url, page.text):
                if link not in visited and _same_origin(base_url, link):
                    queue.append((link, depth + 1))

    def _fetch(self, url: str) -> PageResult | None:
        start = time.monotonic()
        try:
            resp = self.session.get(url, timeout=self.config.timeout, allow_redirects=True)
        except requests.RequestException:
            return None
        elapsed_ms = (time.monotonic() - start) * 1000

        cookies = resp.raw.headers.get_all("Set-Cookie") if resp.raw is not None else None
        if cookies is None:
            raw_cookie = resp.headers.get("Set-Cookie")
            cookies = [raw_cookie] if raw_cookie else []

        return PageResult(
            url=resp.url,
            status_code=resp.status_code,
            headers=dict(resp.headers),
            text=resp.text,
            cookies=cookies,
            history=[h.url for h in resp.history],
            elapsed_ms=elapsed_ms,
        )

    def _extract_links(self, page_url: str, html: str) -> set[str]:
        links: set[str] = set()
        soup = BeautifulSoup(html, "html.parser")
        for tag_name, attr_name in _LINK_TAGS.items():
            for tag in soup.find_all(tag_name):
                value = attr(tag, attr_name)
                if not value:
                    continue
                absolute = urljoin(page_url, value)
                if absolute.startswith(("http://", "https://")):
                    links.add(_normalize(absolute))
        return links
