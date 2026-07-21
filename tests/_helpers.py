"""Small shared factory for building PageResult fixtures in tests."""

from __future__ import annotations

from core.models import PageResult


def make_page(
    url: str = "https://example.test/",
    status_code: int = 200,
    headers: dict[str, str] | None = None,
    text: str = "<html><body>hi</body></html>",
    cookies: list[str] | None = None,
    history: list[str] | None = None,
) -> PageResult:
    return PageResult(
        url=url,
        status_code=status_code,
        headers=headers or {},
        text=text,
        cookies=cookies or [],
        history=history or [],
    )
