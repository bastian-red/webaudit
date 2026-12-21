"""Typed access to BeautifulSoup attributes.

``Tag.get`` returns ``str | AttributeValueList | None``: multi-valued
attributes such as ``class`` and ``rel`` come back as lists. ``find`` and
``find_all`` may also yield text nodes. These helpers give the checks a plain
``str | None`` and skip anything that is not an element.
"""

from __future__ import annotations

from bs4 import Tag


def attr(element: object, name: str) -> str | None:
    """``element[name]`` as a string (list values space-joined), or None."""
    if not isinstance(element, Tag):
        return None
    value = element.get(name)
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return " ".join(value)
