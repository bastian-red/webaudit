"""Lab-target guard: restrict scanning/active probing to hosts the user plausibly owns.

Kept as a self-contained copy (not a cross-project import) so this project
remains an independent deploy unit, matching the pattern used by every
sibling project's `offensive/guard.py`.
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

_LAB_TLDS = (".local", ".test", ".internal", ".lab", ".localhost")


class LabGuardError(Exception):
    """Raised when an operation targets a host outside the allowed lab scope."""


def _is_private_ip(host: str) -> bool | None:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    return ip.is_private or ip.is_loopback or ip.is_link_local


def is_lab_target(url: str) -> bool:
    """True if ``url``'s host is localhost, a private/loopback/link-local IP,
    a hostname resolving to one of those, or under a reserved lab TLD."""
    hostname = urlparse(url).hostname
    if not hostname:
        return False

    lowered = hostname.lower()
    if lowered == "localhost" or lowered.endswith(_LAB_TLDS):
        return True

    private = _is_private_ip(hostname)
    if private is not None:
        return private

    try:
        resolved = socket.gethostbyname(hostname)
    except OSError:
        return False
    return bool(_is_private_ip(resolved))


def require_lab_target(url: str, *, allow_override: bool) -> None:
    """Raise :class:`LabGuardError` unless ``url`` is a lab target or the
    caller has explicitly opted in via ``allow_override`` (``--i-understand-lab``)."""
    if allow_override or is_lab_target(url):
        return
    raise LabGuardError(
        f"'{url}' does not look like a lab/own target (localhost, private IP, "
        "or a .local/.test/.internal/.lab hostname). Pass --i-understand-lab "
        "to scan it anyway, and only do so against systems you own or are "
        "explicitly authorized to test."
    )
