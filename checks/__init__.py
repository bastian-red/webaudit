"""One check module per OWASP-mapped category. Each exposes ``check(page) -> list[Finding]``."""

from __future__ import annotations

from checks import cookies, exposure, forms, headers

ALL_CHECKS = (headers.check, cookies.check, forms.check, exposure.check)

__all__ = ["headers", "cookies", "forms", "exposure", "ALL_CHECKS"]
