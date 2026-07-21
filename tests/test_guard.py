from unittest.mock import patch

import pytest

from offensive.guard import LabGuardError, is_lab_target, require_lab_target


def test_localhost_is_lab():
    assert is_lab_target("http://localhost:5000/") is True


def test_loopback_ip_is_lab():
    assert is_lab_target("http://127.0.0.1:8080/") is True


def test_private_ip_is_lab():
    assert is_lab_target("http://10.0.0.5/") is True
    assert is_lab_target("http://192.168.1.1/") is True


def test_link_local_ip_is_lab():
    assert is_lab_target("http://169.254.1.1/") is True


def test_public_ip_is_not_lab():
    assert is_lab_target("http://8.8.8.8/") is False


def test_reserved_lab_tld_is_lab():
    assert is_lab_target("http://myapp.local/") is True
    assert is_lab_target("http://myapp.test/") is True
    assert is_lab_target("http://myapp.internal/") is True


def test_url_without_hostname_is_not_lab():
    assert is_lab_target("not-a-url") is False


def test_hostname_resolving_to_private_ip_is_lab():
    with patch("offensive.guard.socket.gethostbyname", return_value="192.168.1.50"):
        assert is_lab_target("http://intranet.example.com/") is True


def test_hostname_resolving_to_public_ip_is_not_lab():
    with patch("offensive.guard.socket.gethostbyname", return_value="93.184.216.34"):
        assert is_lab_target("http://example.com/") is False


def test_hostname_that_fails_to_resolve_is_not_lab():
    with patch("offensive.guard.socket.gethostbyname", side_effect=OSError("no such host")):
        assert is_lab_target("http://nonexistent.invalid/") is False


def test_require_lab_target_passes_for_lab_host():
    require_lab_target("http://localhost/", allow_override=False)


def test_require_lab_target_raises_for_non_lab_without_override():
    with pytest.raises(LabGuardError):
        require_lab_target("http://8.8.8.8/", allow_override=False)


def test_require_lab_target_allows_non_lab_with_override():
    require_lab_target("http://8.8.8.8/", allow_override=True)
