"""Identity authentication: API key header vs Bearer token."""

import pytest

from mantis.analysis.authorization import Identity


def test_default_is_x_api_key():
    assert Identity("a", "k1", "http://x").headers() == {"X-API-Key": "k1"}


def test_positional_construction_still_works():
    """Existing callers use Identity(name, key, base_url)."""
    identity = Identity("a", "k1", "http://x")
    assert identity.auth_type == "api-key"


def test_custom_api_key_header():
    identity = Identity("a", "k1", "http://x", header_name="X-Auth-Token")
    assert identity.headers() == {"X-Auth-Token": "k1"}


def test_bearer_header():
    identity = Identity("a", "tok", "http://x", auth_type="bearer")
    assert identity.headers() == {"Authorization": "Bearer tok"}


def test_bearer_does_not_send_api_key_header():
    headers = Identity("a", "tok", "http://x", auth_type="bearer").headers()
    assert "X-API-Key" not in headers


def test_rejects_unknown_auth_type():
    with pytest.raises(ValueError):
        Identity("a", "k", "http://x", auth_type="basic")


@pytest.mark.parametrize("name", ["", "Bad Header", "X:Y", "X\r\nInjected", "héader"])
def test_rejects_invalid_header_names(name):
    with pytest.raises(ValueError):
        Identity("a", "k", "http://x", header_name=name)


@pytest.mark.parametrize("key", ["abc\r\nX-Evil: 1", "abc\ndef", "abc\rdef"])
def test_rejects_credentials_with_line_breaks(key):
    with pytest.raises(ValueError):
        Identity("a", key, "http://x")
