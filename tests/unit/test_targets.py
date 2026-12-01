"""Unit tests for explicit target parsing (HOST:PORT)."""

import pytest

from mantis.core.targets import is_loopback_host, parse_target


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("staging.example.com:443", ("staging.example.com", 443)),
        ("STAGING.Example.COM:443", ("staging.example.com", 443)),
        ("  api.example.com:8443  ", ("api.example.com", 8443)),
        ("127.0.0.1:5000", ("127.0.0.1", 5000)),
        ("10.1.2.3:80", ("10.1.2.3", 80)),
        ("localhost:5000", ("localhost", 5000)),
        ("[::1]:8000", ("::1", 8000)),
        ("host:1", ("host", 1)),
        ("host:65535", ("host", 65535)),
    ],
)
def test_accepts_exact_host_and_port(text, expected):
    assert parse_target(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "",
        "   ",
        "staging.example.com",  # port is required
        "*.example.com:443",  # wildcard
        "example.*:443",
        "10.0.0.0/8:443",  # CIDR
        "https://staging.example.com:443",  # URL
        "staging.example.com:443/path",
        "user@staging.example.com:443",  # credentials
        "staging example.com:443",  # whitespace
        "staging.example.com:0",
        "staging.example.com:65536",
        "staging.example.com:abc",
        "staging.example.com:",
        ":443",
        "::1:8000",  # IPv6 must be bracketed
        "-bad-.example.com:443",
        "exa_mple.com:443",
        "0.0.0.0:8000",  # unspecified
        "[::]:8000",
        "224.0.0.1:8000",  # multicast
        "169.254.169.254:80",  # cloud metadata (link-local)
        "[fe80::1]:80",
    ],
)
def test_rejects_anything_that_is_not_an_exact_host_and_port(text):
    with pytest.raises(ValueError):
        parse_target(text)


def test_error_message_says_what_to_do():
    with pytest.raises(ValueError, match="HOST:PORT"):
        parse_target("staging.example.com")


def test_metadata_error_mentions_metadata():
    with pytest.raises(ValueError, match="metadata"):
        parse_target("169.254.169.254:80")


@pytest.mark.parametrize("host", ["localhost", "LOCALHOST", "127.0.0.1", "127.5.5.5", "::1"])
def test_loopback_hosts(host):
    assert is_loopback_host(host) is True


@pytest.mark.parametrize("host", ["example.com", "10.0.0.1", "192.168.1.5", "8.8.8.8", ""])
def test_non_loopback_hosts(host):
    assert is_loopback_host(host) is False
