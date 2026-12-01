"""Shared CLI helpers for targets and credentials."""

import pytest

from mantis.cli.target_options import (
    announce_targets,
    redacted_headers_for,
    resolve_allowed_targets,
)


def test_no_allow_host_means_no_extra_targets():
    assert resolve_allowed_targets([], authorized=False) == ()
    assert resolve_allowed_targets([], authorized=True) == ()


def test_allow_host_requires_authorization_flag():
    with pytest.raises(ValueError, match="--i-am-authorized"):
        resolve_allowed_targets(["staging.example.com:443"], authorized=False)


def test_values_are_validated_and_normalized():
    result = resolve_allowed_targets(
        ["STAGING.example.com:443", "staging.example.com:443", "[::1]:9000"], authorized=True
    )
    assert result == ("staging.example.com:443", "[::1]:9000")


def test_invalid_value_is_rejected_even_when_authorized():
    with pytest.raises(ValueError):
        resolve_allowed_targets(["*.example.com:443"], authorized=True)


def test_default_header_is_already_redacted():
    assert "x-api-key" in redacted_headers_for("X-API-Key")
    assert redacted_headers_for("X-API-Key").count("x-api-key") == 1


def test_custom_header_is_added_to_redaction():
    headers = redacted_headers_for("X-Auth-Token")
    assert "x-auth-token" in headers
    assert "authorization" in headers


def test_announce_lists_authorized_targets(capsys):
    announce_targets("https://staging.example.com", ("staging.example.com:443",))
    err = capsys.readouterr().err
    assert "staging.example.com:443" in err
    assert "warning" not in err


def test_announce_warns_about_plain_http_on_external_host(capsys):
    announce_targets("http://staging.example.com:8080", ("staging.example.com:8080",))
    assert "plain http" in capsys.readouterr().err


def test_announce_is_silent_for_the_local_lab(capsys):
    announce_targets("http://127.0.0.1:8000", ())
    assert capsys.readouterr().err == ""


def test_announce_does_not_warn_for_http_on_loopback(capsys):
    announce_targets("http://127.0.0.1:5000", ("127.0.0.1:5000",))
    assert "plain http" not in capsys.readouterr().err
