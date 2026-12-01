"""Unit tests for TargetPolicy."""

import pytest

from mantis.core.config import MantisConfig
from mantis.transport.policy import TargetNotAllowed, TargetPolicy


def _policy() -> TargetPolicy:
    return TargetPolicy.from_config(MantisConfig())


def test_allows_lab_http():
    _policy().check("http://127.0.0.1:8000/health")


def test_allows_lab_localhost():
    _policy().check("http://localhost:8000/health")


def test_allows_lab_https():
    _policy().check("https://127.0.0.1:8000/health")


def test_rejects_unknown_host():
    with pytest.raises(TargetNotAllowed):
        _policy().check("http://example.com/health")


def test_rejects_unknown_port():
    with pytest.raises(TargetNotAllowed):
        _policy().check("http://127.0.0.1:22/")


def test_rejects_unknown_scheme():
    with pytest.raises(TargetNotAllowed):
        _policy().check("ftp://127.0.0.1:8000/")


def test_rejects_missing_scheme():
    with pytest.raises(TargetNotAllowed):
        _policy().check("127.0.0.1:8000/health")


def test_host_comparison_is_case_insensitive():
    _policy().check("http://LOCALHOST:8000/health")


def test_missing_port_infers_default_http():
    """http without port implies 80, which is not in allowed_ports."""
    with pytest.raises(TargetNotAllowed):
        _policy().check("http://127.0.0.1/health")


def test_custom_policy_allows_different_host():
    config = MantisConfig(allowed_hosts=("example.com",), allowed_ports=(443,))
    policy = TargetPolicy.from_config(config)
    policy.check("https://example.com/health")


def test_custom_policy_rejects_lab():
    config = MantisConfig(allowed_hosts=("example.com",), allowed_ports=(443,))
    policy = TargetPolicy.from_config(config)
    with pytest.raises(TargetNotAllowed):
        policy.check("http://127.0.0.1:8000/health")


# ---------------------------------------------------------------- explicit targets


def _external_policy(*targets: str) -> TargetPolicy:
    return TargetPolicy.from_config(MantisConfig(allowed_targets=targets))


def test_explicit_target_is_allowed():
    _external_policy("staging.example.com:443").check("https://staging.example.com/health")


def test_explicit_target_keeps_the_local_lab_allowed():
    _external_policy("staging.example.com:443").check("http://127.0.0.1:8000/health")


def test_explicit_target_does_not_open_other_ports_on_that_host():
    with pytest.raises(TargetNotAllowed):
        _external_policy("staging.example.com:443").check("https://staging.example.com:8443/")


def test_explicit_target_does_not_open_that_port_on_local_hosts():
    """Allowing staging:443 must not make localhost:443 reachable."""
    with pytest.raises(TargetNotAllowed):
        _external_policy("staging.example.com:443").check("https://127.0.0.1:443/")


def test_explicit_target_does_not_open_subdomains_or_siblings():
    policy = _external_policy("staging.example.com:443")
    for url in (
        "https://example.com/",
        "https://api.staging.example.com/",
        "https://staging.example.com.evil.test/",
        "https://evilstaging.example.com/",
    ):
        with pytest.raises(TargetNotAllowed):
            policy.check(url)


def test_explicit_target_is_case_insensitive():
    _external_policy("staging.example.com:443").check("https://STAGING.example.com/")


def test_explicit_target_with_non_default_port():
    policy = _external_policy("127.0.0.1:5000")
    policy.check("http://127.0.0.1:5000/users")
    with pytest.raises(TargetNotAllowed):
        policy.check("http://127.0.0.1:5001/users")


def test_explicit_ipv6_target():
    policy = _external_policy("[::1]:9000")
    policy.check("http://[::1]:9000/")
    with pytest.raises(TargetNotAllowed):
        policy.check("http://[::1]:9001/")


def test_explicit_target_still_rejects_unknown_scheme():
    with pytest.raises(TargetNotAllowed):
        _external_policy("staging.example.com:443").check("ftp://staging.example.com:443/")


def test_userinfo_trick_does_not_bypass_policy():
    """http://allowed@evil/ is a request to evil, not to allowed."""
    with pytest.raises(TargetNotAllowed):
        _external_policy("staging.example.com:443").check(
            "https://staging.example.com@evil.test:443/"
        )


def test_config_rejects_malformed_targets():
    for bad in ("*.example.com:443", "staging.example.com", "https://x:443", "0.0.0.0:80"):
        with pytest.raises(ValueError):
            MantisConfig(allowed_targets=(bad,))
