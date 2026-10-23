"""Tests for the shared indicator normalizer (Phase 09 Slice A).

Each family is tested for: a valid value, the same value written differently,
an invalid value, and the identity rules that keep semantically different
indicators apart.

This file is a copy of ``backend/tests/test_indicator_normalizer.py``. The two
components test the same shared contract, so the test travels with it. When
one copy changes, the other must change with it: copy this file over
``worker/tests/test_indicator_normalizer.py``.
"""

from __future__ import annotations

import pytest
from droidtrace_evidence.indicators import (
    INDICATOR_NORMALIZER_VERSION,
    Indicator,
    IndicatorType,
    NormalizationMethod,
    indicator_digest,
    normalize_certificate_fingerprint,
    normalize_file_path,
    normalize_hash,
    normalize_host,
    normalize_ip,
    normalize_library_coordinate,
    normalize_package_id,
    normalize_rule_identity,
    normalize_subdomain,
    normalize_url,
    normalize_vulnerability_reference,
)

# ──────────────────────────────────────────────────────────────────────
# Hashes
# ──────────────────────────────────────────────────────────────────────


def test_a_sha256_digest_is_lowercased_and_validated() -> None:
    value = "A" * 64
    indicator = normalize_hash(value, algorithm="sha256")
    assert indicator.valid
    assert indicator.indicator_type is IndicatorType.ARTIFACT_HASH
    assert indicator.canonical == f"sha256:artifact:{'a' * 64}"
    assert indicator.original == value
    assert indicator.attributes["algorithm"] == "sha256"
    assert indicator.attributes["subject"] == "artifact"
    assert indicator.normalizer_version == INDICATOR_NORMALIZER_VERSION
    assert indicator.normalization_method is NormalizationMethod.LOWERCASE_HEX


@pytest.mark.parametrize(
    "value,algorithm",
    [
        ("abc", "sha256"),
        ("", "sha256"),
        ("g" * 64, "sha256"),
        ("a" * 63, "sha256"),
        ("d41d8cd98f00b204e9800998ecf8427e", "sha256"),
    ],
)
def test_an_invalid_digest_is_refused_without_a_canonical_form(value: str, algorithm: str) -> None:
    indicator = normalize_hash(value, algorithm=algorithm)
    assert not indicator.valid
    assert indicator.canonical == ""
    assert indicator.validation_errors
    # The original is preserved so the observation is not lost.
    assert indicator.original == value


def test_an_unsupported_algorithm_is_refused_rather_than_guessed() -> None:
    indicator = normalize_hash("a" * 64, algorithm="sha3-256")
    assert not indicator.valid
    assert any("unsupported hash algorithm" in reason for reason in indicator.validation_errors)


def test_the_same_digest_normalizes_identically() -> None:
    left = normalize_hash("A" * 64, algorithm="sha256")
    right = normalize_hash("a" * 64, algorithm="sha256")
    assert left.digest == right.digest
    assert left.canonical == right.canonical


def test_digests_of_different_subjects_are_different_indicators() -> None:
    """An APK hash and a certificate fingerprint are not the same indicator."""
    apk = normalize_hash("a" * 64, algorithm="sha256", subject="apk_content")
    certificate = normalize_hash("a" * 64, algorithm="sha256", subject="certificate")
    # The subject is part of the identity, so the two are two indicators and
    # never match each other.
    assert apk.canonical != certificate.canonical
    assert apk.digest != certificate.digest
    assert apk.attributes["subject"] != certificate.attributes["subject"]


def test_a_certificate_fingerprint_records_its_subject_kind() -> None:
    indicator = normalize_certificate_fingerprint(
        "A" * 64, algorithm="sha256", subject_kind="certificate"
    )
    assert indicator.valid
    assert indicator.indicator_type is IndicatorType.CERTIFICATE_FINGERPRINT
    assert indicator.attributes["subject_kind"] == "certificate"


def test_a_public_key_fingerprint_is_a_separate_indicator_type() -> None:
    indicator = normalize_certificate_fingerprint(
        "a" * 64, algorithm="sha256", subject_kind="public_key"
    )
    assert indicator.valid
    assert indicator.indicator_type is IndicatorType.PUBLIC_KEY_FINGERPRINT


def test_a_textual_subject_is_not_a_fingerprint() -> None:
    """A matching subject string is not a matching certificate."""
    indicator = normalize_certificate_fingerprint(
        "CN=Android Debug, O=Android", subject_kind="textual_subject"
    )
    assert indicator.valid
    assert indicator.indicator_type is IndicatorType.CERTIFICATE_FINGERPRINT
    assert indicator.canonical == "cn=android debug, o=android"
    assert indicator.attributes["subject_kind"] == "textual_subject"
    # It can never compare equal to a real fingerprint, because the canonical
    # value is a normalized DN string rather than a digest.
    fingerprint = normalize_certificate_fingerprint("a" * 64, subject_kind="certificate")
    assert indicator.digest != fingerprint.digest


# ──────────────────────────────────────────────────────────────────────
# Hosts
# ──────────────────────────────────────────────────────────────────────


def test_a_hostname_is_case_folded_and_the_trailing_dot_removed() -> None:
    indicator = normalize_host("Example.COM.")
    assert indicator.valid
    assert indicator.canonical == "example.com"
    assert indicator.original == "Example.COM."
    assert (
        indicator.normalization_method is NormalizationMethod.IDNA_LOWERCASE_TRAILING_DOT_STRIPPED
    )


def test_an_internationalized_hostname_is_encoded_to_its_ascii_form() -> None:
    indicator = normalize_host("BÜCHER.example")
    assert indicator.valid
    assert indicator.canonical == "xn--bcher-kva.example"
    assert indicator.original == "BÜCHER.example"


def test_a_bare_label_is_not_a_hostname() -> None:
    indicator = normalize_host("localhost")
    assert not indicator.valid
    assert indicator.validation_errors


def test_an_ip_literal_is_not_a_hostname() -> None:
    """A hostname and an IP literal are different indicator types."""
    indicator = normalize_host("192.168.1.1")
    assert not indicator.valid


def test_two_hosts_sharing_a_parent_do_not_become_one_indicator() -> None:
    left = normalize_host("a.example.com")
    right = normalize_host("b.example.com")
    assert left.digest != right.digest
    assert left.indicator_type == right.indicator_type


def test_a_subdomain_records_its_parent_without_collapsing() -> None:
    parent = normalize_host("example.com")
    subdomain = normalize_subdomain("A.Example.COM.")
    assert subdomain.valid
    assert subdomain.indicator_type is IndicatorType.SUBDOMAIN
    assert subdomain.canonical == "a.example.com"
    assert subdomain.attributes["parent"] == parent.canonical
    # The subdomain and its parent are different indicators.
    assert subdomain.digest != parent.digest


# ──────────────────────────────────────────────────────────────────────
# IP addresses
# ──────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "value,expected",
    [
        ("192.168.1.1", "192.168.1.1"),
        ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
        ("[2001:db8::1]", "2001:db8::1"),
        ("::1", "::1"),
    ],
)
def test_an_ip_address_is_canonicalized(value: str, expected: str) -> None:
    indicator = normalize_ip(value)
    assert indicator.valid, indicator.validation_errors
    assert indicator.canonical == expected
    assert indicator.normalization_method is NormalizationMethod.STD_PARSE_CANONICAL


def test_an_invalid_ip_address_keeps_the_original_and_invents_nothing() -> None:
    indicator = normalize_ip("999.1.1.1")
    assert not indicator.valid
    assert indicator.canonical == ""
    assert indicator.original == "999.1.1.1"


def test_a_hostname_is_refused_as_an_ip_address() -> None:
    indicator = normalize_ip("example.com")
    assert not indicator.valid
    assert indicator.original == "example.com"


def test_a_mapped_ipv6_address_records_the_mapping_without_substituting() -> None:
    indicator = normalize_ip("::ffff:192.168.1.1")
    assert indicator.valid
    assert indicator.indicator_type is IndicatorType.IPV6
    assert indicator.attributes["ipv4_mapped"] == "192.168.1.1"
    # The canonical form stays the IPv6 literal: it never becomes the IPv4.
    assert indicator.canonical == "::ffff:192.168.1.1"
    assert indicator.indicator_type is not IndicatorType.IPV4


def test_the_same_address_written_two_ways_compares_equal() -> None:
    left = normalize_ip("2001:0db8::1")
    right = normalize_ip("2001:DB8:0:0:0:0:0:1")
    assert left.digest == right.digest


# ──────────────────────────────────────────────────────────────────────
# URLs
# ──────────────────────────────────────────────────────────────────────


def test_a_url_normalizes_its_scheme_host_and_implied_port_only() -> None:
    indicator = normalize_url("HTTPS://Example.COM:443/a/b?x=1&y=2")
    assert indicator.valid
    assert indicator.canonical == "https://example.com/a/b?x=1&y=2"
    assert indicator.attributes["implicit_port_removed"] is True
    # The path and the query survive untouched.
    assert "/a/b" in indicator.canonical
    assert "x=1&y=2" in indicator.canonical


def test_a_url_preserves_parameters_that_could_change_meaning() -> None:
    """Query order and duplicate parameters are preserved, not collapsed."""
    left = normalize_url("https://example.com/p?b=2&a=1")
    right = normalize_url("https://example.com/p?a=1&b=2")
    assert left.canonical != right.canonical
    assert "b=2&a=1" in left.canonical
    assert "a=1&b=2" in right.canonical


def test_a_url_with_a_fragment_keeps_the_fragment_out_of_the_comparison() -> None:
    indicator = normalize_url("https://example.com/p#section")
    assert indicator.valid
    assert indicator.canonical == "https://example.com/p"


def test_a_url_with_credentials_records_that_they_were_removed() -> None:
    indicator = normalize_url("https://user:pw@Host.com/p")
    assert indicator.valid
    assert indicator.canonical == "https://host.com/p"
    assert indicator.attributes["userinfo_removed"] is True


def test_a_url_to_an_ip_literal_keeps_the_address_as_the_host() -> None:
    indicator = normalize_url("https://[2001:db8::1]:8443/x")
    assert indicator.valid
    assert indicator.attributes["host_is_ip_literal"] is True
    assert indicator.canonical == "https://[2001:db8::1]:8443/x"


def test_an_explicit_non_default_port_is_preserved() -> None:
    indicator = normalize_url("http://example.com:8080/x")
    assert indicator.canonical == "http://example.com:8080/x"
    assert indicator.attributes["port"] == 8080


def test_a_url_is_never_fetched_and_a_url_without_a_scheme_is_refused() -> None:
    indicator = normalize_url("example.com/path")
    assert not indicator.valid
    assert indicator.canonical == ""


def test_a_url_and_its_host_are_different_indicators() -> None:
    url = normalize_url("https://example.com/p")
    host = normalize_host("example.com")
    assert url.indicator_type is IndicatorType.URL
    assert host.indicator_type is IndicatorType.DOMAIN
    assert url.digest != host.digest


# ──────────────────────────────────────────────────────────────────────
# Package identifiers
# ──────────────────────────────────────────────────────────────────────


def test_a_package_identifier_is_case_sensitive() -> None:
    indicator = normalize_package_id("com.Foo.Bar")
    assert indicator.valid
    assert indicator.canonical == "com.Foo.Bar"
    other = normalize_package_id("com.foo.bar")
    assert other.valid
    assert other.digest != indicator.digest


def test_a_package_records_whether_it_was_declared_or_observed() -> None:
    declared = normalize_package_id("com.example.app", source="manifest")
    observed = normalize_package_id("com.example.app", source="runtime")
    assert declared.attributes["source"] == "manifest"
    assert observed.attributes["source"] == "runtime"


def test_an_invalid_package_identifier_is_refused() -> None:
    for value in ("1com.foo", "com..foo", "justone", ""):
        indicator = normalize_package_id(value)
        assert not indicator.valid, value
        assert indicator.validation_errors


def test_similar_but_distinct_package_names_are_distinct_indicators() -> None:
    left = normalize_package_id("com.example.app")
    right = normalize_package_id("com.example.ap")
    assert left.digest != right.digest


# ──────────────────────────────────────────────────────────────────────
# Libraries and vulnerability references
# ──────────────────────────────────────────────────────────────────────


def test_a_library_coordinate_keeps_its_version_state() -> None:
    exact = normalize_library_coordinate("com.google", "gms", "1.2.3", version_state="exact")
    unknown = normalize_library_coordinate("com.google", "gms", None, version_state="unknown")
    assert exact.valid
    assert exact.canonical == "com.google:gms:1.2.3"
    assert unknown.valid
    assert unknown.canonical == "com.google:gms"
    # A component without a version is a different indicator from one with.
    assert exact.digest != unknown.digest


def test_a_placeholder_version_is_refused_rather_than_invented() -> None:
    indicator = normalize_library_coordinate("com.x", "y", "unknown")
    assert not indicator.valid
    assert indicator.canonical == ""


def test_a_library_coordinate_requires_a_group_and_a_name() -> None:
    assert not normalize_library_coordinate("", "name", "1.0").valid
    assert not normalize_library_coordinate("group", "", "1.0").valid


def test_a_cve_reference_is_folded_to_upper_case() -> None:
    indicator = normalize_vulnerability_reference("cve-2023-12345")
    assert indicator.valid
    assert indicator.canonical == "CVE-2023-12345"
    assert indicator.attributes["is_cve"] is True


def test_an_advisory_identifier_is_kept_as_the_source_gave_it() -> None:
    indicator = normalize_vulnerability_reference("GHSA-xxxx-yyyy")
    assert indicator.valid
    assert indicator.canonical == "GHSA-xxxx-yyyy"
    assert indicator.attributes["is_cve"] is False


def test_an_unrecognised_reference_is_refused() -> None:
    indicator = normalize_vulnerability_reference("not a reference!!")
    assert not indicator.valid


def test_a_vulnerability_reference_records_its_snapshot() -> None:
    """A changed advisory snapshot can change a match without any software change."""
    left = normalize_vulnerability_reference("CVE-2023-12345", snapshot_id="snapshot-a")
    right = normalize_vulnerability_reference("CVE-2023-12345", snapshot_id="snapshot-b")
    assert left.attributes["snapshot_id"] == "snapshot-a"
    assert right.attributes["snapshot_id"] == "snapshot-b"
    assert left.digest == right.digest  # the reference itself is the same


# ──────────────────────────────────────────────────────────────────────
# Rules, paths, and determinism
# ──────────────────────────────────────────────────────────────────────


def test_a_rule_identity_includes_its_namespace_and_version() -> None:
    indicator = normalize_rule_identity(
        "androguard", "androguard.observation.url", ruleset_version="1.0"
    )
    assert indicator.valid
    assert indicator.canonical == "androguard/androguard.observation.url@1.0"


def test_the_same_rule_under_different_versions_is_a_different_identity() -> None:
    left = normalize_rule_identity("quark", "rule.a", ruleset_version="1.0")
    right = normalize_rule_identity("quark", "rule.a", ruleset_version="2.0")
    assert left.digest != right.digest


def test_a_matching_rule_name_without_a_namespace_is_not_a_match() -> None:
    """A bare rule name is not an identity: the namespace is required."""
    assert not normalize_rule_identity("", "some.rule").valid


def test_a_file_path_inside_an_artifact_is_not_a_host_path() -> None:
    indicator = normalize_file_path("assets\\\\config.json")
    assert indicator.valid
    assert indicator.canonical == "assets/config.json"
    assert indicator.attributes["member"] == "assets/config.json"


def test_an_absolute_path_is_refused_because_it_is_not_archive_relative() -> None:
    indicator = normalize_file_path("/etc/passwd")
    assert not indicator.valid
    assert indicator.validation_errors


def test_a_digest_is_stable_across_repeated_normalization() -> None:
    first = [normalize_host("example.com").digest for _ in range(5)]
    assert len(set(first)) == 1


def test_an_invalid_indicator_still_has_a_digest() -> None:
    """An unusable observation can be correlated without being compared."""
    left = normalize_host("not a host at all")
    right = normalize_host("not a host at all")
    assert not left.valid
    assert left.digest == right.digest
    # And it never collides with a valid canonical value's digest.
    assert left.digest != normalize_host("example.com").digest


def test_indicator_digest_helper_matches_the_indicator_digest() -> None:
    indicator = normalize_host("example.com")
    assert indicator_digest(IndicatorType.DOMAIN, "example.com") == indicator.digest


def test_every_indicator_records_its_normalizer_and_version() -> None:
    indicators: list[Indicator] = [
        normalize_hash("a" * 64),
        normalize_host("example.com"),
        normalize_ip("192.168.1.1"),
        normalize_url("https://example.com/"),
        normalize_package_id("com.example.app"),
        normalize_library_coordinate("g", "n", "1.0"),
        normalize_vulnerability_reference("CVE-2023-12345"),
        normalize_rule_identity("engine", "rule"),
        normalize_file_path("assets/a.json"),
    ]
    for indicator in indicators:
        assert indicator.normalizer == "droidtrace_evidence.indicators"
        assert indicator.normalizer_version == INDICATOR_NORMALIZER_VERSION
