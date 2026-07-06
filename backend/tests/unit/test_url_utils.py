"""
Unit tests for URL utility functions.
Pure functions — no mocking needed, extremely fast.
"""

import pytest
from app.utils.url_utils import (
    extract_domain,
    extract_urls_from_text,
    has_ip_host,
    is_private_host,
    normalise_url,
    sha256_hash,
    suspicious_tld,
    url_to_vt_id,
)


class TestNormaliseUrl:
    def test_lowercases_scheme(self) -> None:
        assert normalise_url("HTTP://Example.COM/path").startswith("http://")

    def test_lowercases_host(self) -> None:
        assert "example.com" in normalise_url("https://EXAMPLE.COM/")

    def test_strips_trailing_slash_bare_domain(self) -> None:
        result = normalise_url("https://example.com/")
        assert not result.endswith("/")

    def test_preserves_path(self) -> None:
        result = normalise_url("https://example.com/Login/Page")
        assert "/Login/Page" in result


class TestHasIpHost:
    def test_detects_ipv4_url(self) -> None:
        assert has_ip_host("http://192.168.1.1/phish") is True

    def test_returns_false_for_domain(self) -> None:
        assert has_ip_host("https://example.com") is False

    def test_returns_false_for_localhost_name(self) -> None:
        assert has_ip_host("http://localhost/") is False


class TestSuspiciousTld:
    @pytest.mark.parametrize("url", [
        "http://malware.tk/steal",
        "http://phish.ml",
        "http://bad.xyz/click",
        "http://evil.top",
    ])
    def test_flags_high_risk_tlds(self, url: str) -> None:
        assert suspicious_tld(url) is True

    def test_safe_tld_not_flagged(self) -> None:
        assert suspicious_tld("https://google.com") is False

    def test_com_not_flagged(self) -> None:
        assert suspicious_tld("https://legitimate.com/page") is False


class TestUrlToVtId:
    def test_produces_base64url(self) -> None:
        result = url_to_vt_id("https://example.com")
        # Must only contain base64url-safe chars
        import re
        assert re.match(r"^[A-Za-z0-9_\-]+$", result)

    def test_no_padding_chars(self) -> None:
        result = url_to_vt_id("https://example.com")
        assert "=" not in result


class TestIsPrivateHost:
    @pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "0.0.0.0", "10.0.0.1", "192.168.1.1", "172.16.0.1"])
    def test_flags_private_hosts(self, host: str) -> None:
        assert is_private_host(host) is True

    def test_public_host_not_flagged(self) -> None:
        assert is_private_host("example.com") is False


class TestExtractUrlsFromText:
    def test_extracts_single_url(self) -> None:
        text = "Please verify your account at https://evil.tk/login now."
        assert extract_urls_from_text(text) == ["https://evil.tk/login"]

    def test_extracts_multiple_urls_in_order(self) -> None:
        text = "First http://a.com then https://b.com/path"
        urls = extract_urls_from_text(text)
        assert urls == ["http://a.com", "https://b.com/path"]

    def test_dedupes_repeated_urls(self) -> None:
        text = "https://a.com and again https://a.com"
        assert extract_urls_from_text(text) == ["https://a.com"]

    def test_no_urls_returns_empty_list(self) -> None:
        assert extract_urls_from_text("There are no links in this email body.") == []

    def test_strips_trailing_punctuation(self) -> None:
        text = "Visit (https://evil.tk/login)."
        assert extract_urls_from_text(text) == ["https://evil.tk/login"]


class TestSha256Hash:
    def test_deterministic(self) -> None:
        assert sha256_hash("hello") == sha256_hash("hello")

    def test_produces_64_char_hex(self) -> None:
        result = sha256_hash("test_url")
        assert len(result) == 64
        assert all(c in "0123456789abcdef" for c in result)

    def test_different_inputs_different_hashes(self) -> None:
        assert sha256_hash("url_a") != sha256_hash("url_b")
