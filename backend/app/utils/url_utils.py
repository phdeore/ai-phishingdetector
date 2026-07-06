"""
URL utility functions used by both the ingestion router and feature extractor.
Pure functions — no I/O, fully testable without mocking.
"""

from __future__ import annotations

import base64
import hashlib
import re
from urllib.parse import urlparse


def sha256_hash(value: str) -> str:
    """SHA-256 hex digest — used as cache key and scan ID seed."""
    return hashlib.sha256(value.encode()).hexdigest()


def url_to_vt_id(url: str) -> str:
    """
    VirusTotal v3 URL lookup requires the URL base64url-encoded (no padding).
    https://developers.virustotal.com/reference/url-object
    """
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def normalise_url(url: str) -> str:
    """
    Lowercase scheme and host; preserve path case.
    Strips trailing slash from bare domain URLs.
    """
    parsed = urlparse(url)
    normalised = parsed._replace(
        scheme=parsed.scheme.lower(),
        netloc=parsed.netloc.lower(),
    )
    return normalised.geturl().rstrip("/") if not parsed.path or parsed.path == "/" else normalised.geturl()


def extract_domain(url: str) -> str:
    """Return the registered domain from a URL."""
    return urlparse(url).netloc.lower()


def has_ip_host(url: str) -> bool:
    """True if the URL uses a raw IP address instead of a domain name."""
    host = urlparse(url).netloc.split(":")[0]
    ipv4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
    return bool(ipv4.match(host))


def suspicious_tld(url: str) -> bool:
    """Flag commonly abused TLDs used in phishing campaigns."""
    high_risk_tlds = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".work", ".click"}
    domain = extract_domain(url)
    return any(domain.endswith(tld) for tld in high_risk_tlds)


_PRIVATE_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}
_PRIVATE_IP_RE = re.compile(r"^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\.")
_URL_RE = re.compile(r"https?://[^\s<>\"']+")


def is_private_host(host: str) -> bool:
    """
    True if `host` is a private/internal address that must not be scanned.
    Shared by request validators so the private-address blocklist lives
    in exactly one place.
    """
    return host in _PRIVATE_HOSTS or bool(_PRIVATE_IP_RE.match(host))


def extract_urls_from_text(text: str) -> list[str]:
    """
    Extract and normalise http(s) URLs found in raw text (e.g. email body).
    Order-preserving, deduplicated.
    """
    seen: set[str] = set()
    urls: list[str] = []
    for match in _URL_RE.findall(text):
        normalised = normalise_url(match.rstrip(".,;:!?)\"'"))
        if normalised not in seen:
            seen.add(normalised)
            urls.append(normalised)
    return urls
