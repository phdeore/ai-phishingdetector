"""
Unit tests for Pydantic models.
Validates that our schema enforcement is airtight.
"""

import pytest
from pydantic import ValidationError

from app.models.scan import (
    ScanMetadata,
    ScanResult,
    ScanSubmitRequest,
    ScanType,
    VerdictLabel,
)


class TestScanSubmitRequestUrl:
    def test_accepts_valid_https_url(self) -> None:
        req = ScanSubmitRequest(type=ScanType.URL, content="https://example.com/login")
        assert req.content.startswith("https://")

    def test_accepts_valid_http_url(self) -> None:
        req = ScanSubmitRequest(type=ScanType.URL, content="http://example.com")
        assert req.content is not None

    def test_rejects_missing_content(self) -> None:
        with pytest.raises(ValidationError):
            ScanSubmitRequest(type=ScanType.URL)  # type: ignore[call-arg]

    def test_rejects_plain_string(self) -> None:
        with pytest.raises(ValidationError):
            ScanSubmitRequest(type=ScanType.URL, content="not-a-url")

    def test_rejects_localhost(self) -> None:
        with pytest.raises(ValidationError, match="private"):
            ScanSubmitRequest(type=ScanType.URL, content="http://localhost/admin")

    def test_rejects_loopback_ip(self) -> None:
        with pytest.raises(ValidationError, match="private"):
            ScanSubmitRequest(type=ScanType.URL, content="http://127.0.0.1/steal")

    def test_rejects_private_class_a_ip(self) -> None:
        with pytest.raises(ValidationError, match="private"):
            ScanSubmitRequest(type=ScanType.URL, content="http://10.0.0.1/internal")


class TestScanSubmitRequestEmail:
    def test_accepts_raw_email_text(self) -> None:
        req = ScanSubmitRequest(type=ScanType.EMAIL, content="Dear customer, verify your account.")
        assert req.type == ScanType.EMAIL

    def test_email_content_not_url_validated(self) -> None:
        """Email text containing 'localhost' as a word shouldn't be rejected."""
        req = ScanSubmitRequest(type=ScanType.EMAIL, content="Please visit localhost for details.")
        assert req.type == ScanType.EMAIL


class TestScanResult:
    def _valid_result(self, **overrides) -> dict:
        base = {
            "verdict": VerdictLabel.SAFE,
            "risk_score": 0.1,
            "confidence": 0.9,
            "metadata": ScanMetadata(),
            "explanation": "No threat signals detected.",
        }
        return {**base, **overrides}

    def test_builds_valid_result(self) -> None:
        result = ScanResult(**self._valid_result())
        assert result.verdict == VerdictLabel.SAFE

    def test_rejects_risk_score_above_1(self) -> None:
        with pytest.raises(ValidationError):
            ScanResult(**self._valid_result(risk_score=1.5))

    def test_rejects_risk_score_below_0(self) -> None:
        with pytest.raises(ValidationError):
            ScanResult(**self._valid_result(risk_score=-0.1))

    def test_rejects_phishing_verdict_with_low_score(self) -> None:
        """Model-level validator: phishing verdict requires score >= 0.6."""
        with pytest.raises(ValidationError, match="risk_score"):
            ScanResult(**self._valid_result(verdict=VerdictLabel.PHISHING, risk_score=0.3))

    def test_accepts_phishing_verdict_with_high_score(self) -> None:
        result = ScanResult(**self._valid_result(verdict=VerdictLabel.PHISHING, risk_score=0.85))
        assert result.verdict == VerdictLabel.PHISHING
