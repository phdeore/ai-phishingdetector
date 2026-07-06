"""
EmailScanner — phishing detection for raw email text.

V1 scope (deliberately limited, not a stub):
  1. Extract URLs from the email body.
  2. If any are found, run the existing URL detection pipeline on the
     first one. Scanning and aggregating *all* URLs in an email is a
     natural V2 enhancement.
  3. If none are found, fall back to a low-confidence keyword heuristic
     over the raw text (reusing ScanService's brand/suspicious-word
     signals from ml_scorer.py). This catches pure social-engineering
     emails with no links, but with materially lower accuracy than the
     URL pipeline — confidence is capped accordingly.
"""

from __future__ import annotations

import logging

from app.models.scan import ScanMetadata, ScanResult, VerdictLabel
from app.services.ml_scorer import BRAND_KEYWORDS, SUSPICIOUS_WORDS
from app.services.scan_service import ScanService
from app.utils.url_utils import extract_urls_from_text

logger = logging.getLogger(__name__)

_MAX_TEXT_HEURISTIC_CONFIDENCE = 0.3


class EmailScanner:
    def __init__(self, scan_service: ScanService) -> None:
        self._scan_service = scan_service

    async def scan_email(self, raw_text: str) -> ScanResult:
        urls = extract_urls_from_text(raw_text)

        if urls:
            logger.info("Email contains %d URL(s) — scanning the first", len(urls))
            return await self._scan_service.detect_url(urls[0])

        logger.info("No URLs found in email — falling back to text heuristics")
        return self._text_heuristic_scan(raw_text)

    @staticmethod
    def _text_heuristic_scan(raw_text: str) -> ScanResult:
        text = raw_text.lower()
        brand_hits = [kw for kw in BRAND_KEYWORDS if kw in text]
        suspicious_hits = [w for w in SUSPICIOUS_WORDS if w in text]

        signal_count = len(brand_hits) + len(suspicious_hits)
        risk_score = min(signal_count * 0.08, 0.55)
        confidence = min(0.1 + signal_count * 0.03, _MAX_TEXT_HEURISTIC_CONFIDENCE)

        if risk_score >= 0.35:
            verdict = VerdictLabel.SUSPICIOUS
        else:
            verdict = VerdictLabel.UNKNOWN

        parts = ["No URLs found in email body; verdict based on limited text heuristics only."]
        if brand_hits:
            parts.append(f"Brand keywords mentioned: {', '.join(brand_hits)}.")
        if suspicious_hits:
            parts.append(f"Suspicious phrasing detected: {', '.join(suspicious_hits)}.")

        return ScanResult(
            verdict=verdict,
            risk_score=round(risk_score, 4),
            confidence=round(confidence, 4),
            metadata=ScanMetadata(virustotal_queried=False, cache_hit=False),
            explanation=" ".join(parts),
        )
