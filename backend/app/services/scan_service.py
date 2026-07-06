"""
ScanService — the phishing detection pipeline for a single URL.

Separation of concerns:
  - Router:              HTTP I/O only
  - ScanOrchestrator:     persistence + async task lifecycle
  - ScanService:          pure detection logic (this file)
  - VTClient:             VirusTotal network calls only

detect_url() has no side effects beyond logging — no persistence, no task
ids — so it can be reused by both the URL pipeline and (via EmailScanner)
the email pipeline, and tested without any DB.
"""

from __future__ import annotations

import logging

from app.core.exceptions import PhishingDetectorError, VirusTotalTimeoutError
from app.models.scan import ScanMetadata, ScanResult, VerdictLabel, VTResult
from app.services.ml_scorer import MLScore, score_url
from app.services.virustotal import VirusTotalClient
from app.utils.url_utils import has_ip_host, normalise_url, suspicious_tld

logger = logging.getLogger(__name__)


class ScanService:
    """
    Runs URL phishing detection:
    1. Normalise and pre-screen the URL with lexical heuristics.
    2. Query VirusTotal for threat intelligence.
    3. Compute a composite risk score.
    4. Return a structured result.
    """

    def __init__(self, vt_client: VirusTotalClient) -> None:
        self._vt = vt_client

    async def detect_url(self, raw_url: str) -> ScanResult:
        url = normalise_url(raw_url)

        logger.info("Starting URL scan", extra={"url": url})

        # Step 1: lexical pre-screening (no network I/O)
        lexical_flags = self._lexical_screen(url)

        # Step 2: ML scoring (XGBoost via HF Hub — sub-5ms, CPU only)
        ml_score = score_url(url)
        if ml_score.model_available:
            logger.debug("ML score", extra={"proba": ml_score.phishing_probability})

        # Step 3: VirusTotal enrichment
        vt_result: VTResult | None = None
        vt_queried = False

        try:
            vt_result = await self._vt.get_url_report(url)
            vt_queried = True
        except VirusTotalTimeoutError:
            logger.warning("VT timed out — proceeding with lexical+ML score", extra={"url": url})
        except PhishingDetectorError as exc:
            logger.error("VT error — degraded mode", extra={"error": str(exc)})

        # Step 4: composite score (lexical + ML + VT)
        risk_score, confidence, verdict = self._compute_score(lexical_flags, vt_result, ml_score)

        metadata = ScanMetadata(
            virustotal_queried=vt_queried,
            cache_hit=False,
            engines_total=(
                sum([
                    vt_result.stats.malicious,
                    vt_result.stats.suspicious,
                    vt_result.stats.harmless,
                    vt_result.stats.undetected,
                ])
                if vt_result else 0
            ),
            engines_malicious=vt_result.stats.malicious if vt_result else 0,
        )

        return ScanResult(
            verdict=verdict,
            risk_score=round(risk_score, 4),
            confidence=round(confidence, 4),
            metadata=metadata,
            explanation=self._build_explanation(verdict, lexical_flags, vt_result, ml_score),
        )

    # ------------------------------------------------------------------
    # Scoring logic
    # ------------------------------------------------------------------

    def _lexical_screen(self, url: str) -> dict[str, bool]:
        return {
            "has_ip_host": has_ip_host(url),
            "suspicious_tld": suspicious_tld(url),
            "long_url": len(url) > 100,
            "multiple_subdomains": url.count(".") > 4,
            "has_at_symbol": "@" in url,
            "has_double_slash": "//" in url.split("://", 1)[-1],
        }

    def _compute_score(
        self,
        lexical_flags: dict[str, bool],
        vt_result: VTResult | None,
        ml_score: "MLScore | None" = None,
    ) -> tuple[float, float, VerdictLabel]:
        """
        Three-signal weighted ensemble:
          - XGBoost ML score  : 0.45 weight (trained on 36K URLs)
          - VirusTotal        : 0.40 weight (multi-engine threat intel)
          - Lexical heuristics: 0.15 weight (always available, zero latency)

        When a signal is unavailable, its weight redistributes to the others
        and confidence degrades proportionally.
        """
        score = 0.0
        confidence = 1.0
        active_weight = 0.0

        # ── Lexical component (base 0.15) ────────────────────────────
        flag_weights = {
            "has_ip_host": 0.08, "suspicious_tld": 0.07,
            "long_url": 0.04, "multiple_subdomains": 0.05,
            "has_at_symbol": 0.04, "has_double_slash": 0.02,
        }
        lexical_score = min(sum(w for k, w in flag_weights.items() if lexical_flags.get(k)), 1.0)
        score += lexical_score * 0.15
        active_weight += 0.15

        # ── ML component (base 0.45) ─────────────────────────────────
        if ml_score and ml_score.model_available:
            score += ml_score.phishing_probability * 0.45
            active_weight += 0.45
        else:
            confidence -= 0.25   # model unavailable — moderate confidence hit

        # ── VirusTotal component (base 0.40) ─────────────────────────
        if vt_result and vt_result.stats:
            total = (vt_result.stats.malicious + vt_result.stats.suspicious
                     + vt_result.stats.harmless + vt_result.stats.undetected)
            if total > 0:
                vt_score = (vt_result.stats.malicious * 1.0 + vt_result.stats.suspicious * 0.5) / total
                score += vt_score * 0.40
            active_weight += 0.40
        else:
            confidence -= 0.20   # VT unavailable — additional confidence hit

        # Normalise score to [0, 1] based on active signals
        if active_weight > 0:
            score = score / active_weight
        score = min(max(score, 0.0), 1.0)
        confidence = min(max(confidence, 0.0), 1.0)

        if score >= 0.65:
            verdict = VerdictLabel.PHISHING
        elif score >= 0.35:
            verdict = VerdictLabel.SUSPICIOUS
        else:
            verdict = VerdictLabel.SAFE

        return score, confidence, verdict

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _build_explanation(
        verdict: VerdictLabel,
        flags: dict[str, bool],
        vt: VTResult | None,
        ml: "MLScore | None" = None,
    ) -> str:
        parts: list[str] = []
        active = [k.replace("_", " ") for k, v in flags.items() if v]
        if active:
            parts.append(f"Lexical signals: {', '.join(active)}.")
        if ml and ml.model_available:
            pct = int(ml.phishing_probability * 100)
            parts.append(f"ML model assessed {pct}% phishing probability.")
        if vt and vt.stats.malicious > 0:
            parts.append(f"VirusTotal: {vt.stats.malicious} engine(s) flagged this URL as malicious.")
        if not parts:
            parts.append("No threat signals detected.")
        return " ".join(parts)
