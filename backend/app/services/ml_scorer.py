"""
ML scoring service — XGBoost phishing URL classifier.

Downloads the trained model from Hugging Face Hub on first call,
then caches it in memory for all subsequent requests.

Zero local RAM design:
  - Model file is ~500KB — tiny memory footprint.
  - huggingface_hub handles caching to ~/.cache/huggingface/
  - No GPU required; XGBoost CPU inference is <5ms per URL.
"""

from __future__ import annotations

import json
import logging
import math
import re
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlparse

import pandas as pd

from app.core.config import get_settings

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Keyword lists — module-level so other services (e.g. EmailScanner) can
# reuse the same brand/suspicious-word signals without duplicating them.
# ---------------------------------------------------------------------------

HIGH_RISK_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".work", ".click", ".icu"}
BRAND_KEYWORDS = ["paypal", "amazon", "google", "apple", "microsoft", "facebook",
                   "netflix", "instagram", "twitter", "linkedin", "bank", "secure"]
SUSPICIOUS_WORDS = ["login", "verify", "update", "confirm", "account", "suspend",
                     "urgent", "click", "free", "prize", "winner", "lucky"]


# ---------------------------------------------------------------------------
# Feature extraction — must be identical to the Colab training notebook
# ---------------------------------------------------------------------------

def extract_features(url: str) -> dict[str, float]:
    """
    Extract 24 lexical features from a raw URL.
    Pure function — no network I/O, no side effects.
    Order must match feature_columns.json from training.
    """
    try:
        parsed = urlparse(url if url.startswith("http") else "http://" + url)
        domain = parsed.netloc.lower()
        path = parsed.path
        query = parsed.query
        full = url.lower()
    except Exception:
        return _zero_features()

    def entropy(s: str) -> float:
        if not s:
            return 0.0
        freq = [s.count(c) / len(s) for c in set(s)]
        return -sum(p * math.log2(p) for p in freq if p > 0)

    return {
        "url_len":               len(url),
        "domain_len":            len(domain),
        "path_len":              len(path),
        "query_len":             len(query),
        "n_dots":                url.count("."),
        "n_hyphens":             url.count("-"),
        "n_underscores":         url.count("_"),
        "n_slashes":             url.count("/"),
        "n_at":                  url.count("@"),
        "n_question":            url.count("?"),
        "n_equals":              url.count("="),
        "n_ampersand":           url.count("&"),
        "n_percent":             url.count("%"),
        "digit_ratio":           sum(c.isdigit() for c in url) / max(len(url), 1),
        "url_entropy":           entropy(url),
        "domain_entropy":        entropy(domain),
        "subdomain_count":       max(domain.count(".") - 1, 0),
        "is_https":              int(parsed.scheme == "https"),
        "has_ip_host":           int(bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain.split(":")[0]))),
        "has_port":              int(":" in domain and not domain.endswith(":")),
        "tld_risk":              int(any(domain.endswith(t) for t in HIGH_RISK_TLDS)),
        "has_brand_kw":          int(any(kw in full for kw in BRAND_KEYWORDS)),
        "has_suspicious_word":   int(any(w in full for w in SUSPICIOUS_WORDS)),
        "double_slash_in_path":  int("//" in path),
    }


def _zero_features() -> dict[str, float]:
    return {k: 0.0 for k in extract_features.__code__.co_consts if isinstance(k, str) and k.isidentifier()}


# ---------------------------------------------------------------------------
# Model loader (lazy, cached singleton)
# ---------------------------------------------------------------------------

class MLModel(NamedTuple):
    classifier: object   # XGBClassifier
    feature_columns: list[str]


@lru_cache(maxsize=1)
def _load_model() -> MLModel | None:
    """
    Load the XGBoost model from Hugging Face Hub.
    Called once; result is cached for the process lifetime.
    Returns None if HF_MODEL_REPO is not configured (graceful degradation).
    """
    settings = get_settings()
    repo_id = getattr(settings, "hf_model_repo", "")

    if not repo_id:
        logger.warning("HF_MODEL_REPO not set — ML scoring layer disabled")
        return None

    try:
        from huggingface_hub import hf_hub_download
        from xgboost import XGBClassifier

        logger.info(f"Loading XGBoost model from HF: {repo_id}")

        model_path = hf_hub_download(repo_id=repo_id, filename="xgboost_phishing_model.json")
        cols_path  = hf_hub_download(repo_id=repo_id, filename="feature_columns.json")

        clf = XGBClassifier()
        clf.load_model(model_path)

        with open(cols_path) as f:
            feature_columns = json.load(f)

        logger.info(f"✅ XGBoost model loaded — {len(feature_columns)} features")
        return MLModel(classifier=clf, feature_columns=feature_columns)

    except Exception as exc:
        logger.error(f"Failed to load ML model — scoring disabled: {exc}")
        return None


# ---------------------------------------------------------------------------
# Public scoring interface
# ---------------------------------------------------------------------------

class MLScore(NamedTuple):
    phishing_probability: float   # 0.0 → 1.0
    model_available: bool
    top_features: list[dict]      # [{feature, value, importance}] for SHAP-lite display


def score_url(url: str) -> MLScore:
    """
    Score a URL with the XGBoost model.
    Returns MLScore with model_available=False if model isn't loaded.
    Never raises — always returns a result for graceful degradation.
    """
    model = _load_model()

    if model is None:
        return MLScore(phishing_probability=0.0, model_available=False, top_features=[])

    try:
        features = extract_features(url)
        X = pd.DataFrame([features])[model.feature_columns]
        proba = float(model.classifier.predict_proba(X)[0][1])

        # Top-5 contributing features for the explanation panel
        sorted_features = sorted(
            [{"feature": k, "value": round(float(v), 4)} for k, v in features.items()],
            key=lambda x: abs(x["value"]),
            reverse=True,
        )[:5]

        return MLScore(
            phishing_probability=round(proba, 4),
            model_available=True,
            top_features=sorted_features,
        )

    except Exception as exc:
        logger.error(f"ML scoring error: {exc}")
        return MLScore(phishing_probability=0.0, model_available=False, top_features=[])
