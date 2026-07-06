from pydantic_settings import BaseSettings, SettingsConfigDict
from functools import lru_cache


class Settings(BaseSettings):
    """
    All configuration is read from environment variables.
    pydantic-settings handles .env file loading automatically.
    lru_cache ensures this is instantiated exactly once (singleton).
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
    )

    # VirusTotal
    virustotal_api_key: str = ""
    vt_base_url: str = "https://www.virustotal.com/api/v3"
    vt_timeout_seconds: float = 10.0

    # Hugging Face model repo (set after training)
    hf_model_repo: str = ""          # e.g. "your-username/phishing-detector-xgboost"

    # Supabase (persistence + auth)
    # JWTs are verified via the project's JWKS endpoint (asymmetric signing
    # keys), derived from supabase_url — see app/core/auth.py.
    supabase_url: str = ""
    supabase_anon_key: str = ""
    supabase_service_role_key: str = ""

    # App behaviour
    app_env: str = "development"
    log_level: str = "INFO"
    rate_limit_per_minute: int = 20


@lru_cache
def get_settings() -> Settings:
    return Settings()
