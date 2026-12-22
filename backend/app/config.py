"""Runtime configuration (environment-driven; see .env.example)."""
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="NETRA_", env_file=".env", extra="ignore")

    database_url: str = "sqlite:///./data/netra.db"
    evidence_dir: str = "./data/evidence"
    secret_key: str = "change-me-in-production"
    session_ttl_minutes: int = 480
    cookie_secure: bool = False

    # Local LLM (Ollama or any OpenAI-compatible local endpoint). Never an external provider.
    llm_enabled: bool = True
    llm_base_url: str = "http://127.0.0.1:11434/v1"
    llm_model: str = "qwen2.5:3b-instruct"
    llm_temperature: float = 0.0
    llm_timeout_s: float = 60.0
    llm_max_input_chars: int = 4000

    # Inspection safety
    inspect_timeout_s: int = 20
    inspect_max_redirects: int = 5
    inspect_max_bytes: int = 5_000_000
    inspect_max_requests: int = 60
    # Synthetic lab: *.test hosts are resolved ONLY to the lab server, and ONLY if allow-listed.
    lab_enabled: bool = True
    lab_host: str = "127.0.0.1"
    lab_port: int = 8000
    lab_allowlist: str = (
        "marina-wealth-kyc.test,marina-wealth-kyc-2.test,marinawealth.test,kaveri-bank-login.test,"
        "kaveribank.test,growtogether-earn.test,growtogether-legit.test,quickloan-demo.test"
    )

    # Upload limits
    max_upload_bytes: int = 5_000_000
    max_upload_rows: int = 20000
    max_xlsx_uncompressed_bytes: int = 50_000_000

    public_lookups_enabled: bool = False  # live DNS/RDAP/TLS for non-lab domains contacts third parties
    monitoring_allow_public: bool = False
    monitoring_scheduler_enabled: bool = True
    monitoring_tick_seconds: int = 5
    allow_demo_reset: bool = True
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    @property
    def lab_hosts(self) -> set[str]:
        return {h.strip().lower() for h in self.lab_allowlist.split(",") if h.strip()}


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    Path(s.evidence_dir).mkdir(parents=True, exist_ok=True)
    return s
