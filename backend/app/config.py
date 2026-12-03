"""Runtime configuration. Secrets come from the environment; nothing secret is committed."""

import json
import os
from dataclasses import dataclass
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parent.parent
SERVER_NAME = "p31-threat-model-lab"
SERVER_VERSION = "1.0.0"
POLICY_VERSION = "2026-12-03.1"


def _flag(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    return default if raw is None else raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    database_url: str = "postgresql+asyncpg://p31@localhost:5432/p31"
    # Fixture identities let the UI sign in as tenant users. They are local lab values, not secrets.
    fixture_auth: bool = True
    identities_path: Path = BACKEND_ROOT / "fixtures" / "identities.json"
    designs_dir: Path = BACKEND_ROOT / "fixtures" / "designs"
    threat_model_dir: Path = BACKEND_ROOT / "app" / "threat_model"
    # AUTH_KEYS: a JSON object {"<key>": {"tenant_id", "caller_id", "role"}}. Merged with fixture identities.
    auth_keys_json: str = ""
    # Model provider: fixture (offline, deterministic) or azure (REST, bounded retries, not verified live).
    model_provider: str = "fixture"
    azure_endpoint: str = ""
    azure_deployment: str = ""
    azure_api_key: str = ""
    azure_api_version: str = "2024-10-21"
    draft_deadline_ms: int = 2000
    persist_deadline_ms: int = 2000
    provider_max_retries: int = 2
    provider_backoff_seconds: float = 0.2
    policy_version: str = POLICY_VERSION

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            database_url=os.getenv("DATABASE_URL", cls.database_url),
            fixture_auth=_flag("FIXTURE_AUTH", True),
            auth_keys_json=os.getenv("AUTH_KEYS", ""),
            model_provider=os.getenv("MODEL_PROVIDER", "fixture"),
            azure_endpoint=os.getenv("AZURE_OPENAI_ENDPOINT", ""),
            azure_deployment=os.getenv("AZURE_OPENAI_DEPLOYMENT", ""),
            azure_api_key=os.getenv("AZURE_OPENAI_API_KEY", ""),
            azure_api_version=os.getenv("AZURE_OPENAI_API_VERSION", "2024-10-21"),
            draft_deadline_ms=int(os.getenv("DRAFT_DEADLINE_MS", "2000")),
            persist_deadline_ms=int(os.getenv("PERSIST_DEADLINE_MS", "2000")),
            provider_max_retries=int(os.getenv("PROVIDER_MAX_RETRIES", "2")),
        )


def parse_auth_keys(raw: str) -> dict:
    """Parse AUTH_KEYS. An empty value means no extra keys. Malformed JSON stops startup."""
    if not raw.strip():
        return {}
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("AUTH_KEYS must be a JSON object keyed by API key")
    return data
