from __future__ import annotations

import os
from dataclasses import dataclass, field


def _load_dotenv() -> None:
    try:
        from dotenv import load_dotenv
    except ImportError:
        return
    load_dotenv()


def _list(name: str, *fallbacks: str) -> list[str]:
    """Read a comma-separated list of secrets, e.g. GROQ_API_KEYS="k1,k2"."""
    for key in (name, *fallbacks):
        raw = os.getenv(key, "")
        values = [v.strip() for v in raw.split(",") if v.strip()]
        if values:
            return values
    return []


@dataclass
class Settings:
    supabase_url: str
    supabase_key: str

    nvd_api_key: str | None = None
    github_token: str | None = None

    gemini_keys: list[str] = field(default_factory=list)
    gemini_model: str = "gemini-3.1-flash-lite"
    groq_keys: list[str] = field(default_factory=list)
    groq_model: str = "openai/gpt-oss-20b"
    github_models_tokens: list[str] = field(default_factory=list)
    github_models_model: str = "openai/gpt-4.1-mini"
    openrouter_keys: list[str] = field(default_factory=list)
    openrouter_model: str = "z-ai/glm-5.3:free"
    mistral_keys: list[str] = field(default_factory=list)
    mistral_model: str = "mistral-small-latest"
    cloudflare_account_id: str | None = None
    cloudflare_tokens: list[str] = field(default_factory=list)
    cloudflare_model: str = "@cf/meta/llama-3.3-70b-instruct-fp8-fast"

    firebase_service_account_json: str | None = None

    @classmethod
    def from_env(cls) -> "Settings":
        _load_dotenv()
        url = os.getenv("SUPABASE_URL", "").strip()
        key = (os.getenv("SUPABASE_SECRET_KEY") or os.getenv("SUPABASE_SERVICE_ROLE_KEY") or "").strip()
        if not url or not key:
            raise SystemExit("SUPABASE_URL and SUPABASE_SECRET_KEY (or SUPABASE_SERVICE_ROLE_KEY) must be set.")
        env = os.getenv
        return cls(
            supabase_url=url,
            supabase_key=key,
            nvd_api_key=env("NVD_API_KEY") or None,
            github_token=env("GITHUB_TOKEN") or None,
            gemini_keys=_list("GEMINI_API_KEYS", "GEMINI_API_KEY"),
            gemini_model=env("GEMINI_MODEL") or cls.gemini_model,
            groq_keys=_list("GROQ_API_KEYS", "GROQ_API_KEY"),
            groq_model=env("GROQ_MODEL") or cls.groq_model,
            github_models_tokens=_list("GITHUB_MODELS_TOKENS", "GITHUB_MODELS_TOKEN"),
            github_models_model=env("GITHUB_MODELS_MODEL") or cls.github_models_model,
            openrouter_keys=_list("OPENROUTER_API_KEYS", "OPENROUTER_API_KEY"),
            openrouter_model=env("OPENROUTER_MODEL") or cls.openrouter_model,
            mistral_keys=_list("MISTRAL_API_KEYS", "MISTRAL_API_KEY"),
            mistral_model=env("MISTRAL_MODEL") or cls.mistral_model,
            cloudflare_account_id=env("CLOUDFLARE_ACCOUNT_ID") or None,
            cloudflare_tokens=_list("CLOUDFLARE_API_TOKENS", "CLOUDFLARE_API_TOKEN"),
            cloudflare_model=env("CLOUDFLARE_MODEL") or cls.cloudflare_model,
            firebase_service_account_json=env("FIREBASE_SERVICE_ACCOUNT_JSON") or None,
        )
