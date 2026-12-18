"""Environment settings; offline collection is the safe, dependency-free default."""
import os
from dataclasses import dataclass, field
from pathlib import Path
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def serverless_environment() -> bool:
    return os.getenv("VERCEL") == "1" or os.getenv("RUNTIME_MODE") == "serverless"


def default_profile(runtime_mode: str) -> str:
    configured = os.getenv("VERIDICT_PROFILE")
    if configured:
        return configured
    return "fixture-preview" if runtime_mode == "serverless" else "local"


@dataclass(frozen=True)
class Settings:
    runtime_mode: str = field(default_factory=lambda: "serverless" if serverless_environment() else "native")
    veridict_profile: str | None = None
    database_path: str = field(default_factory=lambda: os.getenv("DATABASE_PATH", str(ROOT / "runtime/veridict.db")))
    database_url: str = field(default_factory=lambda: os.getenv("DATABASE_URL", ""), repr=False)
    upstash_redis_rest_url: str = field(default_factory=lambda: os.getenv("UPSTASH_REDIS_REST_URL", ""), repr=False)
    upstash_redis_rest_token: str = field(default_factory=lambda: os.getenv("UPSTASH_REDIS_REST_TOKEN", ""), repr=False)
    pipeline_deadline_seconds: int = field(default_factory=lambda: int(os.getenv("PIPELINE_DEADLINE_SECONDS", "210")))
    chain_completion_reserve_seconds: int = field(default_factory=lambda: int(os.getenv("CHAIN_COMPLETION_RESERVE_SECONDS", "55")))
    virustotal_poll_seconds: int = field(default_factory=lambda: int(os.getenv("VIRUSTOTAL_POLL_SECONDS", "30")))
    postgres_pool_max_size: int = field(default_factory=lambda: int(os.getenv("POSTGRES_POOL_MAX_SIZE", "3")))
    live_checks: bool = field(default_factory=lambda: os.getenv("LIVE_CHECKS", "false").lower() == "true")
    chain_mode: str = field(default_factory=lambda: os.getenv("CHAIN_MODE", "auto"))
    rpc_url: str = field(default_factory=lambda: os.getenv("RPC_URL", "" if serverless_environment() else "http://127.0.0.1:8545"), repr=False)
    chain_id: int | None = field(default_factory=lambda: int(os.environ["CHAIN_ID"]) if os.getenv("CHAIN_ID") else None)
    contract_address: str = field(default_factory=lambda: os.getenv("CONTRACT_ADDRESS", ""))
    deployment_path: str = field(default_factory=lambda: os.getenv("DEPLOYMENT_PATH", str(ROOT / "runtime/deployment.json")))
    chain_private_key: str = field(default_factory=lambda: os.getenv("CHAIN_PRIVATE_KEY", ""), repr=False)
    openphish_cache_path: str = field(default_factory=lambda: os.getenv("OPENPHISH_CACHE_PATH", str(Path(tempfile.gettempdir()) / "veridict-openphish.txt") if serverless_environment() else str(ROOT / "runtime/openphish.txt")))
    openphish_cache_max_age: int = field(default_factory=lambda: int(os.getenv("OPENPHISH_CACHE_MAX_AGE", "86400")))
    safe_browsing_key: str = field(default_factory=lambda: os.getenv("GOOGLE_SAFE_BROWSING_KEY", ""), repr=False)
    virustotal_key: str = field(default_factory=lambda: os.getenv("VIRUSTOTAL_API_KEY", ""), repr=False)
    openai_key: str = field(default_factory=lambda: os.getenv("OPENAI_API_KEY", ""), repr=False)
    openai_model: str = field(default_factory=lambda: os.getenv("OPENAI_MODEL", ""))
    groq_key: str = field(default_factory=lambda: os.getenv("GROQ_API_KEY", ""), repr=False)
    groq_model: str = field(default_factory=lambda: os.getenv("GROQ_MODEL", "openai/gpt-oss-20b"))
    cors_origins: list[str] = field(default_factory=lambda: [origin.strip() for origin in os.getenv("CORS_ORIGINS", "" if serverless_environment() else "http://localhost:3000,http://127.0.0.1:3000").split(",") if origin.strip()])

    def __post_init__(self):
        if self.runtime_mode not in {"native", "serverless"}:
            raise ValueError("RUNTIME_MODE must be native or serverless")
        object.__setattr__(self, "chain_mode", self.chain_mode.lower())
        profile = self.veridict_profile or default_profile(self.runtime_mode)
        if profile not in {"local", "fixture-preview", "live-serverless"}:
            raise ValueError("VERIDICT_PROFILE must be local, fixture-preview, or live-serverless")
        if profile == "local" and self.runtime_mode == "serverless":
            raise ValueError("A Vercel runtime requires fixture-preview or live-serverless profile")
        if profile == "live-serverless":
            if self.runtime_mode != "serverless":
                raise ValueError("live-serverless profile requires RUNTIME_MODE=serverless")
            if self.chain_mode != "public_chain":
                raise ValueError("live-serverless profile requires CHAIN_MODE=public_chain")
            if not self.live_checks:
                raise ValueError("live-serverless profile requires LIVE_CHECKS=true")
            if not self.database_url:
                raise ValueError("live-serverless profile requires DATABASE_URL")
            if not self.upstash_redis_rest_url or not self.upstash_redis_rest_token:
                raise ValueError("live-serverless profile requires Upstash REST URL and token")
        object.__setattr__(self, "veridict_profile", profile)
        if self.chain_mode not in {"auto", "evm", "fixture", "demo_fixture", "public_chain", "unavailable"}:
            raise ValueError("Invalid CHAIN_MODE")
        if self.pipeline_deadline_seconds < 30 or self.pipeline_deadline_seconds > 220:
            raise ValueError("PIPELINE_DEADLINE_SECONDS must be between 30 and 220")
        if self.chain_completion_reserve_seconds < 35 or self.chain_completion_reserve_seconds >= self.pipeline_deadline_seconds:
            raise ValueError("CHAIN_COMPLETION_RESERVE_SECONDS must leave a safe anchor budget within the pipeline deadline")
        if self.virustotal_poll_seconds < 1 or self.virustotal_poll_seconds > 90:
            raise ValueError("VIRUSTOTAL_POLL_SECONDS must be between 1 and 90")
        if self.postgres_pool_max_size < 1 or self.postgres_pool_max_size > 10:
            raise ValueError("POSTGRES_POOL_MAX_SIZE must be between 1 and 10")
