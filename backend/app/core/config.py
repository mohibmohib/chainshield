from functools import lru_cache
from typing import Annotated

from pydantic import field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "ChainShield"
    APP_ENV: str = "development"
    LOG_LEVEL: str = "INFO"
    API_V1_PREFIX: str = "/api/v1"
    CORS_ORIGINS: Annotated[list[str], NoDecode] = ["http://localhost:3000"]

    # Security & JWT
    JWT_SECRET_KEY: str = "dev-only-insecure-secret-change-in-production"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # Database & Cache
    DATABASE_URL: str = "postgresql+psycopg://chainshield:chainshield_dev@localhost:5432/chainshield"
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/1"
    LOCAL_BACKGROUND_FALLBACK: bool = False

    # Storage & Limits
    STORAGE_BASE_PATH: str = "./storage"
    MAX_UPLOAD_SIZE_BYTES: int = 524288  # 512 KB

    # Analysis Timeouts
    SLITHER_TIMEOUT_SECONDS: int = 60

    # AI Provider
    AI_PROVIDER: str = "mock"
    AI_API_KEY: str = ""
    AI_MODEL: str = ""
    AI_TIMEOUT_SECONDS: int = 30

    # Blockchain (Sepolia)
    SEPOLIA_RPC_URL: str = ""
    AUDIT_REGISTRY_ADDRESS: str = ""
    ISSUER_PRIVATE_KEY: str = ""
    SEPOLIA_CHAIN_ID: int = 11155111
    TX_CONFIRMATIONS_REQUIRED: int = 1

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: object) -> list[str]:
        if isinstance(value, str):
            return [origin.strip() for origin in value.split(",") if origin.strip()]
        if isinstance(value, list):
            return [str(origin).strip() for origin in value]
        return ["http://localhost:3000"]


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
