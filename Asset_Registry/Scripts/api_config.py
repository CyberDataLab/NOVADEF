"""Pydantic settings for the Asset Registry API, loaded from environment variables."""
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Environment-driven configuration for Redis connection and write authorization."""
    redis_host: str = "asset_registry_redis"
    redis_port: int = 6379
    redis_password: str
    registry_write_key: str
    registry_entry_ttl_seconds: int = 90


settings = Settings()
