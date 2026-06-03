"""Configuration management for ThreatHive."""

from pathlib import Path
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    # Database
    db_path: str = str(Path(__file__).parent.parent.parent / "data" / "threathive.db")

    # Redis
    redis_host: str = "localhost"
    redis_port: int = 6379
    redis_db: int = 0
    redis_channel: str = "threathive:events"

    # API Server
    api_host: str = "0.0.0.0"
    api_port: int = 8000

    # Threat Intelligence
    abuseipdb_api_key: str = ""  # Set via env THREATHIVE_ABUSEIPDB_API_KEY

    # Honeypot ports
    ssh_port: int = 2222
    http_port: int = 8080
    mysql_port: int = 3306
    redis_hp_port: int = 6380

    # Analysis
    alert_threshold_login_attempts: int = 10    # alerts after N failed logins in 5 min
    alert_window_seconds: int = 300

    model_config = {"env_prefix": "THREATHIVE_", "env_file": ".env"}


settings = Settings()
