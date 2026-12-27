from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import Literal


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")

    # No built-in secrets. Admin endpoints stay off until ADMIN_SECRET is set, and
    # a random API key is created on start if INITIAL_API_KEYS is empty.
    admin_secret: str = ""
    initial_api_keys: str = ""
    # Let users point scans and webhooks at private addresses (own network only)
    allow_private_targets: bool = False

    hibp_timeout: float = 3.0
    hibp_user_agent: str = "PasswordAnalyzerAPI/1.0"

    rate_limit_requests: int = 60
    rate_limit_window_seconds: int = 60

    rapidapi_proxy_secret: str = ""

    environment: Literal["development", "production"] = "development"


settings = Settings()
