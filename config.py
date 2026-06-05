from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import Literal


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")

    admin_secret: str = "change-me-in-production"
    initial_api_keys: str = "test-key-1,test-key-2"

    hibp_timeout: float = 3.0
    hibp_user_agent: str = "PasswordAnalyzerAPI/1.0"

    rate_limit_requests: int = 60
    rate_limit_window_seconds: int = 60

    rapidapi_proxy_secret: str = ""

    environment: Literal["development", "production"] = "development"


settings = Settings()
