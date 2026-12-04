from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field
from typing import Optional


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # LLM Provider selection: "litellm" (cloud / ollama) or "agy" (Antigravity terminal OAuth session)
    llm_provider: str = Field(default="litellm")
    agy_cli_path: str = Field(default="agy")
    agy_model: str = Field(default="gemini-3.8-flash")

    postgres_url: str = Field(default="postgresql://secbot:change_this_secure_password@postgres:5432/security_bot")
    redis_url: str = Field(default="redis://redis:6379/0")
    litellm_endpoint: str = Field(default="http://litellm:4000")
    litellm_master_key: Optional[str] = None
    docker_host: str = Field(default="unix:///var/run/docker.sock")
    github_token: Optional[str] = None
    github_client_id: Optional[str] = None
    github_client_secret: Optional[str] = None
    github_oauth_redirect_uri: str = Field(default="http://localhost:8000/api/github/oauth/callback")
    workspace_path: str = Field(default="/app/workspace")
    sandbox_staging_dir: Optional[str] = None
    sandbox_staging_volume: Optional[str] = None
    n8n_webhook_url: str = Field(default="http://n8n:5678/webhook")
    sandbox_memory_limit: str = Field(default="1024m")
    sandbox_cpu_limit: float = Field(default=1.5)
    sandbox_enable_two_stage_install: bool = Field(default=True)
    sandbox_install_timeout_seconds: int = Field(default=300)
    sandbox_install_memory_limit: str = Field(default="2048m")
    sandbox_ignore_install_scripts: bool = Field(default=True)
    sandbox_allow_build_fallback: bool = Field(default=True)
    max_repair_retries: int = Field(default=3)
    max_bundled_vulns: int = Field(default=10)
    scanner_timeout_seconds: int = Field(default=300)
    git_timeout_seconds: int = Field(default=120)
    dashboard_auth_token: Optional[str] = None
    n8n_callback_secret: Optional[str] = None
    telegram_webhook_secret: Optional[str] = None
    enable_web_terminal: bool = Field(default=True)
    public_showcase_mode: bool = Field(default=False)


settings = Settings()
