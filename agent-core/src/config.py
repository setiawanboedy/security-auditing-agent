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
    n8n_webhook_url: str = Field(default="http://n8n:5678/webhook")
    sandbox_memory_limit: str = Field(default="1024m")
    sandbox_cpu_limit: float = Field(default=1.5)
    max_repair_retries: int = Field(default=3)
    max_bundled_vulns: int = Field(default=10)


settings = Settings()
