from pydantic_settings import BaseSettings
from pydantic import Field
from typing import Optional


class Settings(BaseSettings):
    postgres_url: str = Field(default="postgresql://secbot:change_this_secure_password@postgres:5432/security_bot")
    redis_url: str = Field(default="redis://redis:6379/0")
    litellm_endpoint: str = Field(default="http://litellm:4000")
    litellm_master_key: Optional[str] = None
    docker_host: str = Field(default="unix:///var/run/docker.sock")
    github_token: Optional[str] = None
    workspace_path: str = Field(default="/app/workspace")
    sandbox_memory_limit: str = Field(default="1024m")
    sandbox_cpu_limit: float = Field(default=1.5)
    max_repair_retries: int = Field(default=3)

    class Config:
        env_file = ".env"
        extra = "ignore"


settings = Settings()
