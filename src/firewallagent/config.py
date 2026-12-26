"""Configuration, read once from environment variables that start with FIREWALLAGENT_."""

from pathlib import Path

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="FIREWALLAGENT_")

    # Full access to the firewall's own tables. Never handed to a tool.
    database_url: SecretStr
    # Read-only login for the database query tool.
    tool_database_url: SecretStr
    # How long a new API key and a new session last, and how many calls one session may make.
    key_days: int = 90
    session_minutes: int = 60
    max_calls_per_session: int = 50
    # Risk scores from which a call is marked, paused for a person, or blocked.
    risk_monitor_at: int = 30
    risk_approval_at: int = 60
    risk_block_at: int = 85
    # How long a person has to answer an approval request, and the agent to use the answer.
    approval_minutes: int = 30
    # The document store that tools work in. The demo copies its documents into it.
    document_root: Path = Path(".local/documents")
    # The built dashboard. Without it, only the API is served.
    dashboard_dir: Path = Path("dashboard/dist")
    # What the last benchmark measured, for the Evaluation page.
    evaluation_results: Path = Path("evaluation/results/results.json")
    demo_documents: Path = Path("demo_data/documents")
    # Signs audit checkpoints. Created on first start. Keep it away from the database.
    audit_key_file: Path = Path(".local/audit_key")
