"""Pytest fixtures for AI VoiceGuard unit and integration tests."""

from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from app.config import BASE_DIR, Settings
from app.main import create_app


@pytest.fixture()
def client(tmp_path: Path):
    """Provide a FastAPI TestClient backed by an isolated temporary SQLite database."""
    db_file = tmp_path / "test_voiceguard.db"
    settings = Settings(
        database_url=f"sqlite:///{db_file.as_posix()}",
        policies_dir=BASE_DIR / "policies",
        default_policy_version="1.0.0",
        log_level="WARNING",
    )
    app = create_app(settings)
    with TestClient(app) as test_client:
        yield test_client

