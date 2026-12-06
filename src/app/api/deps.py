"""FastAPI dependency injection providers."""

from collections.abc import Generator
from fastapi import Request
from sqlalchemy.orm import Session

from app.pipeline.orchestrator import AuditPipelineOrchestrator
from app.policies.registry import PolicyRegistry
from app.reporting.service import ReportingService


def get_db(request: Request) -> Generator[Session, None, None]:
    """Yield a scoped SQLAlchemy session from app state."""
    session_factory = request.app.state.session_factory
    session = session_factory()
    try:
        yield session
    finally:
        session.close()


def get_orchestrator(request: Request) -> AuditPipelineOrchestrator:
    """Return the shared deterministic AuditPipelineOrchestrator."""
    return request.app.state.orchestrator


def get_policy_registry(request: Request) -> PolicyRegistry:
    """Return the initialized PolicyRegistry."""
    return request.app.state.policy_registry


def get_reporting_service(request: Request) -> ReportingService:
    """Return the ReportingService instance."""
    return request.app.state.reporting_service

