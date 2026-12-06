"""Health and readiness check endpoint."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_policy_registry
from app.config import get_settings
from app.ingestion.schemas import HealthResponse
from app.policies.registry import PolicyRegistry

router = APIRouter(tags=["Health"])


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Check service health, database connectivity, and active policy version",
)
def health_check(
    db: Session = Depends(get_db),
    registry: PolicyRegistry = Depends(get_policy_registry),
) -> HealthResponse:
    settings = get_settings()
    try:
        db.execute(text("SELECT 1"))
        dialect = db.bind.dialect.name if db.bind is not None else "unknown"
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Database connectivity check failed: {exc}",
        ) from exc

    return HealthResponse(
        status="ok",
        app_name=settings.app_name,
        app_version=settings.app_version,
        database_status="connected",
        database_dialect=dialect,
        active_policy_version=registry.active_version,
        active_policy_sha256=registry.active_sha256,
    )

