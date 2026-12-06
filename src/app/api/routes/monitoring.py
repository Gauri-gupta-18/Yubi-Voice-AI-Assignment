"""Audit log, policy violation, monitoring metrics, and system health endpoints."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_policy_registry, get_reporting_service
from app.ingestion.schemas import (
    AuditRecordDTO,
    MetricsSummaryDTO,
    PaginatedResponse,
    SystemStatusDTO,
    ViolationListingDTO,
)
from app.policies.registry import PolicyRegistry
from app.reporting.service import ReportingService

router = APIRouter(tags=["Monitoring & Audits"])


@router.get(
    "/audits",
    response_model=PaginatedResponse[AuditRecordDTO],
    summary="List immutable hash-chained audit log entries",
)
def list_audits(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=200),
    event_type: str | None = Query(default=None),
    call_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
    reporting: ReportingService = Depends(get_reporting_service),
) -> PaginatedResponse[AuditRecordDTO]:
    return reporting.list_audits(
        db, page=page, page_size=page_size, event_type=event_type, call_id=call_id
    )


@router.get(
    "/violations",
    response_model=PaginatedResponse[ViolationListingDTO],
    summary="List policy violations with pagination and severity/policy/category filtering",
)
def list_violations(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=200),
    category: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    policy_version: str | None = Query(default=None),
    rule_id: str | None = Query(default=None),
    call_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
    reporting: ReportingService = Depends(get_reporting_service),
) -> PaginatedResponse[ViolationListingDTO]:
    return reporting.list_violations(
        db,
        page=page,
        page_size=page_size,
        category=category,
        severity=severity,
        policy_version=policy_version,
        rule_id=rule_id,
        call_id=call_id,
    )


@router.get(
    "/metrics",
    response_model=MetricsSummaryDTO,
    summary="Retrieve aggregated safety, invariant, latency, and risk monitoring statistics",
)
def get_metrics(
    db: Session = Depends(get_db),
    reporting: ReportingService = Depends(get_reporting_service),
    registry: PolicyRegistry = Depends(get_policy_registry),
) -> MetricsSummaryDTO:
    return reporting.get_metrics_summary(db, active_policy_version=registry.active_version)


@router.get(
    "/system/status",
    response_model=SystemStatusDTO,
    summary="Retrieve live system health, batch queue status, worker telemetry, and audit chain status",
)
def get_system_status(
    db: Session = Depends(get_db),
    reporting: ReportingService = Depends(get_reporting_service),
    registry: PolicyRegistry = Depends(get_policy_registry),
) -> SystemStatusDTO:
    return reporting.get_system_status(db, registry=registry)
