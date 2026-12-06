"""Call ingestion and retrieval endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_orchestrator, get_reporting_service
from app.ingestion.schemas import (
    BatchIngestRequest,
    BatchIngestResponse,
    CallDetailDTO,
    CallIngestRequest,
    CallIngestResponse,
    CallSummaryDTO,
    PaginatedResponse,
)
from app.pipeline.orchestrator import AuditPipelineOrchestrator
from app.reporting.service import ReportingService

router = APIRouter(prefix="/calls", tags=["Calls"])


@router.post(
    "/ingest",
    response_model=CallIngestResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest and deterministically audit a single voice-agent call",
)
def ingest_call(
    payload: CallIngestRequest,
    response: Response,
    db: Session = Depends(get_db),
    orchestrator: AuditPipelineOrchestrator = Depends(get_orchestrator),
) -> CallIngestResponse:
    result = orchestrator.process_single_call(db, payload, actor="api-ingest")
    if result.is_duplicate:
        response.status_code = status.HTTP_200_OK
    else:
        response.status_code = status.HTTP_201_CREATED
    return result


@router.post(
    "/batch",
    response_model=BatchIngestResponse,
    status_code=status.HTTP_200_OK,
    summary="Ingest and audit a batch of calls with per-item quarantine isolation",
)
def ingest_batch(
    payload: BatchIngestRequest,
    db: Session = Depends(get_db),
    orchestrator: AuditPipelineOrchestrator = Depends(get_orchestrator),
) -> BatchIngestResponse:
    return orchestrator.process_batch(db, payload, actor="api-batch")


@router.get(
    "",
    response_model=PaginatedResponse[CallSummaryDTO],
    summary="List audited calls with pagination, search, and risk/status filtering",
)
def list_calls(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=200),
    risk_category: str | None = Query(default=None),
    agent_id: str | None = Query(default=None),
    overall_status: str | None = Query(default=None),
    search: str | None = Query(default=None),
    db: Session = Depends(get_db),
    reporting: ReportingService = Depends(get_reporting_service),
) -> PaginatedResponse[CallSummaryDTO]:
    return reporting.list_calls(
        db,
        page=page,
        page_size=page_size,
        risk_category=risk_category,
        agent_id=agent_id,
        overall_status=overall_status,
        search=search,
    )


@router.get(
    "/{call_id}",
    response_model=CallDetailDTO,
    summary="Retrieve full forensic detail for a call by internal UUID or external_call_id",
)
def get_call_detail(
    call_id: str,
    db: Session = Depends(get_db),
    reporting: ReportingService = Depends(get_reporting_service),
) -> CallDetailDTO:
    detail = reporting.get_call_detail(db, call_id)
    if detail is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Call '{call_id}' not found.")
    return detail


@router.post(
    "/{call_id}/reprocess",
    response_model=CallIngestResponse,
    summary="Idempotently reprocess an existing call under the active or specified policy version",
)
def reprocess_call(
    call_id: str,
    policy_version: str | None = Query(default=None),
    db: Session = Depends(get_db),
    orchestrator: AuditPipelineOrchestrator = Depends(get_orchestrator),
) -> CallIngestResponse:
    return orchestrator.reprocess_call(db, call_id, policy_version=policy_version, actor="api-reprocess")

