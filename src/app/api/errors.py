"""Structured JSON error responses and FastAPI exception handlers."""

import logging
from typing import Any

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.invariants.system_invariants import SystemInvariantViolationError
from app.pipeline.orchestrator import (
    CallNotFoundError,
    DatabasePersistenceError,
    DuplicateCallConflictError,
)
from app.policies.registry import PolicyNotFoundError

logger = logging.getLogger("voiceguard.errors")


class ErrorResponse(BaseModel):
    """Consistent structured error envelope."""

    error_code: str
    message: str
    details: Any = None
    path: str


def register_exception_handlers(app: FastAPI) -> None:
    """Attach structured exception handlers to the FastAPI application."""

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        errors = [
            {
                "loc": ".".join(str(part) for part in err.get("loc", ())),
                "msg": err.get("msg", "Invalid input"),
                "type": err.get("type", "validation_error"),
            }
            for err in exc.errors()
        ]
        logger.warning("request_validation_failed", extra={"path": request.url.path, "errors": errors})
        payload = ErrorResponse(
            error_code="VALIDATION_ERROR",
            message="Request payload failed schema validation.",
            details=errors,
            path=request.url.path,
        )
        return JSONResponse(status_code=422, content=payload.model_dump())

    @app.exception_handler(DuplicateCallConflictError)
    async def conflict_exception_handler(
        request: Request, exc: DuplicateCallConflictError
    ) -> JSONResponse:
        logger.warning("call_id_conflict", extra={"path": request.url.path, "detail": str(exc)})
        payload = ErrorResponse(
            error_code="CALL_ID_CONFLICT",
            message=str(exc),
            path=request.url.path,
        )
        return JSONResponse(status_code=status.HTTP_409_CONFLICT, content=payload.model_dump())

    @app.exception_handler(PolicyNotFoundError)
    async def policy_not_found_handler(
        request: Request, exc: PolicyNotFoundError
    ) -> JSONResponse:
        payload = ErrorResponse(
            error_code="POLICY_NOT_FOUND",
            message=str(exc),
            path=request.url.path,
        )
        return JSONResponse(status_code=status.HTTP_404_NOT_FOUND, content=payload.model_dump())

    @app.exception_handler(CallNotFoundError)
    async def call_not_found_handler(
        request: Request, exc: CallNotFoundError
    ) -> JSONResponse:
        payload = ErrorResponse(
            error_code="CALL_NOT_FOUND",
            message=str(exc),
            path=request.url.path,
        )
        return JSONResponse(status_code=status.HTTP_404_NOT_FOUND, content=payload.model_dump())

    @app.exception_handler(DatabasePersistenceError)
    async def database_persistence_error_handler(
        request: Request, exc: DatabasePersistenceError
    ) -> JSONResponse:
        payload = ErrorResponse(
            error_code="DATABASE_PERSISTENCE_ERROR",
            message=str(exc),
            path=request.url.path,
        )
        return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=payload.model_dump())

    @app.exception_handler(SystemInvariantViolationError)
    async def system_invariant_error_handler(
        request: Request, exc: SystemInvariantViolationError
    ) -> JSONResponse:
        payload = ErrorResponse(
            error_code="SYSTEM_INVARIANT_VIOLATION",
            message=str(exc),
            path=request.url.path,
        )
        return JSONResponse(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, content=payload.model_dump())

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        payload = ErrorResponse(
            error_code=f"HTTP_{exc.status_code}",
            message=str(exc.detail),
            path=request.url.path,
        )
        return JSONResponse(status_code=exc.status_code, content=payload.model_dump())

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("unhandled_server_error", extra={"path": request.url.path})
        payload = ErrorResponse(
            error_code="INTERNAL_SERVER_ERROR",
            message="An unexpected internal error occurred.",
            path=request.url.path,
        )
        return JSONResponse(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, content=payload.model_dump())

