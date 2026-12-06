"""FastAPI application factory, JSON structured logging, and lifespan initialization."""

from contextlib import asynccontextmanager
from datetime import datetime, timezone
import json
import logging
import sys

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.alerting.service import AlertingService
from app.api.errors import register_exception_handlers
from app.api.routes import calls, health, monitoring
from app.config import Settings, get_settings
from app.detection.engine import SafetyDetectionEngine
from app.invariants.engine import InvariantVerificationEngine
from app.normalization.service import NormalizationService
from app.persistence.audit_chain import AuditLogService
from app.persistence.database import create_db_engine, create_session_factory, init_db
from app.pipeline.orchestrator import AuditPipelineOrchestrator
from app.policies.registry import PolicyRegistry
from app.reporting.service import ReportingService
from app.scoring.calculator import RiskScoringEngine

_STANDARD_LOG_ATTRS = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "module",
        "msecs",
        "message",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "thread",
        "threadName",
        "taskName",
    }
)


class JsonLogFormatter(logging.Formatter):
    """Formats log records as single-line structured JSON objects."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key not in _STANDARD_LOG_ATTRS and not key.startswith("_"):
                payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str, ensure_ascii=False)


def configure_logging(level: str) -> None:
    """Configure structured JSON logging for the backend service."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonLogFormatter())
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(getattr(logging, level.upper(), logging.INFO))


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Create and configure a FastAPI instance for AI VoiceGuard."""
    cfg = custom_settings or get_settings()
    configure_logging(cfg.log_level)
    logger = logging.getLogger("voiceguard.app")

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        engine = create_db_engine(cfg)
        init_db(engine)
        session_factory = create_session_factory(engine)

        registry = PolicyRegistry(
            policies_dir=cfg.policies_dir,
            default_version=cfg.default_policy_version,
        )
        with session_factory() as session:
            registry.bootstrap(session)

        orchestrator = AuditPipelineOrchestrator(
            policy_registry=registry,
            normalizer=NormalizationService(),
            detector=SafetyDetectionEngine(),
            invariant_engine=InvariantVerificationEngine(),
            scorer=RiskScoringEngine(),
            audit_log_service=AuditLogService(),
            alerting_service=AlertingService(alert_categories=cfg.alert_risk_categories),
            batch_chunk_size=cfg.batch_commit_chunk_size,
        )

        app.state.settings = cfg
        app.state.engine = engine
        app.state.session_factory = session_factory
        app.state.policy_registry = registry
        app.state.orchestrator = orchestrator
        app.state.reporting_service = ReportingService()

        logger.info(
            "ai_voiceguard_started",
            extra={
                "dialect": engine.dialect.name,
                "active_policy": registry.active_version,
                "environment": cfg.environment,
            },
        )
        try:
            yield
        finally:
            engine.dispose()
            logger.info("ai_voiceguard_shutdown")

    app = FastAPI(
        title=cfg.app_name,
        version=cfg.app_version,
        description=(
            "AI VoiceGuard: Deterministic AI Voice Agent Safety, Invariant Verification, "
            "Risk Scoring, and Compliance Observability API."
        ),
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    register_exception_handlers(app)

    api_prefix = "/api/v1"
    app.include_router(health.router, prefix=api_prefix)
    app.include_router(calls.router, prefix=api_prefix)
    app.include_router(monitoring.router, prefix=api_prefix)

    return app


app = create_app()
