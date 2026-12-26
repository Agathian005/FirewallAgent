"""Builds the application: connects the settings, databases, tools, gateway and routes."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from firewallagent.api.admin import router as admin_router
from firewallagent.api.dashboard import router as dashboard_router
from firewallagent.api.evaluation import router as evaluation_router
from firewallagent.api.governance import router as governance_router
from firewallagent.api.routes import health, router
from firewallagent.api.static import serve_dashboard
from firewallagent.audit.signer import AuditSigner
from firewallagent.behaviour.anomaly import AnomalyDetector
from firewallagent.config import Settings
from firewallagent.gateway.gateway import ToolGateway
from firewallagent.gateway.pipeline import DecisionPipeline
from firewallagent.logs import use_json_logs
from firewallagent.risk.engine import Thresholds
from firewallagent.tools.database_query import DatabaseQueryTool
from firewallagent.tools.document_delete import DocumentDeleteTool
from firewallagent.tools.email_sender import EmailSenderTool
from firewallagent.tools.file_reader import FileReaderTool
from firewallagent.tools.registry import ToolRegistry


async def invalid_request(request: Request, error: RequestValidationError) -> JSONResponse:
    """Say what is wrong without repeating the input, which may be sensitive or unprintable."""
    problems = [{"loc": list(e["loc"]), "msg": e["msg"]} for e in error.errors()]
    return JSONResponse({"detail": problems}, status_code=422)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    use_json_logs()
    engine = create_engine(settings.database_url.get_secret_value(), pool_pre_ping=True)
    tool_engine = create_engine(settings.tool_database_url.get_secret_value(), pool_pre_ping=True)
    sessions = sessionmaker(engine, expire_on_commit=False)
    registry = ToolRegistry(
        [
            FileReaderTool(settings.document_root),
            DocumentDeleteTool(settings.document_root),
            DatabaseQueryTool(tool_engine),
            EmailSenderTool(sessions),
        ]
    )
    # Settings and training data are fixed, so every start produces the same detector.
    levels = Thresholds(settings.risk_monitor_at, settings.risk_approval_at, settings.risk_block_at)
    pipeline = DecisionPipeline(sessions, AnomalyDetector.train(), levels)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        yield
        engine.dispose()
        tool_engine.dispose()

    app = FastAPI(
        title="FirewallAgent",
        version="1.0.0",
        description="Runtime security firewall for AI agents. It judges each call before it runs.",
        lifespan=lifespan,
    )
    app.add_exception_handler(RequestValidationError, invalid_request)
    app.state.settings = settings
    app.state.sessions = sessions
    app.state.registry = registry
    app.state.gateway = ToolGateway(registry, sessions, pipeline, settings.approval_minutes)
    app.state.signer = AuditSigner.load_or_create(settings.audit_key_file)
    app.include_router(health)
    app.include_router(router)
    app.include_router(admin_router)
    app.include_router(governance_router)
    app.include_router(dashboard_router)
    app.include_router(evaluation_router)
    if (settings.dashboard_dir / "index.html").is_file():
        serve_dashboard(app, settings.dashboard_dir)
    return app
