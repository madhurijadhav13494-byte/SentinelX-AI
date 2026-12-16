from contextlib import asynccontextmanager
import logging
import os
from collections.abc import AsyncIterator

from fastapi import FastAPI, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import redis
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from app.ai import ai_router
from app.analytics import analytics_router
from app.assets import assets_router
from app.auth import auth_router
from app.auth.models import seed_default_roles_and_permissions
from app.auth.tenants import tenants_router
from app.audit import audit_router
from app.detection import detection_router
from app.events import events_router
from app.incidents import incidents_router
from app.notifications import notifications_router
from app.response import response_router
from app.threat_intel import threat_intel_router
from app.vulnerabilities import vulnerabilities_router
import app.ai.models  # noqa: F401
import app.assets.models  # noqa: F401
import app.audit.models  # noqa: F401
import app.detection.alerts  # noqa: F401
import app.detection.models  # noqa: F401
import app.events.models  # noqa: F401
import app.incidents.models  # noqa: F401
import app.notifications.models  # noqa: F401
import app.response.models  # noqa: F401
import app.threat_intel.models  # noqa: F401
import app.vulnerabilities.models  # noqa: F401
from app.config import get_settings
from app.core import (
    CSRFProtectionMiddleware,
    InputSecurityMiddleware,
    RateLimitMiddleware,
    SecurityHeadersMiddleware,
)
from app.database import Base, create_db_engine, ping_database
from app.schemas import ApiStatusResponse, HealthResponse, RootResponse

settings = get_settings()
logger = logging.getLogger(__name__)

STACK_TECHNOLOGIES: dict[str, list[str]] = {
    "frontend": ["React", "TypeScript", "Tailwind CSS", "Recharts", "WebSockets"],
    "backend": ["Python", "FastAPI", "Pydantic", "SQLAlchemy"],
    "data_and_messaging": [
        "PostgreSQL",
        "pgvector",
        "Redis",
        "OpenSearch",
        "Object Storage",
        "Apache Kafka",
        "Celery",
    ],
    "ai_and_ml": ["LangChain", "RAG", "Scikit-learn", "XGBoost", "Embedding Models"],
}


def init_database() -> None:
    """Create database tables if needed and seed canonical RBAC roles and permissions."""
    db_url = os.environ.get("DATABASE_URL", settings.database_url)
    engine = create_db_engine(db_url)
    if engine is None:
        return
    try:
        if engine.dialect.name == "postgresql":
            try:
                with engine.begin() as conn:
                    conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
            except Exception as exc:
                logger.warning("Could not enable pgvector extension: %s", exc)
        Base.metadata.create_all(bind=engine)
        session_factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
        with session_factory() as db:
            seed_default_roles_and_permissions(db)
            db.commit()
    finally:
        engine.dispose()


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize database schema and RBAC seed data on startup."""
    init_database()
    yield


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(InputSecurityMiddleware)
app.add_middleware(CSRFProtectionMiddleware, allowed_origins=settings.cors_origin_list())
app.add_middleware(RateLimitMiddleware)

app.include_router(auth_router, prefix=settings.api_v1_prefix)
app.include_router(tenants_router, prefix=settings.api_v1_prefix)
app.include_router(audit_router, prefix=settings.api_v1_prefix)
app.include_router(assets_router, prefix=settings.api_v1_prefix)
app.include_router(events_router, prefix=settings.api_v1_prefix)
app.include_router(detection_router, prefix=settings.api_v1_prefix)
app.include_router(incidents_router, prefix=settings.api_v1_prefix)
app.include_router(response_router, prefix=settings.api_v1_prefix)
app.include_router(threat_intel_router, prefix=settings.api_v1_prefix)
app.include_router(vulnerabilities_router, prefix=settings.api_v1_prefix)
app.include_router(ai_router, prefix=settings.api_v1_prefix)
app.include_router(analytics_router, prefix=settings.api_v1_prefix)
app.include_router(notifications_router, prefix=settings.api_v1_prefix)


def _check_postgres() -> bool:
    db_url = os.environ.get("DATABASE_URL", settings.database_url)
    return ping_database(db_url)


def _check_redis() -> bool:
    redis_url = os.environ.get("REDIS_URL", settings.redis_url)
    if not redis_url:
        return False
    client = redis.Redis.from_url(redis_url, socket_connect_timeout=3, socket_timeout=3)
    try:
        return bool(client.ping())
    finally:
        client.close()


def _check_storage() -> bool:
    from app.incidents.evidence import _evidence_root_dir

    root = _evidence_root_dir()
    return root.is_dir() and os.access(root, os.R_OK | os.W_OK)


@app.get("/health", response_model=HealthResponse)
@app.get(f"{settings.api_v1_prefix}/health", response_model=HealthResponse)
def health() -> JSONResponse:
    """Verify API and core backing services are reachable."""
    deps: dict[str, str] = {}
    healthy = True

    try:
        deps["postgresql"] = "ok" if _check_postgres() else "error"
        if deps["postgresql"] != "ok":
            healthy = False
    except Exception as exc:
        deps["postgresql"] = f"error: {type(exc).__name__}"
        healthy = False

    try:
        deps["redis"] = "ok" if _check_redis() else "error"
        if deps["redis"] != "ok":
            healthy = False
    except Exception as exc:
        deps["redis"] = f"error: {type(exc).__name__}"
        healthy = False

    try:
        deps["storage"] = "ok" if _check_storage() else "error"
        if deps["storage"] != "ok":
            healthy = False
    except Exception as exc:
        deps["storage"] = f"error: {type(exc).__name__}"
        healthy = False

    code = status.HTTP_200_OK if healthy else status.HTTP_503_SERVICE_UNAVAILABLE
    payload = HealthResponse(status="ok" if healthy else "degraded", dependencies=deps)
    return JSONResponse(status_code=code, content=payload.model_dump())


@app.get("/", response_model=RootResponse)
def root() -> RootResponse:
    """Return service metadata."""
    return RootResponse(service="sentinelx-ai-backend", status="running")


@app.get(f"{settings.api_v1_prefix}/status", response_model=ApiStatusResponse)
def api_v1_status() -> ApiStatusResponse:
    """Return API v1 readiness metadata."""
    return ApiStatusResponse(
        api_version="v1",
        service="sentinelx-ai-backend",
        environment=settings.environment,
        status="ready",
        stack=STACK_TECHNOLOGIES,
    )
