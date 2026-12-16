import os


from fastapi import FastAPI, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import redis

from app.config import get_settings
from app.database import ping_database
from app.schemas import ApiStatusResponse, HealthResponse, RootResponse

settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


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



@app.get("/health", response_model=HealthResponse)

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
    )
