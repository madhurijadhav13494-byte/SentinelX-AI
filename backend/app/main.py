import os
from fastapi import FastAPI, status
from fastapi.responses import JSONResponse
import psycopg
import redis

app = FastAPI(title="SentinelX AI API", version="0.1.0")


def _check_postgres() -> bool:
    db_url = os.environ.get("DATABASE_URL", "")
    if not db_url:
        return False
    conn_str = db_url.replace("postgresql+psycopg://", "postgresql://", 1)
    with psycopg.connect(conn_str, connect_timeout=3) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
            cur.fetchone()
    return True


def _check_redis() -> bool:
    redis_url = os.environ.get("REDIS_URL", "")
    if not redis_url:
        return False
    client = redis.Redis.from_url(redis_url, socket_connect_timeout=3, socket_timeout=3)
    try:
        return bool(client.ping())
    finally:
        client.close()


@app.get("/health")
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
    return JSONResponse(
        status_code=code,
        content={"status": "ok" if healthy else "degraded", "dependencies": deps},
    )


@app.get("/")
def root() -> dict[str, str]:
    """Return service metadata."""
    return {"service": "sentinelx-ai-backend", "status": "running"}
