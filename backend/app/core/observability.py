from __future__ import annotations

from datetime import UTC, datetime
import json
import logging
import threading
import time
from typing import Any
import uuid

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

logger = logging.getLogger("sentinelx.http")


class StructuredJsonFormatter(logging.Formatter):
    """Emit log records as single-line structured JSON objects."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for field in ("request_id", "method", "path", "status_code", "duration_ms", "client_ip"):
            if hasattr(record, field):
                payload[field] = getattr(record, field)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure_structured_logging(log_level: str = "INFO") -> None:
    """Configure root and application loggers to emit structured JSON logs."""
    level = getattr(logging, log_level.upper(), logging.INFO)
    root_logger = logging.getLogger()
    root_logger.setLevel(level)

    formatter = StructuredJsonFormatter()
    if not root_logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(formatter)
        root_logger.addHandler(handler)
    else:
        for handler in root_logger.handlers:
            handler.setFormatter(formatter)


class ObservabilityTracker:
    """Thread-safe in-memory HTTP request, error, and latency metrics tracker."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._started_mono = time.monotonic()
        self._started_at = datetime.now(UTC)
        self._requests_total = 0
        self._errors_total = 0
        self._total_duration_ms = 0.0
        self._status_counts: dict[str, int] = {}

    def reset(self) -> None:
        """Reset counters (useful in unit tests)."""
        with self._lock:
            self._started_mono = time.monotonic()
            self._started_at = datetime.now(UTC)
            self._requests_total = 0
            self._errors_total = 0
            self._total_duration_ms = 0.0
            self._status_counts.clear()

    def record_request(self, *, status_code: int, duration_ms: float) -> None:
        """Record a completed HTTP request."""
        with self._lock:
            self._requests_total += 1
            if status_code >= 500:
                self._errors_total += 1
            self._total_duration_ms += max(0.0, duration_ms)
            bucket = f"{status_code // 100}xx"
            self._status_counts[bucket] = self._status_counts.get(bucket, 0) + 1

    def snapshot(self) -> dict[str, Any]:
        """Return a point-in-time snapshot of HTTP observability metrics."""
        with self._lock:
            uptime_seconds = round(max(0.0, time.monotonic() - self._started_mono), 2)
            avg_latency_ms = (
                round(self._total_duration_ms / self._requests_total, 2)
                if self._requests_total
                else 0.0
            )
            error_rate = (
                round((self._errors_total / self._requests_total) * 100.0, 2)
                if self._requests_total
                else 0.0
            )
            return {
                "started_at": self._started_at.isoformat(),
                "uptime_seconds": uptime_seconds,
                "requests_total": self._requests_total,
                "errors_total": self._errors_total,
                "error_rate_percent": error_rate,
                "avg_latency_ms": avg_latency_ms,
                "status_counts": dict(self._status_counts),
            }


_default_tracker = ObservabilityTracker()


def get_observability_tracker() -> ObservabilityTracker:
    """Return the singleton ObservabilityTracker instance."""
    return _default_tracker


def render_prometheus_metrics(
    tracker: ObservabilityTracker,
    dependencies: dict[str, str],
) -> str:
    """Render Prometheus text exposition metrics for scraping."""
    snap = tracker.snapshot()
    lines = [
        "# HELP sentinelx_uptime_seconds Process uptime in seconds.",
        "# TYPE sentinelx_uptime_seconds gauge",
        f"sentinelx_uptime_seconds {snap['uptime_seconds']}",
        "# HELP sentinelx_http_requests_total Total HTTP requests processed.",
        "# TYPE sentinelx_http_requests_total counter",
        f"sentinelx_http_requests_total {snap['requests_total']}",
        "# HELP sentinelx_http_errors_total Total HTTP 5xx responses.",
        "# TYPE sentinelx_http_errors_total counter",
        f"sentinelx_http_errors_total {snap['errors_total']}",
        "# HELP sentinelx_http_avg_latency_ms Average HTTP request latency in milliseconds.",
        "# TYPE sentinelx_http_avg_latency_ms gauge",
        f"sentinelx_http_avg_latency_ms {snap['avg_latency_ms']}",
        "# HELP sentinelx_dependency_up Backing service health (1=ok, 0=error).",
        "# TYPE sentinelx_dependency_up gauge",
    ]
    for dep, state in sorted(dependencies.items()):
        up_val = 1 if state == "ok" else 0
        lines.append(f'sentinelx_dependency_up{{service="{dep}"}} {up_val}')
    return "\n".join(lines) + "\n"


class RequestObservabilityMiddleware(BaseHTTPMiddleware):
    """Attach X-Request-ID correlation header, record metrics, and emit structured request logs."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        request_id = request.headers.get("x-request-id") or str(uuid.uuid4())
        start = time.monotonic()
        status_code = 500
        try:
            response = await call_next(request)
            status_code = response.status_code
        except Exception:
            duration_ms = round((time.monotonic() - start) * 1000, 2)
            get_observability_tracker().record_request(status_code=500, duration_ms=duration_ms)
            logger.exception(
                "http_request_failed",
                extra={
                    "request_id": request_id,
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": 500,
                    "duration_ms": duration_ms,
                    "client_ip": request.client.host if request.client else "unknown",
                },
            )
            raise

        duration_ms = round((time.monotonic() - start) * 1000, 2)
        get_observability_tracker().record_request(status_code=status_code, duration_ms=duration_ms)
        response.headers["X-Request-ID"] = request_id
        logger.info(
            "http_request",
            extra={
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
                "status_code": status_code,
                "duration_ms": duration_ms,
                "client_ip": request.client.host if request.client else "unknown",
            },
        )
        return response
