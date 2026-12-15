from __future__ import annotations

from datetime import UTC, datetime
import ipaddress
from typing import Any
import uuid

from pydantic import BaseModel, Field

from app.core.validation import detect_sqli_pattern, sanitize_text

CANONICAL_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})

SEVERITY_ALIASES: dict[str, str] = {
    "critical": "critical",
    "crit": "critical",
    "emerg": "critical",
    "emergency": "critical",
    "alert": "critical",
    "fatal": "critical",
    "0": "critical",
    "1": "critical",
    "2": "critical",
    "high": "high",
    "err": "high",
    "error": "high",
    "severe": "high",
    "3": "high",
    "medium": "medium",
    "med": "medium",
    "warn": "medium",
    "warning": "medium",
    "4": "medium",
    "low": "low",
    "notice": "low",
    "minor": "low",
    "5": "low",
    "info": "info",
    "informational": "info",
    "information": "info",
    "debug": "info",
    "6": "info",
    "7": "info",
}

SOURCE_TYPE_ALIASES: dict[str, str] = {
    "server": "server",
    "host": "server",
    "linux": "server",
    "windows": "server",
    "syslog": "server",
    "application": "application",
    "app": "application",
    "web": "application",
    "api": "application",
    "database": "application",
    "network": "network",
    "firewall": "network",
    "ids": "network",
    "ips": "network",
    "router": "network",
    "switch": "network",
    "waf": "network",
    "cloud": "cloud",
    "aws": "cloud",
    "gcp": "cloud",
    "azure": "cloud",
    "k8s": "cloud",
    "kubernetes": "cloud",
    "endpoint": "endpoint",
    "edr": "endpoint",
    "workstation": "endpoint",
    "laptop": "endpoint",
    "agent": "endpoint",
}


class EventNormalizationError(ValueError):
    """Raised when a raw event fails validation or normalization and must be quarantined."""


class NormalizedSecurityEvent(BaseModel):
    """Common Event Format (CEF) representation for all SentinelX security events."""

    schema_version: str = "1.0"
    event_id: str = Field(min_length=1)
    organization_id: str | None = None
    external_event_id: str | None = None
    source: str = Field(min_length=1)
    source_type: str = Field(min_length=1)
    event_type: str = Field(min_length=1)
    severity: str = Field(min_length=1)
    timestamp: datetime
    ingested_at: datetime
    source_ip: str | None = None
    destination_ip: str | None = None
    hostname: str | None = None
    asset_id: str | None = None
    actor: str | None = None
    action: str | None = None
    outcome: str | None = None
    message: str | None = None
    out_of_order: bool = False
    attributes: dict[str, Any] = Field(default_factory=dict)


def normalize_severity(raw_severity: Any) -> str:
    """Map heterogeneous severity labels or syslog numeric levels to canonical severity."""
    if raw_severity is None:
        return "medium"
    key = str(raw_severity).strip().lower()
    if key in SEVERITY_ALIASES:
        return SEVERITY_ALIASES[key]
    raise EventNormalizationError(f"Unsupported severity value: {raw_severity!r}")


def normalize_source_type(raw_source_type: Any, *, source_name: str = "") -> str:
    """Normalize source_type into one of server, application, network, cloud, endpoint."""
    candidate = str(raw_source_type or "").strip().lower()
    if candidate in SOURCE_TYPE_ALIASES:
        return SOURCE_TYPE_ALIASES[candidate]
    source_lower = source_name.strip().lower()
    for alias, canonical in SOURCE_TYPE_ALIASES.items():
        if alias in source_lower:
            return canonical
    if not candidate:
        return "application"
    raise EventNormalizationError(f"Unsupported source_type: {raw_source_type!r}")


def parse_event_timestamp(raw_value: Any) -> datetime:
    """Parse an ISO-8601 string, epoch seconds/ms, or datetime into UTC datetime."""
    if raw_value is None:
        return datetime.now(UTC)
    if isinstance(raw_value, datetime):
        return raw_value.astimezone(UTC) if raw_value.tzinfo else raw_value.replace(tzinfo=UTC)
    if isinstance(raw_value, (int, float)):
        # Handle epoch milliseconds if value is far above year-2100 seconds
        ts = float(raw_value)
        if ts > 1e12:
            ts /= 1000.0
        try:
            return datetime.fromtimestamp(ts, tz=UTC)
        except (OSError, OverflowError, ValueError) as exc:
            raise EventNormalizationError(f"Invalid numeric timestamp: {raw_value!r}") from exc
    if isinstance(raw_value, str):
        text = raw_value.strip()
        if not text:
            return datetime.now(UTC)
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
            return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        except ValueError as exc:
            raise EventNormalizationError(f"Invalid ISO-8601 timestamp: {raw_value!r}") from exc
    raise EventNormalizationError(f"Unsupported timestamp type: {type(raw_value).__name__}")


def validate_optional_ip(raw_ip: Any, *, field_name: str) -> str | None:
    """Validate an optional IPv4/IPv6 address."""
    if raw_ip is None or str(raw_ip).strip() == "":
        return None
    candidate = str(raw_ip).strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError as exc:
        raise EventNormalizationError(f"Invalid IP address in {field_name}: {raw_ip!r}") from exc


def sanitize_payload_value(value: Any, *, depth: int = 0) -> Any:
    """Recursively sanitize nested event attributes."""
    if depth > 5:
        return "[truncated]"
    if isinstance(value, str):
        return sanitize_text(value, max_length=2000, escape_html=False)
    if isinstance(value, dict):
        return {
            sanitize_text(str(k), max_length=128, escape_html=False): sanitize_payload_value(v, depth=depth + 1)
            for k, v in list(value.items())[:100]
        }
    if isinstance(value, list):
        return [sanitize_payload_value(item, depth=depth + 1) for item in value[:100]]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return sanitize_text(str(value), max_length=500, escape_html=False)


def normalize_event(
    raw_event: dict[str, Any],
    *,
    organization_id: str | uuid.UUID | None = None,
    ingested_at: datetime | None = None,
) -> NormalizedSecurityEvent:
    """Validate, sanitize, and normalize a raw security event into SentinelX Common Event Format."""
    if not isinstance(raw_event, dict):
        raise EventNormalizationError("Event payload must be a JSON object")

    raw_source = raw_event.get("source") or raw_event.get("source_name") or raw_event.get("provider")
    if not isinstance(raw_source, str) or not raw_source.strip():
        raise EventNormalizationError("Missing required 'source' field")
    if detect_sqli_pattern(raw_source):
        raise EventNormalizationError("Unsafe pattern detected in 'source'")
    source = sanitize_text(raw_source, max_length=255, escape_html=False)

    raw_event_type = raw_event.get("event_type") or raw_event.get("type") or raw_event.get("action")
    if not isinstance(raw_event_type, str) or not raw_event_type.strip():
        raise EventNormalizationError("Missing required 'event_type' field")
    if detect_sqli_pattern(raw_event_type):
        raise EventNormalizationError("Unsafe pattern detected in 'event_type'")
    event_type = sanitize_text(raw_event_type, max_length=128, escape_html=False)

    severity = normalize_severity(raw_event.get("severity") or raw_event.get("level"))
    source_type = normalize_source_type(
        raw_event.get("source_type") or raw_event.get("category"),
        source_name=source,
    )

    raw_ts = (
        raw_event.get("timestamp")
        if raw_event.get("timestamp") is not None
        else raw_event.get("occurred_at")
        if raw_event.get("occurred_at") is not None
        else raw_event.get("@timestamp")
    )
    timestamp = parse_event_timestamp(raw_ts)
    now_utc = ingested_at or datetime.now(UTC)

    source_ip = validate_optional_ip(
        raw_event.get("source_ip") or raw_event.get("src_ip"),
        field_name="source_ip",
    )
    destination_ip = validate_optional_ip(
        raw_event.get("destination_ip") or raw_event.get("dst_ip"),
        field_name="destination_ip",
    )

    ext_id = raw_event.get("external_event_id") or raw_event.get("event_id") or raw_event.get("id")
    external_event_id = sanitize_text(str(ext_id), max_length=128, escape_html=False) if ext_id else None

    raw_hostname = raw_event.get("hostname") or raw_event.get("host")
    hostname = sanitize_text(str(raw_hostname), max_length=255, escape_html=False) if raw_hostname else None

    raw_asset_id = raw_event.get("asset_id")
    asset_id = str(raw_asset_id).strip() if raw_asset_id else None
    if asset_id:
        try:
            uuid.UUID(asset_id)
        except ValueError as exc:
            raise EventNormalizationError(f"Invalid asset_id UUID: {asset_id!r}") from exc

    raw_message = raw_event.get("message") or raw_event.get("summary") or raw_event.get("description")
    message = sanitize_text(str(raw_message), max_length=2000, escape_html=False) if raw_message else None

    actor_val = raw_event.get("actor") or raw_event.get("user") or raw_event.get("username")
    actor = sanitize_text(str(actor_val), max_length=255, escape_html=False) if actor_val else None

    action_val = raw_event.get("action") or event_type
    action = sanitize_text(str(action_val), max_length=128, escape_html=False)

    outcome_val = raw_event.get("outcome") or raw_event.get("result")
    outcome = sanitize_text(str(outcome_val), max_length=64, escape_html=False) if outcome_val else None

    known_keys = {
        "event_id",
        "external_event_id",
        "id",
        "source",
        "source_name",
        "provider",
        "source_type",
        "category",
        "event_type",
        "type",
        "severity",
        "level",
        "timestamp",
        "occurred_at",
        "@timestamp",
        "source_ip",
        "src_ip",
        "destination_ip",
        "dst_ip",
        "hostname",
        "host",
        "asset_id",
        "actor",
        "user",
        "username",
        "action",
        "outcome",
        "result",
        "message",
        "summary",
        "description",
    }
    extra_attrs = {k: v for k, v in raw_event.items() if k not in known_keys}
    sanitized_attrs = sanitize_payload_value(extra_attrs)

    return NormalizedSecurityEvent(
        event_id=external_event_id or str(uuid.uuid4()),
        organization_id=str(organization_id) if organization_id else None,
        external_event_id=external_event_id,
        source=source,
        source_type=source_type,
        event_type=event_type,
        severity=severity,
        timestamp=timestamp,
        ingested_at=now_utc,
        source_ip=source_ip,
        destination_ip=destination_ip,
        hostname=hostname,
        asset_id=asset_id,
        actor=actor,
        action=action,
        outcome=outcome,
        message=message,
        attributes=sanitized_attrs if isinstance(sanitized_attrs, dict) else {},
    )
