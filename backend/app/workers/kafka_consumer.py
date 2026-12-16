from __future__ import annotations

from collections import OrderedDict
from datetime import UTC, datetime
import hashlib
import json
import logging
import os
import threading
from typing import Any
import uuid

from confluent_kafka import Consumer, Producer
import redis
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.assets.models import Asset, AssetActivityLog
from app.auth.models import utc_now
from app.config import get_settings
from app.detection.ml import evaluate_ml_anomaly_detection
from app.detection.rule_engine import evaluate_rule_detections
from app.events.models import EventSource, SecurityEvent
from app.events.normalization import EventNormalizationError, NormalizedSecurityEvent, normalize_event
from app.incidents.correlation import correlate_alerts_to_incident
from app.workers.kafka_topics import (
    SECURITY_EVENTS_DLQ_TOPIC,
    SECURITY_EVENTS_NORMALIZED_TOPIC,
    SECURITY_EVENTS_RAW_TOPIC,
)
from app.workers.opensearch_indexer import index_event

logger = logging.getLogger(__name__)


class EventDeduplicator:
    """Tracks recently seen event keys in Redis with an in-memory bounded fallback."""

    def __init__(self, *, max_memory_entries: int = 10_000, ttl_seconds: int = 86_400) -> None:
        self._memory: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()
        self._max_entries = max_memory_entries
        self._ttl_seconds = ttl_seconds

    def _get_redis(self) -> redis.Redis | None:
        redis_url = os.environ.get("REDIS_URL", get_settings().redis_url)
        if not redis_url:
            return None
        try:
            client = redis.Redis.from_url(redis_url, socket_connect_timeout=1, socket_timeout=1)
            client.ping()
            return client
        except Exception:
            return None

    @staticmethod
    def build_key(organization_id: uuid.UUID, raw_event: dict[str, Any]) -> str:
        """Compute a deterministic deduplication key for an event."""
        ext_id = raw_event.get("external_event_id") or raw_event.get("event_id") or raw_event.get("id")
        if ext_id:
            return f"sentinelx:dedup:{organization_id}:ext:{str(ext_id).strip()}"
        canonical = json.dumps(raw_event, sort_keys=True, default=str)
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        return f"sentinelx:dedup:{organization_id}:hash:{digest}"

    def is_duplicate_and_mark(self, organization_id: uuid.UUID, raw_event: dict[str, Any]) -> bool:
        """Return True if the event key was already seen; otherwise mark it seen."""
        key = self.build_key(organization_id, raw_event)
        client = self._get_redis()
        if client is not None:
            try:
                was_set = client.set(key, "1", nx=True, ex=self._ttl_seconds)
                return not bool(was_set)
            except Exception:
                pass
            finally:
                client.close()

        now_ts = datetime.now(UTC).timestamp()
        with self._lock:
            expired = [k for k, ts in self._memory.items() if now_ts - ts > self._ttl_seconds]
            for k in expired:
                self._memory.pop(k, None)

            if key in self._memory:
                self._memory.move_to_end(key)
                return True

            self._memory[key] = now_ts
            if len(self._memory) > self._max_entries:
                self._memory.popitem(last=False)
            return False


class OutOfOrderTracker:
    """Tracks per-source event timestamp watermarks to detect out-of-order arrivals."""

    def __init__(self) -> None:
        self._watermarks: dict[tuple[str, str], datetime] = {}
        self._lock = threading.Lock()

    def check_and_advance(self, organization_id: uuid.UUID, source: str, occurred_at: datetime) -> bool:
        """Return True if occurred_at is older than the source's latest watermark."""
        ts = occurred_at.astimezone(UTC) if occurred_at.tzinfo else occurred_at.replace(tzinfo=UTC)
        key = (str(organization_id), source)
        with self._lock:
            latest = self._watermarks.get(key)
            if latest is None:
                self._watermarks[key] = ts
                return False
            if ts < latest:
                return True
            self._watermarks[key] = ts
            return False


_default_deduplicator = EventDeduplicator()
_default_watermark_tracker = OutOfOrderTracker()


def publish_kafka_event(
    topic: str,
    *,
    key: str,
    payload: dict[str, Any],
    bootstrap_servers: str | None = None,
) -> bool:
    """Best-effort publish of a JSON event payload to a Kafka topic."""
    servers = bootstrap_servers or os.environ.get("KAFKA_BOOTSTRAP_SERVERS", get_settings().kafka_bootstrap_servers)
    if not servers:
        return False
    try:
        producer = Producer({"bootstrap.servers": servers, "socket.timeout.ms": 1500, "message.timeout.ms": 2000})
        producer.produce(topic, key=key.encode("utf-8"), value=json.dumps(payload, default=str).encode("utf-8"))
        remaining = producer.flush(1.5)
        return remaining == 0
    except Exception as exc:
        logger.debug("Kafka publish to %s skipped/failed: %s", topic, exc)
        return False


def _resolve_or_create_event_source(
    db: Session,
    *,
    organization_id: uuid.UUID,
    source_name: str,
    source_type: str,
    ingested_at: datetime,
) -> EventSource:
    source = db.execute(
        select(EventSource).where(
            EventSource.organization_id == organization_id,
            EventSource.name == source_name,
        )
    ).scalar_one_or_none()
    if source is None:
        source = EventSource(
            organization_id=organization_id,
            name=source_name,
            source_type=source_type,
            status="active",
            is_enabled=True,
            last_ingested_at=ingested_at,
        )
        try:
            with db.begin_nested():
                db.add(source)
                db.flush()
        except IntegrityError:
            source = db.execute(
                select(EventSource).where(
                    EventSource.organization_id == organization_id,
                    EventSource.name == source_name,
                )
            ).scalar_one()
            source.last_ingested_at = ingested_at
            if source.source_type != source_type:
                source.source_type = source_type
    else:
        source.last_ingested_at = ingested_at
        if source.source_type != source_type:
            source.source_type = source_type
    return source


def _resolve_asset_for_event(
    db: Session,
    *,
    organization_id: uuid.UUID,
    normalized: NormalizedSecurityEvent,
) -> Asset | None:
    asset: Asset | None = None
    if normalized.asset_id:
        candidate = db.get(Asset, uuid.UUID(normalized.asset_id))
        if candidate is not None and candidate.organization_id == organization_id:
            asset = candidate
    if asset is None and normalized.hostname:
        asset = db.execute(
            select(Asset).where(
                Asset.organization_id == organization_id,
                Asset.hostname == normalized.hostname,
            )
        ).scalar_one_or_none()
    if asset is None and normalized.source_ip:
        asset = db.execute(
            select(Asset).where(
                Asset.organization_id == organization_id,
                Asset.ip_address == normalized.source_ip,
            )
        ).scalar_one_or_none()
    return asset


def quarantine_malformed_event(
    db: Session,
    *,
    organization_id: uuid.UUID,
    raw_event: Any,
    reason: str,
    publish_dlq: bool = True,
) -> SecurityEvent:
    """Persist a malformed event in quarantine and route it to the DLQ topic."""
    now = utc_now()
    raw_dict = raw_event if isinstance(raw_event, dict) else {"raw_payload": str(raw_event)}
    quarantined = SecurityEvent(
        organization_id=organization_id,
        external_event_id=str(raw_dict.get("external_event_id") or raw_dict.get("event_id") or "")[:128] or None,
        event_type=str(raw_dict.get("event_type") or "malformed")[:128],
        severity="medium",
        raw_payload=raw_dict,
        normalized_payload={},
        quarantine_status="quarantined",
        quarantine_reason=reason,
        quarantined_at=now,
        occurred_at=now,
        ingested_at=now,
    )
    db.add(quarantined)
    db.flush()

    if publish_dlq:
        publish_kafka_event(
            SECURITY_EVENTS_DLQ_TOPIC,
            key=str(quarantined.id),
            payload={
                "event_id": str(quarantined.id),
                "organization_id": str(organization_id),
                "reason": reason,
                "raw_payload": raw_dict,
                "quarantined_at": now.isoformat(),
            },
        )
    return quarantined


def process_streaming_event(
    db: Session,
    *,
    organization_id: uuid.UUID,
    raw_event: Any,
    deduplicator: EventDeduplicator | None = None,
    watermark_tracker: OutOfOrderTracker | None = None,
    publish_kafka: bool = True,
    index_opensearch: bool = True,
) -> dict[str, Any]:
    """Validate, deduplicate, normalize, persist, and index a security event."""
    dedup = deduplicator or _default_deduplicator
    tracker = watermark_tracker or _default_watermark_tracker

    if not isinstance(raw_event, dict):
        quarantined = quarantine_malformed_event(
            db,
            organization_id=organization_id,
            raw_event=raw_event,
            reason="Event payload must be a JSON object",
            publish_dlq=publish_kafka,
        )
        return {
            "status": "quarantined",
            "id": str(quarantined.id),
            "reason": quarantined.quarantine_reason,
        }

    # Check DB duplicate first if external_event_id is present
    ext_id = raw_event.get("external_event_id") or raw_event.get("event_id") or raw_event.get("id")
    if ext_id:
        existing_db = db.execute(
            select(SecurityEvent).where(
                SecurityEvent.organization_id == organization_id,
                SecurityEvent.external_event_id == str(ext_id).strip()[:128],
            )
        ).scalar_one_or_none()
        if existing_db is not None:
            return {
                "status": "duplicate",
                "id": str(existing_db.id),
                "external_event_id": existing_db.external_event_id,
            }

    if dedup.is_duplicate_and_mark(organization_id, raw_event):
        return {
            "status": "duplicate",
            "external_event_id": str(ext_id) if ext_id else None,
        }

    now = utc_now()
    try:
        normalized = normalize_event(raw_event, organization_id=organization_id, ingested_at=now)
    except EventNormalizationError as exc:
        quarantined = quarantine_malformed_event(
            db,
            organization_id=organization_id,
            raw_event=raw_event,
            reason=str(exc),
            publish_dlq=publish_kafka,
        )
        return {
            "status": "quarantined",
            "id": str(quarantined.id),
            "reason": str(exc),
        }

    normalized.out_of_order = tracker.check_and_advance(
        organization_id,
        normalized.source,
        normalized.timestamp,
    )

    event_source = _resolve_or_create_event_source(
        db,
        organization_id=organization_id,
        source_name=normalized.source,
        source_type=normalized.source_type,
        ingested_at=now,
    )
    asset = _resolve_asset_for_event(db, organization_id=organization_id, normalized=normalized)
    if asset is not None:
        normalized.asset_id = str(asset.id)
        asset.last_seen_at = now
        db.add(
            AssetActivityLog(
                organization_id=organization_id,
                asset_id=asset.id,
                activity_type="event.ingested",
                description=(
                    f"Security event '{normalized.event_type}' ({normalized.severity}) "
                    f"from {normalized.source}"
                ),
                metadata_json={
                    "event_type": normalized.event_type,
                    "severity": normalized.severity,
                    "source": normalized.source,
                    "out_of_order": normalized.out_of_order,
                },
                occurred_at=normalized.timestamp,
            )
        )

    normalized_dict = normalized.model_dump(mode="json")
    security_event = SecurityEvent(
        organization_id=organization_id,
        source_id=event_source.id,
        asset_id=asset.id if asset else None,
        external_event_id=normalized.external_event_id,
        event_type=normalized.event_type,
        severity=normalized.severity,
        source_ip=normalized.source_ip,
        destination_ip=normalized.destination_ip,
        raw_payload=raw_event,
        normalized_payload=normalized_dict,
        quarantine_status="none",
        occurred_at=normalized.timestamp,
        ingested_at=now,
    )
    db.add(security_event)
    db.flush()

    rule_alerts = evaluate_rule_detections(
        db,
        organization_id=organization_id,
        event=security_event,
        normalized=normalized,
    )
    ml_alert = evaluate_ml_anomaly_detection(
        db,
        organization_id=organization_id,
        event=security_event,
        normalized=normalized,
    )
    created_alerts = list(rule_alerts) + ([ml_alert] if ml_alert is not None else [])
    alerts_created = len(created_alerts)
    correlated_incident = (
        correlate_alerts_to_incident(
            db,
            organization_id=organization_id,
            alerts=created_alerts,
        )
        if created_alerts
        else None
    )

    if publish_kafka:
        publish_kafka_event(
            SECURITY_EVENTS_RAW_TOPIC,
            key=str(security_event.id),
            payload={"organization_id": str(organization_id), **raw_event},
        )
        publish_kafka_event(
            SECURITY_EVENTS_NORMALIZED_TOPIC,
            key=str(security_event.id),
            payload=normalized_dict,
        )

    if index_opensearch:
        index_event(
            {
                **normalized_dict,
                "db_id": str(security_event.id),
            }
        )

    return {
        "status": "processed",
        "id": str(security_event.id),
        "event_id": normalized.event_id,
        "severity": normalized.severity,
        "source": normalized.source,
        "source_type": normalized.source_type,
        "out_of_order": normalized.out_of_order,
        "asset_id": str(asset.id) if asset else None,
        "alerts_created": alerts_created,
        "incident_id": str(correlated_incident.id) if correlated_incident is not None else None,
        "normalized_payload": normalized_dict,
    }


def consume_kafka_batch(
    db: Session,
    *,
    bootstrap_servers: str | None = None,
    group_id: str = "sentinelx-event-ingestor",
    max_messages: int = 50,
    timeout_s: float = 1.0,
) -> dict[str, int]:
    """Poll a batch of raw security events from Kafka and process them into PostgreSQL & OpenSearch."""
    servers = bootstrap_servers or os.environ.get("KAFKA_BOOTSTRAP_SERVERS", get_settings().kafka_bootstrap_servers)
    stats = {"processed": 0, "quarantined": 0, "duplicate": 0, "errors": 0}
    if not servers:
        return stats

    consumer = Consumer(
        {
            "bootstrap.servers": servers,
            "group.id": group_id,
            "auto.offset.reset": "earliest",
            "enable.auto.commit": False,
        }
    )
    consumer.subscribe([SECURITY_EVENTS_RAW_TOPIC])
    try:
        for _ in range(max_messages):
            msg = consumer.poll(timeout=timeout_s)
            if msg is None:
                break
            if msg.error():
                stats["errors"] += 1
                continue
            try:
                payload = json.loads(msg.value().decode("utf-8"))
                org_id_raw = payload.get("organization_id")
                if not org_id_raw:
                    stats["errors"] += 1
                    continue
                org_id = uuid.UUID(str(org_id_raw))
                result = process_streaming_event(
                    db,
                    organization_id=org_id,
                    raw_event=payload,
                    publish_kafka=False,
                )
                status_key = result["status"]
                if status_key in stats:
                    stats[status_key] += 1
            except Exception:
                stats["errors"] += 1
        db.commit()
        consumer.commit(asynchronous=False)
    finally:
        consumer.close()
    return stats
