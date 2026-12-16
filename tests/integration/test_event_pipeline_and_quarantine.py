from __future__ import annotations

from collections.abc import Generator
import json
from unittest.mock import patch
import uuid

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.auth.models import Organization
from app.database import Base
from app.events.models import SecurityEvent
from app.workers.kafka_consumer import (
    EventDeduplicator,
    OutOfOrderTracker,
    process_streaming_event,
)
from app.workers.kafka_topics import (
    SECURITY_EVENTS_DLQ_TOPIC,
    SECURITY_EVENTS_NORMALIZED_TOPIC,
    SECURITY_EVENTS_RAW_TOPIC,
)
from app.workers.opensearch_indexer import bulk_index_events, index_event, search_events


@pytest.fixture()
def db_session() -> Generator[tuple[Session, uuid.UUID], None, None]:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    with factory() as db:
        org = Organization(name="Pipeline Test Org", slug="pipeline-test-org")
        db.add(org)
        db.commit()
        yield db, org.id
    engine.dispose()


def test_streaming_deduplication_and_out_of_order_handling(
    db_session: tuple[Session, uuid.UUID],
) -> None:
    db, org_id = db_session
    dedup = EventDeduplicator()
    tracker = OutOfOrderTracker()

    newer_event = {
        "external_event_id": "evt-stream-2",
        "source": "cloudtrail",
        "source_type": "cloud",
        "event_type": "iam_policy_changed",
        "severity": "high",
        "timestamp": "2026-12-15T12:00:00Z",
    }
    older_event = {
        "external_event_id": "evt-stream-1",
        "source": "cloudtrail",
        "source_type": "cloud",
        "event_type": "console_login",
        "severity": "info",
        "timestamp": "2026-12-15T11:30:00Z",
    }

    with (
        patch("app.workers.kafka_consumer.publish_kafka_event", return_value=True) as mock_pub,
        patch("app.workers.kafka_consumer.index_event", return_value=True) as mock_idx,
    ):
        res1 = process_streaming_event(
            db,
            organization_id=org_id,
            raw_event=newer_event,
            deduplicator=dedup,
            watermark_tracker=tracker,
        )
        assert res1["status"] == "processed"
        assert res1["out_of_order"] is False

        # Duplicate event must be skipped
        dup_res = process_streaming_event(
            db,
            organization_id=org_id,
            raw_event=newer_event,
            deduplicator=dedup,
            watermark_tracker=tracker,
        )
        assert dup_res["status"] == "duplicate"

        # Older event arriving late is flagged out_of_order=True and preserves timestamp
        res2 = process_streaming_event(
            db,
            organization_id=org_id,
            raw_event=older_event,
            deduplicator=dedup,
            watermark_tracker=tracker,
        )
        assert res2["status"] == "processed"
        assert res2["out_of_order"] is True
        assert res2["normalized_payload"]["timestamp"].startswith("2026-12-15T11:30:00")

        db.commit()

        published_topics = [call.args[0] for call in mock_pub.call_args_list]
        assert SECURITY_EVENTS_RAW_TOPIC in published_topics
        assert SECURITY_EVENTS_NORMALIZED_TOPIC in published_topics
        assert mock_idx.call_count == 2

    rows = db.execute(select(SecurityEvent).where(SecurityEvent.organization_id == org_id)).scalars().all()
    assert len(rows) == 2


def test_streaming_malformed_event_quarantine_and_dlq(
    db_session: tuple[Session, uuid.UUID],
) -> None:
    db, org_id = db_session
    dedup = EventDeduplicator()
    tracker = OutOfOrderTracker()

    malformed = {
        "source": "syslog-server",
        "event_type": "auth_failure",
        "severity": "invalid_severity_level",
    }

    with patch("app.workers.kafka_consumer.publish_kafka_event", return_value=True) as mock_pub:
        res = process_streaming_event(
            db,
            organization_id=org_id,
            raw_event=malformed,
            deduplicator=dedup,
            watermark_tracker=tracker,
        )
        db.commit()

    assert res["status"] == "quarantined"
    assert "Unsupported severity" in res["reason"]
    assert mock_pub.call_count == 1
    assert mock_pub.call_args.args[0] == SECURITY_EVENTS_DLQ_TOPIC

    stored = db.execute(select(SecurityEvent).where(SecurityEvent.organization_id == org_id)).scalar_one()
    assert stored.quarantine_status == "quarantined"


def test_opensearch_indexer_and_search() -> None:
    org_id = str(uuid.uuid4())
    doc = {
        "event_id": "os-evt-1",
        "organization_id": org_id,
        "source": "nginx-waf",
        "source_type": "network",
        "event_type": "sqli_blocked",
        "severity": "high",
        "timestamp": "2026-12-15T12:00:00Z",
        "ingested_at": "2026-12-15T12:00:01Z",
    }

    with patch("app.workers.opensearch_indexer._http_json") as mock_http:
        mock_http.side_effect = [
            (200, {}),  # HEAD index exists
            (201, {"result": "created"}),  # PUT _doc
        ]
        assert index_event(doc, opensearch_url="http://opensearch:9200") is True

    with patch("app.workers.opensearch_indexer._http_json") as mock_http:
        mock_http.side_effect = [
            (200, {}),  # HEAD index exists
            (200, {"items": [{"index": {"status": 201}}]}),  # POST _bulk
        ]
        bulk_res = bulk_index_events([doc], opensearch_url="http://opensearch:9200")
        assert bulk_res == {"indexed": 1, "failed": 0}

    with patch("app.workers.opensearch_indexer._http_json") as mock_http:
        mock_http.return_value = (200, {"hits": {"hits": [{"_source": doc}]}})
        hits = search_events(org_id, query="sqli_blocked", severity="high", opensearch_url="http://opensearch:9200")
        assert len(hits) == 1
        assert json.loads(json.dumps(hits[0]))["event_id"] == "os-evt-1"


def test_nfr_002_malformed_quarantine_and_zero_correlation_corruption(
    db_session: tuple[Session, uuid.UUID],
) -> None:
    """NFR-002: Malformed events quarantine cleanly; duplicates & out-of-order cause 0 count corruption."""
    from app.detection.alerts import SecurityAlert
    from app.detection.models import DetectionRule
    from app.incidents.models import SecurityIncident

    db, org_id = db_session
    dedup = EventDeduplicator()
    tracker = OutOfOrderTracker()

    rule = DetectionRule(
        organization_id=org_id,
        name="NFR002 Brute Force Threshold",
        technique="brute_force",
        severity="high",
        is_enabled=True,
        condition_json={
            "event_types": ["failed_login"],
            "threshold_count": 3,
            "window_seconds": 300,
            "group_by": "source_ip",
        },
    )
    db.add(rule)
    db.commit()

    malformed_samples: list[object] = [
        "not-a-json-object",
        {"event_type": "failed_login", "severity": "high"},  # missing source
        {"source": "sshd", "severity": "high"},  # missing event_type
        {"source": "sshd", "event_type": "failed_login", "severity": "bogus_level"},  # invalid severity
        {"source": "sshd", "event_type": "failed_login", "severity": "high", "source_ip": "999.999.999.999"},
    ]

    valid_sequence = [
        {
            "external_event_id": "nfr002-evt-3",
            "source": "sshd",
            "source_type": "server",
            "event_type": "failed_login",
            "severity": "medium",
            "source_ip": "203.0.113.55",
            "timestamp": "2026-12-15T12:00:30Z",
        },
        {
            "external_event_id": "nfr002-evt-2",
            "source": "sshd",
            "source_type": "server",
            "event_type": "failed_login",
            "severity": "medium",
            "source_ip": "203.0.113.55",
            "timestamp": "2026-12-15T12:00:20Z",
        },
        {
            "external_event_id": "nfr002-evt-2",  # duplicate of evt-2
            "source": "sshd",
            "source_type": "server",
            "event_type": "failed_login",
            "severity": "medium",
            "source_ip": "203.0.113.55",
            "timestamp": "2026-12-15T12:00:20Z",
        },
        {
            "external_event_id": "nfr002-evt-1",  # out-of-order 1 hour earlier (outside 300s window)
            "source": "sshd",
            "source_type": "server",
            "event_type": "failed_login",
            "severity": "medium",
            "source_ip": "203.0.113.55",
            "timestamp": "2026-12-15T11:00:00Z",
        },
    ]

    with (
        patch("app.workers.kafka_consumer.publish_kafka_event", return_value=True),
        patch("app.workers.kafka_consumer.index_event", return_value=True),
    ):
        quarantined_results = [
            process_streaming_event(
                db,
                organization_id=org_id,
                raw_event=bad,
                deduplicator=dedup,
                watermark_tracker=tracker,
            )
            for bad in malformed_samples
        ]
        assert all(res["status"] == "quarantined" for res in quarantined_results)

        stream_results = [
            process_streaming_event(
                db,
                organization_id=org_id,
                raw_event=ev,
                deduplicator=dedup,
                watermark_tracker=tracker,
            )
            for ev in valid_sequence
        ]
        db.commit()

    assert [r["status"] for r in stream_results] == ["processed", "processed", "duplicate", "processed"]
    assert stream_results[1]["out_of_order"] is True
    assert stream_results[3]["out_of_order"] is True

    # Neither quarantined events, duplicate evt-2, nor out-of-order evt-1 (1h earlier) should trigger a 3-event alert
    alerts = db.execute(select(SecurityAlert).where(SecurityAlert.organization_id == org_id)).scalars().all()
    incidents = db.execute(select(SecurityIncident).where(SecurityIncident.organization_id == org_id)).scalars().all()
    assert len(alerts) == 0
    assert len(incidents) == 0
