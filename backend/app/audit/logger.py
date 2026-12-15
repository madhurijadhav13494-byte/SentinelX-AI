from __future__ import annotations

from datetime import UTC, datetime
import hashlib
import json
from typing import TYPE_CHECKING, Any
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.validation import sanitize_text

if TYPE_CHECKING:
    from app.audit.models import AuditLog

GENESIS_HASH = "0" * 64


def _normalize_timestamp(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat()


def compute_audit_hash(
    *,
    organization_id: uuid.UUID,
    sequence_number: int,
    previous_hash: str,
    action: str,
    resource_type: str,
    resource_id: str | None,
    outcome: str,
    actor_user_id: uuid.UUID | None,
    actor_email: str | None,
    details_json: str,
    created_at: datetime,
) -> str:
    """Compute a deterministic SHA-256 hash linking an audit record to its predecessor."""
    canonical = "|".join(
        [
            str(organization_id),
            str(sequence_number),
            previous_hash,
            action,
            resource_type,
            resource_id or "",
            outcome,
            str(actor_user_id) if actor_user_id else "",
            actor_email or "",
            details_json,
            _normalize_timestamp(created_at),
        ]
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _sanitize_details(details: dict[str, Any] | None) -> str:
    if not details:
        return "{}"
    sanitized: dict[str, Any] = {}
    for key, val in details.items():
        clean_key = sanitize_text(str(key), max_length=64, escape_html=False)
        if isinstance(val, str):
            sanitized[clean_key] = sanitize_text(val, max_length=512, escape_html=False)
        else:
            sanitized[clean_key] = val
    return json.dumps(sanitized, sort_keys=True, separators=(",", ":"), default=str)


def record_audit_event(
    db: Session,
    *,
    organization_id: uuid.UUID,
    action: str,
    resource_type: str,
    outcome: str = "success",
    actor_user_id: uuid.UUID | None = None,
    actor_email: str | None = None,
    actor_role: str | None = None,
    resource_id: str | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    details: dict[str, Any] | None = None,
    commit: bool = False,
) -> AuditLog:
    """Append a tamper-evident, hash-chained audit log entry for a tenant."""
    from app.audit.models import AuditLog
    from app.auth.models import utc_now

    latest = db.execute(
        select(AuditLog)
        .where(AuditLog.organization_id == organization_id)
        .order_by(AuditLog.sequence_number.desc())
        .limit(1)
    ).scalar_one_or_none()

    next_seq = (latest.sequence_number + 1) if latest is not None else 1
    prev_hash = latest.record_hash if latest is not None else GENESIS_HASH
    created_at = utc_now()
    details_json = _sanitize_details(details)
    clean_user_agent = sanitize_text(user_agent, max_length=512, escape_html=False) if user_agent else None

    record_hash = compute_audit_hash(
        organization_id=organization_id,
        sequence_number=next_seq,
        previous_hash=prev_hash,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        details_json=details_json,
        created_at=created_at,
    )

    entry = AuditLog(
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        ip_address=ip_address,
        user_agent=clean_user_agent,
        details_json=details_json,
        sequence_number=next_seq,
        previous_hash=prev_hash,
        record_hash=record_hash,
        created_at=created_at,
    )
    db.add(entry)
    db.flush()
    if commit:
        db.commit()
    return entry


def verify_audit_chain(db: Session, organization_id: uuid.UUID) -> tuple[bool, int, str | None]:
    """Verify hash-chain continuity and integrity for a tenant's audit log."""
    from app.audit.models import AuditLog

    entries = db.execute(
        select(AuditLog)
        .where(AuditLog.organization_id == organization_id)
        .order_by(AuditLog.sequence_number.asc())
    ).scalars().all()

    expected_prev = GENESIS_HASH
    for idx, entry in enumerate(entries, start=1):
        if entry.sequence_number != idx:
            return False, len(entries), f"Sequence gap at record {idx} (got {entry.sequence_number})"
        if entry.previous_hash != expected_prev:
            return False, len(entries), f"Broken previous_hash link at sequence {idx}"

        recomputed = compute_audit_hash(
            organization_id=entry.organization_id,
            sequence_number=entry.sequence_number,
            previous_hash=entry.previous_hash,
            action=entry.action,
            resource_type=entry.resource_type,
            resource_id=entry.resource_id,
            outcome=entry.outcome,
            actor_user_id=entry.actor_user_id,
            actor_email=entry.actor_email,
            details_json=entry.details_json,
            created_at=entry.created_at,
        )
        if recomputed != entry.record_hash:
            return False, len(entries), f"Tampered record hash detected at sequence {idx}"

        expected_prev = entry.record_hash

    return True, len(entries), None


def track_user_activity(
    db: Session,
    *,
    user_id: uuid.UUID,
    session_id: uuid.UUID | None = None,
) -> datetime:
    """Update user and session last-activity timestamps."""
    from app.auth.models import User, UserSession, utc_now

    now = utc_now()
    user = db.get(User, user_id)
    if user is not None:
        user.last_active_at = now
    if session_id is not None:
        session = db.get(UserSession, session_id)
        if session is not None:
            session.last_activity_at = now
    return now
