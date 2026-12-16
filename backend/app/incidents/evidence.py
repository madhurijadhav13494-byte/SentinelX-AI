from __future__ import annotations

import base64
import binascii
from datetime import datetime
import hashlib
import os
from pathlib import Path
import re
from typing import Annotated, Any
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.logger import record_audit_event
from app.auth.models import TenantContext, utc_now
from app.auth.rbac import require_permissions
from app.auth.tenants import get_tenant_scoped_record
from app.core.crypto import BYTES_ENVELOPE_PREFIX, decrypt_bytes_at_rest, encrypt_bytes_at_rest
from app.core.validation import sanitize_text
from app.database import get_db
from app.incidents.correlation import record_incident_history
from app.incidents.models import (
    IncidentComment,
    IncidentEvidence,
    IncidentRootCause,
    SecurityIncident,
)

evidence_router = APIRouter()

IncidentReadContext = Annotated[TenantContext, Depends(require_permissions("incidents:read"))]
IncidentWriteContext = Annotated[TenantContext, Depends(require_permissions("incidents:write"))]

MAX_EVIDENCE_BYTES = 5 * 1024 * 1024  # 5 MB
ALLOWED_EVIDENCE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".txt",
        ".log",
        ".json",
        ".csv",
        ".pdf",
        ".png",
        ".jpg",
        ".jpeg",
        ".pcap",
        ".eml",
        ".xml",
        ".yaml",
        ".yml",
        ".md",
    }
)
SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
DISALLOWED_EVIDENCE_CONTENT_TYPES: frozenset[str] = frozenset(
    {
        "text/html",
        "application/xhtml+xml",
        "image/svg+xml",
        "application/javascript",
        "text/javascript",
        "application/x-executable",
        "application/x-msdownload",
    }
)


def _evidence_root_dir() -> Path:
    base = (
        os.environ.get("SENTINELX_EVIDENCE_DIR")
        or os.environ.get("EVIDENCE_STORAGE_DIR")
        or "/tmp/sentinelx_evidence"
    )
    root = Path(base).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _sanitize_filename(filename: str) -> str:
    basename = os.path.basename(filename.strip().replace("\\", "/"))
    cleaned = SAFE_FILENAME_RE.sub("_", basename).lstrip(".")
    if not cleaned:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid evidence filename",
        )
    ext = Path(cleaned).suffix.lower()
    if ext not in ALLOWED_EVIDENCE_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported evidence file extension '{ext or 'none'}'",
        )
    return cleaned[:180]


class IncidentNoteCreateRequest(BaseModel):
    """Request payload for adding an investigation note to an incident."""

    body: str = Field(min_length=1, max_length=8000)
    is_internal: bool = True


class IncidentNoteResponse(BaseModel):
    """Serialized investigation note."""

    id: uuid.UUID
    incident_id: uuid.UUID
    author_id: uuid.UUID | None = None
    body: str
    is_internal: bool
    created_at: datetime


class IncidentEvidenceCreateRequest(BaseModel):
    """Request payload for attaching evidence metadata or a base64-encoded file."""

    title: str = Field(min_length=1, max_length=255)
    evidence_type: str = Field(default="artifact", min_length=1, max_length=64)
    storage_uri: str | None = Field(default=None, max_length=1024)
    sha256_hash: str | None = Field(default=None, max_length=64)
    filename: str | None = Field(default=None, max_length=255)
    content_type: str | None = Field(default=None, max_length=128)
    content_base64: str | None = None
    metadata_json: dict[str, Any] = Field(default_factory=dict)


class IncidentEvidenceResponse(BaseModel):
    """Serialized incident evidence item."""

    id: uuid.UUID
    incident_id: uuid.UUID
    collected_by_id: uuid.UUID | None = None
    evidence_type: str
    title: str
    storage_uri: str | None = None
    sha256_hash: str | None = None
    metadata_json: dict[str, Any]
    collected_at: datetime
    created_at: datetime


class IncidentRcaUpsertRequest(BaseModel):
    """Request payload for creating or updating root-cause analysis."""

    root_cause_category: str = Field(default="unspecified", min_length=1, max_length=128)
    summary: str = Field(min_length=1, max_length=8000)
    impact_assessment: str | None = Field(default=None, max_length=4000)
    remediation_steps: str | None = Field(default=None, max_length=4000)
    preventive_actions: str | None = Field(default=None, max_length=4000)


class IncidentRcaResponse(BaseModel):
    """Serialized root-cause analysis record."""

    id: uuid.UUID
    incident_id: uuid.UUID
    author_id: uuid.UUID | None = None
    root_cause_category: str
    summary: str
    impact_assessment: str | None = None
    remediation_steps: str | None = None
    preventive_actions: str | None = None
    created_at: datetime
    updated_at: datetime


@evidence_router.post(
    "/{incident_id}/notes",
    response_model=IncidentNoteResponse,
    status_code=status.HTTP_201_CREATED,
)
def add_incident_note(
    incident_id: uuid.UUID,
    payload: IncidentNoteCreateRequest,
    context: IncidentWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> IncidentNoteResponse:
    """Add an investigation note to an incident and update timeline and audit history."""
    incident = get_tenant_scoped_record(
        db,
        SecurityIncident,
        incident_id,
        context,
        resource_name="incident",
    )
    clean_body = sanitize_text(payload.body, max_length=8000, escape_html=False)
    if not clean_body:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Investigation note body cannot be empty",
        )

    note = IncidentComment(
        organization_id=context.organization_id,
        incident_id=incident.id,
        author_id=context.user_id,
        body=clean_body,
        is_internal=payload.is_internal,
    )
    db.add(note)
    db.flush()

    record_incident_history(
        db,
        organization_id=context.organization_id,
        incident_id=incident.id,
        actor_id=context.user_id,
        event_type="incident.note_added",
        summary=f"Investigation note added by {context.email}",
        details={"note_id": str(note.id), "is_internal": note.is_internal},
    )
    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="incident.note_added",
        resource_type="incident",
        resource_id=str(incident.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"incident_number": incident.incident_number, "note_id": str(note.id)},
    )
    db.commit()
    db.refresh(note)

    return IncidentNoteResponse(
        id=note.id,
        incident_id=note.incident_id,
        author_id=note.author_id,
        body=note.body,
        is_internal=note.is_internal,
        created_at=note.created_at,
    )


@evidence_router.post(
    "/{incident_id}/evidence",
    response_model=IncidentEvidenceResponse,
    status_code=status.HTTP_201_CREATED,
)
def add_incident_evidence(
    incident_id: uuid.UUID,
    payload: IncidentEvidenceCreateRequest,
    context: IncidentWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> IncidentEvidenceResponse:
    """Attach forensic evidence metadata or a validated base64 file upload to an incident."""
    incident = get_tenant_scoped_record(
        db,
        SecurityIncident,
        incident_id,
        context,
        resource_name="incident",
    )
    clean_title = sanitize_text(payload.title, max_length=255, escape_html=False)
    clean_type = sanitize_text(payload.evidence_type, max_length=64, escape_html=False)
    metadata = dict(payload.metadata_json or {})
    storage_uri = payload.storage_uri
    sha256_hash = payload.sha256_hash

    if payload.content_base64 is not None:
        if not payload.filename:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="filename is required when uploading file content",
            )
        safe_name = _sanitize_filename(payload.filename)
        content_type_normalized = (payload.content_type or "application/octet-stream").split(";")[0].strip().lower()
        if content_type_normalized in DISALLOWED_EVIDENCE_CONTENT_TYPES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unsupported evidence content type '{content_type_normalized}'",
            )
        try:
            raw_bytes = base64.b64decode(payload.content_base64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid base64 file payload",
            ) from exc

        if len(raw_bytes) == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Evidence file cannot be empty",
            )
        if len(raw_bytes) > MAX_EVIDENCE_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Evidence file exceeds {MAX_EVIDENCE_BYTES} byte limit",
            )

        computed_hash = hashlib.sha256(raw_bytes).hexdigest()
        if sha256_hash and sha256_hash.lower() != computed_hash:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Provided sha256_hash does not match uploaded file content",
            )
        sha256_hash = computed_hash

        evidence_dir = _evidence_root_dir() / str(context.organization_id) / str(incident.id)
        evidence_dir.mkdir(parents=True, exist_ok=True)
        stored_name = f"{uuid.uuid4().hex}_{safe_name}"
        dest_path = (evidence_dir / stored_name).resolve()
        if not str(dest_path).startswith(str(evidence_dir.resolve())):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid evidence storage path",
            )
        encrypted_bytes = encrypt_bytes_at_rest(raw_bytes)
        dest_path.write_bytes(encrypted_bytes)
        os.chmod(dest_path, 0o600)

        storage_uri = f"local://evidence/{context.organization_id}/{incident.id}/{stored_name}"
        metadata.update(
            {
                "filename": safe_name,
                "stored_name": stored_name,
                "content_type": content_type_normalized,
                "size_bytes": len(raw_bytes),
                "encrypted_at_rest": True,
            }
        )

    evidence = IncidentEvidence(
        organization_id=context.organization_id,
        incident_id=incident.id,
        collected_by_id=context.user_id,
        evidence_type=clean_type,
        title=clean_title,
        storage_uri=storage_uri,
        sha256_hash=sha256_hash,
        metadata_json=metadata,
    )
    db.add(evidence)
    db.flush()

    record_incident_history(
        db,
        organization_id=context.organization_id,
        incident_id=incident.id,
        actor_id=context.user_id,
        event_type="incident.evidence_added",
        summary=f"Evidence '{clean_title}' ({clean_type}) attached",
        details={
            "evidence_id": str(evidence.id),
            "evidence_type": clean_type,
            "sha256_hash": sha256_hash,
        },
    )
    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="incident.evidence_added",
        resource_type="incident",
        resource_id=str(incident.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={
            "incident_number": incident.incident_number,
            "evidence_id": str(evidence.id),
            "evidence_type": clean_type,
            "sha256_hash": sha256_hash,
        },
    )
    db.commit()
    db.refresh(evidence)

    return IncidentEvidenceResponse(
        id=evidence.id,
        incident_id=evidence.incident_id,
        collected_by_id=evidence.collected_by_id,
        evidence_type=evidence.evidence_type,
        title=evidence.title,
        storage_uri=evidence.storage_uri,
        sha256_hash=evidence.sha256_hash,
        metadata_json=evidence.metadata_json or {},
        collected_at=evidence.collected_at,
        created_at=evidence.created_at,
    )


@evidence_router.get("/{incident_id}/evidence/{evidence_id}/download")
def download_incident_evidence(
    incident_id: uuid.UUID,
    evidence_id: uuid.UUID,
    context: IncidentReadContext,
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    """Download an uploaded evidence file belonging to the caller's tenant."""
    incident = get_tenant_scoped_record(
        db,
        SecurityIncident,
        incident_id,
        context,
        resource_name="incident",
    )
    evidence = get_tenant_scoped_record(
        db,
        IncidentEvidence,
        evidence_id,
        context,
        resource_name="evidence",
    )
    if evidence.incident_id != incident.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence not found for incident")

    stored_name = (evidence.metadata_json or {}).get("stored_name")
    if not stored_name:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No downloadable file for this evidence")

    evidence_dir = (_evidence_root_dir() / str(context.organization_id) / str(incident.id)).resolve()
    file_path = (evidence_dir / str(stored_name)).resolve()
    if not str(file_path).startswith(str(evidence_dir)) or not file_path.is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence file not found")

    raw_stored = file_path.read_bytes()
    content = (
        decrypt_bytes_at_rest(raw_stored)
        if raw_stored.startswith(BYTES_ENVELOPE_PREFIX)
        else raw_stored
    )

    filename = str((evidence.metadata_json or {}).get("filename") or stored_name)
    safe_disposition_name = SAFE_FILENAME_RE.sub("_", filename)
    content_type = str((evidence.metadata_json or {}).get("content_type") or "application/octet-stream")

    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="incident.evidence_accessed",
        resource_type="incident_evidence",
        resource_id=str(evidence.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"incident_id": str(incident.id), "filename": safe_disposition_name},
    )
    db.commit()

    return Response(
        content=content,
        media_type=content_type,
        headers={
            "Content-Disposition": f'attachment; filename="{safe_disposition_name}"',
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
        },
    )


@evidence_router.put("/{incident_id}/rca", response_model=IncidentRcaResponse)
def upsert_incident_rca(
    incident_id: uuid.UUID,
    payload: IncidentRcaUpsertRequest,
    context: IncidentWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> IncidentRcaResponse:
    """Create or update root-cause analysis for an incident."""
    incident = get_tenant_scoped_record(
        db,
        SecurityIncident,
        incident_id,
        context,
        resource_name="incident",
    )
    clean_category = sanitize_text(payload.root_cause_category, max_length=128, escape_html=False)
    clean_summary = sanitize_text(payload.summary, max_length=8000, escape_html=False)
    clean_impact = (
        sanitize_text(payload.impact_assessment, max_length=4000, escape_html=False)
        if payload.impact_assessment
        else None
    )
    clean_remediation = (
        sanitize_text(payload.remediation_steps, max_length=4000, escape_html=False)
        if payload.remediation_steps
        else None
    )
    clean_preventive = (
        sanitize_text(payload.preventive_actions, max_length=4000, escape_html=False)
        if payload.preventive_actions
        else None
    )

    now = utc_now()
    rca = db.execute(
        select(IncidentRootCause).where(IncidentRootCause.incident_id == incident.id)
    ).scalar_one_or_none()
    if rca is None:
        rca = IncidentRootCause(
            organization_id=context.organization_id,
            incident_id=incident.id,
            author_id=context.user_id,
            root_cause_category=clean_category,
            summary=clean_summary,
            impact_assessment=clean_impact,
            remediation_steps=clean_remediation,
            preventive_actions=clean_preventive,
        )
        db.add(rca)
        db.flush()
    else:
        rca.author_id = context.user_id
        rca.root_cause_category = clean_category
        rca.summary = clean_summary
        rca.impact_assessment = clean_impact
        rca.remediation_steps = clean_remediation
        rca.preventive_actions = clean_preventive
        rca.updated_at = now
        db.flush()

    record_incident_history(
        db,
        organization_id=context.organization_id,
        incident_id=incident.id,
        actor_id=context.user_id,
        event_type="incident.rca_updated",
        summary=f"Root-cause analysis updated ({clean_category})",
        details={"rca_id": str(rca.id), "root_cause_category": clean_category},
    )
    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="incident.rca_updated",
        resource_type="incident",
        resource_id=str(incident.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"incident_number": incident.incident_number, "root_cause_category": clean_category},
    )
    db.commit()
    db.refresh(rca)

    return IncidentRcaResponse(
        id=rca.id,
        incident_id=rca.incident_id,
        author_id=rca.author_id,
        root_cause_category=rca.root_cause_category,
        summary=rca.summary,
        impact_assessment=rca.impact_assessment,
        remediation_steps=rca.remediation_steps,
        preventive_actions=rca.preventive_actions,
        created_at=rca.created_at,
        updated_at=rca.updated_at,
    )
