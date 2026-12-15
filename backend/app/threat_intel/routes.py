from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.audit.logger import record_audit_event
from app.auth.models import TenantContext
from app.auth.rbac import require_permissions
from app.auth.tenants import get_tenant_scoped_record, scope_query_to_tenant
from app.core.validation import sanitize_text
from app.database import get_db
from app.threat_intel.models import ThreatIndicator, ThreatIntelligenceSource
from app.threat_intel.service import (
    normalize_indicator_type,
    normalize_indicator_value,
    upsert_feed_indicators,
)

threat_intel_router = APIRouter(prefix="/threat-intel", tags=["threat-intel"])

ThreatIntelWriteContext = Annotated[TenantContext, Depends(require_permissions("rules:write"))]
ThreatIntelReadContext = Annotated[TenantContext, Depends(require_permissions("events:read"))]


class ThreatIntelSourceCreate(BaseModel):
    """Request payload for registering an authorized threat intelligence feed."""

    name: str = Field(min_length=1, max_length=255)
    provider: str = Field(min_length=1, max_length=128)
    feed_url: str | None = Field(default=None, max_length=1024)
    source_type: Literal["stix_taxii", "misp", "otx", "csv", "json_feed", "internal"] = "stix_taxii"
    is_enabled: bool = True


class ThreatIntelSourceUpdate(BaseModel):
    """Request payload for updating a threat intelligence feed."""

    is_enabled: bool | None = None
    feed_url: str | None = Field(default=None, max_length=1024)


class ThreatIntelSourceResponse(BaseModel):
    """Serialized threat intelligence feed response."""

    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    provider: str
    feed_url: str | None = None
    source_type: str
    is_enabled: bool
    last_synced_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class ThreatIndicatorItemCreate(BaseModel):
    """Single IOC item to ingest into an authorized threat intelligence feed."""

    indicator_type: str = Field(min_length=1, max_length=64)
    value: str = Field(min_length=1, max_length=512)
    severity: Literal["critical", "high", "medium", "low", "info"] = "high"
    confidence_score: float = Field(default=0.85, ge=0.0, le=1.0)
    enrichment_data: dict[str, Any] = Field(default_factory=dict)
    is_active: bool = True
    expires_at: datetime | None = None

    @field_validator("indicator_type")
    @classmethod
    def validate_indicator_type(cls, v: str) -> str:
        return normalize_indicator_type(v)

    @field_validator("value")
    @classmethod
    def validate_value(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Indicator value cannot be empty")
        return cleaned


class ThreatIndicatorBatchCreate(BaseModel):
    """Batch payload of indicators for feed ingestion or sync."""

    indicators: list[ThreatIndicatorItemCreate] = Field(default_factory=list, max_length=500)


class ThreatIndicatorResponse(BaseModel):
    """Serialized threat indicator with source attribution and timestamps."""

    id: uuid.UUID
    organization_id: uuid.UUID
    source_id: uuid.UUID | None = None
    source_name: str | None = None
    source_provider: str | None = None
    indicator_type: str
    value: str
    severity: str
    confidence_score: float
    enrichment_data: dict[str, Any]
    is_active: bool
    first_seen_at: datetime
    last_seen_at: datetime
    expires_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


def _serialize_source(source: ThreatIntelligenceSource) -> ThreatIntelSourceResponse:
    return ThreatIntelSourceResponse(
        id=source.id,
        organization_id=source.organization_id,
        name=source.name,
        provider=source.provider,
        feed_url=source.feed_url,
        source_type=source.source_type,
        is_enabled=source.is_enabled,
        last_synced_at=source.last_synced_at,
        created_at=source.created_at,
        updated_at=source.updated_at,
    )


def _serialize_indicator(
    indicator: ThreatIndicator,
    source: ThreatIntelligenceSource | None = None,
) -> ThreatIndicatorResponse:
    resolved_source = source or indicator.source
    return ThreatIndicatorResponse(
        id=indicator.id,
        organization_id=indicator.organization_id,
        source_id=indicator.source_id,
        source_name=resolved_source.name if resolved_source else None,
        source_provider=resolved_source.provider if resolved_source else None,
        indicator_type=indicator.indicator_type,
        value=indicator.value,
        severity=indicator.severity,
        confidence_score=indicator.confidence_score,
        enrichment_data=indicator.enrichment_data or {},
        is_active=indicator.is_active,
        first_seen_at=indicator.first_seen_at,
        last_seen_at=indicator.last_seen_at,
        expires_at=indicator.expires_at,
        created_at=indicator.created_at,
        updated_at=indicator.updated_at,
    )


@threat_intel_router.post(
    "/sources",
    response_model=ThreatIntelSourceResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_threat_intel_source(
    payload: ThreatIntelSourceCreate,
    context: ThreatIntelWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> ThreatIntelSourceResponse:
    """Register an authorized threat intelligence feed for the tenant."""
    clean_name = sanitize_text(payload.name, max_length=255)
    existing = db.execute(
        select(ThreatIntelligenceSource).where(
            ThreatIntelligenceSource.organization_id == context.organization_id,
            ThreatIntelligenceSource.name == clean_name,
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Threat intelligence source '{clean_name}' already exists",
        )

    source = ThreatIntelligenceSource(
        organization_id=context.organization_id,
        name=clean_name,
        provider=sanitize_text(payload.provider, max_length=128),
        feed_url=sanitize_text(payload.feed_url, max_length=1024) if payload.feed_url else None,
        source_type=payload.source_type,
        is_enabled=payload.is_enabled,
    )
    db.add(source)
    db.flush()

    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="threat_intel_source.created",
        resource_type="threat_intelligence_source",
        resource_id=str(source.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"name": source.name, "provider": source.provider, "is_enabled": source.is_enabled},
    )
    db.commit()
    db.refresh(source)
    return _serialize_source(source)


@threat_intel_router.get("/sources", response_model=list[ThreatIntelSourceResponse])
def list_threat_intel_sources(
    context: ThreatIntelReadContext,
    db: Annotated[Session, Depends(get_db)],
    is_enabled: bool | None = Query(default=None),
) -> list[ThreatIntelSourceResponse]:
    """List threat intelligence feeds scoped to the authenticated tenant."""
    stmt = scope_query_to_tenant(
        select(ThreatIntelligenceSource),
        ThreatIntelligenceSource,
        context.organization_id,
    )
    if is_enabled is not None:
        stmt = stmt.where(ThreatIntelligenceSource.is_enabled.is_(is_enabled))
    stmt = stmt.order_by(ThreatIntelligenceSource.created_at.desc())
    sources = db.execute(stmt).scalars().all()
    return [_serialize_source(source) for source in sources]


@threat_intel_router.patch("/sources/{source_id}", response_model=ThreatIntelSourceResponse)
def update_threat_intel_source(
    source_id: uuid.UUID,
    payload: ThreatIntelSourceUpdate,
    context: ThreatIntelWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> ThreatIntelSourceResponse:
    """Enable, disable, or update a threat intelligence feed."""
    source = get_tenant_scoped_record(
        db,
        ThreatIntelligenceSource,
        source_id,
        context,
        resource_name="Threat intelligence source",
    )
    if payload.is_enabled is not None:
        source.is_enabled = payload.is_enabled
    if payload.feed_url is not None:
        source.feed_url = sanitize_text(payload.feed_url, max_length=1024)

    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="threat_intel_source.updated",
        resource_type="threat_intelligence_source",
        resource_id=str(source.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"is_enabled": source.is_enabled},
    )
    db.commit()
    db.refresh(source)
    return _serialize_source(source)


@threat_intel_router.post(
    "/sources/{source_id}/indicators",
    response_model=list[ThreatIndicatorResponse],
    status_code=status.HTTP_201_CREATED,
)
@threat_intel_router.post(
    "/sources/{source_id}/sync",
    response_model=list[ThreatIndicatorResponse],
    status_code=status.HTTP_200_OK,
)
def ingest_or_sync_feed_indicators(
    source_id: uuid.UUID,
    payload: ThreatIndicatorBatchCreate,
    context: ThreatIntelWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> list[ThreatIndicatorResponse]:
    """Ingest or synchronize IOCs (IPs, domains, URLs, file hashes) for an authorized feed."""
    source = get_tenant_scoped_record(
        db,
        ThreatIntelligenceSource,
        source_id,
        context,
        resource_name="Threat intelligence source",
    )
    if not source.is_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot ingest indicators into a disabled threat intelligence feed",
        )

    raw_items = [
        {
            "indicator_type": item.indicator_type,
            "value": normalize_indicator_value(item.indicator_type, item.value),
            "severity": item.severity,
            "confidence_score": item.confidence_score,
            "enrichment_data": item.enrichment_data,
            "is_active": item.is_active,
            "expires_at": item.expires_at,
        }
        for item in payload.indicators
    ]

    persisted = upsert_feed_indicators(
        db,
        organization_id=context.organization_id,
        source=source,
        indicators=raw_items,
    )

    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="threat_intel_feed.synced",
        resource_type="threat_intelligence_source",
        resource_id=str(source.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"source_name": source.name, "indicators_upserted": len(persisted)},
    )
    db.commit()
    for item in persisted:
        db.refresh(item)
    return [_serialize_indicator(item, source) for item in persisted]


@threat_intel_router.get("/indicators", response_model=list[ThreatIndicatorResponse])
def list_threat_indicators(
    context: ThreatIntelReadContext,
    db: Annotated[Session, Depends(get_db)],
    indicator_type: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    source_id: Annotated[uuid.UUID | None, Query()] = None,
    search: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[ThreatIndicatorResponse]:
    """List threat indicators scoped to the authenticated tenant."""
    stmt = scope_query_to_tenant(select(ThreatIndicator), ThreatIndicator, context.organization_id)
    if indicator_type:
        try:
            normalized_type = normalize_indicator_type(indicator_type)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Invalid indicator_type filter",
            ) from exc
        stmt = stmt.where(ThreatIndicator.indicator_type == normalized_type)
    if severity:
        stmt = stmt.where(ThreatIndicator.severity == severity.lower())
    if source_id is not None:
        stmt = stmt.where(ThreatIndicator.source_id == source_id)
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(or_(ThreatIndicator.value.ilike(pattern), ThreatIndicator.indicator_type.ilike(pattern)))

    stmt = stmt.order_by(ThreatIndicator.last_seen_at.desc()).offset(offset).limit(limit)
    indicators = db.execute(stmt).scalars().all()
    return [_serialize_indicator(ind) for ind in indicators]
