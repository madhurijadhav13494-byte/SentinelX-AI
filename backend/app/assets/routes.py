from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit.logger import record_audit_event
from app.auth.models import TenantContext, utc_now
from app.auth.rbac import require_permissions
from app.auth.tenants import get_tenant_scoped_record, scope_query_to_tenant
from app.core.validation import UnsafeInputError, reject_unsafe_input, sanitize_text
from app.database import get_db
from app.events.models import SecurityEvent
from app.vulnerabilities.models import AssetVulnerability, Vulnerability

from app.assets.models import Asset, AssetActivityLog, AssetOwner, AssetSoftware

assets_router = APIRouter(prefix="/assets", tags=["assets"])

AssetReadContext = Annotated[TenantContext, Depends(require_permissions("assets:read"))]
AssetWriteContext = Annotated[TenantContext, Depends(require_permissions("assets:write"))]

ALLOWED_ASSET_TYPES = frozenset({"server", "endpoint", "application", "cloud", "network", "database", "container"})
ALLOWED_CRITICALITIES = frozenset({"critical", "high", "medium", "low"})
ALLOWED_ASSET_STATUSES = frozenset({"active", "inactive", "decommissioned", "quarantined", "maintenance"})


def _clean_text(value: str, *, field_name: str, max_length: int = 255) -> str:
    try:
        return reject_unsafe_input(value, field_name=field_name)[:max_length]
    except UnsafeInputError as exc:
        raise ValueError(str(exc)) from exc


class AssetOwnerInput(BaseModel):
    """Input schema for an asset owner."""

    owner_name: str = Field(min_length=1, max_length=255)
    owner_email: str = Field(min_length=3, max_length=320)
    department: str | None = Field(default=None, max_length=128)
    ownership_type: str = Field(default="primary", max_length=64)
    user_id: uuid.UUID | None = None

    @field_validator("owner_name")
    @classmethod
    def validate_owner_name(cls, value: str) -> str:
        return _clean_text(value, field_name="owner_name", max_length=255)

    @field_validator("owner_email")
    @classmethod
    def validate_owner_email(cls, value: str) -> str:
        cleaned = sanitize_text(value, max_length=320, escape_html=False).lower()
        if "@" not in cleaned or "." not in cleaned.split("@")[-1]:
            raise ValueError("Invalid owner_email address")
        return cleaned

    @field_validator("department")
    @classmethod
    def validate_department(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _clean_text(value, field_name="department", max_length=128)


class AssetOwnerResponse(BaseModel):
    """Serialized asset owner."""

    id: uuid.UUID
    owner_name: str
    owner_email: str
    department: str | None = None
    ownership_type: str
    user_id: uuid.UUID | None = None


class AssetSoftwareInput(BaseModel):
    """Input schema for installed software on an asset."""

    name: str = Field(min_length=1, max_length=255)
    version: str = Field(min_length=1, max_length=128)
    vendor: str | None = Field(default=None, max_length=255)
    cpe: str | None = Field(default=None, max_length=255)
    install_path: str | None = Field(default=None, max_length=512)
    installed_at: datetime | None = None

    @field_validator("name", "version")
    @classmethod
    def validate_required_fields(cls, value: str) -> str:
        return _clean_text(value, field_name="software", max_length=255)

    @field_validator("vendor", "cpe", "install_path")
    @classmethod
    def validate_optional_fields(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _clean_text(value, field_name="software_metadata", max_length=512)


class AssetSoftwareResponse(BaseModel):
    """Serialized installed software item."""

    id: uuid.UUID
    name: str
    version: str
    vendor: str | None = None
    cpe: str | None = None
    install_path: str | None = None
    installed_at: datetime | None = None


class AssetActivityResponse(BaseModel):
    """Serialized asset activity log entry."""

    id: uuid.UUID
    activity_type: str
    description: str
    metadata_json: dict[str, Any]
    actor_user_id: uuid.UUID | None = None
    occurred_at: datetime


class AssetVulnerabilitySummary(BaseModel):
    """Summary of a vulnerability linked to an asset."""

    id: uuid.UUID
    vulnerability_id: uuid.UUID
    cve_id: str
    title: str
    severity: str
    cvss_score: float | None = None
    status: str
    detected_at: datetime


class AssetSecurityEventSummary(BaseModel):
    """Summary of a security event linked to an asset."""

    id: uuid.UUID
    event_type: str
    severity: str
    source_ip: str | None = None
    occurred_at: datetime
    quarantine_status: str


class AssetCreateRequest(BaseModel):
    """Request payload to register a new asset."""

    hostname: str = Field(min_length=1, max_length=255)
    ip_address: str | None = Field(default=None, max_length=64)
    mac_address: str | None = Field(default=None, max_length=64)
    asset_type: str = Field(default="server", max_length=64)
    operating_system: str | None = Field(default=None, max_length=128)
    environment: str = Field(default="production", max_length=64)
    criticality: str = Field(default="medium", max_length=32)
    status: str = Field(default="active", max_length=32)
    tags_json: dict[str, Any] = Field(default_factory=dict)
    owners: list[AssetOwnerInput] = Field(default_factory=list)
    software_items: list[AssetSoftwareInput] = Field(default_factory=list)

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, value: str) -> str:
        return _clean_text(value, field_name="hostname", max_length=255)

    @field_validator("operating_system")
    @classmethod
    def validate_os(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _clean_text(value, field_name="operating_system", max_length=128)

    @field_validator("asset_type")
    @classmethod
    def validate_asset_type(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in ALLOWED_ASSET_TYPES:
            raise ValueError(f"asset_type must be one of: {', '.join(sorted(ALLOWED_ASSET_TYPES))}")
        return normalized

    @field_validator("criticality")
    @classmethod
    def validate_criticality(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in ALLOWED_CRITICALITIES:
            raise ValueError(f"criticality must be one of: {', '.join(sorted(ALLOWED_CRITICALITIES))}")
        return normalized

    @field_validator("status")
    @classmethod
    def validate_status(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in ALLOWED_ASSET_STATUSES:
            raise ValueError(f"status must be one of: {', '.join(sorted(ALLOWED_ASSET_STATUSES))}")
        return normalized


class AssetUpdateRequest(BaseModel):
    """Request payload to update an existing asset."""

    hostname: str | None = Field(default=None, min_length=1, max_length=255)
    ip_address: str | None = Field(default=None, max_length=64)
    mac_address: str | None = Field(default=None, max_length=64)
    asset_type: str | None = Field(default=None, max_length=64)
    operating_system: str | None = Field(default=None, max_length=128)
    environment: str | None = Field(default=None, max_length=64)
    criticality: str | None = Field(default=None, max_length=32)
    status: str | None = Field(default=None, max_length=32)
    tags_json: dict[str, Any] | None = None
    owners: list[AssetOwnerInput] | None = None
    software_items: list[AssetSoftwareInput] | None = None

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _clean_text(value, field_name="hostname", max_length=255)

    @field_validator("operating_system")
    @classmethod
    def validate_os(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _clean_text(value, field_name="operating_system", max_length=128)

    @field_validator("asset_type")
    @classmethod
    def validate_asset_type(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().lower()
        if normalized not in ALLOWED_ASSET_TYPES:
            raise ValueError(f"asset_type must be one of: {', '.join(sorted(ALLOWED_ASSET_TYPES))}")
        return normalized

    @field_validator("criticality")
    @classmethod
    def validate_criticality(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().lower()
        if normalized not in ALLOWED_CRITICALITIES:
            raise ValueError(f"criticality must be one of: {', '.join(sorted(ALLOWED_CRITICALITIES))}")
        return normalized

    @field_validator("status")
    @classmethod
    def validate_status(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().lower()
        if normalized not in ALLOWED_ASSET_STATUSES:
            raise ValueError(f"status must be one of: {', '.join(sorted(ALLOWED_ASSET_STATUSES))}")
        return normalized


class AssetResponse(BaseModel):
    """Standard asset inventory representation."""

    id: uuid.UUID
    organization_id: uuid.UUID
    hostname: str
    ip_address: str | None = None
    mac_address: str | None = None
    asset_type: str
    operating_system: str | None = None
    environment: str
    criticality: str
    status: str
    tags_json: dict[str, Any]
    last_seen_at: datetime | None = None
    created_at: datetime
    updated_at: datetime
    owners: list[AssetOwnerResponse]
    software_items: list[AssetSoftwareResponse]
    is_vulnerable: bool
    open_vulnerability_count: int
    security_event_count: int
    risk_status: str


class AssetDetailResponse(AssetResponse):
    """Detailed asset view including activity history, vulnerabilities, and recent events."""

    activity_logs: list[AssetActivityResponse]
    vulnerabilities: list[AssetVulnerabilitySummary]
    recent_events: list[AssetSecurityEventSummary]


def _serialize_owner(owner: AssetOwner) -> AssetOwnerResponse:
    return AssetOwnerResponse(
        id=owner.id,
        owner_name=owner.owner_name,
        owner_email=owner.owner_email,
        department=owner.department,
        ownership_type=owner.ownership_type,
        user_id=owner.user_id,
    )


def _serialize_software(item: AssetSoftware) -> AssetSoftwareResponse:
    return AssetSoftwareResponse(
        id=item.id,
        name=item.name,
        version=item.version,
        vendor=item.vendor,
        cpe=item.cpe,
        install_path=item.install_path,
        installed_at=item.installed_at,
    )


def _build_asset_payload(db: Session, asset: Asset, *, include_details: bool = False) -> dict[str, Any]:
    vuln_rows = db.execute(
        select(AssetVulnerability, Vulnerability)
        .join(Vulnerability, AssetVulnerability.vulnerability_id == Vulnerability.id)
        .where(
            AssetVulnerability.organization_id == asset.organization_id,
            AssetVulnerability.asset_id == asset.id,
        )
        .order_by(AssetVulnerability.detected_at.desc())
    ).all()

    open_vuln_count = sum(1 for link, _vuln in vuln_rows if link.status != "resolved")

    event_count = db.execute(
        select(func.count(SecurityEvent.id)).where(
            SecurityEvent.organization_id == asset.organization_id,
            SecurityEvent.asset_id == asset.id,
            SecurityEvent.quarantine_status == "none",
        )
    ).scalar_one()

    high_event_count = db.execute(
        select(func.count(SecurityEvent.id)).where(
            SecurityEvent.organization_id == asset.organization_id,
            SecurityEvent.asset_id == asset.id,
            SecurityEvent.quarantine_status == "none",
            SecurityEvent.severity.in_(("high", "critical")),
        )
    ).scalar_one()

    is_vulnerable = open_vuln_count > 0
    if is_vulnerable:
        risk_status = "vulnerable"
    elif high_event_count > 0:
        risk_status = "elevated"
    else:
        risk_status = "healthy"

    base: dict[str, Any] = {
        "id": asset.id,
        "organization_id": asset.organization_id,
        "hostname": asset.hostname,
        "ip_address": asset.ip_address,
        "mac_address": asset.mac_address,
        "asset_type": asset.asset_type,
        "operating_system": asset.operating_system,
        "environment": asset.environment,
        "criticality": asset.criticality,
        "status": asset.status,
        "tags_json": asset.tags_json,
        "last_seen_at": asset.last_seen_at,
        "created_at": asset.created_at,
        "updated_at": asset.updated_at,
        "owners": [_serialize_owner(owner) for owner in asset.owners],
        "software_items": [_serialize_software(sw) for sw in asset.software_items],
        "is_vulnerable": is_vulnerable,
        "open_vulnerability_count": int(open_vuln_count),
        "security_event_count": int(event_count or 0),
        "risk_status": risk_status,
    }

    if include_details:
        logs = sorted(asset.activity_logs, key=lambda entry: entry.occurred_at, reverse=True)
        recent_events = db.execute(
            select(SecurityEvent)
            .where(
                SecurityEvent.organization_id == asset.organization_id,
                SecurityEvent.asset_id == asset.id,
            )
            .order_by(SecurityEvent.occurred_at.desc())
            .limit(25)
        ).scalars().all()

        base["activity_logs"] = [
            AssetActivityResponse(
                id=entry.id,
                activity_type=entry.activity_type,
                description=entry.description,
                metadata_json=entry.metadata_json,
                actor_user_id=entry.actor_user_id,
                occurred_at=entry.occurred_at,
            )
            for entry in logs
        ]
        base["vulnerabilities"] = [
            AssetVulnerabilitySummary(
                id=link.id,
                vulnerability_id=vuln.id,
                cve_id=vuln.cve_id,
                title=vuln.title,
                severity=vuln.severity,
                cvss_score=vuln.cvss_score,
                status=link.status,
                detected_at=link.detected_at,
            )
            for link, vuln in vuln_rows
        ]
        base["recent_events"] = [
            AssetSecurityEventSummary(
                id=evt.id,
                event_type=evt.event_type,
                severity=evt.severity,
                source_ip=evt.source_ip,
                occurred_at=evt.occurred_at,
                quarantine_status=evt.quarantine_status,
            )
            for evt in recent_events
        ]

    return base


def _replace_owners(db: Session, asset: Asset, owners: list[AssetOwnerInput]) -> None:
    asset.owners.clear()
    db.flush()
    seen_emails: set[str] = set()
    for owner in owners:
        if owner.owner_email in seen_emails:
            continue
        seen_emails.add(owner.owner_email)
        asset.owners.append(
            AssetOwner(
                organization_id=asset.organization_id,
                asset_id=asset.id,
                user_id=owner.user_id,
                owner_name=owner.owner_name,
                owner_email=owner.owner_email,
                department=owner.department,
                ownership_type=owner.ownership_type,
            )
        )


def _replace_software(db: Session, asset: Asset, software_items: list[AssetSoftwareInput]) -> None:
    asset.software_items.clear()
    db.flush()
    seen_pairs: set[tuple[str, str]] = set()
    for item in software_items:
        key = (item.name, item.version)
        if key in seen_pairs:
            continue
        seen_pairs.add(key)
        asset.software_items.append(
            AssetSoftware(
                organization_id=asset.organization_id,
                asset_id=asset.id,
                name=item.name,
                version=item.version,
                vendor=item.vendor,
                cpe=item.cpe,
                install_path=item.install_path,
                installed_at=item.installed_at,
            )
        )


@assets_router.get("", response_model=list[AssetResponse])
def list_assets(
    context: AssetReadContext,
    db: Annotated[Session, Depends(get_db)],
    asset_type: str | None = Query(default=None),
    criticality: str | None = Query(default=None),
    asset_status: str | None = Query(default=None, alias="status"),
    vulnerable_only: bool = Query(default=False),
    search: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[AssetResponse]:
    """List tenant-scoped assets with optional filtering and vulnerability status."""
    stmt = scope_query_to_tenant(select(Asset), Asset, context.organization_id)
    if asset_type:
        stmt = stmt.where(Asset.asset_type == asset_type.strip().lower())
    if criticality:
        stmt = stmt.where(Asset.criticality == criticality.strip().lower())
    if asset_status:
        stmt = stmt.where(Asset.status == asset_status.strip().lower())
    if search:
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(Asset.hostname.ilike(pattern) | Asset.ip_address.ilike(pattern))

    stmt = stmt.order_by(Asset.created_at.desc()).offset(offset).limit(limit)
    assets = db.execute(stmt).scalars().all()

    responses = [AssetResponse(**_build_asset_payload(db, asset, include_details=False)) for asset in assets]
    if vulnerable_only:
        responses = [item for item in responses if item.is_vulnerable]
    return responses


@assets_router.post("", response_model=AssetDetailResponse, status_code=status.HTTP_201_CREATED)
def create_asset(
    payload: AssetCreateRequest,
    context: AssetWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> AssetDetailResponse:
    """Create a new monitored asset with owners, software inventory, and activity history."""
    existing = db.execute(
        scope_query_to_tenant(select(Asset), Asset, context.organization_id).where(
            Asset.hostname == payload.hostname
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Asset with hostname '{payload.hostname}' already exists in this organization",
        )

    asset = Asset(
        organization_id=context.organization_id,
        hostname=payload.hostname,
        ip_address=payload.ip_address,
        mac_address=payload.mac_address,
        asset_type=payload.asset_type,
        operating_system=payload.operating_system,
        environment=payload.environment,
        criticality=payload.criticality,
        status=payload.status,
        tags_json=payload.tags_json,
        last_seen_at=utc_now(),
    )
    db.add(asset)
    db.flush()

    _replace_owners(db, asset, payload.owners)
    _replace_software(db, asset, payload.software_items)

    db.add(
        AssetActivityLog(
            organization_id=context.organization_id,
            asset_id=asset.id,
            actor_user_id=context.user_id,
            activity_type="asset.created",
            description=(
                f"Asset '{asset.hostname}' ({asset.asset_type}) registered "
                f"with {asset.criticality} criticality"
            ),
            metadata_json={
                "asset_type": asset.asset_type,
                "criticality": asset.criticality,
                "operating_system": asset.operating_system,
                "owner_count": len(asset.owners),
                "software_count": len(asset.software_items),
            },
        )
    )

    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="asset.created",
        resource_type="asset",
        resource_id=str(asset.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"hostname": asset.hostname, "criticality": asset.criticality},
    )
    db.commit()
    db.refresh(asset)

    return AssetDetailResponse(**_build_asset_payload(db, asset, include_details=True))


@assets_router.get("/{asset_id}", response_model=AssetDetailResponse)
def get_asset(
    asset_id: uuid.UUID,
    context: AssetReadContext,
    db: Annotated[Session, Depends(get_db)],
) -> AssetDetailResponse:
    """Retrieve a single asset with owners, software, activity history, and security links."""
    asset = get_tenant_scoped_record(db, Asset, asset_id, context, resource_name="asset")
    return AssetDetailResponse(**_build_asset_payload(db, asset, include_details=True))


@assets_router.put("/{asset_id}", response_model=AssetDetailResponse)
def update_asset(
    asset_id: uuid.UUID,
    payload: AssetUpdateRequest,
    context: AssetWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> AssetDetailResponse:
    """Update an asset's metadata, owners, software versions, or security status."""
    asset = get_tenant_scoped_record(db, Asset, asset_id, context, resource_name="asset")

    if payload.hostname is not None and payload.hostname != asset.hostname:
        conflict = db.execute(
            scope_query_to_tenant(select(Asset), Asset, context.organization_id).where(
                Asset.hostname == payload.hostname,
                Asset.id != asset.id,
            )
        ).scalar_one_or_none()
        if conflict is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Asset with hostname '{payload.hostname}' already exists in this organization",
            )

    changed_fields: list[str] = []
    for field_name in (
        "hostname",
        "ip_address",
        "mac_address",
        "asset_type",
        "operating_system",
        "environment",
        "criticality",
        "status",
        "tags_json",
    ):
        new_value = getattr(payload, field_name)
        if new_value is not None and getattr(asset, field_name) != new_value:
            setattr(asset, field_name, new_value)
            changed_fields.append(field_name)

    if payload.owners is not None:
        _replace_owners(db, asset, payload.owners)
        changed_fields.append("owners")

    if payload.software_items is not None:
        _replace_software(db, asset, payload.software_items)
        changed_fields.append("software_items")

    asset.updated_at = utc_now()

    db.add(
        AssetActivityLog(
            organization_id=context.organization_id,
            asset_id=asset.id,
            actor_user_id=context.user_id,
            activity_type="asset.updated",
            description=f"Asset '{asset.hostname}' updated ({', '.join(changed_fields) or 'no-op'})",
            metadata_json={
                "changed_fields": changed_fields,
                "status": asset.status,
                "criticality": asset.criticality,
            },
        )
    )

    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="asset.updated",
        resource_type="asset",
        resource_id=str(asset.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"changed_fields": changed_fields},
    )
    db.commit()
    db.refresh(asset)

    return AssetDetailResponse(**_build_asset_payload(db, asset, include_details=True))
