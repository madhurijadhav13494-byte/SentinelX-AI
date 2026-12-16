from __future__ import annotations

from datetime import datetime
from typing import Annotated
import uuid

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.assets.models import Asset
from app.auth.models import TenantContext
from app.auth.rbac import require_permissions
from app.auth.tenants import get_tenant_scoped_record, scope_query_to_tenant
from app.database import get_db
from app.vulnerabilities.models import AssetVulnerability, RemediationTask, Vulnerability
from app.vulnerabilities.remediation import compute_sla_status, remediation_router
from app.vulnerabilities.scans import scans_router

vulnerabilities_router = APIRouter(tags=["vulnerabilities"])
vulnerabilities_router.include_router(scans_router)
vulnerabilities_router.include_router(remediation_router)

VulnReadContext = Annotated[TenantContext, Depends(require_permissions("assets:read"))]


class AffectedAssetSummary(BaseModel):
    """Asset affected by a vulnerability."""

    asset_vulnerability_id: uuid.UUID
    asset_id: uuid.UUID
    hostname: str
    ip_address: str | None = None
    criticality: str
    status: str
    detected_at: datetime
    resolved_at: datetime | None = None
    remediation_task_count: int


class VulnerabilityInventoryItem(BaseModel):
    """Prioritized vulnerability inventory item with affected assets."""

    id: uuid.UUID
    organization_id: uuid.UUID
    cve_id: str
    title: str
    description: str | None = None
    severity: str
    cvss_score: float | None = None
    references_json: list[str]
    affected_asset_count: int
    open_asset_count: int
    affected_assets: list[AffectedAssetSummary]
    created_at: datetime
    updated_at: datetime


class AssetRemediationTaskSummary(BaseModel):
    """Compact remediation task summary attached to an asset vulnerability."""

    id: uuid.UUID
    title: str
    priority: str
    status: str
    sla_status: str
    hours_remaining: float | None = None
    due_at: datetime | None = None
    assigned_to_id: uuid.UUID | None = None


class AssetVulnerabilityDetail(BaseModel):
    """Vulnerability affecting a specific asset, prioritized by CVSS."""

    asset_vulnerability_id: uuid.UUID
    asset_id: uuid.UUID
    asset_hostname: str
    asset_criticality: str
    vulnerability_id: uuid.UUID
    cve_id: str
    title: str
    description: str | None = None
    severity: str
    cvss_score: float | None = None
    references_json: list[str]
    status: str
    detected_at: datetime
    resolved_at: datetime | None = None
    remediation_tasks: list[AssetRemediationTaskSummary]


@vulnerabilities_router.get("/vulnerabilities", response_model=list[VulnerabilityInventoryItem])
def list_vulnerabilities(
    context: VulnReadContext,
    db: Annotated[Session, Depends(get_db)],
    severity: str | None = Query(default=None),
    min_cvss: float | None = Query(default=None, ge=0.0, le=10.0),
    vuln_status: str | None = Query(default=None, alias="status"),
    cve_id: str | None = Query(default=None),
    search: str | None = Query(default=None),
    sort_order: str = Query(default="desc"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[VulnerabilityInventoryItem]:
    """List tenant vulnerabilities prioritized by CVSS score with affected assets."""
    stmt = scope_query_to_tenant(select(Vulnerability), Vulnerability, context.organization_id)
    if severity:
        stmt = stmt.where(Vulnerability.severity == severity.strip().lower())
    if min_cvss is not None:
        stmt = stmt.where(Vulnerability.cvss_score >= min_cvss)
    if cve_id:
        stmt = stmt.where(Vulnerability.cve_id == cve_id.strip().upper())
    if search:
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(Vulnerability.cve_id.ilike(pattern) | Vulnerability.title.ilike(pattern))

    if sort_order.strip().lower() == "asc":
        stmt = stmt.order_by(Vulnerability.cvss_score.asc().nulls_last(), Vulnerability.created_at.asc())
    else:
        stmt = stmt.order_by(Vulnerability.cvss_score.desc().nulls_last(), Vulnerability.created_at.desc())

    stmt = stmt.offset(offset).limit(limit)
    vulns = db.execute(stmt).scalars().all()

    items: list[VulnerabilityInventoryItem] = []
    for vuln in vulns:
        link_rows = db.execute(
            select(AssetVulnerability, Asset)
            .join(Asset, AssetVulnerability.asset_id == Asset.id)
            .where(
                AssetVulnerability.organization_id == context.organization_id,
                AssetVulnerability.vulnerability_id == vuln.id,
            )
            .order_by(Asset.criticality.asc(), AssetVulnerability.detected_at.desc())
        ).all()

        if vuln_status:
            target_st = vuln_status.strip().lower()
            link_rows = [(av, asset) for av, asset in link_rows if av.status == target_st]
            if not link_rows:
                continue

        affected_assets: list[AffectedAssetSummary] = []
        open_count = 0
        for av, asset in link_rows:
            if av.status != "resolved":
                open_count += 1
            task_count = len(
                db.execute(
                    select(RemediationTask.id).where(
                        RemediationTask.organization_id == context.organization_id,
                        RemediationTask.asset_vulnerability_id == av.id,
                    )
                ).scalars().all()
            )
            affected_assets.append(
                AffectedAssetSummary(
                    asset_vulnerability_id=av.id,
                    asset_id=asset.id,
                    hostname=asset.hostname,
                    ip_address=asset.ip_address,
                    criticality=asset.criticality,
                    status=av.status,
                    detected_at=av.detected_at,
                    resolved_at=av.resolved_at,
                    remediation_task_count=task_count,
                )
            )

        items.append(
            VulnerabilityInventoryItem(
                id=vuln.id,
                organization_id=vuln.organization_id,
                cve_id=vuln.cve_id,
                title=vuln.title,
                description=vuln.description,
                severity=vuln.severity,
                cvss_score=vuln.cvss_score,
                references_json=vuln.references_json,
                affected_asset_count=len(affected_assets),
                open_asset_count=open_count,
                affected_assets=affected_assets,
                created_at=vuln.created_at,
                updated_at=vuln.updated_at,
            )
        )

    return items


@vulnerabilities_router.get("/assets/{asset_id}/vulnerabilities", response_model=list[AssetVulnerabilityDetail])
def list_asset_vulnerabilities(
    asset_id: uuid.UUID,
    context: VulnReadContext,
    db: Annotated[Session, Depends(get_db)],
    vuln_status: str | None = Query(default=None, alias="status"),
) -> list[AssetVulnerabilityDetail]:
    """List vulnerabilities affecting a specific tenant asset, ordered by CVSS score descending."""
    asset = get_tenant_scoped_record(db, Asset, asset_id, context, resource_name="asset")

    stmt = (
        select(AssetVulnerability, Vulnerability)
        .join(Vulnerability, AssetVulnerability.vulnerability_id == Vulnerability.id)
        .where(
            AssetVulnerability.organization_id == context.organization_id,
            AssetVulnerability.asset_id == asset.id,
        )
        .order_by(Vulnerability.cvss_score.desc().nulls_last(), AssetVulnerability.detected_at.desc())
    )
    if vuln_status:
        stmt = stmt.where(AssetVulnerability.status == vuln_status.strip().lower())

    rows = db.execute(stmt).all()
    details: list[AssetVulnerabilityDetail] = []
    for av, vuln in rows:
        tasks = db.execute(
            select(RemediationTask)
            .where(
                RemediationTask.organization_id == context.organization_id,
                RemediationTask.asset_vulnerability_id == av.id,
            )
            .order_by(RemediationTask.due_at.asc().nulls_last())
        ).scalars().all()

        task_summaries = []
        for task in tasks:
            sla_status, hours_remaining = compute_sla_status(task)
            task_summaries.append(
                AssetRemediationTaskSummary(
                    id=task.id,
                    title=task.title,
                    priority=task.priority,
                    status=task.status,
                    sla_status=sla_status,
                    hours_remaining=hours_remaining,
                    due_at=task.due_at,
                    assigned_to_id=task.assigned_to_id,
                )
            )

        details.append(
            AssetVulnerabilityDetail(
                asset_vulnerability_id=av.id,
                asset_id=asset.id,
                asset_hostname=asset.hostname,
                asset_criticality=asset.criticality,
                vulnerability_id=vuln.id,
                cve_id=vuln.cve_id,
                title=vuln.title,
                description=vuln.description,
                severity=vuln.severity,
                cvss_score=vuln.cvss_score,
                references_json=vuln.references_json,
                status=av.status,
                detected_at=av.detected_at,
                resolved_at=av.resolved_at,
                remediation_tasks=task_summaries,
            )
        )

    return details
