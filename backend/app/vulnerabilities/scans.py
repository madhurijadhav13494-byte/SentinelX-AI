from __future__ import annotations

from datetime import datetime
import re
from typing import Annotated, Any
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.assets.models import Asset, AssetActivityLog
from app.audit.logger import record_audit_event
from app.auth.models import TenantContext, utc_now
from app.auth.rbac import require_permissions
from app.auth.tenants import get_tenant_scoped_record, scope_query_to_tenant
from app.core.validation import UnsafeInputError, reject_unsafe_input
from app.database import get_db
from app.vulnerabilities.models import AssetVulnerability, Vulnerability, VulnerabilityScan

scans_router = APIRouter(tags=["vulnerability-scans"])

VulnReadContext = Annotated[TenantContext, Depends(require_permissions("assets:read"))]
VulnWriteContext = Annotated[TenantContext, Depends(require_permissions("assets:write"))]

AUTHORIZED_SCANNERS: frozenset[str] = frozenset(
    {
        "trivy",
        "nessus",
        "qualys",
        "openvas",
        "tenable",
        "inspector",
        "crowdstrike_spotlight",
        "grype",
    }
)

ALLOWED_SCAN_TYPES: frozenset[str] = frozenset(
    {"network", "container", "host", "cloud", "application"}
)

ALLOWED_FINDING_STATUSES: frozenset[str] = frozenset(
    {"open", "in_progress", "resolved", "accepted_risk"}
)

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")

# Built-in CVE enrichment catalog for common/high-profile CVEs
KNOWN_CVE_CATALOG: dict[str, dict[str, Any]] = {
    "CVE-2024-3094": {
        "title": "XZ Utils Backdoor (liblzma)",
        "description": (
            "Malicious code discovered in upstream xz/liblzma tarballs enabling "
            "unauthorized SSH authentication bypass."
        ),
        "cvss_score": 10.0,
        "severity": "critical",
    },
    "CVE-2021-44228": {
        "title": "Apache Log4j2 Remote Code Execution (Log4Shell)",
        "description": (
            "JNDI features in configuration, log messages, and parameters do not protect "
            "against attacker-controlled LDAP/JNDI endpoints."
        ),
        "cvss_score": 10.0,
        "severity": "critical",
    },
    "CVE-2024-6387": {
        "title": "OpenSSH regreSSHion Remote Code Execution",
        "description": (
            "Signal handler race condition in OpenSSH server (sshd) allowing "
            "unauthenticated remote code execution."
        ),
        "cvss_score": 8.1,
        "severity": "high",
    },
    "CVE-2023-44487": {
        "title": "HTTP/2 Rapid Reset Denial of Service",
        "description": "HTTP/2 protocol stream cancellation abuse enabling large-scale distributed denial of service.",
        "cvss_score": 7.5,
        "severity": "high",
    },
}


def _clean_text(value: str, *, field_name: str, max_length: int = 255) -> str:
    try:
        return reject_unsafe_input(value, field_name=field_name)[:max_length]
    except UnsafeInputError as exc:
        raise ValueError(str(exc)) from exc


def derive_severity_from_cvss(cvss_score: float | None, explicit_severity: str | None = None) -> tuple[str, float]:
    """Normalize severity and CVSS score consistently."""
    if cvss_score is not None:
        score = round(float(cvss_score), 1)
        if score >= 9.0:
            sev = "critical"
        elif score >= 7.0:
            sev = "high"
        elif score >= 4.0:
            sev = "medium"
        else:
            sev = "low"
        return sev, score

    normalized = (explicit_severity or "medium").strip().lower()
    defaults = {"critical": 9.5, "high": 7.8, "medium": 5.3, "low": 2.5}
    if normalized not in defaults:
        normalized = "medium"
    return normalized, defaults[normalized]


class ScanFindingInput(BaseModel):
    """Single vulnerability finding from an authorized scanner."""

    cve_id: str = Field(min_length=9, max_length=64)
    title: str | None = Field(default=None, max_length=255)
    description: str | None = Field(default=None, max_length=4000)
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    severity: str | None = Field(default=None, max_length=32)
    references: list[str] = Field(default_factory=list)
    asset_id: uuid.UUID | None = None
    hostname: str | None = Field(default=None, max_length=255)
    ip_address: str | None = Field(default=None, max_length=64)
    status: str = Field(default="open", max_length=32)

    @field_validator("cve_id")
    @classmethod
    def validate_cve_id(cls, value: str) -> str:
        normalized = _clean_text(value, field_name="cve_id", max_length=64).strip().upper()
        if not CVE_PATTERN.match(normalized):
            raise ValueError("cve_id must match format CVE-YYYY-NNNN+")
        return normalized

    @field_validator("title")
    @classmethod
    def validate_title(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _clean_text(value, field_name="title", max_length=255)

    @field_validator("description")
    @classmethod
    def validate_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _clean_text(value, field_name="description", max_length=4000)

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _clean_text(value, field_name="hostname", max_length=255)

    @field_validator("status")
    @classmethod
    def validate_status(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in ALLOWED_FINDING_STATUSES:
            raise ValueError(f"status must be one of: {', '.join(sorted(ALLOWED_FINDING_STATUSES))}")
        return normalized


class VulnerabilityScanImportRequest(BaseModel):
    """Request payload to import vulnerability scan results from an authorized scanner."""

    scanner_name: str = Field(min_length=1, max_length=128)
    scan_type: str = Field(default="network", max_length=64)
    target_scope: dict[str, Any] = Field(default_factory=dict)
    findings: list[ScanFindingInput] = Field(min_length=1, max_length=500)

    @field_validator("scanner_name")
    @classmethod
    def validate_scanner_name(cls, value: str) -> str:
        return _clean_text(value, field_name="scanner_name", max_length=128).strip().lower()

    @field_validator("scan_type")
    @classmethod
    def validate_scan_type(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in ALLOWED_SCAN_TYPES:
            raise ValueError(f"scan_type must be one of: {', '.join(sorted(ALLOWED_SCAN_TYPES))}")
        return normalized


class ScanFindingResult(BaseModel):
    """Processed finding summary returned after scan import."""

    vulnerability_id: uuid.UUID
    asset_vulnerability_id: uuid.UUID
    asset_id: uuid.UUID
    asset_hostname: str
    cve_id: str
    title: str
    severity: str
    cvss_score: float
    status: str


class VulnerabilityScanResponse(BaseModel):
    """Response returned for a vulnerability scan import or listing."""

    id: uuid.UUID
    organization_id: uuid.UUID
    scanner_name: str
    scan_type: str
    status: str
    target_scope: dict[str, Any]
    findings_count: int
    started_at: datetime
    completed_at: datetime | None = None
    created_at: datetime
    findings: list[ScanFindingResult] = Field(default_factory=list)


def _resolve_target_asset(
    db: Session,
    context: TenantContext,
    finding: ScanFindingInput,
) -> Asset:
    if finding.asset_id is not None:
        return get_tenant_scoped_record(db, Asset, finding.asset_id, context, resource_name="asset")

    if finding.hostname:
        existing = db.execute(
            scope_query_to_tenant(select(Asset), Asset, context.organization_id).where(
                Asset.hostname == finding.hostname
            )
        ).scalar_one_or_none()
        if existing is not None:
            return existing
        asset = Asset(
            organization_id=context.organization_id,
            hostname=finding.hostname,
            ip_address=finding.ip_address,
            asset_type="server",
            criticality="medium",
            status="active",
            last_seen_at=utc_now(),
        )
        db.add(asset)
        db.flush()
        return asset

    if finding.ip_address:
        existing_ip = db.execute(
            scope_query_to_tenant(select(Asset), Asset, context.organization_id).where(
                Asset.ip_address == finding.ip_address
            )
        ).scalar_one_or_none()
        if existing_ip is not None:
            return existing_ip

    raise HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        detail=f"Finding for {finding.cve_id} must specify asset_id, hostname, or a known ip_address",
    )


def _upsert_vulnerability(
    db: Session,
    organization_id: uuid.UUID,
    finding: ScanFindingInput,
) -> Vulnerability:
    catalog_entry = KNOWN_CVE_CATALOG.get(finding.cve_id, {})
    cvss_input = finding.cvss_score if finding.cvss_score is not None else catalog_entry.get("cvss_score")
    severity_input = finding.severity or catalog_entry.get("severity")
    severity, cvss_score = derive_severity_from_cvss(cvss_input, severity_input)

    title = finding.title or catalog_entry.get("title") or f"{finding.cve_id} Security Vulnerability"
    description = finding.description or catalog_entry.get("description")
    references = list(finding.references) if finding.references else [f"https://nvd.nist.gov/vuln/detail/{finding.cve_id}"]

    vuln = db.execute(
        scope_query_to_tenant(select(Vulnerability), Vulnerability, organization_id).where(
            Vulnerability.cve_id == finding.cve_id
        )
    ).scalar_one_or_none()

    if vuln is None:
        vuln = Vulnerability(
            organization_id=organization_id,
            cve_id=finding.cve_id,
            title=title,
            description=description,
            severity=severity,
            cvss_score=cvss_score,
            published_at=utc_now(),
            references_json=references,
        )
        db.add(vuln)
        db.flush()
        return vuln

    if vuln.cvss_score is None or cvss_score > vuln.cvss_score:
        vuln.cvss_score = cvss_score
        vuln.severity = severity
    if finding.title:
        vuln.title = finding.title
    if finding.description:
        vuln.description = finding.description
    if finding.references:
        merged_refs = sorted({*vuln.references_json, *finding.references})
        vuln.references_json = merged_refs
    vuln.updated_at = utc_now()
    db.flush()
    return vuln


@scans_router.post(
    "/vulnerability-scans",
    response_model=VulnerabilityScanResponse,
    status_code=status.HTTP_201_CREATED,
)
def import_vulnerability_scan(
    payload: VulnerabilityScanImportRequest,
    context: VulnWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> VulnerabilityScanResponse:
    """Import vulnerability scan results from an authorized scanner with CVE/CVSS enrichment."""
    if payload.scanner_name not in AUTHORIZED_SCANNERS:
        record_audit_event(
            db,
            organization_id=context.organization_id,
            action="vulnerability.scan.rejected",
            resource_type="vulnerability_scan",
            resource_id=payload.scanner_name,
            outcome="denied",
            actor_user_id=context.user_id,
            actor_email=context.email,
            actor_role=context.role,
            details={"scanner_name": payload.scanner_name, "reason": "unauthorized_scanner"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Scanner '{payload.scanner_name}' is not an authorized scanner. "
                f"Authorized scanners: {', '.join(sorted(AUTHORIZED_SCANNERS))}"
            ),
        )

    now = utc_now()
    scan = VulnerabilityScan(
        organization_id=context.organization_id,
        scanner_name=payload.scanner_name,
        scan_type=payload.scan_type,
        status="completed",
        target_scope=payload.target_scope,
        findings_count=len(payload.findings),
        started_at=now,
        completed_at=now,
    )
    db.add(scan)
    db.flush()

    results: list[ScanFindingResult] = []
    for finding in payload.findings:
        asset = _resolve_target_asset(db, context, finding)
        vuln = _upsert_vulnerability(db, context.organization_id, finding)

        link = db.execute(
            scope_query_to_tenant(select(AssetVulnerability), AssetVulnerability, context.organization_id).where(
                AssetVulnerability.asset_id == asset.id,
                AssetVulnerability.vulnerability_id == vuln.id,
            )
        ).scalar_one_or_none()

        if link is None:
            link = AssetVulnerability(
                organization_id=context.organization_id,
                asset_id=asset.id,
                vulnerability_id=vuln.id,
                scan_id=scan.id,
                status=finding.status,
                detected_at=now,
                resolved_at=now if finding.status == "resolved" else None,
            )
            db.add(link)
            db.flush()
        else:
            link.scan_id = scan.id
            link.status = finding.status
            link.updated_at = now
            if finding.status == "resolved":
                link.resolved_at = now
            else:
                link.resolved_at = None
            db.flush()

        db.add(
            AssetActivityLog(
                organization_id=context.organization_id,
                asset_id=asset.id,
                actor_user_id=context.user_id,
                activity_type="vulnerability.detected",
                description=(
                    f"{vuln.cve_id} (CVSS {vuln.cvss_score}, {vuln.severity}) "
                    f"detected by {scan.scanner_name}"
                ),
                metadata_json={
                    "scan_id": str(scan.id),
                    "cve_id": vuln.cve_id,
                    "cvss_score": vuln.cvss_score,
                    "severity": vuln.severity,
                    "scanner_name": scan.scanner_name,
                },
            )
        )

        results.append(
            ScanFindingResult(
                vulnerability_id=vuln.id,
                asset_vulnerability_id=link.id,
                asset_id=asset.id,
                asset_hostname=asset.hostname,
                cve_id=vuln.cve_id,
                title=vuln.title,
                severity=vuln.severity,
                cvss_score=float(vuln.cvss_score or 0.0),
                status=link.status,
            )
        )

    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="vulnerability.scan.imported",
        resource_type="vulnerability_scan",
        resource_id=str(scan.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={
            "scanner_name": scan.scanner_name,
            "scan_type": scan.scan_type,
            "findings_count": scan.findings_count,
        },
    )
    db.commit()
    db.refresh(scan)

    return VulnerabilityScanResponse(
        id=scan.id,
        organization_id=scan.organization_id,
        scanner_name=scan.scanner_name,
        scan_type=scan.scan_type,
        status=scan.status,
        target_scope=scan.target_scope,
        findings_count=scan.findings_count,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        created_at=scan.created_at,
        findings=results,
    )


@scans_router.get("/vulnerability-scans", response_model=list[VulnerabilityScanResponse])
def list_vulnerability_scans(
    context: VulnReadContext,
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> list[VulnerabilityScanResponse]:
    """List vulnerability scan imports for the current tenant."""
    stmt = (
        scope_query_to_tenant(select(VulnerabilityScan), VulnerabilityScan, context.organization_id)
        .order_by(VulnerabilityScan.started_at.desc())
        .offset(offset)
        .limit(limit)
    )
    scans = db.execute(stmt).scalars().all()
    return [
        VulnerabilityScanResponse(
            id=scan.id,
            organization_id=scan.organization_id,
            scanner_name=scan.scanner_name,
            scan_type=scan.scan_type,
            status=scan.status,
            target_scope=scan.target_scope,
            findings_count=scan.findings_count,
            started_at=scan.started_at,
            completed_at=scan.completed_at,
            created_at=scan.created_at,
            findings=[],
        )
        for scan in scans
    ]
