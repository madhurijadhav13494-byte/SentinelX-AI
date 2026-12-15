from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import case, or_, select
from sqlalchemy.orm import Session

from app.audit.logger import record_audit_event
from app.auth.models import TenantContext
from app.auth.rbac import require_permissions
from app.auth.tenants import get_tenant_scoped_record, scope_query_to_tenant
from app.core.validation import sanitize_text
from app.database import get_db
from app.detection.alerts import SecurityAlert
from app.detection.models import VALID_SEVERITIES, VALID_TECHNIQUES, DetectionRule
from app.events.models import SecurityEvent
from app.threat_intel.service import enrich_alert_with_threat_intel

detection_router = APIRouter(tags=["detection"])

RuleWriteContext = Annotated[TenantContext, Depends(require_permissions("rules:write"))]
DetectionReadContext = Annotated[TenantContext, Depends(require_permissions("events:read"))]
AlertWriteContext = Annotated[TenantContext, Depends(require_permissions("incidents:write"))]


class DetectionRuleCreate(BaseModel):
    """Request payload for creating a configurable detection rule."""

    name: str = Field(min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=2000)
    technique: Literal[
        "brute_force",
        "suspicious_login",
        "unusual_network",
        "privilege_escalation",
        "suspicious_file_process",
        "custom",
    ]
    severity: Literal["critical", "high", "medium", "low", "info"] = "medium"
    is_enabled: bool = True
    condition_json: dict[str, Any] = Field(default_factory=dict)
    mitre_tactic: str | None = Field(default=None, max_length=128)
    mitre_technique: str | None = Field(default=None, max_length=64)


class DetectionRuleUpdate(BaseModel):
    """Request payload for updating a detection rule."""

    description: str | None = Field(default=None, max_length=2000)
    severity: Literal["critical", "high", "medium", "low", "info"] | None = None
    is_enabled: bool | None = None
    condition_json: dict[str, Any] | None = None


class DetectionRuleResponse(BaseModel):
    """Serialized detection rule response."""

    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    description: str | None = None
    technique: str
    severity: str
    is_enabled: bool
    condition_json: dict[str, Any]
    mitre_tactic: str | None = None
    mitre_technique: str | None = None
    created_by_id: uuid.UUID | None = None
    created_at: datetime
    updated_at: datetime


class SecurityAlertResponse(BaseModel):
    """Serialized security alert with severity classification and explainable results."""

    id: uuid.UUID
    organization_id: uuid.UUID
    rule_id: uuid.UUID | None = None
    event_id: uuid.UUID | None = None
    asset_id: uuid.UUID | None = None
    title: str
    description: str
    detection_source: str
    technique: str
    severity: str
    status: str
    confidence_score: float
    risk_score: float
    source_ip: str | None = None
    destination_ip: str | None = None
    actor: str | None = None
    explainability: dict[str, Any]
    detected_at: datetime
    created_at: datetime


class SecurityAlertStatusUpdate(BaseModel):
    """Request payload for updating an alert's triage status."""

    status: Literal["open", "acknowledged", "resolved", "false_positive"]


def _serialize_rule(rule: DetectionRule) -> DetectionRuleResponse:
    return DetectionRuleResponse(
        id=rule.id,
        organization_id=rule.organization_id,
        name=rule.name,
        description=rule.description,
        technique=rule.technique,
        severity=rule.severity,
        is_enabled=rule.is_enabled,
        condition_json=rule.condition_json or {},
        mitre_tactic=rule.mitre_tactic,
        mitre_technique=rule.mitre_technique,
        created_by_id=rule.created_by_id,
        created_at=rule.created_at,
        updated_at=rule.updated_at,
    )


def _serialize_alert(alert: SecurityAlert) -> SecurityAlertResponse:
    return SecurityAlertResponse(
        id=alert.id,
        organization_id=alert.organization_id,
        rule_id=alert.rule_id,
        event_id=alert.event_id,
        asset_id=alert.asset_id,
        title=alert.title,
        description=alert.description,
        detection_source=alert.detection_source,
        technique=alert.technique,
        severity=alert.severity,
        status=alert.status,
        confidence_score=alert.confidence_score,
        risk_score=alert.risk_score,
        source_ip=alert.source_ip,
        destination_ip=alert.destination_ip,
        actor=alert.actor,
        explainability=alert.explainability or {},
        detected_at=alert.detected_at,
        created_at=alert.created_at,
    )


@detection_router.post(
    "/detection-rules",
    response_model=DetectionRuleResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_detection_rule(
    payload: DetectionRuleCreate,
    context: RuleWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> DetectionRuleResponse:
    """Create a configurable detection rule for the authenticated organization."""
    clean_name = sanitize_text(payload.name, max_length=255)
    existing = db.execute(
        select(DetectionRule).where(
            DetectionRule.organization_id == context.organization_id,
            DetectionRule.name == clean_name,
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Detection rule '{clean_name}' already exists",
        )

    rule = DetectionRule(
        organization_id=context.organization_id,
        name=clean_name,
        description=sanitize_text(payload.description, max_length=2000)
        if payload.description
        else None,
        technique=payload.technique,
        severity=payload.severity,
        is_enabled=payload.is_enabled,
        condition_json=payload.condition_json,
        mitre_tactic=sanitize_text(payload.mitre_tactic, max_length=128)
        if payload.mitre_tactic
        else None,
        mitre_technique=sanitize_text(payload.mitre_technique, max_length=64)
        if payload.mitre_technique
        else None,
        created_by_id=context.user_id,
    )
    db.add(rule)
    db.flush()

    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="detection_rule.created",
        resource_type="detection_rule",
        resource_id=str(rule.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"name": rule.name, "technique": rule.technique, "severity": rule.severity},
    )
    db.commit()
    db.refresh(rule)
    return _serialize_rule(rule)


@detection_router.get("/detection-rules", response_model=list[DetectionRuleResponse])
def list_detection_rules(
    context: DetectionReadContext,
    db: Annotated[Session, Depends(get_db)],
    technique: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    is_enabled: bool | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[DetectionRuleResponse]:
    """List detection rules scoped to the authenticated tenant."""
    stmt = scope_query_to_tenant(select(DetectionRule), DetectionRule, context.organization_id)
    if technique:
        if technique not in VALID_TECHNIQUES:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Invalid technique filter")
        stmt = stmt.where(DetectionRule.technique == technique)
    if severity:
        if severity not in VALID_SEVERITIES:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Invalid severity filter")
        stmt = stmt.where(DetectionRule.severity == severity)
    if is_enabled is not None:
        stmt = stmt.where(DetectionRule.is_enabled.is_(is_enabled))

    stmt = stmt.order_by(DetectionRule.created_at.desc()).offset(offset).limit(limit)
    rules = db.execute(stmt).scalars().all()
    return [_serialize_rule(rule) for rule in rules]


@detection_router.get("/detection-rules/{rule_id}", response_model=DetectionRuleResponse)
def get_detection_rule(
    rule_id: uuid.UUID,
    context: DetectionReadContext,
    db: Annotated[Session, Depends(get_db)],
) -> DetectionRuleResponse:
    """Retrieve a single detection rule within the authenticated tenant."""
    rule = get_tenant_scoped_record(db, DetectionRule, rule_id, context, resource_name="Detection rule")
    return _serialize_rule(rule)


@detection_router.patch("/detection-rules/{rule_id}", response_model=DetectionRuleResponse)
def update_detection_rule(
    rule_id: uuid.UUID,
    payload: DetectionRuleUpdate,
    context: RuleWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> DetectionRuleResponse:
    """Update a detection rule's enabled state, severity, or condition."""
    rule = get_tenant_scoped_record(db, DetectionRule, rule_id, context, resource_name="Detection rule")
    if payload.description is not None:
        rule.description = sanitize_text(payload.description, max_length=2000)
    if payload.severity is not None:
        rule.severity = payload.severity
    if payload.is_enabled is not None:
        rule.is_enabled = payload.is_enabled
    if payload.condition_json is not None:
        rule.condition_json = payload.condition_json

    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="detection_rule.updated",
        resource_type="detection_rule",
        resource_id=str(rule.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"is_enabled": rule.is_enabled, "severity": rule.severity},
    )
    db.commit()
    db.refresh(rule)
    return _serialize_rule(rule)


@detection_router.get("/alerts", response_model=list[SecurityAlertResponse])
def list_alerts(
    context: DetectionReadContext,
    db: Annotated[Session, Depends(get_db)],
    severity: str | None = Query(default=None),
    technique: str | None = Query(default=None),
    detection_source: str | None = Query(default=None),
    alert_status: str | None = Query(default=None, alias="status"),
    search: str | None = Query(default=None, max_length=200),
    sort_by: Literal["detected_at", "severity", "risk_score"] = Query(default="detected_at"),
    sort_order: Literal["asc", "desc"] = Query(default="desc"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[SecurityAlertResponse]:
    """List security alerts with threat severity classification and explainable results."""
    stmt = scope_query_to_tenant(select(SecurityAlert), SecurityAlert, context.organization_id)
    if severity:
        stmt = stmt.where(SecurityAlert.severity == severity.lower())
    if technique:
        stmt = stmt.where(SecurityAlert.technique == technique)
    if detection_source:
        stmt = stmt.where(SecurityAlert.detection_source == detection_source)
    if alert_status:
        stmt = stmt.where(SecurityAlert.status == alert_status)
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                SecurityAlert.title.ilike(pattern),
                SecurityAlert.description.ilike(pattern),
                SecurityAlert.technique.ilike(pattern),
                SecurityAlert.source_ip.ilike(pattern),
                SecurityAlert.actor.ilike(pattern),
            )
        )

    if sort_by == "severity":
        col = case(
            (SecurityAlert.severity == "critical", 5),
            (SecurityAlert.severity == "high", 4),
            (SecurityAlert.severity == "medium", 3),
            (SecurityAlert.severity == "low", 2),
            (SecurityAlert.severity == "info", 1),
            else_=0,
        )
    elif sort_by == "risk_score":
        col = SecurityAlert.risk_score
    else:
        col = SecurityAlert.detected_at

    order_expr = col.asc() if sort_order == "asc" else col.desc()
    stmt = stmt.order_by(order_expr, SecurityAlert.created_at.desc()).offset(offset).limit(limit)
    alerts = db.execute(stmt).scalars().all()
    return [_serialize_alert(alert) for alert in alerts]


@detection_router.get("/alerts/{alert_id}", response_model=SecurityAlertResponse)
def get_alert(
    alert_id: uuid.UUID,
    context: DetectionReadContext,
    db: Annotated[Session, Depends(get_db)],
) -> SecurityAlertResponse:
    """Retrieve a single security alert with explainable detection details."""
    alert = get_tenant_scoped_record(db, SecurityAlert, alert_id, context, resource_name="Security alert")
    return _serialize_alert(alert)


@detection_router.patch("/alerts/{alert_id}", response_model=SecurityAlertResponse)
def update_alert_status(
    alert_id: uuid.UUID,
    payload: SecurityAlertStatusUpdate,
    context: AlertWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> SecurityAlertResponse:
    """Update the triage status of a security alert."""
    alert = get_tenant_scoped_record(db, SecurityAlert, alert_id, context, resource_name="Security alert")
    alert.status = payload.status
    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="security_alert.status_updated",
        resource_type="security_alert",
        resource_id=str(alert.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"status": payload.status},
    )
    db.commit()
    db.refresh(alert)
    return _serialize_alert(alert)


@detection_router.post("/alerts/{alert_id}/enrich", response_model=SecurityAlertResponse)
def enrich_alert(
    alert_id: uuid.UUID,
    context: AlertWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> SecurityAlertResponse:
    """Enrich an existing security alert against authorized threat intelligence feeds."""
    alert = get_tenant_scoped_record(db, SecurityAlert, alert_id, context, resource_name="Security alert")
    event_record = db.get(SecurityEvent, alert.event_id) if alert.event_id else None
    matches = enrich_alert_with_threat_intel(db, alert=alert, event=event_record)
    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="security_alert.threat_intel_enriched",
        resource_type="security_alert",
        resource_id=str(alert.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"matched_indicators": len(matches)},
    )
    db.commit()
    db.refresh(alert)
    return _serialize_alert(alert)
