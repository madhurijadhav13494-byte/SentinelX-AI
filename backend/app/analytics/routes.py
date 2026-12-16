from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.assets.models import Asset
from app.auth.models import TenantContext, User
from app.auth.rbac import require_permissions
from app.auth.tenants import scope_query_to_tenant
from app.database import get_db
from app.detection.alerts import SecurityAlert
from app.events.models import SecurityEvent
from app.incidents.models import IncidentAssignment, IncidentEvent, SecurityIncident
from app.vulnerabilities.models import AssetVulnerability, RemediationTask, Vulnerability

analytics_router = APIRouter(prefix="/analytics", tags=["analytics"])

AnalyticsReadContext = Annotated[TenantContext, Depends(require_permissions("incidents:read"))]

_CRITICALITY_BASE_SCORE = {
    "critical": 40.0,
    "high": 30.0,
    "medium": 20.0,
    "low": 10.0,
}

_SEVERITY_RISK_WEIGHT = {
    "critical": 25.0,
    "high": 15.0,
    "medium": 8.0,
    "low": 3.0,
}


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


class VulnerabilityDistributionItem(BaseModel):
    severity: str
    count: int


class AssetRiskScoreItem(BaseModel):
    asset_id: str
    hostname: str
    criticality: str
    open_alerts: int
    open_vulnerabilities: int
    risk_score: float


class AnalystWorkloadItem(BaseModel):
    user_id: str
    email: str
    full_name: str
    assigned_incidents: int
    open_incidents: int
    remediation_tasks: int


class DashboardAnalyticsResponse(BaseModel):
    total_events: int
    active_alerts: int
    total_alerts: int
    open_incidents: int
    resolved_incidents: int
    critical_high_incidents: int
    total_incidents: int
    mttd_minutes: float
    mttr_minutes: float
    vulnerability_distribution: list[VulnerabilityDistributionItem]
    asset_risk_scores: list[AssetRiskScoreItem]
    analyst_workload: list[AnalystWorkloadItem]


class ThreatTrendPoint(BaseModel):
    date: str
    events: int
    alerts: int
    incidents: int
    critical_alerts: int


class ThreatTrendsResponse(BaseModel):
    days: int
    series: list[ThreatTrendPoint]


class IncidentMetricsResponse(BaseModel):
    total_incidents: int
    open_incidents: int
    resolved_incidents: int
    critical_high_incidents: int
    mttd_minutes: float
    mttr_minutes: float
    resolution_rate: float
    by_severity: dict[str, int]
    by_status: dict[str, int]


def _compute_mttd_mttr(db: Session, organization_id) -> tuple[float, float]:
    """Compute Mean Time to Detect (MTTD) and Mean Time to Resolve (MTTR) in minutes."""
    incidents = db.scalars(
        scope_query_to_tenant(select(SecurityIncident), SecurityIncident, organization_id)
    ).all()

    detect_deltas: list[float] = []
    resolve_deltas: list[float] = []

    if incidents:
        incident_ids = [inc.id for inc in incidents]
        event_rows = db.execute(
            select(IncidentEvent.incident_id, SecurityEvent.occurred_at)
            .join(SecurityEvent, IncidentEvent.event_id == SecurityEvent.id)
            .where(
                IncidentEvent.organization_id == organization_id,
                IncidentEvent.incident_id.in_(incident_ids),
            )
        ).all()
        earliest_event_by_inc: dict = {}
        for inc_id, occurred_at in event_rows:
            occ = _ensure_utc(occurred_at)
            if occ is None:
                continue
            prev = earliest_event_by_inc.get(inc_id)
            if prev is None or occ < prev:
                earliest_event_by_inc[inc_id] = occ

        for inc in incidents:
            detected = _ensure_utc(inc.detected_at)
            earliest_ev = earliest_event_by_inc.get(inc.id)
            if detected is not None and earliest_ev is not None:
                delta_min = max(0.0, (detected - earliest_ev).total_seconds() / 60.0)
                detect_deltas.append(delta_min)

            resolved = _ensure_utc(inc.resolved_at or inc.closed_at)
            if detected is not None and resolved is not None:
                delta_min = max(0.0, (resolved - detected).total_seconds() / 60.0)
                resolve_deltas.append(delta_min)

    if not detect_deltas:
        alerts = db.scalars(
            scope_query_to_tenant(select(SecurityAlert), SecurityAlert, organization_id)
        ).all()
        for alert in alerts:
            det = _ensure_utc(alert.detected_at)
            crt = _ensure_utc(alert.created_at)
            if det is not None and crt is not None:
                detect_deltas.append(max(0.0, (crt - det).total_seconds() / 60.0))

    mttd = round(sum(detect_deltas) / len(detect_deltas), 2) if detect_deltas else 0.0
    mttr = round(sum(resolve_deltas) / len(resolve_deltas), 2) if resolve_deltas else 0.0
    return mttd, mttr


@analytics_router.get("/dashboard", response_model=DashboardAnalyticsResponse)
def get_dashboard_analytics(
    context: AnalyticsReadContext,
    db: Annotated[Session, Depends(get_db)],
) -> DashboardAnalyticsResponse:
    """Return tenant-scoped SOC KPI totals, MTTD/MTTR, vulnerability distribution, asset risk scores, and workload."""
    org_id = context.organization_id

    total_events = int(
        db.scalar(
            scope_query_to_tenant(select(func.count(SecurityEvent.id)), SecurityEvent, org_id)
        )
        or 0
    )
    total_alerts = int(
        db.scalar(
            scope_query_to_tenant(select(func.count(SecurityAlert.id)), SecurityAlert, org_id)
        )
        or 0
    )
    active_alerts = int(
        db.scalar(
            scope_query_to_tenant(select(func.count(SecurityAlert.id)), SecurityAlert, org_id).where(
                SecurityAlert.status.notin_(["resolved", "closed", "dismissed"])
            )
        )
        or 0
    )

    incidents = db.scalars(
        scope_query_to_tenant(select(SecurityIncident), SecurityIncident, org_id)
    ).all()
    total_incidents = len(incidents)
    resolved_incidents = sum(1 for inc in incidents if inc.status in {"resolved", "closed"})
    open_incidents = total_incidents - resolved_incidents
    critical_high_incidents = sum(1 for inc in incidents if inc.severity in {"critical", "high"})

    mttd_minutes, mttr_minutes = _compute_mttd_mttr(db, org_id)

    # Vulnerability distribution by severity
    vuln_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    vuln_rows = db.execute(
        scope_query_to_tenant(select(Vulnerability.severity, func.count(Vulnerability.id)), Vulnerability, org_id)
        .group_by(Vulnerability.severity)
    ).all()
    for sev, cnt in vuln_rows:
        key = str(sev or "medium").lower()
        vuln_counts[key] = vuln_counts.get(key, 0) + int(cnt)
    vulnerability_distribution = [
        VulnerabilityDistributionItem(severity=sev, count=count)
        for sev, count in vuln_counts.items()
    ]

    # Asset risk scores
    assets = db.scalars(scope_query_to_tenant(select(Asset), Asset, org_id)).all()
    open_alert_rows = db.scalars(
        scope_query_to_tenant(select(SecurityAlert), SecurityAlert, org_id).where(
            SecurityAlert.asset_id.is_not(None),
            SecurityAlert.status.notin_(["resolved", "closed", "dismissed"]),
        )
    ).all()
    alerts_by_asset: dict = defaultdict(list)
    for alert in open_alert_rows:
        alerts_by_asset[alert.asset_id].append(alert)

    open_vuln_rows = db.execute(
        select(AssetVulnerability.asset_id, Vulnerability.severity, Vulnerability.cvss_score)
        .join(Vulnerability, AssetVulnerability.vulnerability_id == Vulnerability.id)
        .where(
            AssetVulnerability.organization_id == org_id,
            AssetVulnerability.status.notin_(["resolved", "closed", "remediated"]),
        )
    ).all()
    vulns_by_asset: dict = defaultdict(list)
    for asset_id, sev, cvss in open_vuln_rows:
        vulns_by_asset[asset_id].append((sev, cvss))

    asset_risk_scores: list[AssetRiskScoreItem] = []
    for asset in assets:
        crit = str(asset.criticality or "medium").lower()
        base = _CRITICALITY_BASE_SCORE.get(crit, 20.0)
        asset_alerts = alerts_by_asset.get(asset.id, [])
        asset_vulns = vulns_by_asset.get(asset.id, [])
        alert_score = sum(_SEVERITY_RISK_WEIGHT.get(str(a.severity).lower(), 8.0) for a in asset_alerts)
        vuln_score = sum(
            float(cvss) * 2.0 if cvss is not None else _SEVERITY_RISK_WEIGHT.get(str(sev).lower(), 8.0)
            for sev, cvss in asset_vulns
        )
        computed = min(100.0, round(base + alert_score + vuln_score, 1))
        asset_risk_scores.append(
            AssetRiskScoreItem(
                asset_id=str(asset.id),
                hostname=asset.hostname,
                criticality=crit,
                open_alerts=len(asset_alerts),
                open_vulnerabilities=len(asset_vulns),
                risk_score=computed,
            )
        )
    asset_risk_scores.sort(key=lambda item: item.risk_score, reverse=True)
    asset_risk_scores = asset_risk_scores[:10]

    # Analyst workload (active assignments + open remediation tasks)
    assignments = db.scalars(
        scope_query_to_tenant(select(IncidentAssignment), IncidentAssignment, org_id).where(
            IncidentAssignment.is_active.is_(True)
        )
    ).all()
    remediation_tasks = db.scalars(
        scope_query_to_tenant(select(RemediationTask), RemediationTask, org_id).where(
            RemediationTask.assigned_to_id.is_not(None),
            RemediationTask.status.notin_(["completed", "closed", "resolved"]),
        )
    ).all()

    incident_status_by_id = {inc.id: inc.status for inc in incidents}
    user_ids: set = {a.assignee_id for a in assignments} | {
        t.assigned_to_id for t in remediation_tasks if t.assigned_to_id is not None
    }
    users_by_id: dict = {}
    if user_ids:
        users = db.scalars(select(User).where(User.id.in_(user_ids))).all()
        users_by_id = {u.id: u for u in users}

    workload_map: dict = {}
    for uid, user in users_by_id.items():
        workload_map[uid] = {
            "user_id": str(uid),
            "email": user.email,
            "full_name": user.full_name,
            "assigned_incidents": 0,
            "open_incidents": 0,
            "remediation_tasks": 0,
        }
    for assign in assignments:
        entry = workload_map.get(assign.assignee_id)
        if entry is None:
            continue
        entry["assigned_incidents"] += 1
        if incident_status_by_id.get(assign.incident_id) not in {"resolved", "closed"}:
            entry["open_incidents"] += 1
    for task in remediation_tasks:
        entry = workload_map.get(task.assigned_to_id)
        if entry is not None:
            entry["remediation_tasks"] += 1

    analyst_workload = [
        AnalystWorkloadItem(**item)
        for item in sorted(
            workload_map.values(),
            key=lambda x: (x["open_incidents"] + x["remediation_tasks"], x["assigned_incidents"]),
            reverse=True,
        )
    ]

    return DashboardAnalyticsResponse(
        total_events=total_events,
        active_alerts=active_alerts,
        total_alerts=total_alerts,
        open_incidents=open_incidents,
        resolved_incidents=resolved_incidents,
        critical_high_incidents=critical_high_incidents,
        total_incidents=total_incidents,
        mttd_minutes=mttd_minutes,
        mttr_minutes=mttr_minutes,
        vulnerability_distribution=vulnerability_distribution,
        asset_risk_scores=asset_risk_scores,
        analyst_workload=analyst_workload,
    )


@analytics_router.get("/threat-trends", response_model=ThreatTrendsResponse)
def get_threat_trends(
    context: AnalyticsReadContext,
    db: Annotated[Session, Depends(get_db)],
    days: int = Query(default=14, ge=1, le=90),
) -> ThreatTrendsResponse:
    """Return daily time-series counts of events, alerts, and incidents over the requested window."""
    org_id = context.organization_id
    today = datetime.now(UTC).date()
    start_date = today - timedelta(days=days - 1)
    start_dt = datetime.combine(start_date, datetime.min.time(), tzinfo=UTC)

    buckets: dict[str, dict[str, int]] = {}
    for offset in range(days):
        day_str = (start_date + timedelta(days=offset)).isoformat()
        buckets[day_str] = {"events": 0, "alerts": 0, "incidents": 0, "critical_alerts": 0}

    events = db.scalars(
        scope_query_to_tenant(select(SecurityEvent), SecurityEvent, org_id).where(
            SecurityEvent.occurred_at >= start_dt
        )
    ).all()
    for ev in events:
        occ = _ensure_utc(ev.occurred_at)
        if occ is not None:
            key = occ.date().isoformat()
            if key in buckets:
                buckets[key]["events"] += 1

    alerts = db.scalars(
        scope_query_to_tenant(select(SecurityAlert), SecurityAlert, org_id).where(
            SecurityAlert.detected_at >= start_dt
        )
    ).all()
    for al in alerts:
        det = _ensure_utc(al.detected_at)
        if det is not None:
            key = det.date().isoformat()
            if key in buckets:
                buckets[key]["alerts"] += 1
                if str(al.severity).lower() in {"critical", "high"}:
                    buckets[key]["critical_alerts"] += 1

    incidents = db.scalars(
        scope_query_to_tenant(select(SecurityIncident), SecurityIncident, org_id).where(
            SecurityIncident.detected_at >= start_dt
        )
    ).all()
    for inc in incidents:
        det = _ensure_utc(inc.detected_at)
        if det is not None:
            key = det.date().isoformat()
            if key in buckets:
                buckets[key]["incidents"] += 1

    series = [
        ThreatTrendPoint(date=day_str, **counts)
        for day_str, counts in sorted(buckets.items())
    ]
    return ThreatTrendsResponse(days=days, series=series)


@analytics_router.get("/incident-metrics", response_model=IncidentMetricsResponse)
def get_incident_metrics(
    context: AnalyticsReadContext,
    db: Annotated[Session, Depends(get_db)],
) -> IncidentMetricsResponse:
    """Return incident breakdown by severity/status along with MTTD and MTTR."""
    org_id = context.organization_id
    incidents = db.scalars(
        scope_query_to_tenant(select(SecurityIncident), SecurityIncident, org_id)
    ).all()
    total = len(incidents)
    by_severity: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_status: dict[str, int] = {}
    resolved = 0
    critical_high = 0

    for inc in incidents:
        sev = str(inc.severity or "medium").lower()
        by_severity[sev] = by_severity.get(sev, 0) + 1
        st = str(inc.status or "open").lower()
        by_status[st] = by_status.get(st, 0) + 1
        if st in {"resolved", "closed"}:
            resolved += 1
        if sev in {"critical", "high"}:
            critical_high += 1

    mttd_minutes, mttr_minutes = _compute_mttd_mttr(db, org_id)
    resolution_rate = round((resolved / total) * 100.0, 2) if total > 0 else 0.0

    return IncidentMetricsResponse(
        total_incidents=total,
        open_incidents=total - resolved,
        resolved_incidents=resolved,
        critical_high_incidents=critical_high,
        mttd_minutes=mttd_minutes,
        mttr_minutes=mttr_minutes,
        resolution_rate=resolution_rate,
        by_severity=by_severity,
        by_status=by_status,
    )
