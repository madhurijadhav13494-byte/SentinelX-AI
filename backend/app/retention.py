"""Data-retention policies for all SentinelX AI database entities."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RetentionPolicy:
    """Retention policy specification for a database table."""

    table_name: str
    retention_days: int | None  # None indicates indefinite / until account deletion
    archive_after_days: int | None
    purge_strategy: str
    rationale: str


DATA_RETENTION_POLICIES: dict[str, RetentionPolicy] = {
    # Identity, Tenancy & Audit
    "organizations": RetentionPolicy("organizations", None, None, "soft_delete", "Tenant root entity"),
    "users": RetentionPolicy("users", None, None, "anonymize_on_delete", "User account lifecycle"),
    "roles": RetentionPolicy("roles", None, None, "retain", "System RBAC definitions"),
    "permissions": RetentionPolicy("permissions", None, None, "retain", "System RBAC permissions"),
    "role_permissions": RetentionPolicy("role_permissions", None, None, "retain", "RBAC role-permission links"),
    "organization_members": RetentionPolicy("organization_members", None, None, "cascade_org", "Tenant membership"),
    "user_sessions": RetentionPolicy("user_sessions", 90, 30, "hard_delete", "Expired/revoked session cleanup"),
    "audit_logs": RetentionPolicy("audit_logs", 2555, 365, "cold_archive", "7-year compliance & tamper-evident trail"),
    # Asset Management
    "assets": RetentionPolicy("assets", None, None, "soft_delete", "Active inventory"),
    "asset_software": RetentionPolicy("asset_software", 365, 90, "hard_delete", "Software inventory snapshots"),
    "asset_owners": RetentionPolicy("asset_owners", None, None, "cascade_asset", "Asset ownership"),
    "asset_activity_logs": RetentionPolicy("asset_activity_logs", 90, 30, "hard_delete", "High-volume asset telemetry"),
    # Security Events & Detection
    "event_sources": RetentionPolicy("event_sources", None, None, "soft_delete", "Ingestion source config"),
    "security_events": RetentionPolicy("security_events", 365, 90, "cold_archive", "Hot/warm/cold SIEM retention"),
    "detection_rules": RetentionPolicy("detection_rules", None, None, "soft_delete", "Configurable detection rules"),
    "security_alerts": RetentionPolicy(
        "security_alerts", 365, 90, "cold_archive", "Security alert & explainability history"
    ),
    # Incidents
    "security_incidents": RetentionPolicy("security_incidents", 1825, 365, "cold_archive", "5-year incident history"),
    "incident_events": RetentionPolicy("incident_events", 1825, 365, "cascade_incident", "Incident-event correlation"),
    "incident_assignments": RetentionPolicy("incident_assignments", 1825, 365, "cascade_incident", "Responder history"),
    "incident_comments": RetentionPolicy("incident_comments", 1825, 365, "cascade_incident", "Investigation notes"),
    "incident_evidence": RetentionPolicy("incident_evidence", 2555, 365, "cold_archive", "7-year forensic chain"),
    "incident_history": RetentionPolicy(
        "incident_history", 2555, 365, "cold_archive", "Incident lifecycle & audit history"
    ),
    "incident_root_causes": RetentionPolicy(
        "incident_root_causes", 1825, 365, "cascade_incident", "Root-cause analysis records"
    ),
    # AI Agents
    "ai_agent_executions": RetentionPolicy(
        "ai_agent_executions", 180, 60, "hard_delete", "AI execution logs & token usage"
    ),
    "ai_knowledge_documents": RetentionPolicy(
        "ai_knowledge_documents", None, None, "soft_delete", "Tenant RAG knowledge documents"
    ),
    # Threat Intelligence
    "threat_intelligence_sources": RetentionPolicy(
        "threat_intelligence_sources", None, None, "soft_delete", "Feed config"
    ),
    "threat_indicators": RetentionPolicy("threat_indicators", 365, 180, "expire_ttl", "IOC TTL expiration"),
    "indicator_relationships": RetentionPolicy(
        "indicator_relationships", 365, 180, "cascade_ioc", "IOC graph links"
    ),
    # Vulnerabilities
    "vulnerabilities": RetentionPolicy("vulnerabilities", 1095, 365, "retain", "CVE catalog"),
    "vulnerability_scans": RetentionPolicy("vulnerability_scans", 365, 90, "hard_delete", "Scan execution history"),
    "asset_vulnerabilities": RetentionPolicy("asset_vulnerabilities", 730, 180, "hard_delete", "Finding lifecycle"),
    "remediation_tasks": RetentionPolicy("remediation_tasks", 730, 180, "hard_delete", "Remediation SLA audit"),
    # Response & Workflows
    "response_playbooks": RetentionPolicy("response_playbooks", None, None, "soft_delete", "Playbook definitions"),
    "response_executions": RetentionPolicy("response_executions", 365, 90, "cold_archive", "SOAR execution audit"),
    "approval_requests": RetentionPolicy("approval_requests", 1825, 365, "cold_archive", "5-year approval audit"),
    "workflow_definitions": RetentionPolicy("workflow_definitions", None, None, "soft_delete", "Versioned workflows"),
    "workflow_executions": RetentionPolicy("workflow_executions", 365, 90, "hard_delete", "Workflow run history"),
    # Notifications, Governance & Reporting
    "notifications": RetentionPolicy("notifications", 90, 30, "hard_delete", "User notification inbox"),
    "notification_rules": RetentionPolicy("notification_rules", None, None, "soft_delete", "Notification rules"),
    "scheduled_reports": RetentionPolicy("scheduled_reports", None, None, "soft_delete", "Scheduled report configs"),
    "notification_workflow_executions": RetentionPolicy(
        "notification_workflow_executions", 365, 90, "hard_delete", "Notification workflow execution history"
    ),
    "security_policies": RetentionPolicy("security_policies", None, None, "soft_delete", "Policy governance"),
    "compliance_controls": RetentionPolicy(
        "compliance_controls", 2555, 365, "cold_archive", "7-year compliance posture"
    ),
    "generated_reports": RetentionPolicy("generated_reports", 365, 90, "expire_ttl", "Generated report artifacts"),
}
