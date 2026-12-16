from __future__ import annotations

from pathlib import Path
import uuid

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

import app.ai.models  # noqa: F401
import app.assets.models  # noqa: F401
import app.audit.models  # noqa: F401
import app.auth.models  # noqa: F401
import app.events.models  # noqa: F401
import app.incidents.models  # noqa: F401
import app.notifications.models  # noqa: F401
import app.response.models  # noqa: F401
import app.threat_intel.models  # noqa: F401
import app.vulnerabilities.models  # noqa: F401
from app.ai.models import AIAgentExecution
from app.assets.models import Asset, AssetActivityLog, AssetOwner, AssetSoftware
from app.auth.models import Organization, scope_query_to_tenant
from app.auth.security import hash_password
from app.database import Base
from app.events.models import EventSource, SecurityEvent
from app.incidents.models import SecurityIncident
from app.notifications.models import ComplianceControl, GeneratedReport, Notification, SecurityPolicy
from app.response.models import ApprovalRequest, ResponseExecution, ResponsePlaybook, WorkflowDefinition
from app.retention import DATA_RETENTION_POLICIES
from app.threat_intel.models import IndicatorRelationship, ThreatIndicator, ThreatIntelligenceSource
from app.vulnerabilities.models import AssetVulnerability, RemediationTask, Vulnerability, VulnerabilityScan

EXPECTED_TABLES: set[str] = {
    "organizations",
    "users",
    "permissions",
    "roles",
    "role_permissions",
    "organization_members",
    "user_sessions",
    "audit_logs",
    "assets",
    "asset_software",
    "asset_owners",
    "asset_activity_logs",
    "event_sources",
    "security_events",
    "detection_rules",
    "security_alerts",
    "security_incidents",
    "incident_events",
    "incident_assignments",
    "incident_comments",
    "incident_evidence",
    "incident_history",
    "incident_root_causes",
    "ai_agent_executions",
    "ai_knowledge_documents",
    "threat_intelligence_sources",
    "threat_indicators",
    "indicator_relationships",
    "vulnerabilities",
    "vulnerability_scans",
    "asset_vulnerabilities",
    "remediation_tasks",
    "response_playbooks",
    "response_executions",
    "approval_requests",
    "workflow_definitions",
    "workflow_executions",
    "notifications",
    "notification_rules",
    "scheduled_reports",
    "notification_workflow_executions",
    "security_policies",
    "compliance_controls",
    "generated_reports",
}

NON_TENANT_TABLES: set[str] = {
    "organizations",
    "users",
    "roles",
    "permissions",
    "role_permissions",
}


def test_alembic_migrations_create_and_downgrade_full_schema(tmp_path: Path) -> None:
    db_file = tmp_path / "migration_test.db"
    backend_dir = Path(__file__).resolve().parents[2] / "backend"
    alembic_cfg = Config(str(backend_dir / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")

    command.upgrade(alembic_cfg, "head")

    engine = create_engine(f"sqlite:///{db_file}")
    try:
        inspector = inspect(engine)
        tables = set(inspector.get_table_names())
        assert EXPECTED_TABLES.issubset(tables), f"Missing tables: {EXPECTED_TABLES - tables}"

        for table_name in EXPECTED_TABLES:
            pk = inspector.get_pk_constraint(table_name)
            assert pk["constrained_columns"], f"Table {table_name} missing primary key"
            if table_name not in NON_TENANT_TABLES:
                cols = {col["name"] for col in inspector.get_columns(table_name)}
                assert "organization_id" in cols, f"Table {table_name} missing organization_id"
    finally:
        engine.dispose()

    command.downgrade(alembic_cfg, "base")
    engine = create_engine(f"sqlite:///{db_file}")
    try:
        remaining = set(inspect(engine).get_table_names()) - {"alembic_version"}
        assert not remaining, f"Tables left after downgrade: {remaining}"
    finally:
        engine.dispose()


def test_all_orm_tables_have_retention_policies_and_tenant_isolation() -> None:
    orm_tables = set(Base.metadata.tables.keys())
    assert EXPECTED_TABLES == orm_tables

    for table_name in orm_tables:
        assert table_name in DATA_RETENTION_POLICIES, f"Missing retention policy for {table_name}"
        policy = DATA_RETENTION_POLICIES[table_name]
        assert policy.table_name == table_name
        assert policy.purge_strategy

        table = Base.metadata.tables[table_name]
        assert len(table.primary_key.columns) >= 1
        if table_name not in NON_TENANT_TABLES:
            assert "organization_id" in table.c, f"{table_name} must be tenant-scoped"


def test_domain_models_constraints_and_tenant_scoping(tmp_path: Path) -> None:
    db_file = tmp_path / "domain_models.db"
    engine = create_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    try:
        with session_factory() as db:
            org_a = Organization(name="Tenant Alpha", slug="tenant-alpha")
            org_b = Organization(name="Tenant Beta", slug="tenant-beta")
            db.add_all([org_a, org_b])
            db.flush()

            asset_a = Asset(organization_id=org_a.id, hostname="web-01.alpha", ip_address="10.0.1.10")
            asset_b = Asset(organization_id=org_b.id, hostname="web-01.alpha", ip_address="10.0.2.10")
            db.add_all([asset_a, asset_b])
            db.commit()

            # Same hostname in same tenant violates unique constraint
            duplicate = Asset(organization_id=org_a.id, hostname="web-01.alpha")
            db.add(duplicate)
            try:
                db.flush()
                raise AssertionError("Expected IntegrityError for duplicate hostname in same tenant")
            except IntegrityError:
                db.rollback()

            # Re-fetch org_a & asset_a after rollback
            org_a = db.execute(select(Organization).where(Organization.slug == "tenant-alpha")).scalar_one()
            org_b = db.execute(select(Organization).where(Organization.slug == "tenant-beta")).scalar_one()
            asset_a = db.execute(select(Asset).where(Asset.organization_id == org_a.id)).scalar_one()

            sw = AssetSoftware(organization_id=org_a.id, asset_id=asset_a.id, name="openssl", version="3.0.12")
            owner = AssetOwner(
                organization_id=org_a.id,
                asset_id=asset_a.id,
                owner_name="SecOps",
                owner_email="secops@alpha.test",
            )
            activity = AssetActivityLog(
                organization_id=org_a.id,
                asset_id=asset_a.id,
                activity_type="heartbeat",
                description="Agent check-in",
            )
            source = EventSource(organization_id=org_a.id, name="syslog-gw", source_type="syslog")
            db.add_all([sw, owner, activity, source])
            db.flush()

            event = SecurityEvent(
                organization_id=org_a.id,
                source_id=source.id,
                asset_id=asset_a.id,
                event_type="auth_failure",
                severity="high",
                quarantine_status="quarantined",
                quarantine_reason="Suspicious payload",
            )
            incident = SecurityIncident(
                organization_id=org_a.id,
                incident_number=f"INC-{uuid.uuid4().hex[:6]}",
                title="Brute force detected",
                severity="high",
            )
            db.add_all([event, incident])
            db.flush()

            ai_exec = AIAgentExecution(
                organization_id=org_a.id,
                incident_id=incident.id,
                agent_name="triage-agent",
                model_name="gemini-2.5-pro",
                status="completed",
                prompt_tokens=120,
                completion_tokens=45,
                total_tokens=165,
                execution_time_ms=420,
                execution_logs=[{"step": "enrich", "ok": True}],
            )
            ti_src = ThreatIntelligenceSource(
                organization_id=org_a.id,
                name="MISP Feed",
                provider="MISP",
            )
            db.add_all([ai_exec, ti_src])
            db.flush()

            ioc_1 = ThreatIndicator(
                organization_id=org_a.id,
                source_id=ti_src.id,
                indicator_type="ipv4",
                value="203.0.113.50",
                severity="high",
                confidence_score=0.92,
                enrichment_data={"asn": "AS64500"},
            )
            ioc_2 = ThreatIndicator(
                organization_id=org_a.id,
                source_id=ti_src.id,
                indicator_type="domain",
                value="bad.example.test",
                severity="high",
                confidence_score=0.88,
            )
            db.add_all([ioc_1, ioc_2])
            db.flush()

            rel = IndicatorRelationship(
                organization_id=org_a.id,
                source_indicator_id=ioc_1.id,
                target_indicator_id=ioc_2.id,
                relationship_type="resolves_to",
                confidence_score=0.9,
            )
            vuln = Vulnerability(organization_id=org_a.id, cve_id="CVE-2026-0001", title="OpenSSL bug", cvss_score=7.5)
            scan = VulnerabilityScan(organization_id=org_a.id, scanner_name="trivy", status="completed")
            db.add_all([rel, vuln, scan])
            db.flush()

            av = AssetVulnerability(
                organization_id=org_a.id,
                asset_id=asset_a.id,
                vulnerability_id=vuln.id,
                scan_id=scan.id,
            )
            db.add(av)
            db.flush()

            rem = RemediationTask(
                organization_id=org_a.id,
                asset_vulnerability_id=av.id,
                title="Patch OpenSSL",
            )
            playbook = ResponsePlaybook(organization_id=org_a.id, name="Isolate Host")
            wf = WorkflowDefinition(organization_id=org_a.id, name="Incident Triage")
            notif = Notification(organization_id=org_a.id, title="Alert", message="High severity event")
            policy = SecurityPolicy(organization_id=org_a.id, name="MFA Required", category="iam")
            ctrl = ComplianceControl(
                organization_id=org_a.id,
                framework="SOC2",
                control_code="CC6.1",
                title="Logical Access Controls",
            )
            report = GeneratedReport(organization_id=org_a.id, report_type="compliance", title="SOC2 Q4")
            db.add_all([rem, playbook, wf, notif, policy, ctrl, report])
            db.flush()

            exec_pb = ResponseExecution(organization_id=org_a.id, playbook_id=playbook.id, incident_id=incident.id)
            db.add(exec_pb)
            db.flush()
            approval = ApprovalRequest(
                organization_id=org_a.id,
                execution_id=exec_pb.id,
                action_summary="Isolate web-01.alpha",
            )
            db.add(approval)
            db.commit()

            # Verify tenant scoping excludes tenant A records when querying as tenant B
            scoped_assets_b = db.execute(scope_query_to_tenant(select(Asset), Asset, org_b.id)).scalars().all()
            assert len(scoped_assets_b) == 1
            assert scoped_assets_b[0].ip_address == "10.0.2.10"

            scoped_events_b = db.execute(
                scope_query_to_tenant(select(SecurityEvent), SecurityEvent, org_b.id)
            ).scalars().all()
            assert scoped_events_b == []

            # Keep hash_password referenced for user sanity check
            assert hash_password("StrongPass123!") != "StrongPass123!"
    finally:
        engine.dispose()
