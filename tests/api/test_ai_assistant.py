from __future__ import annotations

from collections.abc import Generator
import time

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.ai.agents import AGENT_REGISTRY, AgentInput, AgentOutput, BaseSecurityAgent, LLMProvider
from app.ai.models import AIAgentExecution
from app.ai.orchestrator import LLMProviderConfig, OrchestratorRequest, SecurityOrchestratorAgent
from app.auth.models import TenantContext
from app.database import Base, get_db
from app.main import app


@pytest.fixture()
def isolated_client() -> Generator[tuple[TestClient, sessionmaker[Session]], None, None]:
    """Provide a TestClient backed by an isolated in-memory SQLite database."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    def _override_get_db() -> Generator[Session, None, None]:
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as client:
        yield client, session_factory
    app.dependency_overrides.clear()
    engine.dispose()


def _register(client: TestClient, email: str, org_name: str) -> dict:
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "StrongPassword123!",
            "full_name": "AI Test User",
            "organization_name": org_name,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_ai_investigate_incident_analyze_event_and_rag(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, _ = isolated_client
    tenant_a = _register(client, "ai-a@sentinelx.test", "AI Tenant A")
    tenant_b = _register(client, "ai-b@sentinelx.test", "AI Tenant B")
    headers_a = {"Authorization": f"Bearer {tenant_a['access_token']}"}
    headers_b = {"Authorization": f"Bearer {tenant_b['access_token']}"}

    # Ingest a suspicious login event for Tenant A
    ingest = client.post(
        "/api/v1/events/ingest",
        headers=headers_a,
        json={
            "events": [
                {
                    "source": "sshd",
                    "source_type": "server",
                    "event_type": "failed_login",
                    "severity": "high",
                    "source_ip": "203.0.113.45",
                    "actor": "root",
                    "outcome": "failure",
                }
            ]
        },
    )
    assert ingest.status_code == 202, ingest.text

    events = client.get("/api/v1/events", headers=headers_a).json()
    event_id = events[0]["id"]

    # Create an incident linked to that event
    inc_resp = client.post(
        "/api/v1/incidents",
        headers=headers_a,
        json={
            "title": "SSH Brute Force on Production Bastion",
            "description": "Multiple failed_login attempts from 203.0.113.45 targeting root.",
            "severity": "high",
            "event_ids": [event_id],
        },
    )
    assert inc_resp.status_code == 201, inc_resp.text
    incident_id = inc_resp.json()["id"]

    # 1. Analyze event endpoint
    analyze_resp = client.post(
        "/api/v1/ai/analyze-event",
        headers=headers_a,
        json={"event_id": event_id},
    )
    assert analyze_resp.status_code == 200, analyze_resp.text
    analyze_data = analyze_resp.json()
    assert analyze_data["status"] == "completed"
    assert "threat_detection" in analyze_data["selected_agents"]
    assert analyze_data["total_tokens"] > 0
    assert len(analyze_data["rag_citations"]) >= 1

    # 2. Investigate incident endpoint ("Summarize this security incident")
    inv_resp = client.post(
        "/api/v1/ai/investigate-incident",
        headers=headers_a,
        json={
            "incident_id": incident_id,
            "question": "Summarize this security incident",
        },
    )
    assert inv_resp.status_code == 200, inv_resp.text
    inv_data = inv_resp.json()
    assert inv_data["status"] == "completed"
    assert "incident_investigation" in inv_data["selected_agents"]
    assert any("SSH Brute Force" in c["title"] for c in inv_data["rag_citations"])
    assert "203.0.113.45" in inv_data["answer"] or "SSH Brute Force" in inv_data["answer"]

    # 3. Natural-language assistant query
    chat_resp = client.post(
        "/api/v1/ai/assistant/query",
        headers=headers_a,
        json={
            "question": "What suspicious login activity and remediation priorities exist?",
            "incident_id": incident_id,
        },
    )
    assert chat_resp.status_code == 200, chat_resp.text
    assert chat_resp.json()["total_tokens"] > 0

    # 4. Execution telemetry list & detail
    exec_list = client.get("/api/v1/ai/executions", headers=headers_a)
    assert exec_list.status_code == 200
    assert len(exec_list.json()) >= 3
    exec_id = exec_list.json()[0]["id"]

    # 5. Cross-tenant isolation on incident investigation, event analysis, and executions
    assert (
        client.post(
            "/api/v1/ai/investigate-incident",
            headers=headers_b,
            json={"incident_id": incident_id},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/ai/analyze-event",
            headers=headers_b,
            json={"event_id": event_id},
        ).status_code
        == 403
    )
    assert client.get(f"/api/v1/ai/executions/{exec_id}", headers=headers_b).status_code == 403


def test_orchestrator_retries_and_timeouts_recorded(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, session_factory = isolated_client
    tenant = _register(client, "retry@sentinelx.test", "Retry Org")
    org_id = tenant["organization"]["id"]
    user_id = tenant["user"]["id"]

    class FlakyThenSuccessAgent(BaseSecurityAgent):
        name = "threat_detection"
        attempts = 0

        def execute(
            self,
            db: Session,
            context: TenantContext,
            agent_input: AgentInput,
            llm_provider: LLMProvider,
        ) -> AgentOutput:
            self.attempts += 1
            if self.attempts == 1:
                raise RuntimeError("Transient LLM error")
            return AgentOutput(
                agent_name=self.name,
                summary="Recovered on retry",
                findings=["Retry succeeded"],
                recommendations=["Monitor"],
                prompt_tokens=10,
                completion_tokens=5,
                total_tokens=15,
            )

    class SlowTimeoutAgent(BaseSecurityAgent):
        name = "threat_detection"

        def execute(
            self,
            db: Session,
            context: TenantContext,
            agent_input: AgentInput,
            llm_provider: LLMProvider,
        ) -> AgentOutput:
            time.sleep(0.3)
            return AgentOutput(agent_name=self.name, summary="Too slow")

    import uuid

    ctx = TenantContext(
        user_id=uuid.UUID(user_id),
        organization_id=uuid.UUID(org_id),
        role="SOC Analyst",
        permissions=frozenset({"incidents:read", "events:read"}),
        session_id=uuid.uuid4(),
        email="retry@sentinelx.test",
    )

    with session_factory() as db:
        # Retry succeeds on 2nd attempt
        orch_retry = SecurityOrchestratorAgent(registry={"threat_detection": FlakyThenSuccessAgent()})
        res = orch_retry.run(
            db,
            ctx,
            OrchestratorRequest(
                query="Check transient failure recovery",
                requested_agents=["threat_detection"],
                llm_config=LLMProviderConfig(max_retries=1, timeout_seconds=5.0),
            ),
        )
        assert res.status == "completed"
        assert res.retries_used == 1
        assert res.total_tokens == 15

        # Timeout triggers and records status='timed_out'
        orch_timeout = SecurityOrchestratorAgent(registry={"threat_detection": SlowTimeoutAgent()})
        with pytest.raises(TimeoutError):
            orch_timeout.run(
                db,
                ctx,
                OrchestratorRequest(
                    query="Trigger timeout",
                    requested_agents=["threat_detection"],
                    llm_config=LLMProviderConfig(max_retries=0, timeout_seconds=0.06),
                ),
            )

        timed_out_row = db.execute(
            select(AIAgentExecution).where(AIAgentExecution.status == "timed_out")
        ).scalar_one_or_none()
        assert timed_out_row is not None
        assert "timed out" in (timed_out_row.error_message or "").lower()
        assert len(timed_out_row.execution_logs) >= 1
        assert len(AGENT_REGISTRY) == 8


def test_recommend_response_creates_approval_requests_for_high_impact_actions(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, session_factory = isolated_client
    tenant_a = _register(client, "resp-a@sentinelx.test", "Response Org A")
    tenant_b = _register(client, "resp-b@sentinelx.test", "Response Org B")
    headers_a = {"Authorization": f"Bearer {tenant_a['access_token']}"}
    headers_b = {"Authorization": f"Bearer {tenant_b['access_token']}"}

    inc_resp = client.post(
        "/api/v1/incidents",
        headers=headers_a,
        json={
            "title": "Ransomware Containment Needed",
            "description": "Lateral movement detected on prod-web-01.",
            "severity": "critical",
        },
    )
    assert inc_resp.status_code == 201, inc_resp.text
    incident_id = inc_resp.json()["id"]

    rec_resp = client.post(
        "/api/v1/ai/recommend-response",
        headers=headers_a,
        json={
            "incident_id": incident_id,
            "proposed_actions": [
                "Isolate compromised host prod-web-01",
                "Block malicious IP 203.0.113.45 at firewall",
            ],
        },
    )
    assert rec_resp.status_code == 200, rec_resp.text
    data = rec_resp.json()
    assert data["status"] == "completed"
    assert data["validation_status"] == "validated"
    assert len(data["high_impact_actions"]) >= 2
    assert len(data["approval_requests"]) >= 2
    assert all(req["status"] == "pending" for req in data["approval_requests"])

    # Verify approval_requests persisted in DB and listable via GET /api/v1/ai/approvals
    approvals_resp = client.get("/api/v1/ai/approvals?status=pending&limit=10&offset=0", headers=headers_a)
    assert approvals_resp.status_code == 200, approvals_resp.text
    assert len(approvals_resp.json()) >= 2

    # Tenant B cannot see Tenant A's approvals or recommend response for Tenant A's incident
    assert client.get("/api/v1/ai/approvals", headers=headers_b).json() == []
    assert (
        client.post(
            "/api/v1/ai/recommend-response",
            headers=headers_b,
            json={"incident_id": incident_id},
        ).status_code
        == 403
    )

    from app.response.models import ApprovalRequest

    with session_factory() as db:
        rows = db.execute(select(ApprovalRequest)).scalars().all()
        assert len(rows) >= 2


def test_generate_report_json_csv_and_pdf_exports(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, _ = isolated_client
    tenant = _register(client, "rep@sentinelx.test", "Report Org")
    headers = {"Authorization": f"Bearer {tenant['access_token']}"}

    inc_resp = client.post(
        "/api/v1/incidents",
        headers=headers,
        json={
            "title": "Credential Stuffing Campaign",
            "description": "Elevated failed logins against API gateway.",
            "severity": "high",
        },
    )
    assert inc_resp.status_code == 201, inc_resp.text

    json_rep = client.post(
        "/api/v1/ai/generate-report",
        headers=headers,
        json={"report_type": "executive", "format": "json", "severity": "high", "limit": 10, "offset": 0},
    )
    assert json_rep.status_code == 200, json_rep.text
    rep_data = json_rep.json()
    assert rep_data["report_type"] == "executive"
    assert rep_data["total_records"] >= 1
    assert len(rep_data["records"]) >= 1

    csv_rep = client.post(
        "/api/v1/ai/generate-report",
        headers=headers,
        json={"report_type": "incident", "format": "csv"},
    )
    assert csv_rep.status_code == 200, csv_rep.text
    assert "text/csv" in csv_rep.headers["content-type"]
    assert "report_id,report_type,record_type" in csv_rep.text
    assert "Credential Stuffing Campaign" in csv_rep.text

    pdf_rep = client.post(
        "/api/v1/ai/generate-report",
        headers=headers,
        json={"report_type": "executive", "format": "pdf"},
    )
    assert pdf_rep.status_code == 200, pdf_rep.text
    assert "application/pdf" in pdf_rep.headers["content-type"]
    assert pdf_rep.content.startswith(b"%PDF-1.4")
    assert b"%%EOF" in pdf_rep.content

    # Pagination & filtering on executions and RAG documents
    exec_page = client.get("/api/v1/ai/executions?limit=2&offset=0", headers=headers)
    assert exec_page.status_code == 200
    assert len(exec_page.json()) <= 2

    rag_page = client.get("/api/v1/ai/rag/documents?source_type=policy&limit=5&offset=0", headers=headers)
    assert rag_page.status_code == 200
    assert len(rag_page.json()) >= 1
