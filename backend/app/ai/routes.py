from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai.models import AIAgentExecution, AIKnowledgeDocument
from app.ai.orchestrator import (
    DEFAULT_INVESTIGATION_TOKEN_BUDGET,
    LLMProviderConfig,
    OrchestratorRequest,
    OrchestratorResponse,
    SecurityOrchestratorAgent,
)
from app.ai.permissions import PromptInjectionError, ToolPermissionError, sanitize_ai_input
from app.ai.rag import RagDocumentMatch, ensure_default_security_policies, upsert_knowledge_document
from app.ai.safety import OutputValidationError, validate_ai_output_before_execution
from app.analytics.reports import (
    GenerateReportRequest,
    GenerateReportResponse,
    build_security_report,
    export_report_csv,
    export_report_pdf,
)
from app.audit.logger import record_audit_event
from app.auth.models import TenantContext
from app.auth.rbac import require_permissions
from app.auth.tenants import get_tenant_scoped_record, scope_query_to_tenant
from app.database import get_db
from app.events.models import SecurityEvent
from app.incidents.models import SecurityIncident
from app.response.models import ApprovalRequest, ResponseExecution, ResponsePlaybook

ai_router = APIRouter(prefix="/ai", tags=["ai"])

EventAIContext = Annotated[TenantContext, Depends(require_permissions("events:read"))]
IncidentAIContext = Annotated[TenantContext, Depends(require_permissions("incidents:read"))]
IncidentWriteAIContext = Annotated[TenantContext, Depends(require_permissions("incidents:write"))]


class AnalyzeEventRequest(BaseModel):
    """Request payload for POST /api/v1/ai/analyze-event."""

    event_id: uuid.UUID | None = None
    event_data: dict[str, Any] = Field(default_factory=dict)
    question: str = Field(
        default="Analyze this security event for threats, risk impact, and recommended response.",
        min_length=1,
        max_length=4000,
    )
    llm_config: LLMProviderConfig = Field(default_factory=LLMProviderConfig)


class InvestigateIncidentRequest(BaseModel):
    """Request payload for POST /api/v1/ai/investigate-incident."""

    incident_id: uuid.UUID
    question: str = Field(
        default="Summarize this security incident, correlated events, and investigation steps.",
        min_length=1,
        max_length=4000,
    )
    llm_config: LLMProviderConfig = Field(default_factory=LLMProviderConfig)


class AssistantQueryRequest(BaseModel):
    """Request payload for POST /api/v1/ai/assistant/query."""

    question: str = Field(min_length=1, max_length=4000)
    incident_id: uuid.UUID | None = None
    event_id: uuid.UUID | None = None
    conversation_history: list[dict[str, str]] = Field(default_factory=list)
    llm_config: LLMProviderConfig = Field(default_factory=LLMProviderConfig)


class AgentExecutionSummary(BaseModel):
    """Serialized AI agent execution telemetry record."""

    id: uuid.UUID
    incident_id: uuid.UUID | None
    triggered_by_id: uuid.UUID | None
    agent_name: str
    model_name: str
    status: str
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    execution_time_ms: int
    input_summary: str | None
    output_summary: str | None
    execution_logs: list[dict[str, Any]]
    error_message: str | None
    started_at: datetime
    completed_at: datetime | None
    token_budget: int = DEFAULT_INVESTIGATION_TOKEN_BUDGET
    retries_used: int = 0
    within_budget: bool = True


class AgentReliabilityBreakdown(BaseModel):
    """Reliability and token telemetry aggregated for a single agent or orchestrator."""

    agent_name: str
    total_executions: int
    completed_count: int
    failed_count: int
    timed_out_count: int
    blocked_count: int
    success_rate: float
    total_retries: int
    timeout_count: int
    total_tokens: int
    avg_tokens_per_run: float
    avg_execution_time_ms: float


class AIReliabilityMetricsResponse(BaseModel):
    """Tenant-scoped AI agent reliability, retry/timeout, and token budget compliance metrics."""

    organization_id: uuid.UUID
    total_executions: int
    completed_count: int
    failed_count: int
    timed_out_count: int
    blocked_count: int
    success_rate: float
    total_retries: int
    timeout_count: int
    total_tokens: int
    avg_tokens_per_run: float
    avg_execution_time_ms: float
    default_token_budget: int
    budget_compliance_rate: float
    by_agent: list[AgentReliabilityBreakdown]


class RagDocumentCreateRequest(BaseModel):
    """Create or update an approved RAG knowledge document."""

    source_type: Literal["policy", "documentation", "incident", "vulnerability"] = "policy"
    source_id: str | None = Field(default=None, max_length=128)
    title: str = Field(min_length=1, max_length=255)
    content: str = Field(min_length=1, max_length=16000)
    metadata: dict[str, Any] = Field(default_factory=dict)


class RagDocumentResponse(BaseModel):
    """Serialized RAG knowledge document."""

    id: uuid.UUID
    source_type: str
    source_id: str | None
    title: str
    content: str
    metadata_json: dict[str, Any]
    created_at: datetime
    updated_at: datetime


class RecommendResponseRequest(BaseModel):
    """Request payload for POST /api/v1/ai/recommend-response."""

    incident_id: uuid.UUID | None = None
    event_id: uuid.UUID | None = None
    question: str = Field(
        default="Recommend containment and remediation actions for this security issue.",
        min_length=1,
        max_length=4000,
    )
    proposed_actions: list[str] = Field(default_factory=list, max_length=20)
    create_approvals: bool = True
    llm_config: LLMProviderConfig = Field(default_factory=LLMProviderConfig)


class ApprovalRequestSummary(BaseModel):
    """Serialized human-in-the-loop approval request."""

    id: uuid.UUID
    execution_id: uuid.UUID
    action_summary: str
    status: str
    requested_by_id: uuid.UUID | None
    created_at: datetime


class RecommendResponseResult(BaseModel):
    """Schema-validated response for POST /api/v1/ai/recommend-response."""

    execution_id: uuid.UUID
    status: str
    summary: str
    risk_score: int
    confidence: float
    validation_status: str
    recommended_actions: list[str]
    high_impact_actions: list[str]
    approval_requests: list[ApprovalRequestSummary]
    rag_citations: list[RagDocumentMatch]


def _run_orchestrator(
    db: Session,
    context: TenantContext,
    orch_request: OrchestratorRequest,
    *,
    audit_action: str,
    resource_id: str,
) -> OrchestratorResponse:
    orchestrator = SecurityOrchestratorAgent()
    try:
        response = orchestrator.run(db, context, orch_request)
    except (PromptInjectionError, OutputValidationError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except ToolPermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except TimeoutError as exc:
        raise HTTPException(status_code=status.HTTP_504_GATEWAY_TIMEOUT, detail=str(exc)) from exc

    record_audit_event(
        db,
        organization_id=context.organization_id,
        action=audit_action,
        resource_type="ai_agent_execution",
        resource_id=resource_id or str(response.execution_id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={
            "execution_id": str(response.execution_id),
            "agents": response.selected_agents,
            "total_tokens": response.total_tokens,
        },
    )
    db.commit()
    return response


@ai_router.post("/analyze-event", response_model=OrchestratorResponse)
def analyze_event(
    payload: AnalyzeEventRequest,
    context: EventAIContext,
    db: Annotated[Session, Depends(get_db)],
) -> OrchestratorResponse:
    """Analyze a security event using the multi-agent Security Orchestrator."""
    if payload.event_id is None and not payload.event_data:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Either event_id or event_data must be provided",
        )

    if payload.event_id is not None:
        get_tenant_scoped_record(
            db,
            SecurityEvent,
            payload.event_id,
            context,
            resource_name="Security event",
        )

    orch_req = OrchestratorRequest(
        task_type="analyze_event",
        query=payload.question,
        event_id=payload.event_id,
        event_data=payload.event_data,
        llm_config=payload.llm_config,
    )
    return _run_orchestrator(
        db,
        context,
        orch_req,
        audit_action="ai.event.analyzed",
        resource_id=str(payload.event_id) if payload.event_id else "inline-event",
    )


@ai_router.post("/investigate-incident", response_model=OrchestratorResponse)
def investigate_incident(
    payload: InvestigateIncidentRequest,
    context: IncidentAIContext,
    db: Annotated[Session, Depends(get_db)],
) -> OrchestratorResponse:
    """Investigate a security incident with RAG and coordinated specialized agents."""
    get_tenant_scoped_record(
        db,
        SecurityIncident,
        payload.incident_id,
        context,
        resource_name="Security incident",
    )

    orch_req = OrchestratorRequest(
        task_type="investigate_incident",
        query=payload.question,
        incident_id=payload.incident_id,
        llm_config=payload.llm_config,
    )
    return _run_orchestrator(
        db,
        context,
        orch_req,
        audit_action="ai.incident.investigated",
        resource_id=str(payload.incident_id),
    )


@ai_router.post("/assistant/query", response_model=OrchestratorResponse)
def query_assistant(
    payload: AssistantQueryRequest,
    context: IncidentAIContext,
    db: Annotated[Session, Depends(get_db)],
) -> OrchestratorResponse:
    """Answer natural-language SOC analyst questions grounded in RAG and multi-agent analysis."""
    if payload.incident_id is not None:
        get_tenant_scoped_record(
            db,
            SecurityIncident,
            payload.incident_id,
            context,
            resource_name="Security incident",
        )
    if payload.event_id is not None:
        get_tenant_scoped_record(
            db,
            SecurityEvent,
            payload.event_id,
            context,
            resource_name="Security event",
        )

    orch_req = OrchestratorRequest(
        task_type="assistant_query",
        query=payload.question,
        incident_id=payload.incident_id,
        event_id=payload.event_id,
        conversation_history=payload.conversation_history,
        llm_config=payload.llm_config,
    )
    return _run_orchestrator(
        db,
        context,
        orch_req,
        audit_action="ai.assistant.queried",
        resource_id=str(payload.incident_id) if payload.incident_id else "assistant",
    )


def _get_or_create_ai_playbook(db: Session, context: TenantContext) -> ResponsePlaybook:
    """Return the tenant-scoped AI containment playbook, creating it if absent."""
    stmt = scope_query_to_tenant(
        select(ResponsePlaybook).where(ResponsePlaybook.name == "AI Recommended Containment Playbook"),
        ResponsePlaybook,
        context.organization_id,
    )
    playbook = db.execute(stmt).scalar_one_or_none()
    if playbook is not None:
        return playbook
    playbook = ResponsePlaybook(
        organization_id=context.organization_id,
        name="AI Recommended Containment Playbook",
        description="System-managed playbook for AI-recommended high-impact response actions.",
        trigger_type="ai_recommendation",
        steps_json=[{"step": "human_approval_gate", "requires_approval": True}],
        is_active=True,
        requires_approval=True,
        created_by_id=context.user_id,
    )
    db.add(playbook)
    db.flush()
    return playbook


@ai_router.post("/recommend-response", response_model=RecommendResponseResult)
def recommend_response(
    payload: RecommendResponseRequest,
    context: IncidentAIContext,
    db: Annotated[Session, Depends(get_db)],
) -> RecommendResponseResult:
    """Recommend response actions, validate AI outputs, and create approval_requests for high-impact actions."""
    if payload.incident_id is not None:
        get_tenant_scoped_record(
            db,
            SecurityIncident,
            payload.incident_id,
            context,
            resource_name="Security incident",
        )
    if payload.event_id is not None:
        get_tenant_scoped_record(
            db,
            SecurityEvent,
            payload.event_id,
            context,
            resource_name="Security event",
        )

    orch_req = OrchestratorRequest(
        task_type="recommend_response",
        query=payload.question,
        incident_id=payload.incident_id,
        event_id=payload.event_id,
        llm_config=payload.llm_config,
    )
    orch_res = _run_orchestrator(
        db,
        context,
        orch_req,
        audit_action="ai.response.recommended",
        resource_id=str(payload.incident_id or payload.event_id or "response-recommendation"),
    )

    combined_actions = list(dict.fromkeys([*orch_res.recommended_actions, *payload.proposed_actions]))
    try:
        validated = validate_ai_output_before_execution(
            summary=orch_res.summary,
            recommended_actions=combined_actions,
            confidence=orch_res.confidence,
            risk_score=orch_res.risk_score,
        )
    except OutputValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    created_approvals: list[ApprovalRequestSummary] = []
    if payload.create_approvals and validated.high_impact_actions:
        playbook = _get_or_create_ai_playbook(db, context)
        resp_exec = ResponseExecution(
            organization_id=context.organization_id,
            playbook_id=playbook.id,
            incident_id=payload.incident_id,
            triggered_by_id=context.user_id,
            status="awaiting_approval",
            execution_log=[
                {
                    "ai_execution_id": str(orch_res.execution_id),
                    "high_impact_actions": validated.high_impact_actions,
                }
            ],
        )
        db.add(resp_exec)
        db.flush()

        for action in validated.high_impact_actions:
            approval = ApprovalRequest(
                organization_id=context.organization_id,
                execution_id=resp_exec.id,
                requested_by_id=context.user_id,
                action_summary=action[:512],
                status="pending",
            )
            db.add(approval)
            db.flush()
            created_approvals.append(
                ApprovalRequestSummary(
                    id=approval.id,
                    execution_id=approval.execution_id,
                    action_summary=approval.action_summary,
                    status=approval.status,
                    requested_by_id=approval.requested_by_id,
                    created_at=approval.created_at,
                )
            )
        record_audit_event(
            db,
            organization_id=context.organization_id,
            action="ai.response.approval_requested",
            resource_type="approval_request",
            resource_id=str(resp_exec.id),
            outcome="success",
            actor_user_id=context.user_id,
            actor_email=context.email,
            actor_role=context.role,
            details={"approval_count": len(created_approvals)},
        )
        db.commit()

    return RecommendResponseResult(
        execution_id=orch_res.execution_id,
        status=orch_res.status,
        summary=validated.summary,
        risk_score=validated.risk_score,
        confidence=validated.confidence,
        validation_status="validated",
        recommended_actions=[item.action for item in validated.recommended_actions],
        high_impact_actions=validated.high_impact_actions,
        approval_requests=created_approvals,
        rag_citations=orch_res.rag_citations,
    )


@ai_router.get("/approvals", response_model=list[ApprovalRequestSummary])
def list_ai_approvals(
    context: IncidentAIContext,
    db: Annotated[Session, Depends(get_db)],
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> list[ApprovalRequestSummary]:
    """List tenant-scoped approval requests generated by AI response recommendations."""
    stmt = scope_query_to_tenant(
        select(ApprovalRequest),
        ApprovalRequest,
        context.organization_id,
    )
    if status_filter:
        stmt = stmt.where(ApprovalRequest.status == status_filter)
    stmt = stmt.order_by(ApprovalRequest.created_at.desc()).offset(offset).limit(limit)
    rows = db.execute(stmt).scalars().all()
    return [
        ApprovalRequestSummary(
            id=row.id,
            execution_id=row.execution_id,
            action_summary=row.action_summary,
            status=row.status,
            requested_by_id=row.requested_by_id,
            created_at=row.created_at,
        )
        for row in rows
    ]


@ai_router.post(
    "/generate-report",
    response_model=GenerateReportResponse,
    responses={
        200: {
            "description": "Generated report in JSON, CSV, or PDF format",
            "content": {
                "application/json": {},
                "text/csv": {},
                "application/pdf": {},
            },
        }
    },
)
def generate_report(
    payload: GenerateReportRequest,
    context: IncidentAIContext,
    db: Annotated[Session, Depends(get_db)],
) -> GenerateReportResponse | Response:
    """Generate a tenant-scoped AI security report with optional PDF or CSV export."""
    try:
        report = build_security_report(db, context, payload)
    except (PromptInjectionError, OutputValidationError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except ToolPermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except TimeoutError as exc:
        raise HTTPException(status_code=status.HTTP_504_GATEWAY_TIMEOUT, detail=str(exc)) from exc

    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="ai.report.generated",
        resource_type="ai_report",
        resource_id=str(report.report_id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"report_type": payload.report_type, "format": payload.format},
    )
    db.commit()

    if payload.format == "csv":
        return Response(
            content=export_report_csv(report),
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="sentinelx-{payload.report_type}-report.csv"'
            },
        )
    if payload.format == "pdf":
        return Response(
            content=export_report_pdf(report),
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="sentinelx-{payload.report_type}-report.pdf"'
            },
        )
    return report


def _extract_execution_budget_and_retries(row: AIAgentExecution) -> tuple[int, int, bool, int]:
    """Extract token_budget, retries_used, within_budget, and timeout_count from execution_logs."""
    token_budget = DEFAULT_INVESTIGATION_TOKEN_BUDGET
    retries_used = 0
    timeout_count = 0
    within_budget = row.total_tokens <= token_budget
    for entry in row.execution_logs or []:
        if not isinstance(entry, dict):
            continue
        event_name = entry.get("event")
        if event_name == "token_budget_summary":
            token_budget = int(entry.get("token_budget", token_budget))
            retries_used = int(entry.get("retries_used", retries_used))
            within_budget = bool(entry.get("within_budget", row.total_tokens <= token_budget))
        elif event_name == "agent_attempt_timed_out":
            timeout_count += 1
        elif event_name == "agent_attempt_started" and int(entry.get("attempt", 1)) > 1:
            retries_used = max(retries_used, int(entry.get("attempt", 1)) - 1)
    return token_budget, retries_used, within_budget, timeout_count


def _to_execution_summary(row: AIAgentExecution) -> AgentExecutionSummary:
    token_budget, retries_used, within_budget, _ = _extract_execution_budget_and_retries(row)
    return AgentExecutionSummary(
        id=row.id,
        incident_id=row.incident_id,
        triggered_by_id=row.triggered_by_id,
        agent_name=row.agent_name,
        model_name=row.model_name,
        status=row.status,
        prompt_tokens=row.prompt_tokens,
        completion_tokens=row.completion_tokens,
        total_tokens=row.total_tokens,
        execution_time_ms=row.execution_time_ms,
        input_summary=row.input_summary,
        output_summary=row.output_summary,
        execution_logs=row.execution_logs,
        error_message=row.error_message,
        started_at=row.started_at,
        completed_at=row.completed_at,
        token_budget=token_budget,
        retries_used=retries_used,
        within_budget=within_budget,
    )


@ai_router.get("/reliability", response_model=AIReliabilityMetricsResponse)
def get_ai_reliability_metrics(
    context: IncidentAIContext,
    db: Annotated[Session, Depends(get_db)],
) -> AIReliabilityMetricsResponse:
    """Return tenant-scoped AI agent reliability, retry/timeout, latency, and token budget metrics."""
    rows = (
        db.execute(
            scope_query_to_tenant(
                select(AIAgentExecution),
                AIAgentExecution,
                context.organization_id,
            )
        )
        .scalars()
        .all()
    )

    total = len(rows)
    completed = 0
    failed = 0
    timed_out = 0
    blocked = 0
    total_retries = 0
    timeout_events = 0
    total_tokens = 0
    total_time_ms = 0
    within_budget_count = 0
    grouped: dict[str, list[tuple[AIAgentExecution, int, bool, int]]] = {}

    for row in rows:
        _budget, retries_used, within_budget, t_count = _extract_execution_budget_and_retries(row)
        if row.status == "completed":
            completed += 1
        elif row.status == "timed_out":
            timed_out += 1
        elif row.status == "blocked":
            blocked += 1
        else:
            failed += 1
        total_retries += retries_used
        timeout_events += t_count
        total_tokens += row.total_tokens
        total_time_ms += row.execution_time_ms
        if within_budget:
            within_budget_count += 1
        grouped.setdefault(row.agent_name, []).append((row, retries_used, within_budget, t_count))

    by_agent: list[AgentReliabilityBreakdown] = []
    for name, items in sorted(grouped.items()):
        a_total = len(items)
        a_comp = sum(1 for r, _, _, _ in items if r.status == "completed")
        a_to = sum(1 for r, _, _, _ in items if r.status == "timed_out")
        a_blk = sum(1 for r, _, _, _ in items if r.status == "blocked")
        a_fail = a_total - a_comp - a_to - a_blk
        a_retries = sum(rt for _, rt, _, _ in items)
        a_touts = sum(tc for _, _, _, tc in items)
        a_tokens = sum(r.total_tokens for r, _, _, _ in items)
        a_ms = sum(r.execution_time_ms for r, _, _, _ in items)
        by_agent.append(
            AgentReliabilityBreakdown(
                agent_name=name,
                total_executions=a_total,
                completed_count=a_comp,
                failed_count=a_fail,
                timed_out_count=a_to,
                blocked_count=a_blk,
                success_rate=round((a_comp / a_total) * 100.0, 2) if a_total else 0.0,
                total_retries=a_retries,
                timeout_count=a_touts,
                total_tokens=a_tokens,
                avg_tokens_per_run=round(a_tokens / a_total, 2) if a_total else 0.0,
                avg_execution_time_ms=round(a_ms / a_total, 2) if a_total else 0.0,
            )
        )

    return AIReliabilityMetricsResponse(
        organization_id=context.organization_id,
        total_executions=total,
        completed_count=completed,
        failed_count=failed,
        timed_out_count=timed_out,
        blocked_count=blocked,
        success_rate=round((completed / total) * 100.0, 2) if total else 0.0,
        total_retries=total_retries,
        timeout_count=timeout_events,
        total_tokens=total_tokens,
        avg_tokens_per_run=round(total_tokens / total, 2) if total else 0.0,
        avg_execution_time_ms=round(total_time_ms / total, 2) if total else 0.0,
        default_token_budget=DEFAULT_INVESTIGATION_TOKEN_BUDGET,
        budget_compliance_rate=round((within_budget_count / total) * 100.0, 2) if total else 100.0,
        by_agent=by_agent,
    )


@ai_router.get("/executions", response_model=list[AgentExecutionSummary])
def list_ai_executions(
    context: IncidentAIContext,
    db: Annotated[Session, Depends(get_db)],
    agent_name: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> list[AgentExecutionSummary]:
    """List tenant-scoped AI agent execution logs and token telemetry."""
    stmt = scope_query_to_tenant(
        select(AIAgentExecution),
        AIAgentExecution,
        context.organization_id,
    )
    if agent_name:
        stmt = stmt.where(AIAgentExecution.agent_name == agent_name)
    if status_filter:
        stmt = stmt.where(AIAgentExecution.status == status_filter)
    stmt = stmt.order_by(AIAgentExecution.created_at.desc()).offset(offset).limit(limit)

    rows = db.execute(stmt).scalars().all()
    return [_to_execution_summary(row) for row in rows]


@ai_router.get("/executions/{execution_id}", response_model=AgentExecutionSummary)
def get_ai_execution(
    execution_id: uuid.UUID,
    context: IncidentAIContext,
    db: Annotated[Session, Depends(get_db)],
) -> AgentExecutionSummary:
    """Return a single tenant-scoped AI agent execution record."""
    row = get_tenant_scoped_record(
        db,
        AIAgentExecution,
        execution_id,
        context,
        resource_name="AI execution record",
    )
    return _to_execution_summary(row)


@ai_router.get("/rag/documents", response_model=list[RagDocumentResponse])
def list_rag_documents(
    context: IncidentAIContext,
    db: Annotated[Session, Depends(get_db)],
    source_type: str | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> list[RagDocumentResponse]:
    """List tenant-scoped RAG knowledge documents."""
    ensure_default_security_policies(db, context.organization_id)
    db.commit()
    stmt = scope_query_to_tenant(
        select(AIKnowledgeDocument),
        AIKnowledgeDocument,
        context.organization_id,
    )
    if source_type:
        stmt = stmt.where(AIKnowledgeDocument.source_type == source_type)
    rows = (
        db.execute(stmt.order_by(AIKnowledgeDocument.created_at.desc()).offset(offset).limit(limit))
        .scalars()
        .all()
    )
    return [
        RagDocumentResponse(
            id=row.id,
            source_type=row.source_type,
            source_id=row.source_id,
            title=row.title,
            content=row.content,
            metadata_json=row.metadata_json,
            created_at=row.created_at,
            updated_at=row.updated_at,
        )
        for row in rows
    ]


@ai_router.post("/rag/documents", response_model=RagDocumentResponse, status_code=status.HTTP_201_CREATED)
def create_rag_document(
    payload: RagDocumentCreateRequest,
    context: IncidentWriteAIContext,
    db: Annotated[Session, Depends(get_db)],
) -> RagDocumentResponse:
    """Add or update an approved security policy or documentation record for RAG."""
    try:
        clean_title = sanitize_ai_input(payload.title, reject_on_injection=True)
        clean_content = sanitize_ai_input(payload.content, reject_on_injection=True)
    except PromptInjectionError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    doc = upsert_knowledge_document(
        db,
        organization_id=context.organization_id,
        source_type=payload.source_type,
        source_id=payload.source_id,
        title=clean_title,
        content=clean_content,
        metadata=payload.metadata,
    )
    db.commit()
    db.refresh(doc)
    return RagDocumentResponse(
        id=doc.id,
        source_type=doc.source_type,
        source_id=doc.source_id,
        title=doc.title,
        content=doc.content,
        metadata_json=doc.metadata_json,
        created_at=doc.created_at,
        updated_at=doc.updated_at,
    )
