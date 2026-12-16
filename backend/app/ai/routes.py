from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai.models import AIAgentExecution, AIKnowledgeDocument
from app.ai.orchestrator import (
    LLMProviderConfig,
    OrchestratorRequest,
    OrchestratorResponse,
    SecurityOrchestratorAgent,
)
from app.ai.permissions import PromptInjectionError, ToolPermissionError
from app.ai.rag import ensure_default_security_policies, upsert_knowledge_document
from app.audit.logger import record_audit_event
from app.auth.models import TenantContext
from app.auth.rbac import require_permissions
from app.auth.tenants import get_tenant_scoped_record, scope_query_to_tenant
from app.database import get_db
from app.events.models import SecurityEvent
from app.incidents.models import SecurityIncident

ai_router = APIRouter(prefix="/ai", tags=["ai"])

EventAIContext = Annotated[TenantContext, Depends(require_permissions("events:read"))]
IncidentAIContext = Annotated[TenantContext, Depends(require_permissions("incidents:read"))]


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
    except PromptInjectionError as exc:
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


@ai_router.get("/executions", response_model=list[AgentExecutionSummary])
def list_ai_executions(
    context: IncidentAIContext,
    db: Annotated[Session, Depends(get_db)],
    agent_name: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=25, ge=1, le=100),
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
    stmt = stmt.order_by(AIAgentExecution.created_at.desc()).limit(limit)

    rows = db.execute(stmt).scalars().all()
    return [
        AgentExecutionSummary(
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
        )
        for row in rows
    ]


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
    )


@ai_router.get("/rag/documents", response_model=list[RagDocumentResponse])
def list_rag_documents(
    context: IncidentAIContext,
    db: Annotated[Session, Depends(get_db)],
) -> list[RagDocumentResponse]:
    """List tenant-scoped RAG knowledge documents."""
    ensure_default_security_policies(db, context.organization_id)
    db.commit()
    rows = db.execute(
        scope_query_to_tenant(
            select(AIKnowledgeDocument).order_by(AIKnowledgeDocument.created_at.desc()),
            AIKnowledgeDocument,
            context.organization_id,
        )
    ).scalars().all()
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
    context: IncidentAIContext,
    db: Annotated[Session, Depends(get_db)],
) -> RagDocumentResponse:
    """Add or update an approved security policy or documentation record for RAG."""
    doc = upsert_knowledge_document(
        db,
        organization_id=context.organization_id,
        source_type=payload.source_type,
        source_id=payload.source_id,
        title=payload.title,
        content=payload.content,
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
