from __future__ import annotations

from typing import Any, Protocol
import uuid

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai.permissions import authorize_tool_call
from app.ai.rag import RagDocumentMatch
from app.assets.models import Asset
from app.auth.models import TenantContext, scope_query_to_tenant
from app.detection.alerts import SecurityAlert
from app.events.models import SecurityEvent
from app.incidents.models import IncidentEvent, SecurityIncident
from app.threat_intel.models import ThreatIndicator
from app.vulnerabilities.models import AssetVulnerability, Vulnerability


class LLMGenerationResult(BaseModel):
    """Structured result from an LLM provider invocation."""

    text: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    model_name: str = "sentinelx-deterministic-v1"


class LLMProvider(Protocol):
    """Protocol for configurable LLM providers."""

    provider_name: str
    model_name: str

    def generate(self, *, system_prompt: str, user_prompt: str, context_data: dict[str, Any]) -> LLMGenerationResult:
        """Generate a completion for the given prompt and context."""
        ...


class AgentInput(BaseModel):
    """Structured input schema passed to specialized security agents."""

    task: str
    query: str
    organization_id: uuid.UUID
    user_id: uuid.UUID
    incident_id: uuid.UUID | None = None
    event_id: uuid.UUID | None = None
    event_data: dict[str, Any] = Field(default_factory=dict)
    rag_matches: list[RagDocumentMatch] = Field(default_factory=list)
    conversation_history: list[dict[str, str]] = Field(default_factory=list)


class AgentOutput(BaseModel):
    """Structured output schema returned by specialized security agents."""

    agent_name: str
    status: str = "completed"
    summary: str
    findings: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    confidence: float = Field(default=0.85, ge=0.0, le=1.0)
    risk_score: int = Field(default=0, ge=0, le=100)
    citations: list[str] = Field(default_factory=list)
    structured_data: dict[str, Any] = Field(default_factory=dict)
    tool_calls_used: list[str] = Field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0


SEVERITY_SCORE = {
    "critical": 95,
    "high": 78,
    "medium": 52,
    "low": 25,
    "info": 10,
}


class BaseSecurityAgent:
    """Base class for specialized SOC multi-agent workers."""

    name: str = "base_agent"
    description: str = "Base security agent"

    def _invoke_tool(
        self,
        tool_name: str,
        context: TenantContext,
        used_tools: list[str],
    ) -> None:
        authorize_tool_call(self.name, tool_name, context)
        if tool_name not in used_tools:
            used_tools.append(tool_name)

    def execute(
        self,
        db: Session,
        context: TenantContext,
        agent_input: AgentInput,
        llm_provider: LLMProvider,
    ) -> AgentOutput:
        raise NotImplementedError


class ThreatDetectionAgent(BaseSecurityAgent):
    name = "threat_detection"
    description = "Analyzes security events, detection rules, and suspicious activity."

    def execute(
        self,
        db: Session,
        context: TenantContext,
        agent_input: AgentInput,
        llm_provider: LLMProvider,
    ) -> AgentOutput:
        used_tools: list[str] = []
        self._invoke_tool("event.read", context, used_tools)
        self._invoke_tool("alert.read", context, used_tools)

        findings: list[str] = []
        max_score = 20

        if agent_input.event_id:
            event = db.execute(
                scope_query_to_tenant(
                    select(SecurityEvent).where(SecurityEvent.id == agent_input.event_id),
                    SecurityEvent,
                    context.organization_id,
                )
            ).scalar_one_or_none()
            if event:
                actor = (event.normalized_payload or {}).get("actor", "n/a")
                findings.append(
                    f"Analyzed event {event.event_type} (severity={event.severity}, "
                    f"source_ip={event.source_ip or 'n/a'}, actor={actor})."
                )
                max_score = max(max_score, SEVERITY_SCORE.get(event.severity, 30))
        elif agent_input.event_data:
            ev_type = str(agent_input.event_data.get("event_type", "unknown_event"))
            sev = str(agent_input.event_data.get("severity", "medium")).lower()
            src_ip = agent_input.event_data.get("source_ip", "n/a")
            findings.append(f"Inline event {ev_type} (severity={sev}, source_ip={src_ip}) evaluated.")
            max_score = max(max_score, SEVERITY_SCORE.get(sev, 40))

        recent_alerts = db.execute(
            scope_query_to_tenant(
                select(SecurityAlert).order_by(SecurityAlert.created_at.desc()).limit(5),
                SecurityAlert,
                context.organization_id,
            )
        ).scalars().all()
        for alert in recent_alerts:
            findings.append(f"Alert [{alert.severity}] {alert.title} (technique={alert.technique}).")
            max_score = max(max_score, SEVERITY_SCORE.get(alert.severity, 40))

        if not findings:
            findings.append("No anomalous detection alerts matched in the current tenant window.")

        llm_res = llm_provider.generate(
            system_prompt="You are the Threat Detection Agent.",
            user_prompt=agent_input.query,
            context_data={"findings": findings, "risk_score": max_score},
        )
        return AgentOutput(
            agent_name=self.name,
            summary=llm_res.text,
            findings=findings,
            recommendations=["Correlate repeated failed_login or brute_force events by source IP."],
            confidence=0.88,
            risk_score=max_score,
            citations=[m.document_id for m in agent_input.rag_matches[:2]],
            structured_data={"alert_count": len(recent_alerts)},
            tool_calls_used=used_tools,
            prompt_tokens=llm_res.prompt_tokens,
            completion_tokens=llm_res.completion_tokens,
            total_tokens=llm_res.total_tokens,
        )


class IncidentInvestigationAgent(BaseSecurityAgent):
    name = "incident_investigation"
    description = "Investigates security incidents, correlated events, and timelines."

    def execute(
        self,
        db: Session,
        context: TenantContext,
        agent_input: AgentInput,
        llm_provider: LLMProvider,
    ) -> AgentOutput:
        used_tools: list[str] = []
        self._invoke_tool("incident.read", context, used_tools)
        self._invoke_tool("event.read", context, used_tools)

        findings: list[str] = []
        structured: dict[str, Any] = {}
        risk_score = 35

        incident: SecurityIncident | None = None
        if agent_input.incident_id:
            incident = db.execute(
                scope_query_to_tenant(
                    select(SecurityIncident).where(SecurityIncident.id == agent_input.incident_id),
                    SecurityIncident,
                    context.organization_id,
                )
            ).scalar_one_or_none()
        else:
            incident = db.execute(
                scope_query_to_tenant(
                    select(SecurityIncident).order_by(SecurityIncident.created_at.desc()).limit(1),
                    SecurityIncident,
                    context.organization_id,
                )
            ).scalar_one_or_none()

        if incident:
            linked_events = db.execute(
                scope_query_to_tenant(
                    select(SecurityEvent)
                    .join(IncidentEvent, IncidentEvent.event_id == SecurityEvent.id)
                    .where(IncidentEvent.incident_id == incident.id),
                    SecurityEvent,
                    context.organization_id,
                )
            ).scalars().all()
            findings.append(
                f"Incident {incident.incident_number} ('{incident.title}') is {incident.status} "
                f"with severity={incident.severity}, priority={incident.priority}, "
                f"and {len(linked_events)} correlated event(s)."
            )
            for ev in linked_events[:5]:
                actor = (ev.normalized_payload or {}).get("actor", "n/a")
                findings.append(
                    f"Correlated event: {ev.event_type} from {ev.source_ip or 'unknown'} "
                    f"(actor={actor}, severity={ev.severity})."
                )
            risk_score = SEVERITY_SCORE.get(incident.severity, 50)
            structured = {
                "incident_number": incident.incident_number,
                "status": incident.status,
                "severity": incident.severity,
                "correlated_events": len(linked_events),
            }
        else:
            findings.append("No active security incident found for the tenant.")

        llm_res = llm_provider.generate(
            system_prompt="You are the Incident Investigation Agent.",
            user_prompt=agent_input.query,
            context_data={"findings": findings, "incident": structured},
        )
        return AgentOutput(
            agent_name=self.name,
            summary=llm_res.text,
            findings=findings,
            recommendations=[
                "Preserve forensic evidence and verify all correlated source IPs and actors.",
                "Document root cause analysis before moving incident to resolved.",
            ],
            confidence=0.9,
            risk_score=risk_score,
            citations=[m.document_id for m in agent_input.rag_matches if m.source_type == "incident"][:3],
            structured_data=structured,
            tool_calls_used=used_tools,
            prompt_tokens=llm_res.prompt_tokens,
            completion_tokens=llm_res.completion_tokens,
            total_tokens=llm_res.total_tokens,
        )


class VulnerabilityIntelligenceAgent(BaseSecurityAgent):
    name = "vulnerability_intelligence"
    description = "Assesses CVEs, CVSS scores, and remediation priorities."

    def execute(
        self,
        db: Session,
        context: TenantContext,
        agent_input: AgentInput,
        llm_provider: LLMProvider,
    ) -> AgentOutput:
        used_tools: list[str] = []
        self._invoke_tool("vulnerability.read", context, used_tools)
        self._invoke_tool("asset.read", context, used_tools)

        rows = db.execute(
            scope_query_to_tenant(
                select(AssetVulnerability, Vulnerability, Asset)
                .join(Vulnerability, Vulnerability.id == AssetVulnerability.vulnerability_id)
                .join(Asset, Asset.id == AssetVulnerability.asset_id)
                .order_by(Vulnerability.cvss_score.desc())
                .limit(5),
                AssetVulnerability,
                context.organization_id,
            )
        ).all()

        findings: list[str] = []
        max_score = 20
        for av, vuln, asset in rows:
            findings.append(
                f"{vuln.cve_id} (CVSS {vuln.cvss_score}, {vuln.severity}) on asset '{asset.hostname}' "
                f"(status={av.status})."
            )
            max_score = max(max_score, min(100, int((vuln.cvss_score or 0.0) * 10)))

        if not findings:
            findings.append("No open asset vulnerabilities recorded for this tenant.")

        llm_res = llm_provider.generate(
            system_prompt="You are the Vulnerability Intelligence Agent.",
            user_prompt=agent_input.query,
            context_data={"findings": findings},
        )
        return AgentOutput(
            agent_name=self.name,
            summary=llm_res.text,
            findings=findings,
            recommendations=["Prioritize patching CVSS >= 9.0 vulnerabilities on critical-tier assets."],
            confidence=0.87,
            risk_score=max_score,
            citations=[m.document_id for m in agent_input.rag_matches if m.source_type == "vulnerability"][:3],
            structured_data={"vulnerability_count": len(rows)},
            tool_calls_used=used_tools,
            prompt_tokens=llm_res.prompt_tokens,
            completion_tokens=llm_res.completion_tokens,
            total_tokens=llm_res.total_tokens,
        )


class ThreatIntelligenceAgent(BaseSecurityAgent):
    name = "threat_intelligence"
    description = "Correlates IOCs against tenant threat intelligence feeds."

    def execute(
        self,
        db: Session,
        context: TenantContext,
        agent_input: AgentInput,
        llm_provider: LLMProvider,
    ) -> AgentOutput:
        used_tools: list[str] = []
        self._invoke_tool("threat_intel.read", context, used_tools)

        indicators = db.execute(
            scope_query_to_tenant(
                select(ThreatIndicator).order_by(ThreatIndicator.confidence_score.desc()).limit(5),
                ThreatIndicator,
                context.organization_id,
            )
        ).scalars().all()

        findings = [
            f"Threat indicator {ind.indicator_type}={ind.value} "
            f"(severity={ind.severity}, confidence={ind.confidence_score})."
            for ind in indicators
        ] or ["No matching external threat intelligence indicators in tenant store."]

        max_score = max((SEVERITY_SCORE.get(i.severity, 40) for i in indicators), default=25)
        llm_res = llm_provider.generate(
            system_prompt="You are the Threat Intelligence Agent.",
            user_prompt=agent_input.query,
            context_data={"findings": findings},
        )
        return AgentOutput(
            agent_name=self.name,
            summary=llm_res.text,
            findings=findings,
            recommendations=["Block high-confidence malicious IOCs at perimeter controls."],
            confidence=0.84,
            risk_score=max_score,
            structured_data={"indicator_count": len(indicators)},
            tool_calls_used=used_tools,
            prompt_tokens=llm_res.prompt_tokens,
            completion_tokens=llm_res.completion_tokens,
            total_tokens=llm_res.total_tokens,
        )


class RiskAssessmentAgent(BaseSecurityAgent):
    name = "risk_assessment"
    description = "Evaluates overall security impact and risk posture."

    def execute(
        self,
        db: Session,
        context: TenantContext,
        agent_input: AgentInput,
        llm_provider: LLMProvider,
    ) -> AgentOutput:
        used_tools: list[str] = []
        self._invoke_tool("risk.score", context, used_tools)
        self._invoke_tool("rag.search", context, used_tools)

        base_score = 45
        for match in agent_input.rag_matches:
            sev = str(match.metadata.get("severity", "")).lower()
            if sev in SEVERITY_SCORE:
                base_score = max(base_score, SEVERITY_SCORE[sev])

        findings = [
            f"Computed composite risk score {base_score}/100 based on {len(agent_input.rag_matches)} retrieved records."
        ]
        llm_res = llm_provider.generate(
            system_prompt="You are the Risk Assessment Agent.",
            user_prompt=agent_input.query,
            context_data={"findings": findings, "risk_score": base_score},
        )
        return AgentOutput(
            agent_name=self.name,
            summary=llm_res.text,
            findings=findings,
            recommendations=["Escalate P1/critical risk items to incident commander immediately."],
            confidence=0.86,
            risk_score=base_score,
            tool_calls_used=used_tools,
            prompt_tokens=llm_res.prompt_tokens,
            completion_tokens=llm_res.completion_tokens,
            total_tokens=llm_res.total_tokens,
        )


class ResponseRecommendationAgent(BaseSecurityAgent):
    name = "response_recommendation"
    description = "Recommends containment, eradication, and recovery actions."

    def execute(
        self,
        db: Session,
        context: TenantContext,
        agent_input: AgentInput,
        llm_provider: LLMProvider,
    ) -> AgentOutput:
        used_tools: list[str] = []
        self._invoke_tool("playbook.suggest", context, used_tools)
        self._invoke_tool("rag.search", context, used_tools)

        recommendations = [
            "Isolate affected host or block offending source IP after analyst confirmation.",
            "Revoke compromised user sessions and enforce MFA reset.",
            "Patch exposed critical vulnerabilities and verify via follow-up scan.",
        ]
        llm_res = llm_provider.generate(
            system_prompt="You are the Response Recommendation Agent.",
            user_prompt=agent_input.query,
            context_data={"recommendations": recommendations},
        )
        return AgentOutput(
            agent_name=self.name,
            summary=llm_res.text,
            findings=["Generated policy-aligned containment and remediation playbook."],
            recommendations=recommendations,
            confidence=0.89,
            risk_score=50,
            citations=[m.document_id for m in agent_input.rag_matches if m.source_type == "policy"][:2],
            tool_calls_used=used_tools,
            prompt_tokens=llm_res.prompt_tokens,
            completion_tokens=llm_res.completion_tokens,
            total_tokens=llm_res.total_tokens,
        )


class ComplianceAgent(BaseSecurityAgent):
    name = "compliance"
    description = "Validates alignment with security policies and audit requirements."

    def execute(
        self,
        db: Session,
        context: TenantContext,
        agent_input: AgentInput,
        llm_provider: LLMProvider,
    ) -> AgentOutput:
        used_tools: list[str] = []
        self._invoke_tool("policy.read", context, used_tools)
        self._invoke_tool("rag.search", context, used_tools)

        policy_matches = [m for m in agent_input.rag_matches if m.source_type in {"policy", "documentation"}]
        findings = [
            f"Evaluated against {len(policy_matches)} approved policy/runbook document(s)."
        ]
        for pol in policy_matches[:3]:
            findings.append(f"Policy reference: {pol.title} ({pol.source_id or pol.document_id}).")

        llm_res = llm_provider.generate(
            system_prompt="You are the Compliance Agent.",
            user_prompt=agent_input.query,
            context_data={"findings": findings},
        )
        return AgentOutput(
            agent_name=self.name,
            summary=llm_res.text,
            findings=findings,
            recommendations=["Maintain immutable audit log chain and SLA tracking for all actions."],
            confidence=0.91,
            risk_score=30,
            citations=[p.document_id for p in policy_matches],
            tool_calls_used=used_tools,
            prompt_tokens=llm_res.prompt_tokens,
            completion_tokens=llm_res.completion_tokens,
            total_tokens=llm_res.total_tokens,
        )


class ReportingAgent(BaseSecurityAgent):
    name = "reporting"
    description = "Compiles executive and technical security investigation reports."

    def execute(
        self,
        db: Session,
        context: TenantContext,
        agent_input: AgentInput,
        llm_provider: LLMProvider,
    ) -> AgentOutput:
        used_tools: list[str] = []
        self._invoke_tool("report.generate", context, used_tools)
        self._invoke_tool("rag.search", context, used_tools)

        findings = [
            f"Compiled structured report grounded in {len(agent_input.rag_matches)} RAG source(s)."
        ]
        llm_res = llm_provider.generate(
            system_prompt="You are the Reporting Agent.",
            user_prompt=agent_input.query,
            context_data={"findings": findings},
        )
        return AgentOutput(
            agent_name=self.name,
            summary=llm_res.text,
            findings=findings,
            recommendations=["Share investigation report with SOC lead and attach to incident record."],
            confidence=0.9,
            risk_score=40,
            citations=[m.document_id for m in agent_input.rag_matches[:4]],
            tool_calls_used=used_tools,
            prompt_tokens=llm_res.prompt_tokens,
            completion_tokens=llm_res.completion_tokens,
            total_tokens=llm_res.total_tokens,
        )


AGENT_REGISTRY: dict[str, BaseSecurityAgent] = {
    "threat_detection": ThreatDetectionAgent(),
    "incident_investigation": IncidentInvestigationAgent(),
    "vulnerability_intelligence": VulnerabilityIntelligenceAgent(),
    "threat_intelligence": ThreatIntelligenceAgent(),
    "risk_assessment": RiskAssessmentAgent(),
    "response_recommendation": ResponseRecommendationAgent(),
    "compliance": ComplianceAgent(),
    "reporting": ReportingAgent(),
}
