from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from datetime import UTC, datetime
import json
import os
import time
from typing import Any, Literal
import urllib.request
import uuid

from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.ai.agents import AGENT_REGISTRY, AgentInput, AgentOutput, BaseSecurityAgent, LLMGenerationResult, LLMProvider
from app.ai.models import AIAgentExecution
from app.ai.permissions import PromptInjectionError, ToolPermissionError, authorize_tool_call, sanitize_ai_input
from app.ai.rag import RagDocumentMatch, retrieve_rag_context
from app.ai.safety import (
    OutputValidationError,
    sanitize_untrusted_dict,
    sanitize_untrusted_text,
    validate_ai_output_before_execution,
)
from app.auth.models import TenantContext


class LLMProviderConfig(BaseModel):
    """Configuration for the LLM provider used by the orchestrator and agents."""

    provider: Literal["deterministic", "openai", "anthropic", "ollama"] = "deterministic"
    model_name: str = "sentinelx-secops-v1"
    timeout_seconds: float = Field(default=15.0, gt=0.05, le=120.0)
    max_retries: int = Field(default=2, ge=0, le=5)
    temperature: float = Field(default=0.1, ge=0.0, le=1.0)


def _estimate_tokens(text: str) -> int:
    if not text:
        return 0
    return max(1, (len(text.split()) * 4) // 3)


class DeterministicSecurityLLMProvider:
    """Offline-safe deterministic provider grounded in structured SOC context."""

    def __init__(self, model_name: str = "sentinelx-secops-v1") -> None:
        self.provider_name = "deterministic"
        self.model_name = model_name

    def generate(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        context_data: dict[str, Any],
    ) -> LLMGenerationResult:
        prompt_text = f"{system_prompt}\n{user_prompt}\n{json.dumps(context_data, default=str)}"
        findings = context_data.get("findings") or []
        recommendations = context_data.get("recommendations") or []
        parts: list[str] = []
        if findings:
            parts.append(" ".join(str(item) for item in findings[:4]))
        if recommendations:
            parts.append("Recommended actions: " + "; ".join(str(item) for item in recommendations[:3]))
        if not parts:
            parts.append(f"Processed query '{user_prompt[:120]}' using {system_prompt}")
        output_text = " ".join(parts)

        p_tok = _estimate_tokens(prompt_text)
        c_tok = _estimate_tokens(output_text)
        return LLMGenerationResult(
            text=output_text,
            prompt_tokens=p_tok,
            completion_tokens=c_tok,
            total_tokens=p_tok + c_tok,
            model_name=self.model_name,
        )


class ConfigurableHTTPProxyLLMProvider:
    """HTTP provider for external OpenAI/Anthropic/Ollama compatible endpoints."""

    def __init__(self, config: LLMProviderConfig) -> None:
        self.provider_name = config.provider
        self.model_name = config.model_name
        self.timeout_seconds = config.timeout_seconds
        self.temperature = config.temperature

    def generate(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        context_data: dict[str, Any],
    ) -> LLMGenerationResult:
        endpoint = os.environ.get("SENTINELX_LLM_ENDPOINT", "").strip()
        api_key = os.environ.get("SENTINELX_LLM_API_KEY", "").strip()
        if not endpoint:
            # Fall back to deterministic synthesis when external endpoint is not provisioned
            fallback = DeterministicSecurityLLMProvider(model_name=self.model_name)
            return fallback.generate(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                context_data=context_data,
            )

        payload = json.dumps(
            {
                "model": self.model_name,
                "temperature": self.temperature,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {
                        "role": "user",
                        "content": f"{user_prompt}\nContext: {json.dumps(context_data, default=str)}",
                    },
                ],
            }
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        req = urllib.request.Request(endpoint, data=payload, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:  # noqa: S310
            body = json.loads(resp.read().decode("utf-8"))

        text = (
            body.get("choices", [{}])[0].get("message", {}).get("content")
            or body.get("response")
            or ""
        )
        usage = body.get("usage", {})
        p_tok = int(usage.get("prompt_tokens", _estimate_tokens(user_prompt)))
        c_tok = int(usage.get("completion_tokens", _estimate_tokens(text)))
        return LLMGenerationResult(
            text=text,
            prompt_tokens=p_tok,
            completion_tokens=c_tok,
            total_tokens=p_tok + c_tok,
            model_name=self.model_name,
        )


class LangChainSecurityLLMProvider:
    """LangChain-backed LLM provider adapter for configurable OpenAI/Anthropic/Ollama endpoints."""

    def __init__(self, config: LLMProviderConfig) -> None:
        self.provider_name = config.provider
        self.model_name = config.model_name
        self.timeout_seconds = config.timeout_seconds
        self.temperature = config.temperature
        self._http_fallback = ConfigurableHTTPProxyLLMProvider(config)

    def generate(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        context_data: dict[str, Any],
    ) -> LLMGenerationResult:
        try:
            from langchain_core.messages import HumanMessage, SystemMessage
            from langchain_core.runnables import RunnableLambda
        except ImportError:
            return self._http_fallback.generate(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                context_data=context_data,
            )

        def _invoke(messages: list[Any]) -> LLMGenerationResult:
            sys_text = str(messages[0].content)
            usr_text = str(messages[1].content)
            return self._http_fallback.generate(
                system_prompt=sys_text,
                user_prompt=usr_text,
                context_data=context_data,
            )

        chain = RunnableLambda(_invoke)
        return chain.invoke([SystemMessage(content=system_prompt), HumanMessage(content=user_prompt)])


def create_llm_provider(config: LLMProviderConfig) -> LLMProvider:
    """Instantiate the configured LLM provider."""
    if config.provider == "deterministic":
        return DeterministicSecurityLLMProvider(model_name=config.model_name)
    return LangChainSecurityLLMProvider(config)


DEFAULT_INVESTIGATION_TOKEN_BUDGET = 4096


class OrchestratorRequest(BaseModel):
    """Structured input to the central Security Orchestrator Agent."""

    task_type: Literal[
        "assistant_query",
        "analyze_event",
        "investigate_incident",
        "recommend_response",
    ] = "assistant_query"
    query: str = Field(min_length=1, max_length=4000)
    incident_id: uuid.UUID | None = None
    event_id: uuid.UUID | None = None
    event_data: dict[str, Any] = Field(default_factory=dict)
    requested_agents: list[str] | None = None
    conversation_history: list[dict[str, str]] = Field(default_factory=list)
    llm_config: LLMProviderConfig = Field(default_factory=LLMProviderConfig)
    token_budget: int = Field(default=DEFAULT_INVESTIGATION_TOKEN_BUDGET, ge=256, le=64000)


class OrchestratorResponse(BaseModel):
    """Structured output returned by the central Security Orchestrator Agent."""

    execution_id: uuid.UUID
    status: str
    answer: str
    summary: str
    selected_agents: list[str]
    agent_outputs: list[AgentOutput]
    rag_citations: list[RagDocumentMatch]
    recommended_actions: list[str]
    confidence: float
    risk_score: int
    provider: str
    model_name: str
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    execution_time_ms: int
    retries_used: int
    token_budget: int = DEFAULT_INVESTIGATION_TOKEN_BUDGET
    budget_utilization: float = 0.0
    within_budget: bool = True
    execution_logs: list[dict[str, Any]]
    error_message: str | None = None


class SecurityOrchestratorAgent:
    """Coordinates specialized security agents with RAG, permissions, retries, timeouts, and telemetry."""

    name = "security_orchestrator"

    def __init__(self, registry: dict[str, BaseSecurityAgent] | None = None) -> None:
        self.registry = registry if registry is not None else AGENT_REGISTRY

    def select_agents(self, request: OrchestratorRequest) -> list[str]:
        """Select specialized agents based on task type and query intent."""
        if request.requested_agents:
            return [name for name in request.requested_agents if name in self.registry]

        if request.task_type == "analyze_event":
            return [
                "threat_detection",
                "threat_intelligence",
                "risk_assessment",
                "response_recommendation",
            ]
        if request.task_type == "investigate_incident":
            return [
                "incident_investigation",
                "threat_detection",
                "vulnerability_intelligence",
                "risk_assessment",
                "response_recommendation",
                "compliance",
                "reporting",
            ]
        if request.task_type == "recommend_response":
            return [
                "response_recommendation",
                "risk_assessment",
                "compliance",
            ]

        q = request.query.lower()
        selected: list[str] = []
        if any(k in q for k in ("incident", "summarize", "summary", "investigation", "report", "timeline")):
            selected.append("incident_investigation")
        if any(k in q for k in ("login", "suspicious", "brute", "event", "alert", "anomaly")):
            selected.append("threat_detection")
        if any(k in q for k in ("cve", "vulnerab", "remediation", "patch", "cvss", "sla")):
            selected.append("vulnerability_intelligence")
        if any(k in q for k in ("threat", "ioc", "indicator", "malicious", "ip")):
            selected.append("threat_intelligence")
        if any(k in q for k in ("impact", "risk", "priority", "priorities", "critical")):
            selected.append("risk_assessment")
        if any(k in q for k in ("mitigat", "contain", "respond", "remediate", "steps")):
            selected.append("response_recommendation")
        if any(k in q for k in ("policy", "compliance", "audit", "soc2", "iso")):
            selected.append("compliance")
        if any(k in q for k in ("report", "executive", "brief")):
            selected.append("reporting")

        if not selected:
            selected = ["incident_investigation", "threat_detection", "response_recommendation"]

        # Deduplicate while preserving order
        return list(dict.fromkeys(selected))

    @staticmethod
    def _estimate_context_tokens(
        query: str,
        rag_matches: list[RagDocumentMatch],
        history: list[dict[str, str]],
    ) -> int:
        parts = [query]
        parts.extend(m.snippet for m in rag_matches)
        parts.extend(msg.get("content", "") for msg in history)
        return sum(_estimate_tokens(part) for part in parts)

    def _optimize_context_for_budget(
        self,
        *,
        query: str,
        rag_matches: list[RagDocumentMatch],
        history: list[dict[str, str]],
        token_budget: int,
        logs: list[dict[str, Any]],
    ) -> tuple[list[RagDocumentMatch], list[dict[str, str]]]:
        """Optimize RAG and conversation context to fit within the per-investigation token budget."""
        context_budget = max(128, int(token_budget * 0.6))
        before_tokens = self._estimate_context_tokens(query, rag_matches, history)
        if before_tokens <= context_budget:
            return rag_matches, history

        trimmed_history = list(history)
        trimmed_rag = list(rag_matches)
        trimmed_history_count = 0
        trimmed_rag_count = 0

        # First trim oldest conversation history turns while preserving the latest 2 turns if possible
        while (
            len(trimmed_history) > 2
            and self._estimate_context_tokens(query, trimmed_rag, trimmed_history) > context_budget
        ):
            trimmed_history.pop(0)
            trimmed_history_count += 1

        # Next compact or trim lower-ranked RAG snippets
        if self._estimate_context_tokens(query, trimmed_rag, trimmed_history) > context_budget:
            compacted_rag: list[RagDocumentMatch] = []
            for idx, match in enumerate(trimmed_rag):
                if idx >= 3 and self._estimate_context_tokens(query, compacted_rag, trimmed_history) >= context_budget:
                    trimmed_rag_count += 1
                    continue
                compacted_rag.append(match.model_copy(update={"snippet": match.snippet[:280]}))
            trimmed_rag = compacted_rag

        while (
            len(trimmed_rag) > 1
            and self._estimate_context_tokens(query, trimmed_rag, trimmed_history) > context_budget
        ):
            trimmed_rag.pop()
            trimmed_rag_count += 1

        after_tokens = self._estimate_context_tokens(query, trimmed_rag, trimmed_history)
        logs.append(
            {
                "timestamp": datetime.now(UTC).isoformat(),
                "agent": self.name,
                "event": "token_budget_optimized",
                "token_budget": token_budget,
                "context_budget": context_budget,
                "before_tokens": before_tokens,
                "after_tokens": after_tokens,
                "trimmed_history_count": trimmed_history_count,
                "trimmed_rag_count": trimmed_rag_count,
            }
        )
        return trimmed_rag, trimmed_history

    def _run_agent_with_retry_and_timeout(
        self,
        *,
        agent: BaseSecurityAgent,
        db: Session,
        context: TenantContext,
        agent_input: AgentInput,
        llm_provider: LLMProvider,
        timeout_seconds: float,
        max_retries: int,
        logs: list[dict[str, Any]],
    ) -> tuple[AgentOutput, int]:
        retries_used = 0
        last_exc: Exception | None = None

        for attempt in range(max_retries + 1):
            attempt_start = time.monotonic()
            logs.append(
                {
                    "timestamp": datetime.now(UTC).isoformat(),
                    "agent": agent.name,
                    "event": "agent_attempt_started",
                    "attempt": attempt + 1,
                }
            )
            try:
                with ThreadPoolExecutor(max_workers=1) as executor:
                    future = executor.submit(agent.execute, db, context, agent_input, llm_provider)
                    output = future.result(timeout=timeout_seconds)

                elapsed_ms = int((time.monotonic() - attempt_start) * 1000)
                logs.append(
                    {
                        "timestamp": datetime.now(UTC).isoformat(),
                        "agent": agent.name,
                        "event": "agent_attempt_succeeded",
                        "attempt": attempt + 1,
                        "elapsed_ms": elapsed_ms,
                        "tokens": output.total_tokens,
                        "tools_used": output.tool_calls_used,
                    }
                )
                return output, retries_used
            except (ToolPermissionError, PromptInjectionError) as sec_exc:
                logs.append(
                    {
                        "timestamp": datetime.now(UTC).isoformat(),
                        "agent": agent.name,
                        "event": "agent_security_blocked",
                        "attempt": attempt + 1,
                        "error": str(sec_exc),
                    }
                )
                raise
            except FuturesTimeoutError as timeout_exc:
                last_exc = TimeoutError(
                    f"Agent '{agent.name}' timed out after {timeout_seconds}s on attempt {attempt + 1}"
                )
                logs.append(
                    {
                        "timestamp": datetime.now(UTC).isoformat(),
                        "agent": agent.name,
                        "event": "agent_attempt_timed_out",
                        "attempt": attempt + 1,
                        "timeout_seconds": timeout_seconds,
                    }
                )
                if attempt < max_retries:
                    retries_used += 1
                    continue
                raise last_exc from timeout_exc
            except Exception as exc:
                last_exc = exc
                logs.append(
                    {
                        "timestamp": datetime.now(UTC).isoformat(),
                        "agent": agent.name,
                        "event": "agent_attempt_failed",
                        "attempt": attempt + 1,
                        "error": str(exc),
                    }
                )
                if attempt < max_retries:
                    retries_used += 1
                    continue
                raise

        if last_exc is not None:
            raise last_exc
        raise RuntimeError(f"Agent '{agent.name}' failed without result")

    def run(
        self,
        db: Session,
        context: TenantContext,
        request: OrchestratorRequest,
    ) -> OrchestratorResponse:
        """Execute orchestration pipeline, persist execution telemetry, and return structured output."""
        started_at = datetime.now(UTC)
        start_mono = time.monotonic()
        logs: list[dict[str, Any]] = []
        llm_provider = create_llm_provider(request.llm_config)

        execution = AIAgentExecution(
            organization_id=context.organization_id,
            incident_id=request.incident_id,
            triggered_by_id=context.user_id,
            agent_name=self.name,
            model_name=request.llm_config.model_name,
            status="running",
            input_summary=request.query[:500],
            execution_logs=[],
            started_at=started_at,
        )
        db.add(execution)
        db.flush()

        total_prompt_tokens = 0
        total_completion_tokens = 0
        retries_used = 0
        selected_agents: list[str] = []
        agent_outputs: list[AgentOutput] = []
        rag_matches: list[RagDocumentMatch] = []

        try:
            clean_query = sanitize_ai_input(request.query, reject_on_injection=True)
            authorize_tool_call(self.name, "rag.search", context)
            authorize_tool_call(self.name, "agent.delegate", context)

            logs.append(
                {
                    "timestamp": datetime.now(UTC).isoformat(),
                    "agent": self.name,
                    "event": "rag_retrieval_started",
                    "query": clean_query[:200],
                }
            )
            rag_matches = retrieve_rag_context(
                db,
                organization_id=context.organization_id,
                query=clean_query,
                top_k=6,
                incident_id=request.incident_id,
            )
            logs.append(
                {
                    "timestamp": datetime.now(UTC).isoformat(),
                    "agent": self.name,
                    "event": "rag_retrieval_completed",
                    "match_count": len(rag_matches),
                }
            )

            selected_agents = self.select_agents(request)
            logs.append(
                {
                    "timestamp": datetime.now(UTC).isoformat(),
                    "agent": self.name,
                    "event": "agents_selected",
                    "agents": selected_agents,
                }
            )

            sanitized_event_data, event_injections = sanitize_untrusted_dict(request.event_data, source="event_log")
            if event_injections:
                logs.append(
                    {
                        "timestamp": datetime.now(UTC).isoformat(),
                        "agent": self.name,
                        "event": "untrusted_content_sanitized",
                        "source": "event_data",
                        "patterns": event_injections,
                    }
                )

            sanitized_rag_matches: list[RagDocumentMatch] = []
            for match in rag_matches:
                clean_snippet, doc_injections = sanitize_untrusted_text(
                    match.snippet,
                    source=match.source_type,
                )
                if doc_injections:
                    logs.append(
                        {
                            "timestamp": datetime.now(UTC).isoformat(),
                            "agent": self.name,
                            "event": "untrusted_content_sanitized",
                            "source": f"rag:{match.source_type}",
                            "patterns": doc_injections,
                        }
                    )
                sanitized_rag_matches.append(
                    match.model_copy(update={"snippet": clean_snippet})
                )
            rag_matches = sanitized_rag_matches

            sanitized_history = [
                {
                    "role": str(msg.get("role", "user"))[:32],
                    "content": sanitize_untrusted_text(str(msg.get("content", "")), source="history")[0],
                }
                for msg in request.conversation_history[-10:]
            ]

            rag_matches, sanitized_history = self._optimize_context_for_budget(
                query=clean_query,
                rag_matches=rag_matches,
                history=sanitized_history,
                token_budget=request.token_budget,
                logs=logs,
            )

            agent_input = AgentInput(
                task=request.task_type,
                query=clean_query,
                organization_id=context.organization_id,
                user_id=context.user_id,
                incident_id=request.incident_id,
                event_id=request.event_id,
                event_data=sanitized_event_data,
                rag_matches=rag_matches,
                conversation_history=sanitized_history,
            )

            for idx, agent_name in enumerate(selected_agents):
                cumulative_tokens = total_prompt_tokens + total_completion_tokens
                if idx > 0 and cumulative_tokens >= request.token_budget:
                    logs.append(
                        {
                            "timestamp": datetime.now(UTC).isoformat(),
                            "agent": self.name,
                            "event": "token_budget_guard_triggered",
                            "skipped_agent": agent_name,
                            "cumulative_tokens": cumulative_tokens,
                            "token_budget": request.token_budget,
                        }
                    )
                    continue
                agent = self.registry[agent_name]
                output, agent_retries = self._run_agent_with_retry_and_timeout(
                    agent=agent,
                    db=db,
                    context=context,
                    agent_input=agent_input,
                    llm_provider=llm_provider,
                    timeout_seconds=request.llm_config.timeout_seconds,
                    max_retries=request.llm_config.max_retries,
                    logs=logs,
                )
                retries_used += agent_retries
                agent_outputs.append(output)
                total_prompt_tokens += output.prompt_tokens
                total_completion_tokens += output.completion_tokens

            total_tokens = total_prompt_tokens + total_completion_tokens
            answer_parts: list[str] = []
            if rag_matches:
                top_refs = ", ".join(f"{m.title} [{m.source_type}]" for m in rag_matches[:3])
                answer_parts.append(f"Grounded in {len(rag_matches)} retrieved record(s): {top_refs}.")
            for out in agent_outputs:
                answer_parts.append(f"[{out.agent_name}] {out.summary}")

            answer = "\n\n".join(answer_parts) if answer_parts else "No findings generated."
            summary = agent_outputs[0].summary if agent_outputs else answer[:300]
            all_recs = list(dict.fromkeys(rec for out in agent_outputs for rec in out.recommendations))
            avg_conf = (
                round(sum(o.confidence for o in agent_outputs) / len(agent_outputs), 3)
                if agent_outputs
                else 0.0
            )
            max_risk = max((o.risk_score for o in agent_outputs), default=0)

            validated_out = validate_ai_output_before_execution(
                summary=answer,
                recommended_actions=all_recs,
                confidence=avg_conf,
                risk_score=max_risk,
            )
            answer = validated_out.summary
            all_recs = [item.action for item in validated_out.recommended_actions]

            elapsed_ms = max(1, int((time.monotonic() - start_mono) * 1000))
            within_budget = total_tokens <= request.token_budget
            budget_utilization = round(total_tokens / request.token_budget, 4) if request.token_budget > 0 else 0.0
            logs.append(
                {
                    "timestamp": datetime.now(UTC).isoformat(),
                    "agent": self.name,
                    "event": "token_budget_summary",
                    "token_budget": request.token_budget,
                    "total_tokens": total_tokens,
                    "budget_utilization": budget_utilization,
                    "within_budget": within_budget,
                    "retries_used": retries_used,
                }
            )
            execution.status = "completed"
            execution.prompt_tokens = total_prompt_tokens
            execution.completion_tokens = total_completion_tokens
            execution.total_tokens = total_tokens
            execution.execution_time_ms = elapsed_ms
            execution.output_summary = summary[:1000]
            execution.execution_logs = logs
            execution.completed_at = datetime.now(UTC)
            db.commit()

            return OrchestratorResponse(
                execution_id=execution.id,
                status="completed",
                answer=answer,
                summary=summary,
                selected_agents=selected_agents,
                agent_outputs=agent_outputs,
                rag_citations=rag_matches,
                recommended_actions=all_recs,
                confidence=avg_conf,
                risk_score=max_risk,
                provider=request.llm_config.provider,
                model_name=request.llm_config.model_name,
                prompt_tokens=total_prompt_tokens,
                completion_tokens=total_completion_tokens,
                total_tokens=total_tokens,
                execution_time_ms=elapsed_ms,
                retries_used=retries_used,
                token_budget=request.token_budget,
                budget_utilization=budget_utilization,
                within_budget=within_budget,
                execution_logs=logs,
            )

        except (PromptInjectionError, OutputValidationError) as exc:
            elapsed_ms = max(1, int((time.monotonic() - start_mono) * 1000))
            total_tokens = total_prompt_tokens + total_completion_tokens
            execution.status = "blocked"
            execution.error_message = str(exc)
            execution.prompt_tokens = total_prompt_tokens
            execution.completion_tokens = total_completion_tokens
            execution.total_tokens = total_tokens
            execution.execution_time_ms = elapsed_ms
            execution.execution_logs = logs
            execution.completed_at = datetime.now(UTC)
            db.commit()
            raise
        except ToolPermissionError as exc:
            elapsed_ms = max(1, int((time.monotonic() - start_mono) * 1000))
            total_tokens = total_prompt_tokens + total_completion_tokens
            execution.status = "failed"
            execution.error_message = str(exc)
            execution.prompt_tokens = total_prompt_tokens
            execution.completion_tokens = total_completion_tokens
            execution.total_tokens = total_tokens
            execution.execution_time_ms = elapsed_ms
            execution.execution_logs = logs
            execution.completed_at = datetime.now(UTC)
            db.commit()
            raise
        except TimeoutError as exc:
            elapsed_ms = max(1, int((time.monotonic() - start_mono) * 1000))
            execution.status = "timed_out"
            execution.error_message = str(exc)
            execution.prompt_tokens = total_prompt_tokens
            execution.completion_tokens = total_completion_tokens
            execution.total_tokens = total_prompt_tokens + total_completion_tokens
            execution.execution_time_ms = elapsed_ms
            execution.execution_logs = logs
            execution.completed_at = datetime.now(UTC)
            db.commit()
            raise
        except Exception as exc:
            elapsed_ms = max(1, int((time.monotonic() - start_mono) * 1000))
            execution.status = "failed"
            execution.error_message = str(exc)
            execution.prompt_tokens = total_prompt_tokens
            execution.completion_tokens = total_completion_tokens
            execution.total_tokens = total_prompt_tokens + total_completion_tokens
            execution.execution_time_ms = elapsed_ms
            execution.execution_logs = logs
            execution.completed_at = datetime.now(UTC)
            db.commit()
            raise
