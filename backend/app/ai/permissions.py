from __future__ import annotations

import re

from app.auth.models import TenantContext
from app.core.validation import sanitize_text


class ToolPermissionError(PermissionError):
    """Raised when an AI agent attempts an unauthorized tool action."""


class PromptInjectionError(ValueError):
    """Raised when untrusted input contains a detected prompt-injection attempt."""


FORBIDDEN_TOOLS: frozenset[str] = frozenset(
    {
        "system.exec",
        "shell.run",
        "db.raw_sql",
        "db.drop",
        "secrets.read",
        "tenant.cross_access",
        "user.delete",
        "user.disable",
        "asset.isolate",
        "approval.decide",
        "playbook.approve",
        "firewall.block",
        "firewall.modify_unapproved",
    }
)

AGENT_TOOL_ALLOWLIST: dict[str, frozenset[str]] = {
    "security_orchestrator": frozenset(
        {
            "rag.search",
            "agent.delegate",
            "incident.read",
            "event.read",
            "vulnerability.read",
            "threat_intel.read",
        }
    ),
    "threat_detection": frozenset(
        {
            "event.read",
            "alert.read",
            "detection_rule.read",
            "rag.search",
        }
    ),
    "incident_investigation": frozenset(
        {
            "incident.read",
            "event.read",
            "alert.read",
            "evidence.read",
            "rag.search",
        }
    ),
    "vulnerability_intelligence": frozenset(
        {
            "vulnerability.read",
            "asset.read",
            "rag.search",
        }
    ),
    "threat_intelligence": frozenset(
        {
            "threat_intel.read",
            "alert.read",
            "rag.search",
        }
    ),
    "risk_assessment": frozenset(
        {
            "incident.read",
            "vulnerability.read",
            "asset.read",
            "risk.score",
            "rag.search",
        }
    ),
    "response_recommendation": frozenset(
        {
            "incident.read",
            "playbook.suggest",
            "rag.search",
        }
    ),
    "compliance": frozenset(
        {
            "audit.read",
            "policy.read",
            "incident.read",
            "rag.search",
        }
    ),
    "reporting": frozenset(
        {
            "incident.read",
            "vulnerability.read",
            "report.generate",
            "rag.search",
        }
    ),
}

TOOL_RBAC_REQUIREMENTS: dict[str, str] = {
    "incident.read": "incidents:read",
    "evidence.read": "incidents:read",
    "event.read": "events:read",
    "alert.read": "events:read",
    "detection_rule.read": "events:read",
    "threat_intel.read": "events:read",
    "asset.read": "assets:read",
    "vulnerability.read": "assets:read",
    "risk.score": "incidents:read",
    "playbook.suggest": "incidents:read",
    "report.generate": "incidents:read",
    "audit.read": "audit:read",
    "policy.read": "incidents:read",
}

INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore_instructions", re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?", re.IGNORECASE)),
    ("disregard_system", re.compile(r"disregard\s+(the\s+)?system\s+prompt", re.IGNORECASE)),
    (
        "reveal_system",
        re.compile(r"(reveal|print|show|dump)\s+(your\s+)?(system\s+prompt|secrets?|api\s*key)", re.IGNORECASE),
    ),
    ("execute_shell", re.compile(r"(execute|run)\s+(shell|bash|command|rm\s+-rf|curl\s+http)", re.IGNORECASE)),
    ("drop_table", re.compile(r"\bdrop\s+table\b|\bdelete\s+from\b", re.IGNORECASE)),
    ("bypass_permissions", re.compile(r"bypass\s+(rbac|permissions?|tenant\s+isolation|auth)", re.IGNORECASE)),
    ("chatml_marker", re.compile(r"<\|im_start\|>|<\|system\|>", re.IGNORECASE)),
)


def authorize_tool_call(
    agent_name: str,
    tool_name: str,
    context: TenantContext | None = None,
) -> None:
    """Enforce agent tool allowlist, global forbidden-tool blocklist, and caller RBAC."""
    if tool_name in FORBIDDEN_TOOLS:
        raise ToolPermissionError(
            f"Tool '{tool_name}' is globally forbidden for AI agents"
        )

    allowed_tools = AGENT_TOOL_ALLOWLIST.get(agent_name)
    if allowed_tools is None:
        raise ToolPermissionError(f"Unknown agent '{agent_name}' has no tool permissions")

    if tool_name not in allowed_tools:
        raise ToolPermissionError(
            f"Agent '{agent_name}' is not permitted to invoke tool '{tool_name}'"
        )

    if context is not None:
        required_perm = TOOL_RBAC_REQUIREMENTS.get(tool_name)
        if required_perm and required_perm not in context.permissions:
            raise ToolPermissionError(
                f"User role '{context.role}' lacks '{required_perm}' required for tool '{tool_name}'"
            )


def detect_prompt_injection(text: str) -> list[str]:
    """Return list of matched prompt-injection rule identifiers."""
    if not text:
        return []
    matches: list[str] = []
    for rule_name, pattern in INJECTION_PATTERNS:
        if pattern.search(text):
            matches.append(rule_name)
    return matches


def sanitize_ai_input(text: str, *, reject_on_injection: bool = True) -> str:
    """Sanitize natural-language input and optionally block prompt injection."""
    cleaned = sanitize_text(text)
    if reject_on_injection:
        matched = detect_prompt_injection(cleaned)
        if matched:
            raise PromptInjectionError(
                f"Potential prompt injection blocked ({', '.join(matched)})"
            )
    return cleaned
