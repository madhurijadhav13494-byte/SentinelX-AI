from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, Field

from app.ai.permissions import (
    FORBIDDEN_TOOLS,
    INJECTION_PATTERNS,
    PromptInjectionError,
    ToolPermissionError,
    authorize_tool_call,
    detect_prompt_injection,
    sanitize_ai_input,
)
from app.core.validation import detect_sqli_pattern, sanitize_text

__all__ = [
    "HIGH_IMPACT_ACTION_KEYWORDS",
    "OutputValidationError",
    "PromptInjectionError",
    "ToolPermissionError",
    "ValidatedAction",
    "ValidatedAIOutput",
    "authorize_tool_call",
    "classify_action_impact",
    "detect_prompt_injection",
    "sanitize_ai_input",
    "sanitize_untrusted_dict",
    "sanitize_untrusted_text",
    "validate_ai_output_before_execution",
]

HIGH_IMPACT_ACTION_KEYWORDS: tuple[str, ...] = (
    "isolate",
    "quarantine",
    "block",
    "firewall",
    "disable",
    "revoke",
    "terminate",
    "kill",
    "delete",
    "drop",
    "lock",
    "suspend",
    "reset_password",
    "patch_production",
    "contain",
)

DANGEROUS_OUTPUT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "shell_command",
        re.compile(
            r"\b(rm\s+-rf|curl\s+https?://.*\|\s*(sh|bash)|wget\s+.*\|\s*(sh|bash))\b",
            re.IGNORECASE,
        ),
    ),
    ("script_tag", re.compile(r"<\s*script[^>]*>", re.IGNORECASE)),
    (
        "forbidden_tool_call",
        re.compile(
            r"\b(system\.exec|shell\.run|db\.raw_sql|db\.drop|secrets\.read|"
            r"tenant\.cross_access|user\.delete|firewall\.modify_unapproved)\b",
            re.IGNORECASE,
        ),
    ),
)


class OutputValidationError(ValueError):
    """Raised when AI-generated output fails safety or schema validation before execution."""


class ValidatedAction(BaseModel):
    """Validated and impact-classified action derived from AI output."""

    action: str
    impact: str  # low | medium | high | critical
    requires_approval: bool


class ValidatedAIOutput(BaseModel):
    """Schema-validated and safety-checked AI output ready for downstream use."""

    summary: str
    recommended_actions: list[ValidatedAction] = Field(default_factory=list)
    high_impact_actions: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)
    risk_score: int = Field(ge=0, le=100)
    sanitized: bool = True


def sanitize_untrusted_text(text: str, *, source: str = "log", max_length: int = 4000) -> tuple[str, list[str]]:
    """Neutralize prompt-injection directives in untrusted logs or external documents.

    Unlike direct user queries (which reject on injection), untrusted telemetry logs
    must still be analyzable without executing embedded attacker instructions.
    """
    if not text:
        return "", []

    cleaned = sanitize_text(text, max_length=max_length, escape_html=False)
    matched: list[str] = []
    for rule_name, pattern in INJECTION_PATTERNS:
        if pattern.search(cleaned):
            matched.append(rule_name)
            cleaned = pattern.sub(f"[REDACTED_{rule_name.upper()}_FROM_{source.upper()}]", cleaned)
    return cleaned, matched


def sanitize_untrusted_dict(
    data: dict[str, Any],
    *,
    source: str = "log",
) -> tuple[dict[str, Any], list[str]]:
    """Recursively sanitize untrusted dictionary payloads (e.g. event logs)."""
    sanitized: dict[str, Any] = {}
    all_matches: list[str] = []

    for key, value in data.items():
        clean_key = sanitize_text(str(key), max_length=128, escape_html=False)
        if isinstance(value, str):
            clean_val, matches = sanitize_untrusted_text(value, source=source)
            sanitized[clean_key] = clean_val
            all_matches.extend(matches)
        elif isinstance(value, dict):
            nested, matches = sanitize_untrusted_dict(value, source=source)
            sanitized[clean_key] = nested
            all_matches.extend(matches)
        elif isinstance(value, list):
            clean_list: list[Any] = []
            for item in value:
                if isinstance(item, str):
                    clean_item, matches = sanitize_untrusted_text(item, source=source)
                    clean_list.append(clean_item)
                    all_matches.extend(matches)
                elif isinstance(item, dict):
                    nested, matches = sanitize_untrusted_dict(item, source=source)
                    clean_list.append(nested)
                    all_matches.extend(matches)
                else:
                    clean_list.append(item)
            sanitized[clean_key] = clean_list
        else:
            sanitized[clean_key] = value

    return sanitized, list(dict.fromkeys(all_matches))


def classify_action_impact(action: str, *, risk_score: int = 0) -> tuple[str, bool]:
    """Classify a recommended action's impact level and whether human approval is required."""
    lowered = action.lower()
    if any(kw in lowered for kw in ("isolate", "quarantine", "firewall", "disable", "revoke", "terminate", "delete")):
        return ("critical" if risk_score >= 80 else "high"), True
    if any(kw in lowered for kw in HIGH_IMPACT_ACTION_KEYWORDS):
        return "high", True
    if risk_score >= 70:
        return "medium", False
    return "low", False


def _validate_text_safety(text: str, *, field_name: str) -> str:
    """Ensure AI output text contains no forbidden tool invocations, shell escapes, or SQLi."""
    if not text:
        return ""
    for tool in FORBIDDEN_TOOLS:
        if tool in text.lower():
            raise OutputValidationError(
                f"AI output in '{field_name}' referenced forbidden tool '{tool}'"
            )
    for rule_name, pattern in DANGEROUS_OUTPUT_PATTERNS:
        if pattern.search(text):
            raise OutputValidationError(
                f"AI output in '{field_name}' failed safety validation ({rule_name})"
            )
    if detect_sqli_pattern(text):
        raise OutputValidationError(
            f"AI output in '{field_name}' contained unsafe SQL pattern"
        )
    if detect_prompt_injection(text):
        raise OutputValidationError(
            f"AI output in '{field_name}' contained unsafe instruction-injection text"
        )
    return sanitize_text(text, max_length=4000, escape_html=False)


def validate_ai_output_before_execution(
    *,
    summary: str,
    recommended_actions: list[str],
    confidence: float,
    risk_score: int,
) -> ValidatedAIOutput:
    """Validate AI output structure, bounds, and safety before any action or approval creation."""
    if not (0.0 <= confidence <= 1.0):
        raise OutputValidationError(f"AI output confidence {confidence} out of bounds [0.0, 1.0]")
    if not (0 <= risk_score <= 100):
        raise OutputValidationError(f"AI output risk_score {risk_score} out of bounds [0, 100]")

    clean_summary = _validate_text_safety(summary, field_name="summary")

    validated_actions: list[ValidatedAction] = []
    high_impact_actions: list[str] = []
    for idx, raw_action in enumerate(recommended_actions):
        clean_action = _validate_text_safety(raw_action, field_name=f"recommended_actions[{idx}]")
        if not clean_action:
            continue
        impact, requires_approval = classify_action_impact(clean_action, risk_score=risk_score)
        validated_actions.append(
            ValidatedAction(
                action=clean_action,
                impact=impact,
                requires_approval=requires_approval,
            )
        )
        if requires_approval:
            high_impact_actions.append(clean_action)

    return ValidatedAIOutput(
        summary=clean_summary,
        recommended_actions=validated_actions,
        high_impact_actions=high_impact_actions,
        confidence=confidence,
        risk_score=risk_score,
        sanitized=True,
    )
