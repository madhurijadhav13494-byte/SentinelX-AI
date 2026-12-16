from __future__ import annotations

from datetime import UTC, datetime, timedelta
import json
from typing import Any
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.alerts import SecurityAlert, create_security_alert
from app.detection.models import DetectionRule
from app.events.models import SecurityEvent
from app.events.normalization import NormalizedSecurityEvent

SUSPICIOUS_PORTS = frozenset({4444, 1337, 31337, 6667, 5555, 9001, 2222})

TECHNIQUE_RECOMMENDATIONS: dict[str, list[str]] = {
    "brute_force": [
        "Block or rate-limit the offending source IP at the edge firewall or WAF.",
        "Lock or require MFA step-up for targeted user accounts.",
        "Review authentication logs for any successful login following failed attempts.",
    ],
    "suspicious_login": [
        "Verify login location, device fingerprint, and session token with the user.",
        "Revoke active refresh tokens and force re-authentication if unauthorized.",
    ],
    "unusual_network": [
        "Inspect destination IP/port reputation and outbound data volume.",
        "Isolate the source host if C2 beaconing or data exfiltration is confirmed.",
    ],
    "privilege_escalation": [
        "Audit recent sudoers, IAM role, and group membership changes.",
        "Terminate unauthorized elevated processes and rotate affected credentials.",
    ],
    "suspicious_file_process": [
        "Quarantine the host or terminate the suspicious process tree.",
        "Collect binary hash and command-line telemetry for forensic triage.",
    ],
    "custom": [
        "Review matched event attributes against the configured detection rule.",
    ],
}

FAILED_LOGIN_EVENT_TYPES = frozenset(
    {
        "failed_login",
        "login_failed",
        "auth_failure",
        "authentication_failure",
        "ssh_failed_login",
        "brute_force",
    }
)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _flatten_event_text(event: SecurityEvent, normalized: NormalizedSecurityEvent) -> str:
    parts = [
        normalized.event_type,
        normalized.action or "",
        normalized.outcome or "",
        normalized.message or "",
        normalized.actor or "",
        normalized.hostname or "",
        json.dumps(normalized.attributes, default=str),
        json.dumps(event.raw_payload or {}, default=str),
    ]
    return " ".join(parts).lower()


def _extract_attr(event: SecurityEvent, normalized: NormalizedSecurityEvent, key: str) -> Any:
    if hasattr(normalized, key) and getattr(normalized, key) is not None:
        return getattr(normalized, key)
    if key in normalized.attributes:
        return normalized.attributes[key]
    if isinstance(event.raw_payload, dict) and key in event.raw_payload:
        return event.raw_payload[key]
    return None


def _is_failed_login(event: SecurityEvent, normalized: NormalizedSecurityEvent) -> bool:
    ev_type = normalized.event_type.lower()
    if ev_type in FAILED_LOGIN_EVENT_TYPES:
        return True
    action = (normalized.action or "").lower()
    outcome = (normalized.outcome or "").lower()
    return action in {"login", "authenticate", "auth", "ssh_login"} and outcome in {
        "failure",
        "failed",
        "denied",
        "invalid",
    }


def _event_matches_rule_criteria(
    event: SecurityEvent,
    normalized: NormalizedSecurityEvent,
    condition: dict[str, Any],
    technique: str,
) -> tuple[bool, list[dict[str, Any]]]:
    indicators: list[dict[str, Any]] = []
    event_types = condition.get("event_types")
    if isinstance(event_types, list) and event_types:
        allowed = {str(item).strip().lower() for item in event_types if str(item).strip()}
        if normalized.event_type.lower() not in allowed:
            return False, []
        indicators.append({"field": "event_type", "value": normalized.event_type, "reason": "matched_event_type"})
    elif technique == "brute_force" and not condition.get("match_fields") and not condition.get("keywords"):
        if not _is_failed_login(event, normalized):
            return False, []
        indicators.append({"field": "event_type", "value": normalized.event_type, "reason": "failed_login_pattern"})

    match_fields = condition.get("match_fields")
    if isinstance(match_fields, dict) and match_fields:
        for field_name, expected in match_fields.items():
            actual = _extract_attr(event, normalized, str(field_name))
            if actual is None or str(actual).strip().lower() != str(expected).strip().lower():
                return False, []
            indicators.append({"field": str(field_name), "value": actual, "expected": expected})

    keywords = condition.get("keywords")
    if isinstance(keywords, list) and keywords:
        haystack = _flatten_event_text(event, normalized)
        matched_kw = [str(kw) for kw in keywords if str(kw).strip() and str(kw).lower() in haystack]
        if not matched_kw:
            return False, []
        indicators.append({"field": "keywords", "value": matched_kw})

    if not indicators:
        return False, []
    return True, indicators


def _count_matching_events_in_window(
    db: Session,
    *,
    organization_id: uuid.UUID,
    anchor_time: datetime,
    window_seconds: int,
    group_by: str | None,
    group_value: str | None,
    condition: dict[str, Any],
    technique: str,
) -> int:
    anchor_utc = _ensure_utc(anchor_time)
    window_start = anchor_utc - timedelta(seconds=max(1, window_seconds))
    stmt = (
        select(SecurityEvent)
        .where(
            SecurityEvent.organization_id == organization_id,
            SecurityEvent.quarantine_status == "none",
            SecurityEvent.occurred_at >= window_start,
            SecurityEvent.occurred_at <= anchor_utc,
        )
        .order_by(SecurityEvent.occurred_at.desc())
        .limit(250)
    )
    if group_by == "source_ip" and group_value:
        stmt = stmt.where(SecurityEvent.source_ip == group_value)

    candidates = db.execute(stmt).scalars().all()
    count = 0
    for cand in candidates:
        norm_payload = cand.normalized_payload or {}
        if group_by and group_value:
            cand_group = getattr(cand, group_by, None) if hasattr(cand, group_by) else None
            if cand_group is None:
                cand_group = norm_payload.get(group_by) or (norm_payload.get("attributes") or {}).get(group_by)
            if str(cand_group or "") != str(group_value):
                continue

        event_types = condition.get("event_types")
        if isinstance(event_types, list) and event_types:
            allowed = {str(item).strip().lower() for item in event_types if str(item).strip()}
            if cand.event_type.lower() not in allowed:
                continue
        elif technique == "brute_force":
            cand_action = str(norm_payload.get("action") or "").lower()
            cand_outcome = str(norm_payload.get("outcome") or "").lower()
            if cand.event_type.lower() not in FAILED_LOGIN_EVENT_TYPES and not (
                cand_action in {"login", "authenticate", "auth", "ssh_login"}
                and cand_outcome in {"failure", "failed", "denied", "invalid"}
            ):
                continue

        match_fields = condition.get("match_fields")
        if isinstance(match_fields, dict) and match_fields:
            matched_all = True
            for k, expected in match_fields.items():
                actual = norm_payload.get(k) or (norm_payload.get("attributes") or {}).get(k)
                if actual is None and isinstance(cand.raw_payload, dict):
                    actual = cand.raw_payload.get(k)
                if actual is None or str(actual).strip().lower() != str(expected).strip().lower():
                    matched_all = False
                    break
            if not matched_all:
                continue

        count += 1
    return count


def _evaluate_configurable_rules(
    db: Session,
    *,
    organization_id: uuid.UUID,
    event: SecurityEvent,
    normalized: NormalizedSecurityEvent,
) -> tuple[list[SecurityAlert], set[str]]:
    rules = (
        db.execute(
            select(DetectionRule).where(
                DetectionRule.organization_id == organization_id,
                DetectionRule.is_enabled.is_(True),
            )
        )
        .scalars()
        .all()
    )
    alerts: list[SecurityAlert] = []
    fired_techniques: set[str] = set()

    for rule in rules:
        condition = rule.condition_json or {}
        matched, indicators = _event_matches_rule_criteria(event, normalized, condition, rule.technique)
        if not matched:
            continue

        threshold = max(1, int(condition.get("threshold_count", 1)))
        window_seconds = max(1, int(condition.get("window_seconds", 300)))
        group_by = str(condition.get("group_by") or ("source_ip" if normalized.source_ip else "actor"))
        group_value = _extract_attr(event, normalized, group_by)

        observed_count = 1
        if threshold > 1:
            observed_count = _count_matching_events_in_window(
                db,
                organization_id=organization_id,
                anchor_time=normalized.timestamp,
                window_seconds=window_seconds,
                group_by=group_by if group_value else None,
                group_value=str(group_value) if group_value else None,
                condition=condition,
                technique=rule.technique,
            )
            if observed_count < threshold:
                continue

        confidence = min(0.98, 0.8 + (0.04 * max(0, observed_count - 1)))
        explainability = {
            "summary": (
                f"Detection rule '{rule.name}' ({rule.technique}) triggered: "
                f"{observed_count} matching event(s) within {window_seconds}s"
                + (f" for {group_by}={group_value}." if group_value else ".")
            ),
            "detection_method": "rule_based",
            "rule_name": rule.name,
            "technique": rule.technique,
            "matched_indicators": indicators,
            "threshold_count": threshold,
            "observed_count": observed_count,
            "window_seconds": window_seconds,
            "group_by": group_by,
            "group_value": group_value,
            "mitre_tactic": rule.mitre_tactic,
            "mitre_technique": rule.mitre_technique,
            "recommended_actions": TECHNIQUE_RECOMMENDATIONS.get(
                rule.technique, TECHNIQUE_RECOMMENDATIONS["custom"]
            ),
        }
        alert = create_security_alert(
            db,
            organization_id=organization_id,
            rule_id=rule.id,
            event_id=event.id,
            asset_id=event.asset_id,
            title=f"[{rule.technique.replace('_', ' ').title()}] {rule.name}",
            description=explainability["summary"],
            detection_source="rule_engine",
            technique=rule.technique,
            severity=rule.severity,
            confidence_score=confidence,
            explainability=explainability,
            source_ip=normalized.source_ip,
            destination_ip=normalized.destination_ip,
            actor=normalized.actor,
            event_severity=normalized.severity,
            detected_at=normalized.timestamp,
        )
        alerts.append(alert)
        fired_techniques.add(rule.technique)

    return alerts, fired_techniques


def _detect_builtin_techniques(
    db: Session,
    *,
    organization_id: uuid.UUID,
    event: SecurityEvent,
    normalized: NormalizedSecurityEvent,
    already_fired_techniques: set[str],
) -> list[SecurityAlert]:
    alerts: list[SecurityAlert] = []
    ev_type = normalized.event_type.lower()
    haystack = _flatten_event_text(event, normalized)
    attrs = normalized.attributes

    # 1. Brute-force detection
    if "brute_force" not in already_fired_techniques and _is_failed_login(event, normalized):
        group_by = "source_ip" if normalized.source_ip else ("actor" if normalized.actor else None)
        group_val = normalized.source_ip or normalized.actor
        count = _count_matching_events_in_window(
            db,
            organization_id=organization_id,
            anchor_time=normalized.timestamp,
            window_seconds=300,
            group_by=group_by,
            group_value=group_val,
            condition={},
            technique="brute_force",
        )
        if ev_type == "brute_force" or count >= 3:
            explainability = {
                "summary": (
                    f"Brute-force authentication pattern detected: {count} failed login event(s) in 300s"
                    + (f" from {group_by}={group_val}." if group_val else ".")
                ),
                "detection_method": "rule_based",
                "technique": "brute_force",
                "matched_indicators": [
                    {"field": "event_type", "value": normalized.event_type},
                    {"field": group_by or "source", "value": group_val or normalized.source},
                    {"field": "failed_attempts_in_window", "value": count},
                ],
                "recommended_actions": TECHNIQUE_RECOMMENDATIONS["brute_force"],
            }
            alerts.append(
                create_security_alert(
                    db,
                    organization_id=organization_id,
                    event_id=event.id,
                    asset_id=event.asset_id,
                    title="Brute-Force Authentication Activity Detected",
                    description=explainability["summary"],
                    detection_source="rule_engine",
                    technique="brute_force",
                    severity="high",
                    confidence_score=min(0.95, 0.78 + 0.04 * count),
                    explainability=explainability,
                    source_ip=normalized.source_ip,
                    destination_ip=normalized.destination_ip,
                    actor=normalized.actor,
                    event_severity=normalized.severity,
                    detected_at=normalized.timestamp,
                )
            )

    # 2. Suspicious login detection
    if "suspicious_login" not in already_fired_techniques:
        suspicious_login_match = ev_type in {
            "suspicious_login",
            "impossible_travel",
            "anomalous_login",
            "mfa_bypass",
        } or any(
            bool(attrs.get(flag))
            for flag in ("impossible_travel", "tor_exit_node", "unusual_geo", "mfa_bypass", "off_hours_login")
        )
        if suspicious_login_match:
            indicators = [{"field": "event_type", "value": normalized.event_type}]
            for flag in ("impossible_travel", "tor_exit_node", "unusual_geo", "mfa_bypass", "off_hours_login"):
                if attrs.get(flag):
                    indicators.append({"field": flag, "value": attrs.get(flag)})
            explainability = {
                "summary": (
                    f"Suspicious login detected for actor '{normalized.actor or 'unknown'}' "
                    f"from IP {normalized.source_ip or 'unknown'}."
                ),
                "detection_method": "rule_based",
                "technique": "suspicious_login",
                "matched_indicators": indicators,
                "recommended_actions": TECHNIQUE_RECOMMENDATIONS["suspicious_login"],
            }
            alerts.append(
                create_security_alert(
                    db,
                    organization_id=organization_id,
                    event_id=event.id,
                    asset_id=event.asset_id,
                    title="Suspicious Login Activity Detected",
                    description=explainability["summary"],
                    detection_source="rule_engine",
                    technique="suspicious_login",
                    severity="high",
                    confidence_score=0.86,
                    explainability=explainability,
                    source_ip=normalized.source_ip,
                    destination_ip=normalized.destination_ip,
                    actor=normalized.actor,
                    event_severity=normalized.severity,
                    detected_at=normalized.timestamp,
                )
            )

    # 3. Unusual network activity detection
    if "unusual_network" not in already_fired_techniques:
        bytes_out = float(attrs.get("bytes_out") or 0)
        dest_port = attrs.get("destination_port") or attrs.get("dest_port")
        try:
            dest_port_int = int(dest_port) if dest_port is not None else None
        except (TypeError, ValueError):
            dest_port_int = None

        network_match = (
            ev_type
            in {
                "unusual_network",
                "network_anomaly",
                "port_scan",
                "c2_beacon",
                "data_exfiltration",
                "dns_tunneling",
            }
            or bytes_out >= 5_000_000
            or (dest_port_int is not None and dest_port_int in SUSPICIOUS_PORTS)
        )
        if network_match:
            indicators = [{"field": "event_type", "value": normalized.event_type}]
            if bytes_out >= 5_000_000:
                indicators.append({"field": "bytes_out", "value": bytes_out})
            if dest_port_int in SUSPICIOUS_PORTS:
                indicators.append({"field": "destination_port", "value": dest_port_int})
            explainability = {
                "summary": (
                    f"Unusual network activity detected ({normalized.source_ip or 'unknown'} -> "
                    f"{normalized.destination_ip or 'unknown'})."
                ),
                "detection_method": "rule_based",
                "technique": "unusual_network",
                "matched_indicators": indicators,
                "recommended_actions": TECHNIQUE_RECOMMENDATIONS["unusual_network"],
            }
            alerts.append(
                create_security_alert(
                    db,
                    organization_id=organization_id,
                    event_id=event.id,
                    asset_id=event.asset_id,
                    title="Unusual Network Activity Detected",
                    description=explainability["summary"],
                    detection_source="rule_engine",
                    technique="unusual_network",
                    severity="high" if bytes_out >= 50_000_000 or ev_type == "data_exfiltration" else "medium",
                    confidence_score=0.84,
                    explainability=explainability,
                    source_ip=normalized.source_ip,
                    destination_ip=normalized.destination_ip,
                    actor=normalized.actor,
                    event_severity=normalized.severity,
                    detected_at=normalized.timestamp,
                )
            )

    # 4. Privilege escalation detection
    if "privilege_escalation" not in already_fired_techniques:
        priv_keywords = ("sudo", "setuid", "chmod +s", "nt authority\\system", "privilege_escalation", "admin_grant")
        matched_priv = [kw for kw in priv_keywords if kw in haystack]
        if ev_type in {"privilege_escalation", "sudo_abuse", "role_escalation", "token_manipulation"} or matched_priv:
            explainability = {
                "summary": (
                    f"Privilege escalation indicator detected for actor '{normalized.actor or 'unknown'}' "
                    f"on host '{normalized.hostname or 'unknown'}'."
                ),
                "detection_method": "rule_based",
                "technique": "privilege_escalation",
                "matched_indicators": [
                    {"field": "event_type", "value": normalized.event_type},
                    {"field": "matched_keywords", "value": matched_priv},
                ],
                "recommended_actions": TECHNIQUE_RECOMMENDATIONS["privilege_escalation"],
            }
            alerts.append(
                create_security_alert(
                    db,
                    organization_id=organization_id,
                    event_id=event.id,
                    asset_id=event.asset_id,
                    title="Privilege Escalation Indicator Detected",
                    description=explainability["summary"],
                    detection_source="rule_engine",
                    technique="privilege_escalation",
                    severity="high",
                    confidence_score=0.88,
                    explainability=explainability,
                    source_ip=normalized.source_ip,
                    destination_ip=normalized.destination_ip,
                    actor=normalized.actor,
                    event_severity=normalized.severity,
                    detected_at=normalized.timestamp,
                )
            )

    # 5. Suspicious file/process activity detection
    if "suspicious_file_process" not in already_fired_techniques:
        proc_keywords = (
            "powershell -enc",
            "-encodedcommand",
            "bash -i",
            "nc -e",
            "vssadmin delete shadows",
            "mimikatz",
            "certutil -urlcache",
        )
        matched_proc = [kw for kw in proc_keywords if kw in haystack]
        if (
            ev_type
            in {
                "suspicious_process",
                "suspicious_file",
                "malware_detected",
                "ransomware_activity",
                "process_injection",
            }
            or matched_proc
        ):
            explainability = {
                "summary": (
                    f"Suspicious file or process activity detected on host '{normalized.hostname or 'unknown'}'."
                ),
                "detection_method": "rule_based",
                "technique": "suspicious_file_process",
                "matched_indicators": [
                    {"field": "event_type", "value": normalized.event_type},
                    {"field": "matched_keywords", "value": matched_proc},
                ],
                "recommended_actions": TECHNIQUE_RECOMMENDATIONS["suspicious_file_process"],
            }
            alerts.append(
                create_security_alert(
                    db,
                    organization_id=organization_id,
                    event_id=event.id,
                    asset_id=event.asset_id,
                    title="Suspicious File or Process Activity Detected",
                    description=explainability["summary"],
                    detection_source="rule_engine",
                    technique="suspicious_file_process",
                    severity="high",
                    confidence_score=0.87,
                    explainability=explainability,
                    source_ip=normalized.source_ip,
                    destination_ip=normalized.destination_ip,
                    actor=normalized.actor,
                    event_severity=normalized.severity,
                    detected_at=normalized.timestamp,
                )
            )

    return alerts


def evaluate_rule_detections(
    db: Session,
    *,
    organization_id: uuid.UUID,
    event: SecurityEvent,
    normalized: NormalizedSecurityEvent,
) -> list[SecurityAlert]:
    """Run configurable tenant rules followed by built-in threat technique rules."""
    custom_alerts, fired_techniques = _evaluate_configurable_rules(
        db,
        organization_id=organization_id,
        event=event,
        normalized=normalized,
    )
    builtin_alerts = _detect_builtin_techniques(
        db,
        organization_id=organization_id,
        event=event,
        normalized=normalized,
        already_fired_techniques=fired_techniques,
    )
    return [*custom_alerts, *builtin_alerts]
