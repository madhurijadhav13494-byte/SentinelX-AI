from __future__ import annotations

from datetime import UTC, datetime
import ipaddress
import re
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse
import uuid

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from app.threat_intel.models import ThreatIndicator, ThreatIntelligenceSource

if TYPE_CHECKING:
    from app.detection.alerts import SecurityAlert
    from app.events.models import SecurityEvent

CANONICAL_INDICATOR_TYPES: frozenset[str] = frozenset({"ip", "domain", "url", "file_hash"})

INDICATOR_TYPE_ALIASES: dict[str, str] = {
    "ip": "ip",
    "ip_address": "ip",
    "ipv4": "ip",
    "ipv6": "ip",
    "domain": "domain",
    "hostname": "domain",
    "fqdn": "domain",
    "url": "url",
    "uri": "url",
    "file_hash": "file_hash",
    "hash": "file_hash",
    "md5": "file_hash",
    "sha1": "file_hash",
    "sha256": "file_hash",
    "sha512": "file_hash",
}

SEVERITY_RANK: dict[str, int] = {
    "info": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "critical": 5,
}

SEVERITY_RISK_BASELINE: dict[str, float] = {
    "critical": 92.0,
    "high": 75.0,
    "medium": 52.0,
    "low": 28.0,
    "info": 10.0,
}

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,24}\b")
_HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}|[a-fA-F0-9]{128})\b")

_IP_FIELDS = ("source_ip", "destination_ip", "ip", "ip_address", "client_ip", "remote_ip", "dest_ip", "src_ip")
_DOMAIN_FIELDS = ("domain", "dest_domain", "query_domain", "dns_query", "hostname")
_URL_FIELDS = ("url", "request_url", "target_url", "uri", "http_url")
_HASH_FIELDS = ("file_hash", "hash", "md5", "sha1", "sha256", "sha512", "process_hash", "binary_hash")


def _utc_now() -> datetime:
    return datetime.now(UTC)


def normalize_indicator_type(raw_type: str) -> str:
    """Normalize an indicator type alias to one of ip, domain, url, file_hash."""
    key = raw_type.strip().lower()
    if key not in INDICATOR_TYPE_ALIASES:
        raise ValueError(f"Unsupported indicator type: {raw_type!r}")
    return INDICATOR_TYPE_ALIASES[key]


def normalize_indicator_value(indicator_type: str, raw_value: str) -> str:
    """Normalize an indicator value consistently for storage and matching."""
    val = raw_value.strip()
    if not val:
        raise ValueError("Indicator value cannot be empty")
    if indicator_type == "ip":
        try:
            return str(ipaddress.ip_address(val))
        except ValueError:
            return val.lower()
    if indicator_type == "domain":
        return val.lower().rstrip(".")
    if indicator_type == "url":
        parsed = urlparse(val)
        if parsed.scheme and parsed.netloc:
            orig_origin = f"{parsed.scheme}://{parsed.netloc}"
            norm_origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
            return val.replace(orig_origin, norm_origin, 1)
        return val
    if indicator_type == "file_hash":
        return val.lower()
    return val


def _is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def _add_candidate(
    candidates: dict[tuple[str, str], str],
    indicator_type: str,
    raw_value: Any,
    field_name: str,
) -> None:
    if not isinstance(raw_value, str) or not raw_value.strip():
        return
    try:
        normalized = normalize_indicator_value(indicator_type, raw_value)
    except ValueError:
        return
    key = (indicator_type, normalized)
    if key not in candidates:
        candidates[key] = field_name


def _extract_from_mapping(
    candidates: dict[tuple[str, str], str],
    mapping: dict[str, Any],
    prefix: str,
) -> None:
    for field in _IP_FIELDS:
        if field in mapping and mapping[field]:
            _add_candidate(candidates, "ip", str(mapping[field]), f"{prefix}{field}")
    for field in _DOMAIN_FIELDS:
        val = mapping.get(field)
        if isinstance(val, str) and "." in val and not _is_ip_address(val):
            _add_candidate(candidates, "domain", val, f"{prefix}{field}")
    for field in _URL_FIELDS:
        val = mapping.get(field)
        if isinstance(val, str) and val.strip():
            _add_candidate(candidates, "url", val, f"{prefix}{field}")
            parsed = urlparse(val.strip())
            if parsed.hostname and not _is_ip_address(parsed.hostname):
                _add_candidate(candidates, "domain", parsed.hostname, f"{prefix}{field}.host")
    for field in _HASH_FIELDS:
        if field in mapping and mapping[field]:
            _add_candidate(candidates, "file_hash", str(mapping[field]), f"{prefix}{field}")


def _extract_from_text(candidates: dict[tuple[str, str], str], text: str | None, field_name: str) -> None:
    if not text:
        return
    for match in _IPV4_RE.findall(text):
        if _is_ip_address(match):
            _add_candidate(candidates, "ip", match, field_name)
    for match in _URL_RE.findall(text):
        cleaned = match.rstrip(".,;:")
        _add_candidate(candidates, "url", cleaned, field_name)
        parsed = urlparse(cleaned)
        if parsed.hostname and not _is_ip_address(parsed.hostname):
            _add_candidate(candidates, "domain", parsed.hostname, f"{field_name}.url_host")
    for match in _DOMAIN_RE.findall(text):
        if not _is_ip_address(match):
            _add_candidate(candidates, "domain", match, field_name)
    for match in _HASH_RE.findall(text):
        _add_candidate(candidates, "file_hash", match, field_name)


def extract_candidate_indicators(
    *,
    source_ip: str | None = None,
    destination_ip: str | None = None,
    title: str | None = None,
    description: str | None = None,
    event: SecurityEvent | None = None,
) -> dict[tuple[str, str], str]:
    """Extract candidate (indicator_type, normalized_value) -> matched_field from alert & event."""
    candidates: dict[tuple[str, str], str] = {}

    if source_ip:
        _add_candidate(candidates, "ip", source_ip, "source_ip")
    if destination_ip:
        _add_candidate(candidates, "ip", destination_ip, "destination_ip")

    _extract_from_text(candidates, title, "title")
    _extract_from_text(candidates, description, "description")

    if event is not None:
        if event.source_ip:
            _add_candidate(candidates, "ip", event.source_ip, "event.source_ip")
        if event.destination_ip:
            _add_candidate(candidates, "ip", event.destination_ip, "event.destination_ip")
        norm = event.normalized_payload or {}
        if isinstance(norm, dict):
            _extract_from_mapping(candidates, norm, "event.")
            attrs = norm.get("attributes")
            if isinstance(attrs, dict):
                _extract_from_mapping(candidates, attrs, "event.attributes.")
            norm_msg = norm.get("message") if isinstance(norm.get("message"), str) else None
            _extract_from_text(candidates, norm_msg, "event.message")
        raw = event.raw_payload or {}
        if isinstance(raw, dict):
            _extract_from_mapping(candidates, raw, "event.raw_payload.")
            raw_msg = raw.get("message") if isinstance(raw.get("message"), str) else None
            _extract_from_text(candidates, raw_msg, "event.raw_payload.message")

    return candidates


def match_authorized_indicators(
    db: Session,
    *,
    organization_id: uuid.UUID,
    candidates: dict[tuple[str, str], str],
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Match candidate indicators against active IOCs from enabled/authorized tenant feeds."""
    if not candidates:
        return []

    check_time = now or _utc_now()
    pair_filters = [
        and_(ThreatIndicator.indicator_type == ind_type, ThreatIndicator.value == ind_val)
        for ind_type, ind_val in candidates
    ]

    stmt = (
        select(ThreatIndicator, ThreatIntelligenceSource)
        .join(
            ThreatIntelligenceSource,
            ThreatIndicator.source_id == ThreatIntelligenceSource.id,
        )
        .where(
            ThreatIndicator.organization_id == organization_id,
            ThreatIndicator.is_active.is_(True),
            ThreatIntelligenceSource.organization_id == organization_id,
            ThreatIntelligenceSource.is_enabled.is_(True),
            or_(ThreatIndicator.expires_at.is_(None), ThreatIndicator.expires_at > check_time),
            or_(*pair_filters),
        )
    )

    rows = db.execute(stmt).all()
    enriched_at = check_time.isoformat()
    matches: list[dict[str, Any]] = []
    for indicator, source in rows:
        matched_field = candidates.get((indicator.indicator_type, indicator.value), "indicator")
        matches.append(
            {
                "indicator_id": str(indicator.id),
                "indicator_type": indicator.indicator_type,
                "value": indicator.value,
                "matched_field": matched_field,
                "severity": indicator.severity,
                "confidence_score": indicator.confidence_score,
                "is_malicious": True,
                "source": {
                    "id": str(source.id),
                    "name": source.name,
                    "provider": source.provider,
                    "source_type": source.source_type,
                    "feed_url": source.feed_url,
                },
                "first_seen_at": indicator.first_seen_at.isoformat(),
                "last_seen_at": indicator.last_seen_at.isoformat(),
                "enriched_at": enriched_at,
                "enrichment_data": indicator.enrichment_data or {},
            }
        )

    matches.sort(
        key=lambda item: (
            SEVERITY_RANK.get(str(item["severity"]).lower(), 0),
            float(item["confidence_score"]),
        ),
        reverse=True,
    )
    return matches


def enrich_alert_with_threat_intel(
    db: Session,
    *,
    alert: SecurityAlert,
    event: SecurityEvent | None = None,
) -> list[dict[str, Any]]:
    """Enrich a SecurityAlert in-place with matching authorized threat intelligence indicators."""
    candidates = extract_candidate_indicators(
        source_ip=alert.source_ip,
        destination_ip=alert.destination_ip,
        title=alert.title,
        description=alert.description,
        event=event,
    )
    matches = match_authorized_indicators(
        db,
        organization_id=alert.organization_id,
        candidates=candidates,
    )
    if not matches:
        return []

    explainability = dict(alert.explainability or {})
    explainability["threat_intelligence"] = matches

    highest_sev = max(
        (str(m["severity"]).lower() for m in matches),
        key=lambda sev: SEVERITY_RANK.get(sev, 0),
    )
    sources = sorted({str(m["source"]["name"]) for m in matches})
    enriched_at = str(matches[0]["enriched_at"])
    explainability["threat_intel_summary"] = {
        "matched_count": len(matches),
        "is_known_malicious": True,
        "highest_severity": highest_sev,
        "sources": sources,
        "enriched_at": enriched_at,
    }

    existing_recs = list(explainability.get("recommended_actions") or [])
    ti_rec = (
        f"Block or quarantine matched malicious indicator(s) ({', '.join(m['value'] for m in matches[:3])}) "
        f"attributed to {', '.join(sources)}."
    )
    if ti_rec not in existing_recs:
        existing_recs.append(ti_rec)
    explainability["recommended_actions"] = existing_recs

    alert.explainability = explainability

    current_rank = SEVERITY_RANK.get(alert.severity.lower(), 0)
    matched_rank = SEVERITY_RANK.get(highest_sev, 0)
    if matched_rank > current_rank:
        alert.severity = highest_sev
        baseline = SEVERITY_RISK_BASELINE.get(highest_sev, 52.0)
        max_conf = max(float(m["confidence_score"]) for m in matches)
        alert.confidence_score = round(max(alert.confidence_score, max_conf), 4)
        alert.risk_score = round(min(100.0, max(alert.risk_score, baseline * (0.7 + 0.3 * alert.confidence_score))), 2)

    db.flush()
    return matches


def upsert_feed_indicators(
    db: Session,
    *,
    organization_id: uuid.UUID,
    source: ThreatIntelligenceSource,
    indicators: list[dict[str, Any]],
) -> list[ThreatIndicator]:
    """Upsert IOCs for an authorized threat intelligence source and update sync timestamp."""
    now = _utc_now()
    persisted: list[ThreatIndicator] = []
    for item in indicators:
        ind_type = normalize_indicator_type(str(item["indicator_type"]))
        ind_value = normalize_indicator_value(ind_type, str(item["value"]))
        severity = str(item.get("severity") or "high").strip().lower()
        if severity not in SEVERITY_RANK:
            severity = "medium"
        confidence = round(min(1.0, max(0.0, float(item.get("confidence_score", 0.85)))), 4)
        enrichment_data = dict(item.get("enrichment_data") or {})
        is_active = bool(item.get("is_active", True))
        expires_at = item.get("expires_at")

        existing = db.execute(
            select(ThreatIndicator).where(
                ThreatIndicator.organization_id == organization_id,
                ThreatIndicator.indicator_type == ind_type,
                ThreatIndicator.value == ind_value,
            )
        ).scalar_one_or_none()

        if existing is not None:
            existing.source_id = source.id
            existing.severity = severity
            existing.confidence_score = confidence
            existing.enrichment_data = {**(existing.enrichment_data or {}), **enrichment_data}
            existing.is_active = is_active
            existing.last_seen_at = now
            if expires_at is not None:
                existing.expires_at = expires_at
            persisted.append(existing)
        else:
            created = ThreatIndicator(
                organization_id=organization_id,
                source_id=source.id,
                indicator_type=ind_type,
                value=ind_value,
                severity=severity,
                confidence_score=confidence,
                enrichment_data=enrichment_data,
                is_active=is_active,
                first_seen_at=now,
                last_seen_at=now,
                expires_at=expires_at,
            )
            db.add(created)
            persisted.append(created)

    source.last_synced_at = now
    db.flush()
    return persisted
