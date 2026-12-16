from __future__ import annotations

import hashlib
import math
import re
from typing import Any
import uuid

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai.models import AIKnowledgeDocument
from app.auth.models import scope_query_to_tenant
from app.detection.alerts import SecurityAlert
from app.events.models import SecurityEvent
from app.incidents.models import (
    IncidentComment,
    IncidentEvent,
    IncidentRootCause,
    SecurityIncident,
)
from app.vulnerabilities.models import AssetVulnerability, Vulnerability

EMBEDDING_DIM = 64
TOKEN_PATTERN = re.compile(r"[a-z0-9_.-]{2,}")

DEFAULT_POLICIES: tuple[dict[str, str], ...] = (
    {
        "source_type": "policy",
        "source_id": "POL-IR-001",
        "title": "Incident Response & Triage Policy",
        "content": (
            "All critical and high severity security incidents must be triaged within 15 minutes. "
            "Correlated brute-force, lateral movement, and unauthorized access events require immediate "
            "source IP containment, credential rotation, and evidence preservation before closure."
        ),
    },
    {
        "source_type": "policy",
        "source_id": "POL-AUTH-002",
        "title": "Suspicious Login & Identity Access Policy",
        "content": (
            "Repeated failed_login events from external IPs, anomalous impossible-travel logins, or "
            "privilege escalation attempts must trigger session revocation, MFA verification, and "
            "SOC Analyst review of affected user accounts."
        ),
    },
    {
        "source_type": "policy",
        "source_id": "POL-VULN-003",
        "title": "Vulnerability Remediation & SLA Policy",
        "content": (
            "Critical vulnerabilities (CVSS >= 9.0) must be remediated within 7 days. High vulnerabilities "
            "(CVSS 7.0-8.9) within 30 days. Prioritize internet-facing and critical-tier assets first."
        ),
    },
    {
        "source_type": "documentation",
        "source_id": "DOC-SOC-004",
        "title": "SOC Investigation Runbook",
        "content": (
            "Standard investigation steps: 1) Validate alert context and correlated events, "
            "2) Enrich indicators against threat intelligence feeds, 3) Assess asset criticality and "
            "vulnerability exposure, 4) Recommend containment and eradication actions, 5) Document RCA."
        ),
    },
)


class RagDocumentMatch(BaseModel):
    """Retrieved RAG document or live security record with similarity score."""

    document_id: str
    source_type: str
    source_id: str | None = None
    title: str
    snippet: str
    score: float = Field(ge=0.0, le=1.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


def _tokenize(text: str) -> list[str]:
    return TOKEN_PATTERN.findall(text.lower())


def compute_embedding(text: str) -> list[float]:
    """Compute a deterministic 64-dimensional L2-normalized embedding vector."""
    vector = [0.0] * EMBEDDING_DIM
    tokens = _tokenize(text)
    if not tokens:
        return vector

    for token in tokens:
        digest = hashlib.sha256(token.encode("utf-8")).digest()
        idx = int.from_bytes(digest[:2], "big") % EMBEDDING_DIM
        sign = 1.0 if (digest[2] % 2 == 0) else -1.0
        weight = 1.0 + (digest[3] / 255.0) * 0.5
        vector[idx] += sign * weight

    norm = math.sqrt(sum(v * v for v in vector))
    if norm == 0.0:
        return vector
    return [round(v / norm, 6) for v in vector]


class SklearnHashingEmbeddingModel:
    """Scikit-learn HashingVectorizer embedding model producing normalized 64-d vectors."""

    def __init__(self, n_features: int = EMBEDDING_DIM) -> None:
        from sklearn.feature_extraction.text import HashingVectorizer

        self.n_features = n_features
        self._vectorizer = HashingVectorizer(
            n_features=n_features,
            alternate_sign=True,
            norm="l2",
            lowercase=True,
            token_pattern=r"[a-z0-9_.-]{2,}",
        )

    def embed(self, text: str) -> list[float]:
        if not text or not text.strip():
            return [0.0] * self.n_features
        matrix = self._vectorizer.transform([text])
        return [round(float(v), 6) for v in matrix.toarray()[0].tolist()]


def get_embedding_model(backend: str = "deterministic") -> SklearnHashingEmbeddingModel | None:
    """Return an embedding model instance for RAG indexing and retrieval."""
    if backend == "sklearn":
        return SklearnHashingEmbeddingModel()
    return None


def cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    """Compute cosine similarity clamped to [0.0, 1.0]."""
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b, strict=False))
    norm_a = math.sqrt(sum(a * a for a in vec_a))
    norm_b = math.sqrt(sum(b * b for b in vec_b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    raw = dot / (norm_a * norm_b)
    return max(0.0, min(1.0, round((raw + 1.0) / 2.0, 4)))


def _keyword_overlap_score(query: str, text: str) -> float:
    q_tokens = set(_tokenize(query))
    if not q_tokens:
        return 0.0
    t_tokens = set(_tokenize(text))
    if not t_tokens:
        return 0.0
    return len(q_tokens & t_tokens) / len(q_tokens)


def ensure_default_security_policies(db: Session, organization_id: uuid.UUID) -> None:
    """Seed baseline tenant-scoped security policies and runbooks if absent."""
    existing = db.execute(
        scope_query_to_tenant(
            select(AIKnowledgeDocument.source_id),
            AIKnowledgeDocument,
            organization_id,
        )
    ).scalars().all()
    existing_ids = {item for item in existing if item}

    added = False
    for policy in DEFAULT_POLICIES:
        if policy["source_id"] in existing_ids:
            continue
        text_for_vec = f"{policy['title']} {policy['content']}"
        doc = AIKnowledgeDocument(
            organization_id=organization_id,
            source_type=policy["source_type"],
            source_id=policy["source_id"],
            title=policy["title"],
            content=policy["content"],
            metadata_json={"approved": True, "baseline": True},
            embedding=compute_embedding(text_for_vec),
        )
        db.add(doc)
        added = True
    if added:
        db.flush()


def upsert_knowledge_document(
    db: Session,
    *,
    organization_id: uuid.UUID,
    source_type: str,
    title: str,
    content: str,
    source_id: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> AIKnowledgeDocument:
    """Create or update a tenant-scoped RAG document with its embedding."""
    existing: AIKnowledgeDocument | None = None
    if source_id:
        existing = db.execute(
            scope_query_to_tenant(
                select(AIKnowledgeDocument).where(
                    AIKnowledgeDocument.source_type == source_type,
                    AIKnowledgeDocument.source_id == source_id,
                ),
                AIKnowledgeDocument,
                organization_id,
            )
        ).scalar_one_or_none()

    embedding = compute_embedding(f"{title} {content}")
    if existing is not None:
        existing.title = title
        existing.content = content
        existing.metadata_json = metadata or existing.metadata_json
        existing.embedding = embedding
        db.flush()
        return existing

    doc = AIKnowledgeDocument(
        organization_id=organization_id,
        source_type=source_type,
        source_id=source_id,
        title=title,
        content=content,
        metadata_json=metadata or {},
        embedding=embedding,
    )
    db.add(doc)
    db.flush()
    return doc


def _build_live_candidates(
    db: Session,
    *,
    organization_id: uuid.UUID,
    incident_id: uuid.UUID | None = None,
) -> list[dict[str, Any]]:
    """Collect tenant-scoped live incidents, events, alerts, and vulnerabilities for RAG."""
    candidates: list[dict[str, Any]] = []

    inc_stmt = scope_query_to_tenant(
        select(SecurityIncident).order_by(SecurityIncident.created_at.desc()).limit(25),
        SecurityIncident,
        organization_id,
    )
    incidents = db.execute(inc_stmt).scalars().all()
    for inc in incidents:
        notes = db.execute(
            scope_query_to_tenant(
                select(IncidentComment).where(IncidentComment.incident_id == inc.id).limit(5),
                IncidentComment,
                organization_id,
            )
        ).scalars().all()
        rca = db.execute(
            scope_query_to_tenant(
                select(IncidentRootCause).where(IncidentRootCause.incident_id == inc.id),
                IncidentRootCause,
                organization_id,
            )
        ).scalar_one_or_none()
        linked_events = db.execute(
            scope_query_to_tenant(
                select(SecurityEvent)
                .join(IncidentEvent, IncidentEvent.event_id == SecurityEvent.id)
                .where(IncidentEvent.incident_id == inc.id)
                .limit(10),
                SecurityEvent,
                organization_id,
            )
        ).scalars().all()

        parts = [
            f"Incident {inc.incident_number}: {inc.title}",
            f"Severity={inc.severity}, Priority={inc.priority}, Status={inc.status}, Source={inc.source}.",
        ]
        if inc.description:
            parts.append(f"Description: {inc.description}")
        if linked_events:
            ev_desc = "; ".join(
                f"{ev.event_type} ({ev.severity}, src={ev.source_ip or 'n/a'}, "
                f"actor={(ev.normalized_payload or {}).get('actor', 'n/a')})"
                for ev in linked_events
            )
            parts.append(f"Correlated events ({len(linked_events)}): {ev_desc}")
        if notes:
            parts.append("Notes: " + " | ".join(n.body for n in notes))
        if rca:
            parts.append(f"RCA ({rca.root_cause_category}): {rca.summary}")

        content = " ".join(parts)
        candidates.append(
            {
                "document_id": f"incident:{inc.id}",
                "source_type": "incident",
                "source_id": str(inc.id),
                "title": f"{inc.incident_number} - {inc.title}",
                "content": content,
                "boost": 0.35 if incident_id and inc.id == incident_id else 0.0,
                "metadata": {
                    "incident_number": inc.incident_number,
                    "severity": inc.severity,
                    "status": inc.status,
                    "priority": inc.priority,
                    "correlated_event_count": len(linked_events),
                },
            }
        )

    event_stmt = scope_query_to_tenant(
        select(SecurityEvent).order_by(SecurityEvent.occurred_at.desc()).limit(25),
        SecurityEvent,
        organization_id,
    )
    for ev in db.execute(event_stmt).scalars().all():
        norm = ev.normalized_payload or {}
        actor = norm.get("actor", "unknown")
        outcome = norm.get("outcome", "unknown")
        content = (
            f"Event {ev.event_type} severity={ev.severity} "
            f"source_ip={ev.source_ip or 'unknown'} actor={actor} "
            f"outcome={outcome}"
        )
        candidates.append(
            {
                "document_id": f"event:{ev.id}",
                "source_type": "event",
                "source_id": str(ev.id),
                "title": f"Security Event: {ev.event_type} ({ev.severity})",
                "content": content,
                "boost": 0.0,
                "metadata": {
                    "event_type": ev.event_type,
                    "severity": ev.severity,
                    "source_ip": ev.source_ip,
                    "actor": actor,
                },
            }
        )

    incident_event_ids: set[uuid.UUID] = set()
    if incident_id is not None:
        incident_event_ids = set(
            db.execute(
                scope_query_to_tenant(
                    select(IncidentEvent.event_id).where(IncidentEvent.incident_id == incident_id),
                    IncidentEvent,
                    organization_id,
                )
            ).scalars().all()
        )

    alert_stmt = scope_query_to_tenant(
        select(SecurityAlert).order_by(SecurityAlert.created_at.desc()).limit(20),
        SecurityAlert,
        organization_id,
    )
    for alert in db.execute(alert_stmt).scalars().all():
        content = (
            f"Alert {alert.title} technique={alert.technique} severity={alert.severity} "
            f"status={alert.status} description={alert.description or ''}"
        )
        candidates.append(
            {
                "document_id": f"alert:{alert.id}",
                "source_type": "alert",
                "source_id": str(alert.id),
                "title": f"Alert: {alert.title}",
                "content": content,
                "boost": 0.15 if incident_id and alert.event_id in incident_event_ids else 0.0,
                "metadata": {
                    "technique": alert.technique,
                    "severity": alert.severity,
                    "status": alert.status,
                },
            }
        )

    av_stmt = scope_query_to_tenant(
        select(AssetVulnerability, Vulnerability)
        .join(Vulnerability, Vulnerability.id == AssetVulnerability.vulnerability_id)
        .limit(20),
        AssetVulnerability,
        organization_id,
    )
    for av, vuln in db.execute(av_stmt).all():
        content = (
            f"Vulnerability {vuln.cve_id} ({vuln.severity}, CVSS {vuln.cvss_score}): "
            f"{vuln.title}. Status={av.status}. {vuln.description or ''}"
        )
        candidates.append(
            {
                "document_id": f"vulnerability:{av.id}",
                "source_type": "vulnerability",
                "source_id": vuln.cve_id,
                "title": f"{vuln.cve_id}: {vuln.title}",
                "content": content,
                "boost": 0.0,
                "metadata": {
                    "cve_id": vuln.cve_id,
                    "cvss_score": vuln.cvss_score,
                    "severity": vuln.severity,
                    "status": av.status,
                },
            }
        )

    return candidates


def retrieve_rag_context(
    db: Session,
    *,
    organization_id: uuid.UUID,
    query: str,
    top_k: int = 5,
    source_types: list[str] | None = None,
    incident_id: uuid.UUID | None = None,
) -> list[RagDocumentMatch]:
    """Retrieve top-k tenant-scoped RAG matches over policies, incidents, events, and vulnerabilities."""
    ensure_default_security_policies(db, organization_id)

    query_vec = compute_embedding(query)
    scored: list[RagDocumentMatch] = []
    allowed_types = set(source_types) if source_types else None

    doc_stmt = scope_query_to_tenant(
        select(AIKnowledgeDocument),
        AIKnowledgeDocument,
        organization_id,
    )
    if allowed_types:
        doc_stmt = doc_stmt.where(AIKnowledgeDocument.source_type.in_(allowed_types))

    for doc in db.execute(doc_stmt).scalars().all():
        vec = doc.embedding if doc.embedding else compute_embedding(f"{doc.title} {doc.content}")
        vec_score = cosine_similarity(query_vec, vec)
        kw_score = _keyword_overlap_score(query, f"{doc.title} {doc.content}")
        score = min(1.0, round(0.55 * vec_score + 0.45 * kw_score, 4))
        scored.append(
            RagDocumentMatch(
                document_id=str(doc.id),
                source_type=doc.source_type,
                source_id=doc.source_id,
                title=doc.title,
                snippet=doc.content[:400],
                score=score,
                metadata=doc.metadata_json,
            )
        )

    for cand in _build_live_candidates(db, organization_id=organization_id, incident_id=incident_id):
        if allowed_types and cand["source_type"] not in allowed_types:
            continue
        vec = compute_embedding(f"{cand['title']} {cand['content']}")
        vec_score = cosine_similarity(query_vec, vec)
        kw_score = _keyword_overlap_score(query, f"{cand['title']} {cand['content']}")
        score = min(1.0, round(0.5 * vec_score + 0.35 * kw_score + cand["boost"], 4))
        scored.append(
            RagDocumentMatch(
                document_id=cand["document_id"],
                source_type=cand["source_type"],
                source_id=cand["source_id"],
                title=cand["title"],
                snippet=cand["content"][:400],
                score=score,
                metadata=cand["metadata"],
            )
        )

    scored.sort(key=lambda item: item.score, reverse=True)
    return scored[:top_k]
