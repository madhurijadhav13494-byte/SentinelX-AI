from __future__ import annotations

import csv
from datetime import UTC, datetime
import io
from typing import Any, Literal
import uuid

from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.ai.orchestrator import (
    LLMProviderConfig,
    OrchestratorRequest,
    SecurityOrchestratorAgent,
)
from app.ai.rag import RagDocumentMatch
from app.ai.safety import sanitize_untrusted_text, validate_ai_output_before_execution
from app.auth.models import TenantContext
from app.auth.tenants import get_tenant_scoped_record, scope_query_to_tenant
from app.detection.alerts import SecurityAlert
from app.incidents.models import SecurityIncident
from app.vulnerabilities.models import Vulnerability


class GenerateReportRequest(BaseModel):
    """Request payload for POST /api/v1/ai/generate-report."""

    report_type: Literal["executive", "incident", "compliance", "vulnerability"] = "executive"
    format: Literal["json", "csv", "pdf"] = "json"
    incident_id: uuid.UUID | None = None
    severity: str | None = Field(default=None, max_length=32)
    status: str | None = Field(default=None, max_length=32)
    question: str = Field(
        default="Generate an executive security summary with key findings and prioritized recommendations.",
        min_length=1,
        max_length=4000,
    )
    limit: int = Field(default=25, ge=1, le=200)
    offset: int = Field(default=0, ge=0)
    llm_config: LLMProviderConfig = Field(default_factory=LLMProviderConfig)


class ReportRecord(BaseModel):
    """Single structured row in a generated security report."""

    record_type: str
    id: str
    title: str
    severity: str
    status: str
    created_at: str
    details: str


class GenerateReportResponse(BaseModel):
    """Structured JSON report response for POST /api/v1/ai/generate-report."""

    report_id: uuid.UUID
    execution_id: uuid.UUID
    report_type: str
    format: str
    title: str
    generated_at: datetime
    summary: str
    risk_score: int
    confidence: float
    total_records: int
    limit: int
    offset: int
    records: list[ReportRecord]
    recommendations: list[str]
    rag_citations: list[RagDocumentMatch]


def _csv_safe(value: Any) -> str:
    """Neutralize CSV spreadsheet formula injection."""
    text = str(value if value is not None else "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


def _pdf_escape(text: str) -> str:
    """Escape parentheses and backslashes for PDF literal strings."""
    ascii_safe = text.encode("latin-1", "replace").decode("latin-1")
    return ascii_safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def export_report_csv(report: GenerateReportResponse) -> bytes:
    """Serialize a generated security report into UTF-8 CSV bytes."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "report_id",
            "report_type",
            "record_type",
            "record_id",
            "title",
            "severity",
            "status",
            "created_at",
            "details",
        ]
    )
    if report.records:
        for rec in report.records:
            writer.writerow(
                [
                    _csv_safe(report.report_id),
                    _csv_safe(report.report_type),
                    _csv_safe(rec.record_type),
                    _csv_safe(rec.id),
                    _csv_safe(rec.title),
                    _csv_safe(rec.severity),
                    _csv_safe(rec.status),
                    _csv_safe(rec.created_at),
                    _csv_safe(rec.details),
                ]
            )
    else:
        writer.writerow(
            [
                _csv_safe(report.report_id),
                _csv_safe(report.report_type),
                "summary",
                _csv_safe(report.execution_id),
                _csv_safe(report.title),
                "info",
                "completed",
                _csv_safe(report.generated_at.isoformat()),
                _csv_safe(report.summary),
            ]
        )
    return buf.getvalue().encode("utf-8")


def export_report_pdf(report: GenerateReportResponse) -> bytes:
    """Render a minimal, valid PDF 1.4 document for the generated security report."""
    lines: list[str] = [
        f"SentinelX AI Security Report ({report.report_type.upper()})",
        f"Title: {report.title}",
        f"Report ID: {report.report_id}",
        f"Generated At: {report.generated_at.isoformat()}",
        f"Risk Score: {report.risk_score}/100 | Confidence: {report.confidence:.2f}",
        f"Total Records: {report.total_records} (Showing {len(report.records)})",
        "-" * 72,
        "Executive Summary:",
    ]
    summary_text = report.summary or "No summary available."
    for idx in range(0, min(len(summary_text), 720), 80):
        lines.append(summary_text[idx : idx + 80])

    lines.append("-" * 72)
    lines.append("Findings & Records:")
    for rec in report.records[:15]:
        lines.append(f"[{rec.severity.upper()}] {rec.record_type}: {rec.title[:60]} ({rec.status})")

    if report.recommendations:
        lines.append("-" * 72)
        lines.append("Recommended Actions:")
        for rec in report.recommendations[:8]:
            lines.append(f"- {rec[:78]}")

    stream_cmds = ["BT", "/F1 10 Tf", "40 760 Td", "14 TL"]
    for i, line in enumerate(lines[:48]):
        escaped = _pdf_escape(line)
        if i == 0:
            stream_cmds.append(f"({escaped}) Tj")
        else:
            stream_cmds.append(f"T* ({escaped}) Tj")
    stream_cmds.append("ET")
    stream_bytes = "\n".join(stream_cmds).encode("latin-1", "replace")

    objects: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"5 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        ),
    ]

    pdf = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(pdf))
        pdf.extend(obj)

    xref_offset = len(pdf)
    pdf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    pdf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        pdf.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    pdf.extend(
        (
            f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(pdf)


def _collect_report_records(
    db: Session,
    context: TenantContext,
    payload: GenerateReportRequest,
) -> tuple[list[ReportRecord], int]:
    """Query tenant-scoped records with filtering and pagination."""
    if payload.report_type == "vulnerability":
        base_stmt = scope_query_to_tenant(select(Vulnerability), Vulnerability, context.organization_id)
        if payload.severity:
            base_stmt = base_stmt.where(Vulnerability.severity == payload.severity)
        total = db.execute(select(func.count()).select_from(base_stmt.subquery())).scalar_one()
        rows = (
            db.execute(
                base_stmt.order_by(Vulnerability.created_at.desc())
                .offset(payload.offset)
                .limit(payload.limit)
            )
            .scalars()
            .all()
        )
        records = [
            ReportRecord(
                record_type="vulnerability",
                id=str(row.id),
                title=sanitize_untrusted_text(row.title, source="vulnerability")[0],
                severity=row.severity,
                status=f"cvss:{row.cvss_score}" if row.cvss_score is not None else "open",
                created_at=row.created_at.isoformat(),
                details=sanitize_untrusted_text(row.description or row.cve_id, source="vulnerability")[0][:240],
            )
            for row in rows
        ]
        return records, int(total)

    if payload.report_type == "compliance":
        base_stmt = scope_query_to_tenant(select(SecurityAlert), SecurityAlert, context.organization_id)
        if payload.severity:
            base_stmt = base_stmt.where(SecurityAlert.severity == payload.severity)
        if payload.status:
            base_stmt = base_stmt.where(SecurityAlert.status == payload.status)
        total = db.execute(select(func.count()).select_from(base_stmt.subquery())).scalar_one()
        rows = (
            db.execute(
                base_stmt.order_by(SecurityAlert.created_at.desc())
                .offset(payload.offset)
                .limit(payload.limit)
            )
            .scalars()
            .all()
        )
        records = [
            ReportRecord(
                record_type="alert",
                id=str(row.id),
                title=sanitize_untrusted_text(row.title, source="alert")[0],
                severity=row.severity,
                status=row.status,
                created_at=row.created_at.isoformat(),
                details=sanitize_untrusted_text(row.description or row.technique, source="alert")[0][:240],
            )
            for row in rows
        ]
        return records, int(total)

    # Default: incident or executive report
    base_stmt = scope_query_to_tenant(select(SecurityIncident), SecurityIncident, context.organization_id)
    if payload.incident_id is not None:
        base_stmt = base_stmt.where(SecurityIncident.id == payload.incident_id)
    if payload.severity:
        base_stmt = base_stmt.where(SecurityIncident.severity == payload.severity)
    if payload.status:
        base_stmt = base_stmt.where(SecurityIncident.status == payload.status)
    total = db.execute(select(func.count()).select_from(base_stmt.subquery())).scalar_one()
    rows = (
        db.execute(
            base_stmt.order_by(SecurityIncident.created_at.desc())
            .offset(payload.offset)
            .limit(payload.limit)
        )
        .scalars()
        .all()
    )
    records = [
        ReportRecord(
            record_type="incident",
            id=str(row.id),
            title=sanitize_untrusted_text(row.title, source="incident")[0],
            severity=row.severity,
            status=row.status,
            created_at=row.created_at.isoformat(),
            details=sanitize_untrusted_text(row.description or row.incident_number, source="incident")[0][:240],
        )
        for row in rows
    ]
    return records, int(total)


def build_security_report(
    db: Session,
    context: TenantContext,
    payload: GenerateReportRequest,
) -> GenerateReportResponse:
    """Orchestrate AI report synthesis and return a schema-validated report object."""
    if payload.incident_id is not None:
        get_tenant_scoped_record(
            db,
            SecurityIncident,
            payload.incident_id,
            context,
            resource_name="Security incident",
        )

    records, total_records = _collect_report_records(db, context, payload)

    agents_for_type = {
        "executive": ["reporting", "risk_assessment", "compliance"],
        "incident": ["incident_investigation", "reporting", "response_recommendation"],
        "compliance": ["compliance", "reporting"],
        "vulnerability": ["vulnerability_intelligence", "risk_assessment", "reporting"],
    }[payload.report_type]

    orchestrator = SecurityOrchestratorAgent()
    orch_response = orchestrator.run(
        db,
        context,
        OrchestratorRequest(
            task_type="assistant_query",
            query=payload.question,
            incident_id=payload.incident_id,
            requested_agents=agents_for_type,
            llm_config=payload.llm_config,
        ),
    )

    validated = validate_ai_output_before_execution(
        summary=orch_response.answer,
        recommended_actions=orch_response.recommended_actions,
        confidence=orch_response.confidence,
        risk_score=orch_response.risk_score,
    )

    return GenerateReportResponse(
        report_id=uuid.uuid4(),
        execution_id=orch_response.execution_id,
        report_type=payload.report_type,
        format=payload.format,
        title=f"SentinelX {payload.report_type.capitalize()} Security Report",
        generated_at=datetime.now(UTC),
        summary=validated.summary,
        risk_score=validated.risk_score,
        confidence=validated.confidence,
        total_records=total_records,
        limit=payload.limit,
        offset=payload.offset,
        records=records,
        recommendations=[item.action for item in validated.recommended_actions],
        rag_citations=orch_response.rag_citations,
    )
