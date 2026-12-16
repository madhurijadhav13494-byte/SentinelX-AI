import { FormEvent, useCallback, useEffect, useState } from "react";
import type { AuthSession } from "./authTypes";

interface AnalystOption {
  user_id: string;
  email: string;
  full_name: string;
  role: string;
}

interface IncidentAssignee {
  id: string;
  assignee_id: string;
  assignee_email: string | null;
  assignee_name: string | null;
  role: string;
  is_active: boolean;
  assigned_at: string;
}

interface IncidentSummary {
  id: string;
  incident_number: string;
  title: string;
  description: string | null;
  severity: string;
  status: string;
  priority: string;
  source: string;
  linked_event_count: number;
  note_count: number;
  evidence_count: number;
  active_assignee: IncidentAssignee | null;
  detected_at: string;
  resolved_at: string | null;
  closed_at: string | null;
  created_at: string;
  updated_at: string;
}

interface IncidentLinkedEvent {
  link_id: string;
  event_id: string;
  event_type: string | null;
  severity: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  occurred_at: string | null;
  notes: string | null;
}

interface IncidentNote {
  id: string;
  incident_id: string;
  author_id: string | null;
  body: string;
  is_internal: boolean;
  created_at: string;
}

interface IncidentEvidence {
  id: string;
  incident_id: string;
  evidence_type: string;
  title: string;
  storage_uri: string | null;
  sha256_hash: string | null;
  metadata_json: Record<string, unknown>;
  collected_at: string;
}

interface IncidentRca {
  id: string;
  root_cause_category: string;
  summary: string;
  impact_assessment: string | null;
  remediation_steps: string | null;
  preventive_actions: string | null;
  updated_at: string;
}

interface IncidentHistoryEntry {
  id: string;
  actor_email: string | null;
  event_type: string;
  from_status: string | null;
  to_status: string | null;
  summary: string;
  created_at: string;
}

interface IncidentTimelineItem {
  timestamp: string;
  kind: string;
  title: string;
  description: string;
  actor_email: string | null;
}

interface IncidentAuditSummary {
  id: string;
  action: string;
  outcome: string;
  actor_email: string | null;
  sequence_number: number;
  record_hash: string;
  created_at: string;
}

interface IncidentDetail extends IncidentSummary {
  events: IncidentLinkedEvent[];
  assignments: IncidentAssignee[];
  notes: IncidentNote[];
  evidence: IncidentEvidence[];
  root_cause: IncidentRca | null;
  history: IncidentHistoryEntry[];
  timeline: IncidentTimelineItem[];
  audit_logs: IncidentAuditSummary[];
}

interface ResponsePlaybookItem {
  id: string;
  name: string;
  description: string | null;
  trigger_type: string;
  steps: Record<string, unknown>[];
  is_active: boolean;
  requires_approval: boolean;
  created_at: string;
}

interface ApprovalItem {
  id: string;
  execution_id: string;
  action_summary: string;
  status: string;
  decision_notes: string | null;
  decided_at: string | null;
  created_at: string;
}

interface ResponseExecutionItem {
  id: string;
  playbook_id: string;
  incident_id: string | null;
  status: string;
  execution_log: Record<string, unknown>[];
  approvals: ApprovalItem[];
  started_at: string;
  completed_at: string | null;
}

interface IncidentsPageProps {
  session?: AuthSession | null;
}

const STATUS_OPTIONS = ["open", "investigating", "in_progress", "contained", "resolved", "closed"];
const SEVERITY_OPTIONS = ["critical", "high", "medium", "low", "info"];
const PRIORITY_OPTIONS = ["p1", "p2", "p3", "p4"];

function badgeClass(value: string): string {
  switch (value) {
    case "critical":
    case "p1":
      return "border-rose-500/40 bg-rose-500/15 text-rose-300";
    case "high":
    case "p2":
      return "border-amber-500/40 bg-amber-500/15 text-amber-300";
    case "resolved":
    case "closed":
      return "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
    case "investigating":
    case "in_progress":
    case "contained":
      return "border-cyan-500/40 bg-cyan-500/15 text-cyan-300";
    default:
      return "border-slate-600 bg-slate-800 text-slate-300";
  }
}

export function IncidentsPage({ session }: IncidentsPageProps = {}) {
  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [analysts, setAnalysts] = useState<AnalystOption[]>([]);
  const [selectedIncident, setSelectedIncident] = useState<IncidentDetail | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  // Filters
  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [searchFilter, setSearchFilter] = useState("");

  // Create incident form
  const [newTitle, setNewTitle] = useState("");
  const [newDescription, setNewDescription] = useState("");
  const [newSeverity, setNewSeverity] = useState("high");
  const [newPriority, setNewPriority] = useState("p2");
  const [newAssigneeId, setNewAssigneeId] = useState("");

  // Detail action forms
  const [assignUserId, setAssignUserId] = useState("");
  const [nextStatus, setNextStatus] = useState("investigating");
  const [statusReason, setStatusReason] = useState("");
  const [noteBody, setNoteBody] = useState("");
  const [evidenceTitle, setEvidenceTitle] = useState("");
  const [evidenceType, setEvidenceType] = useState("log_extract");
  const [evidenceFileName, setEvidenceFileName] = useState<string | null>(null);
  const [evidenceFileContentType, setEvidenceFileContentType] = useState<string | null>(null);
  const [evidenceFileBase64, setEvidenceFileBase64] = useState<string | null>(null);
  const [rcaCategory, setRcaCategory] = useState("credential_compromise");
  const [rcaSummary, setRcaSummary] = useState("");
  const [rcaRemediation, setRcaRemediation] = useState("");

  // Response playbooks & human approvals
  const [playbooks, setPlaybooks] = useState<ResponsePlaybookItem[]>([]);
  const [executions, setExecutions] = useState<ResponseExecutionItem[]>([]);
  const [approvals, setApprovals] = useState<ApprovalItem[]>([]);
  const [playbookName, setPlaybookName] = useState("");
  const [playbookIncludeIsolation, setPlaybookIncludeIsolation] = useState(true);

  const authHeaders = useCallback((): HeadersInit => {
    if (!session) return { "Content-Type": "application/json" };
    return {
      "Content-Type": "application/json",
      Authorization: `Bearer ${session.accessToken}`,
    };
  }, [session]);

  const loadIncidents = useCallback(async () => {
    if (!session) return;
    const params = new URLSearchParams();
    if (statusFilter) params.set("status", statusFilter);
    if (severityFilter) params.set("severity", severityFilter);
    if (searchFilter.trim()) params.set("search", searchFilter.trim());
    const qs = params.toString();
    const res = await fetch(`/api/v1/incidents${qs ? `?${qs}` : ""}`, {
      headers: authHeaders(),
    });
    if (!res.ok) {
      throw new Error(`Failed to load incidents (${res.status})`);
    }
    const data = (await res.json()) as IncidentSummary[];
    setIncidents(data);
  }, [authHeaders, searchFilter, session, severityFilter, statusFilter]);

  const loadResponseState = useCallback(async () => {
    if (!session) return;
    const headers = authHeaders();
    const [pbRes, exRes, apRes] = await Promise.all([
      fetch("/api/v1/response/playbooks", { headers }),
      fetch("/api/v1/response/executions?limit=10", { headers }),
      fetch("/api/v1/response/approvals?limit=20", { headers }),
    ]);
    if (pbRes.ok) {
      setPlaybooks((await pbRes.json()) as ResponsePlaybookItem[]);
    }
    if (exRes.ok) {
      setExecutions((await exRes.json()) as ResponseExecutionItem[]);
    }
    if (apRes.ok) {
      setApprovals((await apRes.json()) as ApprovalItem[]);
    }
  }, [authHeaders, session]);

  const loadIncidentDetail = useCallback(
    async (incidentId: string) => {
      if (!session) return;
      const res = await fetch(`/api/v1/incidents/${incidentId}`, {
        headers: authHeaders(),
      });
      if (!res.ok) {
        throw new Error(`Failed to load incident details (${res.status})`);
      }
      const detail = (await res.json()) as IncidentDetail;
      setSelectedIncident(detail);
      setAssignUserId(detail.active_assignee?.assignee_id ?? "");
      if (detail.root_cause) {
        setRcaCategory(detail.root_cause.root_cause_category);
        setRcaSummary(detail.root_cause.summary);
        setRcaRemediation(detail.root_cause.remediation_steps ?? "");
      } else {
        setRcaCategory("credential_compromise");
        setRcaSummary("");
        setRcaRemediation("");
      }
    },
    [authHeaders, session]
  );

  useEffect(() => {
    let active = true;
    async function initLoad() {
      if (!session) return;
      const headers = { Authorization: `Bearer ${session.accessToken}` };
      const params = new URLSearchParams();
      if (statusFilter) params.set("status", statusFilter);
      if (severityFilter) params.set("severity", severityFilter);
      if (searchFilter.trim()) params.set("search", searchFilter.trim());
      const qs = params.toString();
      try {
        const [incRes, analystsRes, pbRes, exRes, apRes] = await Promise.all([
          fetch(`/api/v1/incidents${qs ? `?${qs}` : ""}`, { headers }),
          fetch("/api/v1/incidents/analysts", { headers }),
          fetch("/api/v1/response/playbooks", { headers }),
          fetch("/api/v1/response/executions?limit=10", { headers }),
          fetch("/api/v1/response/approvals?limit=20", { headers }),
        ]);
        if (!active) return;
        if (incRes.ok) {
          setIncidents((await incRes.json()) as IncidentSummary[]);
        }
        if (analystsRes.ok) {
          setAnalysts((await analystsRes.json()) as AnalystOption[]);
        }
        if (pbRes.ok) {
          setPlaybooks((await pbRes.json()) as ResponsePlaybookItem[]);
        }
        if (exRes.ok) {
          setExecutions((await exRes.json()) as ResponseExecutionItem[]);
        }
        if (apRes.ok) {
          setApprovals((await apRes.json()) as ApprovalItem[]);
        }
      } catch (err: unknown) {
        if (!active) return;
        setErrorMessage(err instanceof Error ? err.message : "Failed to load incidents");
      }
    }
    void initLoad();
    return () => {
      active = false;
    };
  }, [searchFilter, session, severityFilter, statusFilter]);

  async function handleCreateIncident(event: FormEvent) {
    event.preventDefault();
    if (!session) return;
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const res = await fetch("/api/v1/incidents", {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({
          title: newTitle,
          description: newDescription || null,
          severity: newSeverity,
          priority: newPriority,
          source: "manual",
          assignee_id: newAssigneeId || null,
        }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { detail?: string };
        throw new Error(body.detail ?? `Failed to create incident (${res.status})`);
      }
      const created = (await res.json()) as IncidentDetail;
      setNewTitle("");
      setNewDescription("");
      setStatusMessage(`Created ${created.incident_number}`);
      await loadIncidents();
      setSelectedIncident(created);
    } catch (err: unknown) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to create incident");
    }
  }

  async function handleCorrelateAlerts() {
    if (!session) return;
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const res = await fetch("/api/v1/incidents/correlate", {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({}),
      });
      if (!res.ok) {
        throw new Error(`Correlation failed (${res.status})`);
      }
      const correlated = (await res.json()) as IncidentSummary[];
      setStatusMessage(
        correlated.length > 0
          ? `Correlated into ${correlated[0].incident_number}`
          : "No new correlated alert clusters found"
      );
      await loadIncidents();
    } catch (err: unknown) {
      setErrorMessage(err instanceof Error ? err.message : "Correlation failed");
    }
  }

  async function handleAssignAnalyst(event: FormEvent) {
    event.preventDefault();
    if (!session || !selectedIncident || !assignUserId) return;
    setErrorMessage(null);
    try {
      const res = await fetch(`/api/v1/incidents/${selectedIncident.id}/assign`, {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({ assignee_id: assignUserId, role: "responder" }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { detail?: string };
        throw new Error(body.detail ?? `Assignment failed (${res.status})`);
      }
      await Promise.all([loadIncidents(), loadIncidentDetail(selectedIncident.id)]);
      setStatusMessage("Analyst assignment updated");
    } catch (err: unknown) {
      setErrorMessage(err instanceof Error ? err.message : "Assignment failed");
    }
  }

  async function handleStatusChange(event: FormEvent) {
    event.preventDefault();
    if (!session || !selectedIncident) return;
    setErrorMessage(null);
    try {
      const res = await fetch(`/api/v1/incidents/${selectedIncident.id}/status`, {
        method: "PATCH",
        headers: authHeaders(),
        body: JSON.stringify({
          status: nextStatus,
          reason: statusReason || null,
        }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { detail?: string };
        throw new Error(body.detail ?? `Status update failed (${res.status})`);
      }
      setStatusReason("");
      await Promise.all([loadIncidents(), loadIncidentDetail(selectedIncident.id)]);
      setStatusMessage(`Status updated to ${nextStatus}`);
    } catch (err: unknown) {
      setErrorMessage(err instanceof Error ? err.message : "Status update failed");
    }
  }

  async function handleAddNote(event: FormEvent) {
    event.preventDefault();
    if (!session || !selectedIncident || !noteBody.trim()) return;
    setErrorMessage(null);
    try {
      const res = await fetch(`/api/v1/incidents/${selectedIncident.id}/notes`, {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({ body: noteBody, is_internal: true }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { detail?: string };
        throw new Error(body.detail ?? `Failed to add note (${res.status})`);
      }
      setNoteBody("");
      await Promise.all([loadIncidents(), loadIncidentDetail(selectedIncident.id)]);
    } catch (err: unknown) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to add note");
    }
  }

  function handleEvidenceFileSelect(file: File | null) {
    if (!file) {
      setEvidenceFileName(null);
      setEvidenceFileContentType(null);
      setEvidenceFileBase64(null);
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const result = typeof reader.result === "string" ? reader.result : "";
      const base64 = result.includes(",") ? result.split(",")[1] : result;
      setEvidenceFileName(file.name);
      setEvidenceFileContentType(file.type || "application/octet-stream");
      setEvidenceFileBase64(base64);
    };
    reader.readAsDataURL(file);
  }

  async function handleAddEvidence(event: FormEvent) {
    event.preventDefault();
    if (!session || !selectedIncident || !evidenceTitle.trim()) return;
    setErrorMessage(null);
    try {
      const res = await fetch(`/api/v1/incidents/${selectedIncident.id}/evidence`, {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({
          title: evidenceTitle,
          evidence_type: evidenceType,
          filename: evidenceFileName,
          content_type: evidenceFileContentType,
          content_base64: evidenceFileBase64,
        }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { detail?: string };
        throw new Error(body.detail ?? `Failed to attach evidence (${res.status})`);
      }
      setEvidenceTitle("");
      setEvidenceFileName(null);
      setEvidenceFileContentType(null);
      setEvidenceFileBase64(null);
      await Promise.all([loadIncidents(), loadIncidentDetail(selectedIncident.id)]);
    } catch (err: unknown) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to attach evidence");
    }
  }

  async function handleSaveRca(event: FormEvent) {
    event.preventDefault();
    if (!session || !selectedIncident || !rcaSummary.trim()) return;
    setErrorMessage(null);
    try {
      const res = await fetch(`/api/v1/incidents/${selectedIncident.id}/rca`, {
        method: "PUT",
        headers: authHeaders(),
        body: JSON.stringify({
          root_cause_category: rcaCategory,
          summary: rcaSummary,
          remediation_steps: rcaRemediation || null,
        }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { detail?: string };
        throw new Error(body.detail ?? `Failed to save RCA (${res.status})`);
      }
      await loadIncidentDetail(selectedIncident.id);
      setStatusMessage("Root-cause analysis saved");
    } catch (err: unknown) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to save RCA");
    }
  }

  return (
    <section
      data-testid="sentinelx-incidents-page"
      className="space-y-6 rounded-xl border border-slate-800 bg-slate-900/70 p-6"
    >
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-100">Security Incidents</h2>
          <p className="mt-1 text-sm text-slate-400">
            Correlated incident queue, lifecycle tracking, timelines, and forensic evidence.
          </p>
        </div>
        {session && (
          <button
            type="button"
            data-testid="incident-correlate-button"
            onClick={() => void handleCorrelateAlerts()}
            className="rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-sm font-medium text-cyan-200 hover:bg-cyan-500/25"
          >
            Correlate Open Alerts
          </button>
        )}
      </div>

      {!session && (
        <div
          data-testid="incidents-auth-required"
          className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-200"
        >
          Sign in or register an organization account to create, investigate, and manage security incidents.
        </div>
      )}

      {errorMessage && (
        <div
          data-testid="incidents-error-message"
          className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-200"
        >
          {errorMessage}
        </div>
      )}

      {statusMessage && (
        <div
          data-testid="incidents-status-message"
          className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-200"
        >
          {statusMessage}
        </div>
      )}

      {session && (
        <>
          <div className="grid gap-6 lg:grid-cols-3">
            {/* Create Incident Form */}
            <form
              onSubmit={(e) => void handleCreateIncident(e)}
              data-testid="incident-create-form"
              className="space-y-3 rounded-xl border border-slate-800 bg-slate-950/60 p-4"
            >
              <h3 className="text-sm font-semibold uppercase tracking-wide text-slate-300">
                Create Incident
              </h3>
              <input
                type="text"
                required
                placeholder="Incident title"
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
                data-testid="incident-title-input"
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-100"
              />
              <textarea
                placeholder="Description & initial triage context"
                value={newDescription}
                onChange={(e) => setNewDescription(e.target.value)}
                data-testid="incident-description-input"
                rows={2}
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-100"
              />
              <div className="grid grid-cols-2 gap-2">
                <select
                  value={newSeverity}
                  onChange={(e) => setNewSeverity(e.target.value)}
                  data-testid="incident-severity-select"
                  className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-2 text-sm text-slate-100"
                >
                  {SEVERITY_OPTIONS.map((sev) => (
                    <option key={sev} value={sev}>
                      Severity: {sev}
                    </option>
                  ))}
                </select>
                <select
                  value={newPriority}
                  onChange={(e) => setNewPriority(e.target.value)}
                  data-testid="incident-priority-select"
                  className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-2 text-sm text-slate-100"
                >
                  {PRIORITY_OPTIONS.map((p) => (
                    <option key={p} value={p}>
                      Priority: {p.toUpperCase()}
                    </option>
                  ))}
                </select>
              </div>
              <select
                value={newAssigneeId}
                onChange={(e) => setNewAssigneeId(e.target.value)}
                data-testid="incident-assignee-select"
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-2 text-sm text-slate-100"
              >
                <option value="">Auto-assign analyst</option>
                {analysts.map((a) => (
                  <option key={a.user_id} value={a.user_id}>
                    {a.full_name} ({a.role})
                  </option>
                ))}
              </select>
              <button
                type="submit"
                data-testid="incident-create-button"
                className="w-full rounded-lg bg-cyan-600 px-4 py-2 text-sm font-semibold text-white hover:bg-cyan-500"
              >
                Create Incident
              </button>
            </form>

            {/* Incident Queue */}
            <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-950/60 p-4 lg:col-span-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold uppercase tracking-wide text-slate-300">
                  Incident Queue ({incidents.length})
                </h3>
                <div className="flex flex-wrap gap-2">
                  <input
                    type="text"
                    placeholder="Search..."
                    value={searchFilter}
                    onChange={(e) => setSearchFilter(e.target.value)}
                    data-testid="incidents-search-input"
                    className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-100"
                  />
                  <select
                    value={statusFilter}
                    onChange={(e) => setStatusFilter(e.target.value)}
                    data-testid="incidents-status-filter"
                    className="rounded-lg border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100"
                  >
                    <option value="">All Statuses</option>
                    {STATUS_OPTIONS.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                  <select
                    value={severityFilter}
                    onChange={(e) => setSeverityFilter(e.target.value)}
                    data-testid="incidents-severity-filter"
                    className="rounded-lg border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100"
                  >
                    <option value="">All Severities</option>
                    {SEVERITY_OPTIONS.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="space-y-2" data-testid="incidents-list">
                {incidents.length === 0 ? (
                  <p className="text-sm text-slate-400">No incidents match the current filters.</p>
                ) : (
                  incidents.map((inc) => (
                    <div
                      key={inc.id}
                      data-testid={`incident-row-${inc.incident_number}`}
                      className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border p-3 ${
                        selectedIncident?.id === inc.id
                          ? "border-cyan-500/50 bg-cyan-950/20"
                          : "border-slate-800 bg-slate-900/60"
                      }`}
                    >
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-xs font-semibold text-cyan-300">
                            {inc.incident_number}
                          </span>
                          <span className="text-sm font-medium text-slate-100">{inc.title}</span>
                          <span
                            className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${badgeClass(inc.severity)}`}
                          >
                            {inc.severity}
                          </span>
                          <span
                            className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${badgeClass(inc.priority)}`}
                          >
                            {inc.priority.toUpperCase()}
                          </span>
                          <span
                            className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${badgeClass(inc.status)}`}
                          >
                            {inc.status}
                          </span>
                        </div>
                        <p className="text-xs text-slate-400">
                          Assignee:{" "}
                          {inc.active_assignee?.assignee_email ?? "Unassigned"} · Events:{" "}
                          {inc.linked_event_count} · Notes: {inc.note_count} · Evidence:{" "}
                          {inc.evidence_count}
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => void loadIncidentDetail(inc.id)}
                        data-testid={`incident-inspect-${inc.incident_number}`}
                        className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700"
                      >
                        Investigate
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>

          {/* Selected Incident Detail */}
          {selectedIncident && (
            <div
              data-testid="incident-detail-panel"
              className="space-y-6 rounded-xl border border-slate-800 bg-slate-950/70 p-5"
            >
              <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-sm font-semibold text-cyan-300">
                      {selectedIncident.incident_number}
                    </span>
                    <h3 className="text-lg font-semibold text-white">{selectedIncident.title}</h3>
                    <span
                      data-testid="incident-detail-status"
                      className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${badgeClass(selectedIncident.status)}`}
                    >
                      {selectedIncident.status}
                    </span>
                  </div>
                  {selectedIncident.description && (
                    <p className="mt-1 text-sm text-slate-300">{selectedIncident.description}</p>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedIncident(null)}
                  data-testid="incident-detail-close"
                  className="rounded-lg border border-slate-700 px-3 py-1 text-xs text-slate-300 hover:bg-slate-800"
                >
                  Close
                </button>
              </div>

              {/* Assignment & Lifecycle Controls */}
              <div className="grid gap-4 md:grid-cols-2">
                <form
                  onSubmit={(e) => void handleAssignAnalyst(e)}
                  className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/60 p-3"
                >
                  <label className="w-full text-xs font-semibold uppercase text-slate-400">
                    Assignment
                  </label>
                  <select
                    value={assignUserId}
                    onChange={(e) => setAssignUserId(e.target.value)}
                    data-testid="incident-detail-assignee-select"
                    className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-sm text-slate-100"
                  >
                    <option value="">Select analyst...</option>
                    {analysts.map((a) => (
                      <option key={a.user_id} value={a.user_id}>
                        {a.full_name} ({a.email})
                      </option>
                    ))}
                  </select>
                  <button
                    type="submit"
                    data-testid="incident-detail-assign-button"
                    className="rounded-lg bg-slate-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-600"
                  >
                    Assign
                  </button>
                </form>

                <form
                  onSubmit={(e) => void handleStatusChange(e)}
                  className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/60 p-3"
                >
                  <label className="w-full text-xs font-semibold uppercase text-slate-400">
                    Lifecycle Status
                  </label>
                  <select
                    value={nextStatus}
                    onChange={(e) => setNextStatus(e.target.value)}
                    data-testid="incident-detail-status-select"
                    className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-sm text-slate-100"
                  >
                    {STATUS_OPTIONS.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                  <input
                    type="text"
                    placeholder="Transition reason"
                    value={statusReason}
                    onChange={(e) => setStatusReason(e.target.value)}
                    data-testid="incident-detail-status-reason"
                    className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-sm text-slate-100"
                  />
                  <button
                    type="submit"
                    data-testid="incident-detail-status-button"
                    className="rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500"
                  >
                    Update Status
                  </button>
                </form>
              </div>

              {/* Notes, Evidence, and RCA */}
              <div className="grid gap-6 lg:grid-cols-3">
                {/* Investigation Notes */}
                <div className="space-y-3 rounded-lg border border-slate-800 bg-slate-900/50 p-4">
                  <h4 className="text-sm font-semibold text-slate-200">
                    Investigation Notes ({selectedIncident.notes.length})
                  </h4>
                  <form onSubmit={(e) => void handleAddNote(e)} className="space-y-2">
                    <textarea
                      placeholder="Document triage findings..."
                      value={noteBody}
                      onChange={(e) => setNoteBody(e.target.value)}
                      data-testid="incident-note-input"
                      rows={2}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-sm text-slate-100"
                    />
                    <button
                      type="submit"
                      data-testid="incident-note-submit"
                      className="rounded-lg bg-slate-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-600"
                    >
                      Add Note
                    </button>
                  </form>
                  <ul className="space-y-2" data-testid="incident-notes-list">
                    {selectedIncident.notes.map((n) => (
                      <li
                        key={n.id}
                        className="rounded border border-slate-800 bg-slate-950/70 p-2 text-xs text-slate-200"
                      >
                        <p>{n.body}</p>
                        <span className="mt-1 block text-[11px] text-slate-500">
                          {new Date(n.created_at).toLocaleString()}
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>

                {/* Forensic Evidence */}
                <div className="space-y-3 rounded-lg border border-slate-800 bg-slate-900/50 p-4">
                  <h4 className="text-sm font-semibold text-slate-200">
                    Evidence ({selectedIncident.evidence.length})
                  </h4>
                  <form onSubmit={(e) => void handleAddEvidence(e)} className="space-y-2">
                    <input
                      type="text"
                      placeholder="Evidence title"
                      value={evidenceTitle}
                      onChange={(e) => setEvidenceTitle(e.target.value)}
                      data-testid="incident-evidence-title-input"
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-sm text-slate-100"
                    />
                    <select
                      value={evidenceType}
                      onChange={(e) => setEvidenceType(e.target.value)}
                      data-testid="incident-evidence-type-select"
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-sm text-slate-100"
                    >
                      <option value="log_extract">Log Extract</option>
                      <option value="pcap">Packet Capture</option>
                      <option value="screenshot">Screenshot</option>
                      <option value="artifact">Forensic Artifact</option>
                    </select>
                    <input
                      type="file"
                      onChange={(e) => handleEvidenceFileSelect(e.target.files?.[0] ?? null)}
                      data-testid="incident-evidence-file-input"
                      className="w-full text-xs text-slate-400"
                    />
                    <button
                      type="submit"
                      data-testid="incident-evidence-submit"
                      className="rounded-lg bg-slate-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-600"
                    >
                      Attach Evidence
                    </button>
                  </form>
                  <ul className="space-y-2" data-testid="incident-evidence-list">
                    {selectedIncident.evidence.map((ev) => (
                      <li
                        key={ev.id}
                        className="rounded border border-slate-800 bg-slate-950/70 p-2 text-xs text-slate-200"
                      >
                        <div className="font-medium">{ev.title}</div>
                        <div className="text-[11px] text-slate-400">
                          Type: {ev.evidence_type}
                          {ev.sha256_hash ? ` · SHA256: ${ev.sha256_hash.slice(0, 12)}...` : ""}
                        </div>
                      </li>
                    ))}
                  </ul>
                </div>

                {/* Root-Cause Analysis */}
                <div className="space-y-3 rounded-lg border border-slate-800 bg-slate-900/50 p-4">
                  <h4 className="text-sm font-semibold text-slate-200">Root-Cause Analysis</h4>
                  <form onSubmit={(e) => void handleSaveRca(e)} className="space-y-2">
                    <input
                      type="text"
                      placeholder="Category (e.g. credential_compromise)"
                      value={rcaCategory}
                      onChange={(e) => setRcaCategory(e.target.value)}
                      data-testid="incident-rca-category-input"
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-sm text-slate-100"
                    />
                    <textarea
                      placeholder="Root cause summary"
                      value={rcaSummary}
                      onChange={(e) => setRcaSummary(e.target.value)}
                      data-testid="incident-rca-summary-input"
                      rows={2}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-sm text-slate-100"
                    />
                    <textarea
                      placeholder="Remediation steps"
                      value={rcaRemediation}
                      onChange={(e) => setRcaRemediation(e.target.value)}
                      data-testid="incident-rca-remediation-input"
                      rows={2}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-sm text-slate-100"
                    />
                    <button
                      type="submit"
                      data-testid="incident-rca-submit"
                      className="rounded-lg bg-slate-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-600"
                    >
                      Save RCA
                    </button>
                  </form>
                </div>
              </div>

              {/* Timeline & Audit History */}
              <div className="grid gap-6 md:grid-cols-2">
                <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-900/50 p-4">
                  <h4 className="text-sm font-semibold text-slate-200">
                    Incident Timeline ({selectedIncident.timeline.length})
                  </h4>
                  <ul className="space-y-2" data-testid="incident-timeline-list">
                    {selectedIncident.timeline.map((item, idx) => (
                      <li
                        key={`${item.kind}-${idx}`}
                        className="rounded border border-slate-800 bg-slate-950/70 p-2 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-cyan-300">{item.title}</span>
                          <span className="text-[11px] text-slate-500">
                            {new Date(item.timestamp).toLocaleString()}
                          </span>
                        </div>
                        <p className="mt-1 text-slate-300">{item.description}</p>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-900/50 p-4">
                  <h4 className="text-sm font-semibold text-slate-200">
                    Tamper-Evident Audit History ({selectedIncident.audit_logs.length})
                  </h4>
                  <ul className="space-y-2" data-testid="incident-audit-list">
                    {selectedIncident.audit_logs.map((entry) => (
                      <li
                        key={entry.id}
                        className="rounded border border-slate-800 bg-slate-950/70 p-2 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono font-semibold text-emerald-300">
                            #{entry.sequence_number} {entry.action}
                          </span>
                          <span className="text-[11px] text-slate-500">{entry.outcome}</span>
                        </div>
                        <p className="mt-1 font-mono text-[11px] text-slate-400">
                          Hash: {entry.record_hash.slice(0, 16)}...
                        </p>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>
          )}

          {/* Automated Response Playbooks & Human Approval Gates */}
          <div
            className="space-y-4 rounded-xl border border-slate-800 bg-slate-950/60 p-5"
            data-testid="response-playbooks-panel"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-base font-semibold text-slate-100">
                  Automated Response Playbooks & Human Approvals
                </h3>
                <p className="text-xs text-slate-400">
                  Configure SOAR playbooks with automatic investigation assignment, notifications, and approval gates for high-impact containment.
                </p>
              </div>
            </div>

            <form
              onSubmit={async (event: FormEvent) => {
                event.preventDefault();
                if (!session || !playbookName.trim()) return;
                setErrorMessage(null);
                setStatusMessage(null);
                const steps: Record<string, unknown>[] = [
                  { name: "Assign Investigation", type: "assign_investigation", task: "Triage & contain incident" },
                  { name: "Notify SecOps Team", type: "notify_team", channel: "slack", severity: "high" },
                  { name: "Recommend Remediation", type: "recommend_remediation" },
                ];
                if (playbookIncludeIsolation) {
                  steps.push({
                    name: "Isolate Production Asset",
                    type: "isolate_asset",
                    action_summary: "Isolate production asset pending Security Admin approval",
                  });
                }
                try {
                  const res = await fetch("/api/v1/response/playbooks", {
                    method: "POST",
                    headers: authHeaders(),
                    body: JSON.stringify({
                      name: playbookName.trim(),
                      description: "Automated incident containment playbook",
                      trigger_type: "manual",
                      requires_approval: true,
                      steps,
                    }),
                  });
                  if (!res.ok) {
                    const body = (await res.json().catch(() => ({}))) as { detail?: string };
                    throw new Error(body.detail ?? `Failed to create playbook (${res.status})`);
                  }
                  setPlaybookName("");
                  setStatusMessage("Response playbook created.");
                  await loadResponseState();
                } catch (err: unknown) {
                  setErrorMessage(err instanceof Error ? err.message : "Failed to create playbook");
                }
              }}
              className="flex flex-wrap items-center gap-3"
              data-testid="playbook-create-form"
            >
              <input
                type="text"
                placeholder="Playbook name (e.g. Ransomware Containment)"
                value={playbookName}
                onChange={(e) => setPlaybookName(e.target.value)}
                data-testid="playbook-name-input"
                required
                className="min-w-[260px] flex-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-slate-100"
              />
              <label className="flex items-center gap-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={playbookIncludeIsolation}
                  onChange={(e) => setPlaybookIncludeIsolation(e.target.checked)}
                  data-testid="playbook-isolation-checkbox"
                />
                Include high-impact asset isolation gate
              </label>
              <button
                type="submit"
                data-testid="playbook-create-button"
                className="rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500"
              >
                Create Playbook
              </button>
            </form>

            <div className="grid gap-4 md:grid-cols-2">
              <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-900/50 p-4">
                <h4 className="text-sm font-semibold text-slate-200">Configured Playbooks ({playbooks.length})</h4>
                <ul className="space-y-2" data-testid="playbooks-list">
                  {playbooks.map((pb) => (
                    <li
                      key={pb.id}
                      data-testid={`playbook-row-${pb.name}`}
                      className="flex items-center justify-between gap-2 rounded border border-slate-800 bg-slate-950/70 p-2.5 text-xs"
                    >
                      <div>
                        <p className="font-semibold text-slate-100">{pb.name}</p>
                        <p className="text-[11px] text-slate-400">
                          {pb.steps.length} steps • approval {pb.requires_approval ? "required" : "optional"}
                        </p>
                      </div>
                      <button
                        type="button"
                        data-testid={`playbook-trigger-button-${pb.name}`}
                        onClick={async () => {
                          if (!session) return;
                          setErrorMessage(null);
                          setStatusMessage(null);
                          try {
                            const res = await fetch(`/api/v1/response/playbooks/${pb.id}/trigger`, {
                              method: "POST",
                              headers: authHeaders(),
                              body: JSON.stringify({
                                incident_id: selectedIncident?.id ?? null,
                                runtime_context: {},
                              }),
                            });
                            if (!res.ok) {
                              const body = (await res.json().catch(() => ({}))) as { detail?: string };
                              throw new Error(body.detail ?? `Trigger failed (${res.status})`);
                            }
                            const ex = (await res.json()) as ResponseExecutionItem;
                            setStatusMessage(`Playbook '${pb.name}' execution status: ${ex.status}`);
                            await loadResponseState();
                            if (selectedIncident) {
                              await loadIncidentDetail(selectedIncident.id);
                            }
                          } catch (err: unknown) {
                            setErrorMessage(err instanceof Error ? err.message : "Failed to trigger playbook");
                          }
                        }}
                        className="rounded bg-indigo-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-indigo-500"
                      >
                        Trigger
                      </button>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-900/50 p-4" data-testid="approvals-panel">
                <h4 className="text-sm font-semibold text-slate-200">High-Impact Approval Queue ({approvals.length})</h4>
                <ul className="space-y-2" data-testid="approvals-list">
                  {approvals.map((ap) => (
                    <li
                      key={ap.id}
                      data-testid={`approval-row-${ap.id}`}
                      className="space-y-1.5 rounded border border-slate-800 bg-slate-950/70 p-2.5 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-amber-300">{ap.action_summary}</span>
                        <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[11px] text-slate-200">
                          {ap.status}
                        </span>
                      </div>
                      {ap.status === "pending" && (
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            data-testid="approval-approve-button"
                            onClick={async () => {
                              if (!session) return;
                              setErrorMessage(null);
                              try {
                                const res = await fetch(`/api/v1/response/approvals/${ap.id}/decide`, {
                                  method: "POST",
                                  headers: authHeaders(),
                                  body: JSON.stringify({
                                    decision: "approved",
                                    decision_notes: "Approved by Security Admin",
                                  }),
                                });
                                if (!res.ok) {
                                  const body = (await res.json().catch(() => ({}))) as { detail?: string };
                                  throw new Error(body.detail ?? `Approval failed (${res.status})`);
                                }
                                setStatusMessage("High-impact action approved and executed.");
                                await loadResponseState();
                              } catch (err: unknown) {
                                setErrorMessage(err instanceof Error ? err.message : "Approval failed");
                              }
                            }}
                            className="rounded bg-emerald-600 px-2 py-1 text-[11px] font-semibold text-white hover:bg-emerald-500"
                          >
                            Approve
                          </button>
                          <button
                            type="button"
                            data-testid="approval-reject-button"
                            onClick={async () => {
                              if (!session) return;
                              setErrorMessage(null);
                              try {
                                const res = await fetch(`/api/v1/response/approvals/${ap.id}/decide`, {
                                  method: "POST",
                                  headers: authHeaders(),
                                  body: JSON.stringify({
                                    decision: "rejected",
                                    decision_notes: "Rejected by Security Admin",
                                  }),
                                });
                                if (!res.ok) {
                                  const body = (await res.json().catch(() => ({}))) as { detail?: string };
                                  throw new Error(body.detail ?? `Rejection failed (${res.status})`);
                                }
                                setStatusMessage("High-impact action rejected.");
                                await loadResponseState();
                              } catch (err: unknown) {
                                setErrorMessage(err instanceof Error ? err.message : "Rejection failed");
                              }
                            }}
                            className="rounded bg-rose-600 px-2 py-1 text-[11px] font-semibold text-white hover:bg-rose-500"
                          >
                            Reject
                          </button>
                        </div>
                      )}
                    </li>
                  ))}
                </ul>
              </div>
            </div>

            <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-900/50 p-4" data-testid="executions-panel">
              <h4 className="text-sm font-semibold text-slate-200">Playbook Execution History ({executions.length})</h4>
              <ul className="space-y-2" data-testid="executions-list">
                {executions.map((ex) => (
                  <li
                    key={ex.id}
                    className="rounded border border-slate-800 bg-slate-950/70 p-2.5 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-cyan-300">Execution {ex.id.slice(0, 8)}</span>
                      <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[11px] text-slate-200">
                        {ex.status}
                      </span>
                    </div>
                    <p className="mt-1 text-[11px] text-slate-400">
                      Recorded steps: {ex.execution_log.length}
                    </p>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </>
      )}
    </section>
  );
}
