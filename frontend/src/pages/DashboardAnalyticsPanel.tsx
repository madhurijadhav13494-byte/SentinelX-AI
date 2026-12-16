import { FormEvent, useCallback, useEffect, useState } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { AuthSession } from "./authTypes";

interface VulnerabilityDistributionItem {
  severity: string;
  count: number;
}

interface AssetRiskScoreItem {
  asset_id: string;
  hostname: string;
  criticality: string;
  open_alerts: number;
  open_vulnerabilities: number;
  risk_score: number;
}

interface AnalystWorkloadItem {
  user_id: string;
  email: string;
  full_name: string;
  assigned_incidents: number;
  open_incidents: number;
  remediation_tasks: number;
}

interface DashboardAnalyticsPayload {
  total_events: number;
  active_alerts: number;
  total_alerts: number;
  open_incidents: number;
  resolved_incidents: number;
  critical_high_incidents: number;
  total_incidents: number;
  mttd_minutes: number;
  mttr_minutes: number;
  vulnerability_distribution: VulnerabilityDistributionItem[];
  asset_risk_scores: AssetRiskScoreItem[];
  analyst_workload: AnalystWorkloadItem[];
}

interface ThreatTrendPoint {
  date: string;
  events: number;
  alerts: number;
  incidents: number;
  critical_alerts: number;
}

interface NotificationItem {
  id: string;
  channel: string;
  title: string;
  message: string;
  severity: string;
  status: string;
  is_read: boolean;
  created_at: string;
}

interface NotificationRuleItem {
  id: string;
  name: string;
  event_type: string;
  channel: string;
  severity_threshold: string;
  is_active: boolean;
}

interface WorkflowExecutionItem {
  id: string;
  workflow_type: string;
  trigger_event: string;
  channel: string;
  status: string;
  executed_at: string;
}

interface DashboardAnalyticsPanelProps {
  session: AuthSession;
}

export function DashboardAnalyticsPanel({ session }: DashboardAnalyticsPanelProps) {
  const [analytics, setAnalytics] = useState<DashboardAnalyticsPayload | null>(null);
  const [trends, setTrends] = useState<ThreatTrendPoint[]>([]);
  const [trendDays, setTrendDays] = useState<number>(14);
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [rules, setRules] = useState<NotificationRuleItem[]>([]);
  const [workflows, setWorkflows] = useState<WorkflowExecutionItem[]>([]);
  const [panelError, setPanelError] = useState<string | null>(null);

  const [reportType, setReportType] = useState<"executive" | "incident" | "vulnerability" | "compliance">("incident");
  const [reportFormat, setReportFormat] = useState<"pdf" | "csv" | "json">("pdf");
  const [reportStatus, setReportStatus] = useState<string | null>(null);
  const [reportLoading, setReportLoading] = useState(false);

  const [ruleName, setRuleName] = useState("");
  const [ruleEventType, setRuleEventType] = useState<string>("incident.critical");
  const [ruleChannel, setRuleChannel] = useState<string>("both");
  const [workflowStatus, setWorkflowStatus] = useState<string | null>(null);

  const loadAnalyticsAndNotifications = useCallback(async () => {
    const headers = { Authorization: `Bearer ${session.accessToken}` };
    try {
      const [dashRes, trendsRes, notifRes, rulesRes, wfRes] = await Promise.all([
        fetch("/api/v1/analytics/dashboard", { headers }),
        fetch(`/api/v1/analytics/threat-trends?days=${trendDays}`, { headers }),
        fetch("/api/v1/notifications?limit=20", { headers }),
        fetch("/api/v1/notifications/rules", { headers }),
        fetch("/api/v1/notifications/workflows?limit=20", { headers }),
      ]);
      if (dashRes.ok) {
        const dashData = (await dashRes.json()) as Partial<DashboardAnalyticsPayload>;
        if (typeof dashData.total_events === "number") {
          setAnalytics({
            total_events: dashData.total_events ?? 0,
            active_alerts: dashData.active_alerts ?? 0,
            total_alerts: dashData.total_alerts ?? 0,
            open_incidents: dashData.open_incidents ?? 0,
            resolved_incidents: dashData.resolved_incidents ?? 0,
            critical_high_incidents: dashData.critical_high_incidents ?? 0,
            total_incidents: dashData.total_incidents ?? 0,
            mttd_minutes: dashData.mttd_minutes ?? 0,
            mttr_minutes: dashData.mttr_minutes ?? 0,
            vulnerability_distribution: Array.isArray(dashData.vulnerability_distribution)
              ? dashData.vulnerability_distribution
              : [],
            asset_risk_scores: Array.isArray(dashData.asset_risk_scores)
              ? dashData.asset_risk_scores
              : [],
            analyst_workload: Array.isArray(dashData.analyst_workload)
              ? dashData.analyst_workload
              : [],
          });
        }
      }
      if (trendsRes.ok) {
        const data = (await trendsRes.json()) as { series?: unknown };
        setTrends(Array.isArray(data.series) ? (data.series as ThreatTrendPoint[]) : []);
      }
      if (notifRes.ok) {
        const data = await notifRes.json();
        setNotifications(Array.isArray(data) ? (data as NotificationItem[]) : []);
      }
      if (rulesRes.ok) {
        const data = await rulesRes.json();
        setRules(Array.isArray(data) ? (data as NotificationRuleItem[]) : []);
      }
      if (wfRes.ok) {
        const data = await wfRes.json();
        setWorkflows(Array.isArray(data) ? (data as WorkflowExecutionItem[]) : []);
      }
      setPanelError(null);
    } catch {
      setPanelError("Unable to load SOC analytics telemetry.");
    }
  }, [session.accessToken, trendDays]);

  useEffect(() => {
    let active = true;
    async function fetchInitial() {
      if (!active) return;
      await loadAnalyticsAndNotifications();
    }
    void fetchInitial();
    return () => {
      active = false;
    };
  }, [loadAnalyticsAndNotifications]);

  async function handleGenerateReport(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setReportLoading(true);
    setReportStatus(null);
    try {
      const res = await fetch("/api/v1/ai/generate-report", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${session.accessToken}`,
        },
        body: JSON.stringify({
          report_type: reportType,
          format: reportFormat,
        }),
      });
      if (!res.ok) {
        setReportStatus(`Report generation failed (${res.status})`);
        return;
      }
      if (reportFormat === "json") {
        const payload = (await res.json()) as { title?: string; total_records?: number };
        setReportStatus(`Generated JSON report "${payload.title ?? reportType}" (${payload.total_records ?? 0} records).`);
      } else {
        const blob = await res.blob();
        setReportStatus(
          `Generated ${reportFormat.toUpperCase()} ${reportType} report (${blob.size} bytes) ready for download.`,
        );
      }
    } catch {
      setReportStatus("Report generation request failed.");
    } finally {
      setReportLoading(false);
    }
  }

  async function handleCreateRule(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!ruleName.trim()) return;
    setWorkflowStatus(null);
    try {
      const res = await fetch("/api/v1/notifications/rules", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${session.accessToken}`,
        },
        body: JSON.stringify({
          name: ruleName.trim(),
          event_type: ruleEventType,
          channel: ruleChannel,
          severity_threshold: "high",
          recipient_emails: [session.user.email],
        }),
      });
      if (res.ok) {
        setRuleName("");
        setWorkflowStatus("Notification rule created.");
        await loadAnalyticsAndNotifications();
      } else {
        const err = (await res.json()) as { detail?: string };
        setWorkflowStatus(err.detail ?? "Failed to create rule.");
      }
    } catch {
      setWorkflowStatus("Unable to create notification rule.");
    }
  }

  async function handleMarkRead(notificationId: string) {
    const res = await fetch(`/api/v1/notifications/${notificationId}/read`, {
      method: "POST",
      headers: { Authorization: `Bearer ${session.accessToken}` },
    });
    if (res.ok) {
      setNotifications((prev) =>
        prev.map((n) => (n.id === notificationId ? { ...n, is_read: true, status: "read" } : n)),
      );
    }
  }

  async function handleRunWorkflow(endpoint: string, body: Record<string, unknown>, label: string) {
    setWorkflowStatus(null);
    const res = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${session.accessToken}`,
      },
      body: JSON.stringify(body),
    });
    if (res.ok) {
      const data = (await res.json()) as { triggered_count: number };
      setWorkflowStatus(`${label}: ${data.triggered_count} workflow(s) executed.`);
      await loadAnalyticsAndNotifications();
    } else {
      setWorkflowStatus(`${label} failed (${res.status}).`);
    }
  }

  const unreadCount = notifications.filter((n) => !n.is_read).length;

  return (
    <div data-testid="soc-analytics-section" className="space-y-6">
      {panelError && (
        <p className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-sm text-rose-300">
          {panelError}
        </p>
      )}

      {/* Live SOC Analytics KPIs */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-base font-semibold text-slate-100">
              Live SOC Analytics &amp; Operational Metrics
            </h3>
            <p className="text-sm text-slate-400">
              Tenant-scoped telemetry across events, alerts, incidents, vulnerabilities, and analyst workload.
            </p>
          </div>
          <button
            type="button"
            data-testid="analytics-refresh-button"
            onClick={() => void loadAnalyticsAndNotifications()}
            className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            Refresh Metrics
          </button>
        </div>

        <div className="mt-4 grid gap-4 sm:grid-cols-3 lg:grid-cols-6">
          <div data-testid="analytics-total-events" className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
            <p className="text-xs text-slate-400">Total Events</p>
            <p className="mt-1 text-xl font-bold text-white">{analytics?.total_events ?? 0}</p>
          </div>
          <div data-testid="analytics-active-alerts" className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
            <p className="text-xs text-slate-400">Active Alerts</p>
            <p className="mt-1 text-xl font-bold text-amber-300">{analytics?.active_alerts ?? 0}</p>
          </div>
          <div
            data-testid="analytics-critical-high-incidents"
            className="rounded-lg border border-slate-800 bg-slate-950/60 p-3"
          >
            <p className="text-xs text-slate-400">Critical / High</p>
            <p className="mt-1 text-xl font-bold text-rose-400">
              {analytics?.critical_high_incidents ?? 0}
            </p>
          </div>
          <div
            data-testid="analytics-open-resolved-incidents"
            className="rounded-lg border border-slate-800 bg-slate-950/60 p-3"
          >
            <p className="text-xs text-slate-400">Open / Resolved</p>
            <p className="mt-1 text-xl font-bold text-cyan-300">
              {analytics?.open_incidents ?? 0} / {analytics?.resolved_incidents ?? 0}
            </p>
          </div>
          <div data-testid="analytics-mttd" className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
            <p className="text-xs text-slate-400">MTTD (min)</p>
            <p className="mt-1 text-xl font-bold text-emerald-300">{analytics?.mttd_minutes ?? 0}</p>
          </div>
          <div data-testid="analytics-mttr" className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
            <p className="text-xs text-slate-400">MTTR (min)</p>
            <p className="mt-1 text-xl font-bold text-emerald-300">{analytics?.mttr_minutes ?? 0}</p>
          </div>
        </div>

        {/* Charts Row */}
        <div className="mt-6 grid gap-6 lg:grid-cols-2">
          <div data-testid="threat-trends-chart" className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            <div className="mb-3 flex items-center justify-between">
              <h4 className="text-sm font-semibold text-slate-200">Threat Trends</h4>
              <select
                aria-label="Trend window"
                value={trendDays}
                onChange={(e) => setTrendDays(Number(e.target.value))}
                className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-200"
              >
                <option value={7}>Last 7 days</option>
                <option value={14}>Last 14 days</option>
                <option value={30}>Last 30 days</option>
              </select>
            </div>
            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height={220}>
                <AreaChart data={trends}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="date" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                  <Tooltip />
                  <Area type="monotone" dataKey="events" stroke="#22d3ee" fill="#22d3ee" fillOpacity={0.2} />
                  <Area type="monotone" dataKey="alerts" stroke="#f59e0b" fill="#f59e0b" fillOpacity={0.2} />
                  <Area type="monotone" dataKey="incidents" stroke="#f43f5e" fill="#f43f5e" fillOpacity={0.2} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div
            data-testid="vulnerability-distribution-chart"
            className="rounded-lg border border-slate-800 bg-slate-950/60 p-4"
          >
            <h4 className="mb-3 text-sm font-semibold text-slate-200">Vulnerability Distribution</h4>
            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height={220}>
                <BarChart data={analytics?.vulnerability_distribution ?? []}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="severity" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                  <Tooltip />
                  <Bar dataKey="count" fill="#38bdf8" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>

        {/* Asset Risk Scores & Analyst Workload */}
        <div className="mt-6 grid gap-6 lg:grid-cols-2">
          <div data-testid="asset-risk-scores-panel" className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            <h4 className="mb-3 text-sm font-semibold text-slate-200">Asset Risk Scores</h4>
            {(analytics?.asset_risk_scores ?? []).length === 0 ? (
              <p className="text-xs text-slate-400">No monitored assets scored yet.</p>
            ) : (
              <ul className="space-y-2 text-xs">
                {analytics?.asset_risk_scores.map((asset) => (
                  <li
                    key={asset.asset_id}
                    className="flex items-center justify-between rounded border border-slate-800 bg-slate-900/70 px-3 py-2"
                  >
                    <span className="font-medium text-slate-200">
                      {asset.hostname} ({asset.criticality})
                    </span>
                    <span className="font-semibold text-amber-300">
                      Risk {asset.risk_score} · {asset.open_alerts} alerts · {asset.open_vulnerabilities} vulns
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div data-testid="analyst-workload-panel" className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            <h4 className="mb-3 text-sm font-semibold text-slate-200">Analyst Workload</h4>
            {(analytics?.analyst_workload ?? []).length === 0 ? (
              <p className="text-xs text-slate-400">No active incident or remediation assignments.</p>
            ) : (
              <ul className="space-y-2 text-xs">
                {analytics?.analyst_workload.map((analyst) => (
                  <li
                    key={analyst.user_id}
                    className="flex items-center justify-between rounded border border-slate-800 bg-slate-900/70 px-3 py-2"
                  >
                    <span className="font-medium text-slate-200">{analyst.full_name || analyst.email}</span>
                    <span className="text-cyan-300">
                      {analyst.open_incidents} open / {analyst.assigned_incidents} assigned ·{" "}
                      {analyst.remediation_tasks} SLA tasks
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>

      {/* Report Generation & Export */}
      <div data-testid="report-export-panel" className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
        <h3 className="text-base font-semibold text-slate-100">Security Reports &amp; Export (PDF / CSV)</h3>
        <p className="mt-1 text-sm text-slate-400">
          Generate executive, incident resolution, vulnerability, or compliance reports via AI reporting.
        </p>
        <form onSubmit={(e) => void handleGenerateReport(e)} className="mt-4 flex flex-wrap items-center gap-3">
          <select
            aria-label="Report type"
            data-testid="report-type-select"
            value={reportType}
            onChange={(e) =>
              setReportType(e.target.value as "executive" | "incident" | "vulnerability" | "compliance")
            }
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
          >
            <option value="incident">Incident Resolution Report</option>
            <option value="vulnerability">Vulnerability Report</option>
            <option value="executive">Executive Summary</option>
            <option value="compliance">Compliance Report</option>
          </select>
          <select
            aria-label="Report format"
            data-testid="report-format-select"
            value={reportFormat}
            onChange={(e) => setReportFormat(e.target.value as "pdf" | "csv" | "json")}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
          >
            <option value="pdf">PDF</option>
            <option value="csv">CSV</option>
            <option value="json">JSON</option>
          </select>
          <button
            type="submit"
            disabled={reportLoading}
            data-testid="generate-report-button"
            className="rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
          >
            {reportLoading ? "Generating..." : "Export Report"}
          </button>
        </form>
        {reportStatus && (
          <p data-testid="report-export-status" className="mt-3 text-xs text-emerald-300">
            {reportStatus}
          </p>
        )}
      </div>

      {/* Notifications & Workflows */}
      <div data-testid="notifications-workflow-panel" className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-base font-semibold text-slate-100">
              Notifications &amp; Escalation Workflows ({unreadCount} unread)
            </h3>
            <p className="text-sm text-slate-400">
              Critical incident alerts, assignment notifications, remediation SLA reminders, and workflow history.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              data-testid="run-escalations-button"
              onClick={() =>
                void handleRunWorkflow(
                  "/api/v1/notifications/escalations/run",
                  { threshold_minutes: 0 },
                  "Escalation check",
                )
              }
              className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 text-xs font-medium text-amber-300 hover:bg-amber-500/20"
            >
              Run Escalations
            </button>
            <button
              type="button"
              data-testid="run-reminders-button"
              onClick={() =>
                void handleRunWorkflow(
                  "/api/v1/notifications/remediation-reminders/run",
                  { within_hours: 72 },
                  "SLA Reminders",
                )
              }
              className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20"
            >
              Run SLA Reminders
            </button>
          </div>
        </div>

        {workflowStatus && (
          <p data-testid="workflow-status-message" className="mt-2 text-xs text-emerald-300">
            {workflowStatus}
          </p>
        )}

        <form onSubmit={(e) => void handleCreateRule(e)} className="mt-4 flex flex-wrap gap-2">
          <input
            type="text"
            placeholder="Notification rule name"
            data-testid="rule-name-input"
            value={ruleName}
            onChange={(e) => setRuleName(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white placeholder-slate-500"
          />
          <select
            aria-label="Rule event type"
            data-testid="rule-event-select"
            value={ruleEventType}
            onChange={(e) => setRuleEventType(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
          >
            <option value="incident.critical">Critical Incident</option>
            <option value="incident.assigned">Incident Assigned</option>
            <option value="remediation.sla_reminder">Remediation SLA Reminder</option>
            <option value="incident.escalation">Escalation</option>
          </select>
          <select
            aria-label="Rule channel"
            data-testid="rule-channel-select"
            value={ruleChannel}
            onChange={(e) => setRuleChannel(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
          >
            <option value="both">Email + In-App</option>
            <option value="in_app">In-App Only</option>
            <option value="email">Email Only</option>
          </select>
          <button
            type="submit"
            data-testid="rule-create-button"
            className="rounded-lg bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
          >
            Add Rule
          </button>
        </form>

        <div className="mt-4 grid gap-4 lg:grid-cols-2">
          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
            <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
              Recent Notifications ({notifications.length})
            </h4>
            {notifications.length === 0 ? (
              <p className="text-xs text-slate-500">No notifications recorded yet.</p>
            ) : (
              <ul className="space-y-2 text-xs">
                {notifications.slice(0, 6).map((notif) => (
                  <li
                    key={notif.id}
                    className="flex items-start justify-between gap-2 rounded border border-slate-800 bg-slate-900/60 p-2"
                  >
                    <div>
                      <p className="font-semibold text-slate-200">
                        [{notif.channel}] {notif.title}
                      </p>
                      <p className="text-slate-400">{notif.message}</p>
                    </div>
                    {!notif.is_read && (
                      <button
                        type="button"
                        onClick={() => void handleMarkRead(notif.id)}
                        className="shrink-0 rounded border border-slate-700 px-2 py-0.5 text-xs text-slate-300 hover:bg-slate-800"
                      >
                        Mark Read
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div data-testid="workflow-history-list" className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
            <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
              Workflow Execution History ({workflows.length}) · Rules ({rules.length})
            </h4>
            {workflows.length === 0 ? (
              <p className="text-xs text-slate-500">No workflow executions recorded yet.</p>
            ) : (
              <ul className="space-y-2 text-xs">
                {workflows.slice(0, 6).map((wf) => (
                  <li
                    key={wf.id}
                    className="flex items-center justify-between rounded border border-slate-800 bg-slate-900/60 p-2"
                  >
                    <span className="font-medium text-slate-200">
                      {wf.workflow_type} ({wf.channel})
                    </span>
                    <span className="rounded bg-emerald-500/20 px-1.5 py-0.5 text-emerald-300">
                      {wf.status}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
