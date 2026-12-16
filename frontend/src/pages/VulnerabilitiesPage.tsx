import { FormEvent, useCallback, useEffect, useState } from "react";
import type { AuthSession } from "./authTypes";

interface AffectedAsset {
  asset_vulnerability_id: string;
  asset_id: string;
  hostname: string;
  ip_address: string | null;
  criticality: string;
  status: string;
  detected_at: string;
  resolved_at: string | null;
  remediation_task_count: number;
}

interface VulnerabilityItem {
  id: string;
  cve_id: string;
  title: string;
  description: string | null;
  severity: string;
  cvss_score: number | null;
  references_json: string[];
  affected_asset_count: number;
  open_asset_count: number;
  affected_assets: AffectedAsset[];
  created_at: string;
  updated_at: string;
}

interface RemediationTaskItem {
  id: string;
  asset_vulnerability_id: string;
  cve_id: string;
  cvss_score: number | null;
  severity: string;
  asset_id: string;
  asset_hostname: string;
  asset_criticality: string;
  title: string;
  priority: string;
  status: string;
  sla_status: string;
  hours_remaining: number | null;
  due_at: string | null;
  created_at: string;
}

interface AssetVulnDetail {
  asset_vulnerability_id: string;
  asset_id: string;
  asset_hostname: string;
  asset_criticality: string;
  cve_id: string;
  title: string;
  severity: string;
  cvss_score: number | null;
  status: string;
  detected_at: string;
}

interface VulnerabilityReport {
  id: string;
  title: string;
  generated_at: string;
  summary: {
    total_vulnerabilities: number;
    open_asset_exposures: number;
    critical_asset_open_exposures: number;
    remediation_tasks_total: number;
    severity_breakdown: Record<string, number>;
    sla_breakdown: Record<string, number>;
  };
}

interface VulnerabilitiesPageProps {
  session: AuthSession | null;
}

function severityBadgeClass(severity: string): string {
  switch (severity.toLowerCase()) {
    case "critical":
      return "bg-rose-500/20 text-rose-300 border-rose-500/40";
    case "high":
      return "bg-amber-500/20 text-amber-300 border-amber-500/40";
    case "medium":
      return "bg-yellow-500/20 text-yellow-300 border-yellow-500/40";
    default:
      return "bg-slate-500/20 text-slate-300 border-slate-500/40";
  }
}

function slaBadgeClass(slaStatus: string): string {
  switch (slaStatus.toLowerCase()) {
    case "breached":
      return "bg-rose-500/20 text-rose-300 border-rose-500/40";
    case "at_risk":
      return "bg-amber-500/20 text-amber-300 border-amber-500/40";
    case "completed":
      return "bg-emerald-500/20 text-emerald-300 border-emerald-500/40";
    default:
      return "bg-cyan-500/20 text-cyan-300 border-cyan-500/40";
  }
}

export function VulnerabilitiesPage({ session }: VulnerabilitiesPageProps) {
  const [vulnerabilities, setVulnerabilities] = useState<VulnerabilityItem[]>([]);
  const [tasks, setTasks] = useState<RemediationTaskItem[]>([]);
  const [selectedAssetVulns, setSelectedAssetVulns] = useState<AssetVulnDetail[] | null>(null);
  const [selectedAssetName, setSelectedAssetName] = useState<string>("");
  const [report, setReport] = useState<VulnerabilityReport | null>(null);

  const [scannerName, setScannerName] = useState("trivy");
  const [scanType, setScanType] = useState("container");
  const [cveId, setCveId] = useState("CVE-2024-3094");
  const [cvssScore, setCvssScore] = useState("10.0");
  const [hostname, setHostname] = useState("prod-web-01");
  const [findingTitle, setFindingTitle] = useState("");

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const loadData = useCallback(async (currentSession: AuthSession) => {
    try {
      const headers = { Authorization: `Bearer ${currentSession.accessToken}` };
      const [vulnRes, taskRes, reportRes] = await Promise.all([
        fetch("/api/v1/vulnerabilities", { headers }),
        fetch("/api/v1/remediation-tasks", { headers }),
        fetch("/api/v1/vulnerabilities/reports?limit=1", { headers }),
      ]);
      if (!vulnRes.ok) {
        const errData = (await vulnRes.json().catch(() => ({}))) as { detail?: string };
        throw new Error(errData.detail || `Failed to load vulnerabilities (${vulnRes.status})`);
      }
      const vulnData = (await vulnRes.json()) as VulnerabilityItem[];
      setVulnerabilities(vulnData);

      if (taskRes.ok) {
        setTasks((await taskRes.json()) as RemediationTaskItem[]);
      }
      if (reportRes.ok) {
        const reports = (await reportRes.json()) as VulnerabilityReport[];
        if (reports.length > 0) {
          setReport(reports[0]);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load vulnerability data");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!session) return;
    let active = true;
    async function init() {
      if (!active || !session) return;
      await loadData(session);
    }
    void init();
    return () => {
      active = false;
    };
  }, [session, loadData]);

  async function handleImportScan(e: FormEvent) {
    e.preventDefault();
    if (!session) return;
    setError(null);
    setStatusMessage(null);
    try {
      const parsedCvss = cvssScore.trim() ? Number(cvssScore) : undefined;
      const res = await fetch("/api/v1/vulnerability-scans", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${session.accessToken}`,
        },
        body: JSON.stringify({
          scanner_name: scannerName,
          scan_type: scanType,
          findings: [
            {
              cve_id: cveId.trim().toUpperCase(),
              hostname: hostname.trim(),
              cvss_score: parsedCvss,
              title: findingTitle.trim() || undefined,
            },
          ],
        }),
      });
      if (!res.ok) {
        const errData = (await res.json().catch(() => ({}))) as { detail?: string };
        throw new Error(errData.detail || `Scan import failed (${res.status})`);
      }
      setStatusMessage(`Imported ${cveId.trim().toUpperCase()} from ${scannerName} for ${hostname.trim()}`);
      setFindingTitle("");
      await loadData(session);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to import scan");
    }
  }

  async function handleAssignRemediation(assetVulnId: string, cve: string) {
    if (!session) return;
    setError(null);
    setStatusMessage(null);
    try {
      const res = await fetch("/api/v1/remediation-tasks", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${session.accessToken}`,
        },
        body: JSON.stringify({
          asset_vulnerability_id: assetVulnId,
          assigned_to_id: session.user.id,
          schedule_reminder: true,
        }),
      });
      if (!res.ok) {
        const errData = (await res.json().catch(() => ({}))) as { detail?: string };
        throw new Error(errData.detail || `Failed to assign remediation (${res.status})`);
      }
      setStatusMessage(`Remediation task assigned with SLA tracking & reminder for ${cve}`);
      await loadData(session);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to assign remediation");
    }
  }

  async function handleCompleteTask(taskId: string) {
    if (!session) return;
    setError(null);
    setStatusMessage(null);
    try {
      const res = await fetch(`/api/v1/remediation-tasks/${taskId}`, {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${session.accessToken}`,
        },
        body: JSON.stringify({ status: "completed" }),
      });
      if (!res.ok) {
        const errData = (await res.json().catch(() => ({}))) as { detail?: string };
        throw new Error(errData.detail || `Failed to complete task (${res.status})`);
      }
      setStatusMessage("Remediation task marked completed and exposure resolved.");
      await loadData(session);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update task");
    }
  }

  async function handleSendReminder(taskId: string) {
    if (!session) return;
    setError(null);
    setStatusMessage(null);
    try {
      const res = await fetch(`/api/v1/remediation-tasks/${taskId}/remind`, {
        method: "POST",
        headers: { Authorization: `Bearer ${session.accessToken}` },
      });
      if (!res.ok) {
        const errData = (await res.json().catch(() => ({}))) as { detail?: string };
        throw new Error(errData.detail || `Failed to send reminder (${res.status})`);
      }
      setStatusMessage("SLA remediation reminder dispatched.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to send reminder");
    }
  }

  async function handleInspectAsset(assetId: string, assetHostname: string) {
    if (!session) return;
    setError(null);
    try {
      const res = await fetch(`/api/v1/assets/${assetId}/vulnerabilities`, {
        headers: { Authorization: `Bearer ${session.accessToken}` },
      });
      if (!res.ok) {
        throw new Error(`Failed to load asset vulnerabilities (${res.status})`);
      }
      setSelectedAssetName(assetHostname);
      setSelectedAssetVulns((await res.json()) as AssetVulnDetail[]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load asset vulnerabilities");
    }
  }

  async function handleGenerateReport() {
    if (!session) return;
    setError(null);
    setStatusMessage(null);
    try {
      const res = await fetch("/api/v1/vulnerabilities/reports", {
        method: "POST",
        headers: { Authorization: `Bearer ${session.accessToken}` },
      });
      if (!res.ok) {
        const errData = (await res.json().catch(() => ({}))) as { detail?: string };
        throw new Error(errData.detail || `Failed to generate report (${res.status})`);
      }
      const created = (await res.json()) as VulnerabilityReport;
      setReport(created);
      setStatusMessage("Vulnerability & SLA summary report generated.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to generate report");
    }
  }

  return (
    <div data-testid="sentinelx-vulnerabilities-page" className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">Vulnerability Management</h2>
          <p className="text-sm text-slate-400">
            Authorized scan import, CVE/CVSS prioritization, asset exposure tracking, and SLA remediation.
          </p>
        </div>
        {session && (
          <button
            type="button"
            onClick={() => void handleGenerateReport()}
            data-testid="vuln-report-button"
            className="rounded-lg bg-cyan-500 px-4 py-2 text-sm font-medium text-slate-950 transition hover:bg-cyan-400"
          >
            Generate SLA Report
          </button>
        )}
      </div>

      {!session && (
        <div
          data-testid="vulnerabilities-auth-required"
          className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-200"
        >
          Sign in or register to import vulnerability scans, view CVSS-prioritized exposures, and manage remediation SLAs.
        </div>
      )}

      {error && (
        <div
          data-testid="vulnerabilities-error-message"
          className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-200"
        >
          {error}
        </div>
      )}

      {statusMessage && (
        <div
          data-testid="vulnerabilities-status-message"
          className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm text-emerald-200"
        >
          {statusMessage}
        </div>
      )}

      {session && (
        <>
          <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <h3 className="text-base font-semibold text-white">Import Authorized Vulnerability Scan</h3>
            <form
              data-testid="vuln-scan-import-form"
              onSubmit={(e) => void handleImportScan(e)}
              className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-6"
            >
              <div>
                <label className="block text-xs font-medium text-slate-400">Scanner</label>
                <select
                  data-testid="vuln-scanner-select"
                  value={scannerName}
                  onChange={(e) => setScannerName(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                >
                  <option value="trivy">trivy</option>
                  <option value="nessus">nessus</option>
                  <option value="qualys">qualys</option>
                  <option value="openvas">openvas</option>
                  <option value="tenable">tenable</option>
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-400">Scan Type</label>
                <select
                  data-testid="vuln-scan-type-select"
                  value={scanType}
                  onChange={(e) => setScanType(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                >
                  <option value="container">container</option>
                  <option value="network">network</option>
                  <option value="host">host</option>
                  <option value="cloud">cloud</option>
                  <option value="application">application</option>
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-400">CVE ID</label>
                <input
                  type="text"
                  required
                  data-testid="vuln-cve-input"
                  value={cveId}
                  onChange={(e) => setCveId(e.target.value)}
                  placeholder="CVE-2024-3094"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-400">CVSS Score</label>
                <input
                  type="number"
                  step="0.1"
                  min="0"
                  max="10"
                  data-testid="vuln-cvss-input"
                  value={cvssScore}
                  onChange={(e) => setCvssScore(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-400">Target Hostname</label>
                <input
                  type="text"
                  required
                  data-testid="vuln-hostname-input"
                  value={hostname}
                  onChange={(e) => setHostname(e.target.value)}
                  placeholder="prod-web-01"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                />
              </div>
              <div className="flex items-end">
                <button
                  type="submit"
                  data-testid="vuln-scan-submit-button"
                  className="w-full rounded-lg bg-cyan-500 px-4 py-2 text-sm font-medium text-slate-950 transition hover:bg-cyan-400"
                >
                  Import Scan
                </button>
              </div>
            </form>
          </section>

          {report && (
            <section data-testid="vuln-report-panel" className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <div className="flex items-center justify-between">
                <h3 className="text-base font-semibold text-white">{report.title}</h3>
                <span className="text-xs text-slate-400">
                  Generated {new Date(report.generated_at).toLocaleString()}
                </span>
              </div>
              <div className="mt-4 grid gap-3 sm:grid-cols-4">
                <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                  <div className="text-xs text-slate-400">Total CVEs</div>
                  <div className="mt-1 text-lg font-semibold text-white">{report.summary.total_vulnerabilities}</div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                  <div className="text-xs text-slate-400">Open Exposures</div>
                  <div className="mt-1 text-lg font-semibold text-amber-300">{report.summary.open_asset_exposures}</div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                  <div className="text-xs text-slate-400">Critical Asset Exposures</div>
                  <div className="mt-1 text-lg font-semibold text-rose-300">
                    {report.summary.critical_asset_open_exposures}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                  <div className="text-xs text-slate-400">Remediation Tasks</div>
                  <div className="mt-1 text-lg font-semibold text-cyan-300">{report.summary.remediation_tasks_total}</div>
                </div>
              </div>
            </section>
          )}

          <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold text-white">CVSS-Prioritized Vulnerability Inventory</h3>
              {loading && <span className="text-xs text-slate-400">Refreshing...</span>}
            </div>
            <div data-testid="vuln-list" className="mt-4 space-y-3">
              {vulnerabilities.length === 0 ? (
                <p className="text-sm text-slate-400">No vulnerabilities inventoried yet. Import a scan above.</p>
              ) : (
                vulnerabilities.map((vuln) => (
                  <div
                    key={vuln.id}
                    data-testid={`vuln-row-${vuln.cve_id}`}
                    className="rounded-lg border border-slate-800 bg-slate-950/60 p-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-3">
                        <span className="font-mono text-sm font-semibold text-cyan-300">{vuln.cve_id}</span>
                        <span
                          className={`rounded-full border px-2 py-0.5 text-xs font-medium ${severityBadgeClass(vuln.severity)}`}
                        >
                          {vuln.severity} ({vuln.cvss_score?.toFixed(1) ?? "N/A"})
                        </span>
                        <span className="text-sm font-medium text-white">{vuln.title}</span>
                      </div>
                      <span className="text-xs text-slate-400">
                        {vuln.open_asset_count} open / {vuln.affected_asset_count} affected assets
                      </span>
                    </div>
                    {vuln.affected_assets.length > 0 && (
                      <div className="mt-3 flex flex-wrap gap-2">
                        {vuln.affected_assets.map((asset) => (
                          <div
                            key={asset.asset_vulnerability_id}
                            className="flex items-center gap-2 rounded-md border border-slate-800 bg-slate-900 px-2.5 py-1 text-xs"
                          >
                            <button
                              type="button"
                              onClick={() => void handleInspectAsset(asset.asset_id, asset.hostname)}
                              className="font-medium text-slate-200 hover:text-cyan-300"
                            >
                              {asset.hostname} ({asset.criticality})
                            </button>
                            <span className="text-slate-400">[{asset.status}]</span>
                            {asset.status !== "resolved" && (
                              <button
                                type="button"
                                data-testid={`vuln-remediate-button-${vuln.cve_id}`}
                                onClick={() => void handleAssignRemediation(asset.asset_vulnerability_id, vuln.cve_id)}
                                className="rounded bg-cyan-500/20 px-2 py-0.5 text-cyan-300 hover:bg-cyan-500/30"
                              >
                                Assign SLA
                              </button>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                ))
              )}
            </div>
          </section>

          {selectedAssetVulns && (
            <section data-testid="asset-vulns-panel" className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <div className="flex items-center justify-between">
                <h3 className="text-base font-semibold text-white">
                  Asset Vulnerabilities: {selectedAssetName}
                </h3>
                <button
                  type="button"
                  onClick={() => setSelectedAssetVulns(null)}
                  className="text-xs text-slate-400 hover:text-white"
                >
                  Close
                </button>
              </div>
              <div className="mt-3 space-y-2">
                {selectedAssetVulns.map((item) => (
                  <div
                    key={item.asset_vulnerability_id}
                    className="flex items-center justify-between rounded border border-slate-800 bg-slate-950/60 px-3 py-2 text-sm"
                  >
                    <span>
                      <strong className="text-cyan-300">{item.cve_id}</strong> — {item.title}
                    </span>
                    <span className="text-xs text-slate-400">
                      CVSS {item.cvss_score?.toFixed(1) ?? "N/A"} · {item.status}
                    </span>
                  </div>
                ))}
              </div>
            </section>
          )}

          <section data-testid="remediation-tasks-panel" className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <h3 className="text-base font-semibold text-white">Remediation Tasks & SLA Tracking</h3>
            <div className="mt-4 space-y-3">
              {tasks.length === 0 ? (
                <p className="text-sm text-slate-400">No remediation tasks assigned yet.</p>
              ) : (
                tasks.map((task) => (
                  <div
                    key={task.id}
                    data-testid={`remediation-task-row-${task.cve_id}`}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-4"
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-medium text-white">{task.title}</span>
                        <span
                          className={`rounded-full border px-2 py-0.5 text-xs font-medium ${slaBadgeClass(task.sla_status)}`}
                        >
                          SLA: {task.sla_status}
                        </span>
                        <span className="text-xs text-slate-400">({task.status})</span>
                      </div>
                      <p className="mt-1 text-xs text-slate-400">
                        Priority: {task.priority} · Asset: {task.asset_hostname} ({task.asset_criticality}) ·{" "}
                        {task.hours_remaining !== null ? `${task.hours_remaining}h remaining` : "No due date"}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      {task.status !== "completed" && (
                        <>
                          <button
                            type="button"
                            onClick={() => void handleSendReminder(task.id)}
                            className="rounded-lg border border-slate-700 px-3 py-1 text-xs text-slate-200 hover:bg-slate-800"
                          >
                            Send Reminder
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleCompleteTask(task.id)}
                            className="rounded-lg bg-emerald-500/20 px-3 py-1 text-xs font-medium text-emerald-300 hover:bg-emerald-500/30"
                          >
                            Mark Completed
                          </button>
                        </>
                      )}
                    </div>
                  </div>
                ))
              )}
            </div>
          </section>
        </>
      )}
    </div>
  );
}
