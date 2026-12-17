import { FormEvent, useEffect, useState } from "react";
import type { AuthSession } from "./authTypes";
import { DashboardAnalyticsPanel } from "./DashboardAnalyticsPanel";

interface HealthPayload {
  status: string;
  dependencies: Record<string, string>;
}

interface StatusPayload {
  api_version: string;
  service: string;
  environment: string;
  status: string;
  stack?: Record<string, string[]>;
}

interface ObservabilityPayload {
  status: string;
  environment: string;
  logging: { format: string; level: string };
  metrics: {
    uptime_seconds: number;
    requests_total: number;
    errors_total: number;
    error_rate_percent: number;
    avg_latency_ms: number;
  };
  security_posture: {
    encryption_at_rest: string;
    audit_chain: string;
    security_headers: boolean;
    csrf_protection: boolean;
    rate_limiting: boolean;
  };
  retention_summary: {
    total_tables_covered: number;
    archival_tables_count: number;
  };
  high_availability: {
    stateless_api: boolean;
    horizontal_scaling_ready: boolean;
  };
}

interface AuditVerifyPayload {
  valid: boolean;
  total_records: number;
}

interface SessionItem {
  id: string;
  device_name: string | null;
  is_revoked: boolean;
  is_current: boolean;
  last_activity_at: string;
}

interface UserActivityPayload {
  last_login_at: string | null;
  last_active_at: string | null;
}

interface DashboardPageProps {
  session?: AuthSession | null;
  onSessionChange?: (session: AuthSession | null) => void;
}

const OVERVIEW_CARDS = [
  {
    id: "events",
    title: "Security Events",
    metric: "Streaming Ready",
    description: "Kafka & REST ingestion pipeline skeleton configured.",
  },
  {
    id: "alerts",
    title: "Active Alerts",
    metric: "Detection Online",
    description: "Rule-based and Scikit-learn/XGBoost ML anomaly detection active.",
  },
  {
    id: "incidents",
    title: "Open Incidents",
    metric: "Triage Ready",
    description: "Incident investigation and evidence management workspace.",
  },
  {
    id: "assets",
    title: "Monitored Assets",
    metric: "Inventory Sync",
    description: "Asset criticality and telemetry coverage tracking.",
  },
];

export function DashboardPage({ session: controlledSession, onSessionChange }: DashboardPageProps = {}) {
  const [health, setHealth] = useState<HealthPayload | null>(null);
  const [apiStatus, setApiStatus] = useState<StatusPayload | null>(null);
  const [observability, setObservability] = useState<ObservabilityPayload | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);

  const [authMode, setAuthMode] = useState<"login" | "register">("register");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [orgName, setOrgName] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);
  const [authLoading, setAuthLoading] = useState(false);
  const [localSession, setLocalSession] = useState<AuthSession | null>(null);
  const [auditStatus, setAuditStatus] = useState<AuditVerifyPayload | null>(null);
  const [sessions, setSessions] = useState<SessionItem[]>([]);
  const [activity, setActivity] = useState<UserActivityPayload | null>(null);

  const session = controlledSession !== undefined ? controlledSession : localSession;
  const setSession = (next: AuthSession | null) => {
    setLocalSession(next);
    onSessionChange?.(next);
  };

  useEffect(() => {
    let active = true;

    async function loadBackendStatus() {
      try {
        const [healthRes, statusRes] = await Promise.all([
          fetch("/api/v1/health"),
          fetch("/api/v1/status"),
        ]);
        if (!active) return;

        if (healthRes.ok || healthRes.status === 503) {
          const healthData = (await healthRes.json()) as HealthPayload;
          setHealth(healthData);
          setHealthError(null);
        } else {
          setHealthError(`Health endpoint returned ${healthRes.status}`);
        }

        if (statusRes.ok) {
          const statusData = (await statusRes.json()) as StatusPayload;
          setApiStatus(statusData);
        }
      } catch {
        if (active) {
          setHealthError("Backend status unavailable");
        }
      }
    }

    void loadBackendStatus();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!session) {
      return;
    }
    let active = true;
    async function loadObservability(authSession: AuthSession) {
      try {
        const obsRes = await fetch("/api/v1/observability/status", {
          headers: { Authorization: `Bearer ${authSession.accessToken}` },
        });
        if (!active || !obsRes.ok) return;
        const obsData = (await obsRes.json()) as Partial<ObservabilityPayload>;
        if (obsData?.logging && obsData?.metrics && obsData?.security_posture && obsData?.retention_summary) {
          setObservability(obsData as ObservabilityPayload);
        }
      } catch {
        // Ignore transient observability load failures
      }
    }
    void loadObservability(session);
    return () => {
      active = false;
    };
  }, [session]);

  async function handleAuthSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setAuthError(null);
    setAuthLoading(true);
    try {
      const endpoint = authMode === "register" ? "/api/v1/auth/register" : "/api/v1/auth/login";
      const body =
        authMode === "register"
          ? {
              email,
              password,
              full_name: fullName,
              organization_name: orgName || undefined,
              device_name: "SentinelX Web Console",
            }
          : {
              email,
              password,
              mfa_code: mfaCode || undefined,
              device_name: "SentinelX Web Console",
            };

      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });

      const data = (await res.json()) as Record<string, unknown>;
      if (!res.ok) {
        setAuthError(typeof data.detail === "string" ? data.detail : "Authentication failed");
        return;
      }

      setSession({
        accessToken: String(data.access_token),
        refreshToken: String(data.refresh_token),
        role: String(data.role),
        user: data.user as AuthSession["user"],
        organization: data.organization as AuthSession["organization"],
      });
    } catch {
      setAuthError("Unable to reach authentication service");
    } finally {
      setAuthLoading(false);
    }
  }

  useEffect(() => {
    let active = true;
    async function loadSessionDetails() {
      if (!session) {
        setAuditStatus(null);
        setSessions([]);
        setActivity(null);
        return;
      }
      const headers = { Authorization: `Bearer ${session.accessToken}` };
      try {
        const [auditRes, sessionsRes, meRes] = await Promise.all([
          fetch("/api/v1/audit/verify", { headers }),
          fetch("/api/v1/auth/sessions", { headers }),
          fetch("/api/v1/auth/me", { headers }),
        ]);
        if (!active) return;
        if (auditRes.ok) {
          setAuditStatus((await auditRes.json()) as AuditVerifyPayload);
        }
        if (sessionsRes.ok) {
          setSessions((await sessionsRes.json()) as SessionItem[]);
        }
        if (meRes.ok) {
          const meData = (await meRes.json()) as UserActivityPayload;
          setActivity({
            last_login_at: meData.last_login_at,
            last_active_at: meData.last_active_at,
          });
        }
      } catch {
        // Ignore if role does not have audit:read or backend is unreachable
      }
    }
    void loadSessionDetails();
    return () => {
      active = false;
    };
  }, [session]);

  async function handleRevokeSession(sessionId: string) {
    if (!session) return;
    const res = await fetch(`/api/v1/auth/sessions/${sessionId}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${session.accessToken}` },
    });
    if (res.ok) {
      setSessions((prev) =>
        prev.map((item) => (item.id === sessionId ? { ...item, is_revoked: true } : item)),
      );
    }
  }

  async function handleLogout() {
    if (!session) return;
    try {
      await fetch("/api/v1/auth/logout", {
        method: "POST",
        headers: { Authorization: `Bearer ${session.accessToken}` },
      });
    } finally {
      setSession(null);
    }
  }

  const pgStatus = health?.dependencies?.postgresql ?? (healthError ? "unavailable" : "checking...");
  const redisStatus = health?.dependencies?.redis ?? (healthError ? "unavailable" : "checking...");
  const storageStatus = health?.dependencies?.storage ?? (healthError ? "unavailable" : "checking...");
  const overallStatus = health?.status ?? (healthError ? "degraded" : "checking...");

  return (
    <section data-testid="sentinelx-dashboard" className="space-y-6">
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
        <h2 className="text-xl font-semibold text-slate-100">Security Operations Overview</h2>
        <p className="mt-1 text-sm text-slate-400">
          Real-time telemetry, threat detection, and incident response posture.
        </p>
      </div>

      <div
        data-testid="backend-status-panel"
        className="rounded-xl border border-slate-800 bg-slate-900/70 p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
            Platform &amp; Backing Services
          </h3>
          <span
            data-testid="backend-overall-status"
            className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${
              overallStatus === "ok"
                ? "bg-emerald-500/20 text-emerald-300"
                : "bg-amber-500/20 text-amber-300"
            }`}
          >
            {overallStatus}
          </span>
        </div>
        <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div data-testid="service-status-api" className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
            <p className="text-xs text-slate-400">Backend API</p>
            <p className="mt-1 text-sm font-semibold text-white">
              {apiStatus ? `${apiStatus.status} (${apiStatus.api_version})` : healthError ?? "checking..."}
            </p>
          </div>
          <div data-testid="service-status-postgresql" className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
            <p className="text-xs text-slate-400">PostgreSQL Database</p>
            <p className="mt-1 text-sm font-semibold text-white">{pgStatus}</p>
          </div>
          <div data-testid="service-status-redis" className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
            <p className="text-xs text-slate-400">Redis Cache</p>
            <p className="mt-1 text-sm font-semibold text-white">{redisStatus}</p>
          </div>
          <div data-testid="service-status-storage" className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
            <p className="text-xs text-slate-400">Evidence Storage</p>
            <p className="mt-1 text-sm font-semibold text-white">{storageStatus}</p>
          </div>
        </div>
        <div
          data-testid="technology-stack-summary"
          className="mt-4 rounded-lg border border-slate-800 bg-slate-950/50 p-3"
        >
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
            Approved Technology Stack
          </p>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {(apiStatus?.stack
              ? Object.values(apiStatus.stack).flat()
              : [
                  "React",
                  "TypeScript",
                  "Tailwind CSS",
                  "Recharts",
                  "WebSockets",
                  "FastAPI",
                  "PostgreSQL",
                  "pgvector",
                  "Redis",
                  "OpenSearch",
                  "Apache Kafka",
                  "Celery",
                  "LangChain",
                  "RAG",
                  "Scikit-learn",
                  "XGBoost",
                ]
            ).map((tech) => (
              <span
                key={tech}
                className="rounded-md border border-slate-700/80 bg-slate-900 px-2 py-0.5 text-xs text-slate-200"
              >
                {tech}
              </span>
            ))}
          </div>
        </div>
        {session && observability && (
          <div
            data-testid="observability-status-panel"
            className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4"
          >
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
              <p className="text-xs text-slate-400">Observability &amp; Logging</p>
              <p className="mt-1 text-sm font-semibold text-white">
                {observability.logging.format.toUpperCase()} ({observability.logging.level})
              </p>
              <p className="mt-0.5 text-xs text-slate-400">
                Uptime: {observability.metrics.uptime_seconds}s | Avg: {observability.metrics.avg_latency_ms}ms
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
              <p className="text-xs text-slate-400">API Traffic &amp; Errors</p>
              <p className="mt-1 text-sm font-semibold text-white">
                {observability.metrics.requests_total} reqs ({observability.metrics.error_rate_percent}% err)
              </p>
              <p className="mt-0.5 text-xs text-slate-400">
                Horizontal Scale: {observability.high_availability.horizontal_scaling_ready ? "ready" : "disabled"}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
              <p className="text-xs text-slate-400">Encryption &amp; Audit</p>
              <p className="mt-1 text-sm font-semibold text-emerald-300">
                {observability.security_posture.encryption_at_rest}
              </p>
              <p className="mt-0.5 text-xs text-slate-400">
                Audit: {observability.security_posture.audit_chain}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
              <p className="text-xs text-slate-400">Data Retention &amp; Archival</p>
              <p className="mt-1 text-sm font-semibold text-white">
                {observability.retention_summary.total_tables_covered} tables covered
              </p>
              <p className="mt-0.5 text-xs text-slate-400">
                {observability.retention_summary.archival_tables_count} cold-archival policies
              </p>
            </div>
          </div>
        )}
      </div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {OVERVIEW_CARDS.map((card) => (
          <div
            key={card.id}
            data-testid={`overview-card-${card.id}`}
            className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 shadow-sm"
          >
            <p className="text-xs font-medium uppercase tracking-wider text-cyan-400">
              {card.title}
            </p>
            <p className="mt-2 text-lg font-semibold text-white">{card.metric}</p>
            <p className="mt-1 text-sm text-slate-400">{card.description}</p>
          </div>
        ))}
      </div>

      {session && <DashboardAnalyticsPanel session={session} />}

      <div data-testid="auth-panel" className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h3 className="text-base font-semibold text-slate-100">
              Identity, Tenant Isolation &amp; RBAC
            </h3>
            <p className="text-sm text-slate-400">
              Authenticate with JWT + MFA and inspect your tenant role context.
            </p>
          </div>
          {!session && (
            <div className="flex gap-2">
              <button
                type="button"
                data-testid="auth-mode-register"
                onClick={() => setAuthMode("register")}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium ${
                  authMode === "register"
                    ? "bg-cyan-500/20 text-cyan-300 ring-1 ring-cyan-500/40"
                    : "text-slate-300 hover:bg-slate-800"
                }`}
              >
                Register
              </button>
              <button
                type="button"
                data-testid="auth-mode-login"
                onClick={() => setAuthMode("login")}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium ${
                  authMode === "login"
                    ? "bg-cyan-500/20 text-cyan-300 ring-1 ring-cyan-500/40"
                    : "text-slate-300 hover:bg-slate-800"
                }`}
              >
                Sign In
              </button>
            </div>
          )}
        </div>

        {session ? (
          <div data-testid="auth-session-summary" className="mt-4 space-y-3">
            <div className="grid gap-3 sm:grid-cols-3">
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <p className="text-xs text-slate-400">Authenticated User</p>
                <p className="mt-1 text-sm font-semibold text-white">{session.user.email}</p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <p className="text-xs text-slate-400">Tenant Organization</p>
                <p className="mt-1 text-sm font-semibold text-white">{session.organization.name}</p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <p className="text-xs text-slate-400">RBAC Role</p>
                <p className="mt-1 text-sm font-semibold text-cyan-300">{session.role}</p>
              </div>
            </div>
            {auditStatus && (
              <p data-testid="audit-chain-status" className="text-xs text-emerald-300">
                Audit Chain: {auditStatus.valid ? "verified" : "tampered"} ({auditStatus.total_records} records)
              </p>
            )}
            {activity && (
              <p data-testid="user-activity-summary" className="text-xs text-slate-400">
                Last Login: {activity.last_login_at ?? "N/A"} | Last Active: {activity.last_active_at ?? "N/A"}
              </p>
            )}
            {sessions.length > 0 && (
              <div data-testid="active-sessions-panel" className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <p className="text-xs font-medium uppercase tracking-wider text-slate-300">
                  Active Sessions &amp; Devices
                </p>
                <ul className="mt-2 space-y-2">
                  {sessions.map((item) => (
                    <li
                      key={item.id}
                      data-testid={`session-item-${item.id}`}
                      className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-300"
                    >
                      <span>
                        {item.device_name || "Unknown Device"}{" "}
                        {item.is_current && (
                          <span className="ml-1 rounded bg-cyan-500/20 px-1.5 py-0.5 text-cyan-300">
                            Current
                          </span>
                        )}
                        {item.is_revoked && (
                          <span className="ml-1 rounded bg-rose-500/20 px-1.5 py-0.5 text-rose-300">
                            Revoked
                          </span>
                        )}
                      </span>
                      {!item.is_current && !item.is_revoked && (
                        <button
                          type="button"
                          onClick={() => void handleRevokeSession(item.id)}
                          className="rounded border border-slate-700 px-2 py-0.5 text-xs text-slate-200 hover:bg-slate-800"
                        >
                          Revoke
                        </button>
                      )}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <button
              type="button"
              data-testid="auth-logout-button"
              onClick={() => void handleLogout()}
              className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              Sign Out
            </button>
          </div>
        ) : (
          <form onSubmit={(e) => void handleAuthSubmit(e)} className="mt-4 grid gap-3 sm:grid-cols-2">
            <input
              type="email"
              required
              placeholder="Work email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500"
            />
            <input
              type="password"
              required
              minLength={8}
              placeholder="Password (min 8 chars)"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500"
            />
            {authMode === "register" ? (
              <>
                <input
                  type="text"
                  required
                  placeholder="Full name"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500"
                />
                <input
                  type="text"
                  placeholder="Organization name (optional)"
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500"
                />
              </>
            ) : (
              <input
                type="text"
                placeholder="MFA code (if enabled)"
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500"
              />
            )}
            <div className="sm:col-span-2 flex items-center gap-3">
              <button
                type="submit"
                disabled={authLoading}
                data-testid="auth-submit-button"
                className="rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
              >
                {authLoading ? "Submitting..." : authMode === "register" ? "Create Account" : "Sign In"}
              </button>
              {authError && (
                <p data-testid="auth-error-message" className="text-sm text-rose-400">
                  {authError}
                </p>
              )}
            </div>
          </form>
        )}
      </div>
    </section>
  );
}
