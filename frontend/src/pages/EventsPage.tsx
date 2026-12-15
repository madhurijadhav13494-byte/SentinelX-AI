import { FormEvent, useCallback, useEffect, useState } from "react";
import type { AuthSession } from "./authTypes";

interface AssetOwner {
  id: string;
  owner_name: string;
  owner_email: string;
}

interface AssetItem {
  id: string;
  hostname: string;
  asset_type: string;
  operating_system: string | null;
  criticality: string;
  status: string;
  risk_status: string;
  is_vulnerable: boolean;
  open_vulnerability_count: number;
  security_event_count: number;
  owners: AssetOwner[];
}

interface SecurityEventItem {
  id: string;
  event_type: string;
  severity: string;
  source_name: string | null;
  source_type: string | null;
  quarantine_status: string;
  quarantine_reason: string | null;
  occurred_at: string;
  asset_id: string | null;
}

interface EventsPageProps {
  session?: AuthSession | null;
}

export function EventsPage({ session }: EventsPageProps = {}) {
  const [assets, setAssets] = useState<AssetItem[]>([]);
  const [events, setEvents] = useState<SecurityEventItem[]>([]);
  const [error, setError] = useState<string | null>(null);

  const [hostname, setHostname] = useState("");
  const [assetType, setAssetType] = useState("server");
  const [criticality, setCriticality] = useState("high");
  const [operatingSystem, setOperatingSystem] = useState("Ubuntu 24.04 LTS");
  const [ownerEmail, setOwnerEmail] = useState("");

  const [eventSource, setEventSource] = useState("edr-agent");
  const [eventType, setEventType] = useState("suspicious_process");
  const [eventSeverity, setEventSeverity] = useState("high");
  const [eventHost, setEventHost] = useState("");

  const loadData = useCallback(async () => {
    if (!session) return;
    const headers = { Authorization: `Bearer ${session.accessToken}` };
    try {
      const [assetsRes, eventsRes] = await Promise.all([
        fetch("/api/v1/assets", { headers }),
        fetch("/api/v1/events", { headers }),
      ]);
      if (assetsRes.ok) {
        setAssets((await assetsRes.json()) as AssetItem[]);
      }
      if (eventsRes.ok) {
        setEvents((await eventsRes.json()) as SecurityEventItem[]);
      }
      setError(null);
    } catch {
      setError("Unable to load asset inventory and security events");
    }
  }, [session]);

  useEffect(() => {
    let active = true;
    async function initLoad() {
      if (!session) return;
      const headers = { Authorization: `Bearer ${session.accessToken}` };
      try {
        const [assetsRes, eventsRes] = await Promise.all([
          fetch("/api/v1/assets", { headers }),
          fetch("/api/v1/events", { headers }),
        ]);
        if (!active) return;
        if (assetsRes.ok) {
          setAssets((await assetsRes.json()) as AssetItem[]);
        }
        if (eventsRes.ok) {
          setEvents((await eventsRes.json()) as SecurityEventItem[]);
        }
        setError(null);
      } catch {
        if (active) {
          setError("Unable to load asset inventory and security events");
        }
      }
    }
    void initLoad();
    return () => {
      active = false;
    };
  }, [session]);

  async function handleCreateAsset(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!session) return;
    setError(null);
    const res = await fetch("/api/v1/assets", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${session.accessToken}`,
      },
      body: JSON.stringify({
        hostname,
        asset_type: assetType,
        criticality,
        operating_system: operatingSystem || undefined,
        owners: ownerEmail
          ? [{ owner_name: ownerEmail.split("@")[0] || "Owner", owner_email: ownerEmail }]
          : [],
      }),
    });
    if (!res.ok) {
      const data = (await res.json()) as { detail?: string };
      setError(data.detail ?? "Failed to register asset");
      return;
    }
    setHostname("");
    setOwnerEmail("");
    await loadData();
  }

  async function handleIngestEvent(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!session) return;
    setError(null);
    const res = await fetch("/api/v1/events/ingest", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${session.accessToken}`,
      },
      body: JSON.stringify({
        source: eventSource,
        event_type: eventType,
        severity: eventSeverity,
        hostname: eventHost || undefined,
        timestamp: new Date().toISOString(),
      }),
    });
    if (!res.ok) {
      const data = (await res.json()) as { detail?: string };
      setError(data.detail ?? "Failed to ingest security event");
      return;
    }
    await loadData();
  }

  return (
    <section data-testid="sentinelx-events-page" className="space-y-6">
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
        <h2 className="text-xl font-semibold text-slate-100">Security Events</h2>
        <p className="mt-1 text-sm text-slate-400">
          Normalized event stream, ingestion quarantine monitor, and monitored asset inventory.
        </p>
        {error && (
          <p data-testid="events-error-message" className="mt-2 text-sm text-rose-400">
            {error}
          </p>
        )}
      </div>

      {!session ? (
        <div
          data-testid="events-auth-required"
          className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-sm text-slate-300"
        >
          Sign in or register an organization account to manage assets and ingest security events.
        </div>
      ) : (
        <>
          <div
            data-testid="asset-inventory-panel"
            className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 space-y-4"
          >
            <h3 className="text-base font-semibold text-slate-100">Asset Inventory</h3>
            <form onSubmit={(e) => void handleCreateAsset(e)} className="grid gap-3 sm:grid-cols-5">
              <input
                type="text"
                required
                data-testid="asset-hostname-input"
                placeholder="Hostname (e.g. web-prod-01)"
                value={hostname}
                onChange={(e) => setHostname(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500"
              />
              <select
                data-testid="asset-type-select"
                value={assetType}
                onChange={(e) => setAssetType(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              >
                <option value="server">Server</option>
                <option value="endpoint">Endpoint</option>
                <option value="application">Application</option>
                <option value="cloud">Cloud</option>
              </select>
              <select
                data-testid="asset-criticality-select"
                value={criticality}
                onChange={(e) => setCriticality(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
              <input
                type="text"
                data-testid="asset-os-input"
                placeholder="OS version"
                value={operatingSystem}
                onChange={(e) => setOperatingSystem(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500"
              />
              <div className="flex gap-2">
                <input
                  type="email"
                  data-testid="asset-owner-email-input"
                  placeholder="Owner email"
                  value={ownerEmail}
                  onChange={(e) => setOwnerEmail(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500"
                />
                <button
                  type="submit"
                  data-testid="asset-create-button"
                  className="shrink-0 rounded-lg bg-cyan-500 px-3 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400"
                >
                  Add
                </button>
              </div>
            </form>

            <div data-testid="asset-inventory-list" className="space-y-2">
              {assets.length === 0 ? (
                <p className="text-xs text-slate-400">No assets registered yet.</p>
              ) : (
                assets.map((asset) => (
                  <div
                    key={asset.id}
                    data-testid={`asset-row-${asset.hostname}`}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-4 py-2 text-xs text-slate-200"
                  >
                    <div>
                      <span className="font-semibold text-white">{asset.hostname}</span>{" "}
                      <span className="text-slate-400">
                        ({asset.asset_type} · {asset.criticality} · {asset.operating_system ?? "Unknown OS"})
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="text-slate-400">Events: {asset.security_event_count}</span>
                      <span
                        className={`rounded-full px-2 py-0.5 font-medium ${
                          asset.is_vulnerable
                            ? "bg-rose-500/20 text-rose-300"
                            : asset.risk_status === "elevated"
                              ? "bg-amber-500/20 text-amber-300"
                              : "bg-emerald-500/20 text-emerald-300"
                        }`}
                      >
                        {asset.risk_status}
                      </span>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          <div
            data-testid="event-ingest-panel"
            className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 space-y-4"
          >
            <h3 className="text-base font-semibold text-slate-100">Ingest &amp; Normalized Event Stream</h3>
            <form onSubmit={(e) => void handleIngestEvent(e)} className="grid gap-3 sm:grid-cols-5">
              <input
                type="text"
                required
                data-testid="event-source-input"
                placeholder="Source (e.g. edr-agent)"
                value={eventSource}
                onChange={(e) => setEventSource(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
              <input
                type="text"
                required
                data-testid="event-type-input"
                placeholder="Event type"
                value={eventType}
                onChange={(e) => setEventType(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
              <select
                data-testid="event-severity-select"
                value={eventSeverity}
                onChange={(e) => setEventSeverity(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
              <input
                type="text"
                data-testid="event-hostname-input"
                placeholder="Target hostname (optional)"
                value={eventHost}
                onChange={(e) => setEventHost(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500"
              />
              <button
                type="submit"
                data-testid="event-ingest-button"
                className="rounded-lg bg-cyan-500 px-3 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400"
              >
                Ingest Event
              </button>
            </form>

            <div data-testid="event-stream-table" className="space-y-2">
              {events.length === 0 ? (
                <p className="text-xs text-slate-400">No security events ingested yet.</p>
              ) : (
                events.map((evt) => (
                  <div
                    key={evt.id}
                    data-testid={`event-row-${evt.event_type}`}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-4 py-2 text-xs text-slate-200"
                  >
                    <div>
                      <span className="font-semibold text-white">{evt.event_type}</span>{" "}
                      <span className="text-slate-400">
                        from {evt.source_name ?? "unknown"} ({evt.source_type ?? "unknown"})
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="rounded bg-slate-800 px-2 py-0.5 uppercase text-cyan-300">
                        {evt.severity}
                      </span>
                      <span
                        className={`rounded px-2 py-0.5 ${
                          evt.quarantine_status === "quarantined"
                            ? "bg-rose-500/20 text-rose-300"
                            : "bg-emerald-500/20 text-emerald-300"
                        }`}
                      >
                        {evt.quarantine_status}
                      </span>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </>
      )}
    </section>
  );
}
