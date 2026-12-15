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
  source_ip: string | null;
  destination_ip: string | null;
  out_of_order: boolean;
  quarantine_status: string;
  quarantine_reason: string | null;
  occurred_at: string;
  ingested_at: string;
  asset_id: string | null;
  external_event_id: string | null;
  normalized_payload: Record<string, unknown>;
}

interface EventsPageProps {
  session?: AuthSession | null;
}

export function EventsPage({ session }: EventsPageProps = {}) {
  const [assets, setAssets] = useState<AssetItem[]>([]);
  const [events, setEvents] = useState<SecurityEventItem[]>([]);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEventItem | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [wsStatus, setWsStatus] = useState<"offline" | "connecting" | "live">("offline");

  const [hostname, setHostname] = useState("");
  const [assetType, setAssetType] = useState("server");
  const [criticality, setCriticality] = useState("high");
  const [operatingSystem, setOperatingSystem] = useState("Ubuntu 24.04 LTS");
  const [ownerEmail, setOwnerEmail] = useState("");

  const [eventSource, setEventSource] = useState("edr-agent");
  const [eventType, setEventType] = useState("suspicious_process");
  const [eventSeverity, setEventSeverity] = useState("high");
  const [eventHost, setEventHost] = useState("");

  const [searchQuery, setSearchQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [sourceTypeFilter, setSourceTypeFilter] = useState("");
  const [quarantineFilter, setQuarantineFilter] = useState("all");
  const [sortBy, setSortBy] = useState("occurred_at");
  const [sortOrder, setSortOrder] = useState("desc");

  const buildEventsUrl = useCallback(() => {
    const params = new URLSearchParams();
    if (searchQuery.trim()) params.set("search", searchQuery.trim());
    if (severityFilter) params.set("severity", severityFilter);
    if (sourceTypeFilter) params.set("source_type", sourceTypeFilter);
    if (quarantineFilter) params.set("quarantine_status", quarantineFilter);
    params.set("sort_by", sortBy);
    params.set("sort_order", sortOrder);
    return `/api/v1/events?${params.toString()}`;
  }, [searchQuery, severityFilter, sourceTypeFilter, quarantineFilter, sortBy, sortOrder]);

  const loadData = useCallback(async () => {
    if (!session) return;
    const headers = { Authorization: `Bearer ${session.accessToken}` };
    try {
      const [assetsRes, eventsRes] = await Promise.all([
        fetch("/api/v1/assets", { headers }),
        fetch(buildEventsUrl(), { headers }),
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
  }, [session, buildEventsUrl]);

  useEffect(() => {
    let active = true;
    async function initLoad() {
      if (!session) return;
      const headers = { Authorization: `Bearer ${session.accessToken}` };
      try {
        const [assetsRes, eventsRes] = await Promise.all([
          fetch("/api/v1/assets", { headers }),
          fetch(buildEventsUrl(), { headers }),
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
  }, [session, buildEventsUrl]);

  useEffect(() => {
    if (!session || typeof WebSocket === "undefined") {
      return;
    }

    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${protocol}//${window.location.host}/api/v1/events/ws?token=${encodeURIComponent(session.accessToken)}`;
    let closedByUser = false;

    const ws = new WebSocket(wsUrl);
    ws.onopen = () => {
      if (!closedByUser) setWsStatus("live");
    };
    ws.onmessage = (msg) => {
      try {
        const data = JSON.parse(String(msg.data)) as { type?: string };
        if (data.type === "events_ingested") {
          void loadData();
        }
      } catch {
        // Ignore malformed non-JSON frames
      }
    };
    ws.onerror = () => {
      if (!closedByUser) setWsStatus("offline");
    };
    ws.onclose = () => {
      if (!closedByUser) setWsStatus("offline");
    };

    return () => {
      closedByUser = true;
      ws.close();
    };
  }, [session, loadData]);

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

  async function handleInspectEvent(eventId: string) {
    if (!session) return;
    setError(null);
    try {
      const res = await fetch(`/api/v1/events/${eventId}`, {
        headers: { Authorization: `Bearer ${session.accessToken}` },
      });
      if (!res.ok) {
        setError("Failed to load event details");
        return;
      }
      setSelectedEvent((await res.json()) as SecurityEventItem);
    } catch {
      setError("Failed to load event details");
    }
  }

  function handleFilterSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    void loadData();
  }

  return (
    <section data-testid="sentinelx-events-page" className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-6">
        <div>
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
        {session && (
          <span
            data-testid="events-ws-status"
            className={`rounded-full px-3 py-1 text-xs font-medium ${
              wsStatus === "live"
                ? "bg-emerald-500/20 text-emerald-300"
                : "bg-slate-800 text-slate-400"
            }`}
          >
            Stream: {wsStatus}
          </span>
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

            <form
              onSubmit={handleFilterSubmit}
              data-testid="events-filter-bar"
              className="grid gap-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3 sm:grid-cols-7"
            >
              <input
                type="text"
                data-testid="events-search-input"
                placeholder="Search event, IP, source..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white placeholder-slate-500 sm:col-span-2"
              />
              <select
                data-testid="events-severity-filter"
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-white"
              >
                <option value="">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
              <select
                data-testid="events-source-type-filter"
                value={sourceTypeFilter}
                onChange={(e) => setSourceTypeFilter(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-white"
              >
                <option value="">All Sources</option>
                <option value="server">Server</option>
                <option value="endpoint">Endpoint</option>
                <option value="application">Application</option>
                <option value="network">Network</option>
                <option value="cloud">Cloud</option>
              </select>
              <select
                data-testid="events-quarantine-filter"
                value={quarantineFilter}
                onChange={(e) => setQuarantineFilter(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-white"
              >
                <option value="all">All Statuses</option>
                <option value="none">Valid (None)</option>
                <option value="quarantined">Quarantined</option>
              </select>
              <select
                data-testid="events-sort-by-select"
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-white"
              >
                <option value="occurred_at">Sort: Occurred</option>
                <option value="ingested_at">Sort: Ingested</option>
                <option value="severity">Sort: Severity</option>
                <option value="event_type">Sort: Event Type</option>
              </select>
              <div className="flex gap-2">
                <select
                  data-testid="events-sort-order-select"
                  value={sortOrder}
                  onChange={(e) => setSortOrder(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-white"
                >
                  <option value="desc">Desc</option>
                  <option value="asc">Asc</option>
                </select>
                <button
                  type="submit"
                  data-testid="events-filter-apply-button"
                  className="shrink-0 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
                >
                  Filter
                </button>
              </div>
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
                      {evt.quarantine_reason && (
                        <span className="ml-2 text-rose-300">Reason: {evt.quarantine_reason}</span>
                      )}
                    </div>
                    <div className="flex items-center gap-2">
                      {evt.out_of_order && (
                        <span
                          data-testid={`event-ooo-badge-${evt.id}`}
                          className="rounded bg-amber-500/20 px-2 py-0.5 text-amber-300"
                        >
                          out-of-order
                        </span>
                      )}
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
                      <button
                        type="button"
                        data-testid={`event-inspect-${evt.id}`}
                        onClick={() => void handleInspectEvent(evt.id)}
                        className="rounded border border-slate-700 px-2 py-0.5 text-slate-300 hover:bg-slate-800 hover:text-white"
                      >
                        Inspect
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>

            {selectedEvent && (
              <div
                data-testid="event-detail-panel"
                className="rounded-lg border border-cyan-500/30 bg-slate-950/80 p-4 text-xs text-slate-200 space-y-2"
              >
                <div className="flex items-center justify-between">
                  <h4 className="font-semibold text-cyan-300">
                    Event Details: {selectedEvent.event_type} ({selectedEvent.id})
                  </h4>
                  <button
                    type="button"
                    data-testid="event-detail-close"
                    onClick={() => setSelectedEvent(null)}
                    className="rounded border border-slate-700 px-2 py-0.5 text-slate-300 hover:bg-slate-800"
                  >
                    Close
                  </button>
                </div>
                <div className="grid gap-2 sm:grid-cols-4 text-slate-400">
                  <div>
                    Severity: <span className="text-slate-200">{selectedEvent.severity}</span>
                  </div>
                  <div>
                    Source IP: <span className="text-slate-200">{selectedEvent.source_ip ?? "n/a"}</span>
                  </div>
                  <div>
                    Quarantine: <span className="text-slate-200">{selectedEvent.quarantine_status}</span>
                  </div>
                  <div>
                    Out of Order: <span className="text-slate-200">{String(selectedEvent.out_of_order)}</span>
                  </div>
                </div>
                <pre className="max-h-48 overflow-auto rounded bg-slate-900 p-2 text-[11px] text-slate-300">
                  {JSON.stringify(selectedEvent.normalized_payload, null, 2)}
                </pre>
              </div>
            )}
          </div>
        </>
      )}
    </section>
  );
}
