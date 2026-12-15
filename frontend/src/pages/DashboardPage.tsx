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
    description: "Rule-based and ML anomaly detection pipelines pending.",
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

export function DashboardPage() {
  return (
    <section data-testid="sentinelx-dashboard" className="space-y-6">
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
        <h2 className="text-xl font-semibold text-slate-100">Security Operations Overview</h2>
        <p className="mt-1 text-sm text-slate-400">
          Real-time telemetry, threat detection, and incident response posture.
        </p>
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
    </section>
  );
}
