
import { useState } from "react";
import { DashboardPage, EventsPage, IncidentsPage } from "./pages";

type PageKey = "dashboard" | "events" | "incidents";

const NAV_ITEMS: { key: PageKey; label: string }[] = [
  { key: "dashboard", label: "Dashboard" },
  { key: "events", label: "Events" },
  { key: "incidents", label: "Incidents" },
];

export function App() {
  const [activePage, setActivePage] = useState<PageKey>("dashboard");

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/90">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-6 py-4">
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-white">SentinelX AI</h1>
            <p className="text-sm text-slate-400">Enterprise Security Operations Platform</p>
          </div>
          <nav aria-label="Primary navigation" className="flex gap-2">
            {NAV_ITEMS.map((item) => {
              const isActive = activePage === item.key;
              return (
                <button
                  key={item.key}
                  type="button"
                  onClick={() => setActivePage(item.key)}
                  data-testid={`nav-${item.key}`}
                  className={`rounded-lg px-3 py-1.5 text-sm font-medium transition ${
                    isActive
                      ? "bg-cyan-500/20 text-cyan-300 ring-1 ring-cyan-500/40"
                      : "text-slate-300 hover:bg-slate-800 hover:text-white"
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>
        </div>
      </header>

      <main data-testid="sentinelx-root" className="mx-auto max-w-6xl px-6 py-8">
        {activePage === "dashboard" && <DashboardPage />}
        {activePage === "events" && <EventsPage />}
        {activePage === "incidents" && <IncidentsPage />}
      </main>
    </div>

  );
}

export default App;
