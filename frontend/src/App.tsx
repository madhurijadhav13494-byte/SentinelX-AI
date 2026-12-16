
import { useState } from "react";
import { ThemeProvider, ThemeToggle } from "./theme";
import {
  type AuthSession,
  DashboardPage,
  EventsPage,
  IncidentsPage,
  LoginPage,
  RegisterPage,
} from "./pages";

type PageKey = "dashboard" | "events" | "incidents" | "login" | "register";

const NAV_ITEMS: { key: PageKey; label: string }[] = [
  { key: "dashboard", label: "Dashboard" },
  { key: "events", label: "Events" },
  { key: "incidents", label: "Incidents" },
  { key: "login", label: "Sign In" },
  { key: "register", label: "Register" },
];

export function App() {
  const [activePage, setActivePage] = useState<PageKey>("dashboard");
  const [session, setSession] = useState<AuthSession | null>(null);

  function handleAuthenticated(nextSession: AuthSession) {
    setSession(nextSession);
    setActivePage("dashboard");
  }

  return (
    <ThemeProvider>
      <div className="min-h-screen bg-slate-950 text-slate-100 transition-colors duration-200">
        <header className="border-b border-slate-800 bg-slate-900/90 transition-colors duration-200">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-6 py-4">
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-white">SentinelX AI</h1>
            <p className="text-sm text-slate-400">Enterprise Security Operations Platform</p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            {session && (
              <span
                data-testid="header-session-badge"
                className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-medium text-cyan-300"
              >
                {session.organization.name} ({session.role})
              </span>
            )}
            <nav aria-label="Primary navigation" className="flex flex-wrap gap-2">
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
            <ThemeToggle />
          </div>
        </div>
      </header>

      <main data-testid="sentinelx-root" className="mx-auto max-w-6xl px-6 py-8">
        {activePage === "dashboard" && (
          <DashboardPage session={session} onSessionChange={setSession} />
        )}
        {activePage === "events" && <EventsPage session={session} />}
        {activePage === "incidents" && <IncidentsPage session={session} />}
        {activePage === "login" && (
          <LoginPage
            onAuthenticated={handleAuthenticated}
            onSwitchToRegister={() => setActivePage("register")}
          />
        )}
        {activePage === "register" && (
          <RegisterPage
            onAuthenticated={handleAuthenticated}
            onSwitchToLogin={() => setActivePage("login")}
          />
        )}
      </main>

      </div>
    </ThemeProvider>

  );
}

export default App;
