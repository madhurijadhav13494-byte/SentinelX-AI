import { useCallback, useEffect, useState } from "react";
import { ThemeProvider, ThemeToggle } from "./theme";
import {
  type AuthSession,
  AssistantPage,
  DashboardPage,
  EventsPage,
  IncidentsPage,
  LoginPage,
  RegisterPage,
  VulnerabilitiesPage,
} from "./pages";

export const AUTH_SESSION_STORAGE_KEY = "sentinelx-auth-session";

type PageKey =
  | "dashboard"
  | "events"
  | "incidents"
  | "vulnerabilities"
  | "assistant"
  | "login"
  | "register";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isValidAuthSession(value: unknown): value is AuthSession {
  if (!isRecord(value)) return false;
  if (
    typeof value.accessToken !== "string" ||
    !value.accessToken ||
    typeof value.refreshToken !== "string" ||
    !value.refreshToken ||
    typeof value.role !== "string" ||
    !value.role
  ) {
    return false;
  }
  if (!isRecord(value.user) || !isRecord(value.organization)) {
    return false;
  }
  return (
    typeof value.user.id === "string" &&
    typeof value.user.email === "string" &&
    typeof value.user.full_name === "string" &&
    typeof value.organization.id === "string" &&
    typeof value.organization.name === "string" &&
    typeof value.organization.slug === "string"
  );
}

function loadPersistedSession(): AuthSession | null {
  try {
    const raw = window.localStorage.getItem(AUTH_SESSION_STORAGE_KEY);
    if (!raw) return null;
    const parsed: unknown = JSON.parse(raw);
    if (isValidAuthSession(parsed)) {
      return parsed;
    }
    window.localStorage.removeItem(AUTH_SESSION_STORAGE_KEY);
  } catch {
    // Storage may be unavailable or contain invalid JSON.
  }
  return null;
}

function persistSession(session: AuthSession | null): void {
  try {
    if (session) {
      window.localStorage.setItem(AUTH_SESSION_STORAGE_KEY, JSON.stringify(session));
    } else {
      window.localStorage.removeItem(AUTH_SESSION_STORAGE_KEY);
    }
  } catch {
    // Ignore storage persistence failures gracefully.
  }
}

const NAV_ITEMS: { key: PageKey; label: string }[] = [
  { key: "dashboard", label: "Dashboard" },
  { key: "events", label: "Events" },
  { key: "incidents", label: "Incidents" },
  { key: "vulnerabilities", label: "Vulnerabilities" },
  { key: "assistant", label: "AI Assistant" },
  { key: "login", label: "Sign In" },
  { key: "register", label: "Register" },
];

export function App() {
  const [activePage, setActivePage] = useState<PageKey>("dashboard");
  const [session, setSession] = useState<AuthSession | null>(() => loadPersistedSession());

  const handleSessionChange = useCallback((nextSession: AuthSession | null) => {
    persistSession(nextSession);
    setSession(nextSession);
  }, []);

  const handleAuthenticated = useCallback(
    (nextSession: AuthSession) => {
      handleSessionChange(nextSession);
      setActivePage("dashboard");
    },
    [handleSessionChange],
  );

  useEffect(() => {
    const initialSession = loadPersistedSession();
    if (!initialSession || typeof fetch !== "function") {
      return;
    }

    let active = true;
    async function validateOrRefreshSession(current: AuthSession) {
      try {
        const meRes = await fetch("/api/v1/auth/me", {
          headers: { Authorization: `Bearer ${current.accessToken}` },
        });
        if (!active || meRes.ok) {
          return;
        }
        if (meRes.status !== 401) {
          return;
        }

        const refreshRes = await fetch("/api/v1/auth/refresh", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ refresh_token: current.refreshToken }),
        });
        if (!active) return;

        if (refreshRes.ok) {
          const data = (await refreshRes.json()) as Record<string, unknown>;
          const refreshed: AuthSession = {
            accessToken: String(data.access_token),
            refreshToken: String(data.refresh_token),
            role: String(data.role),
            user: data.user as AuthSession["user"],
            organization: data.organization as AuthSession["organization"],
          };
          handleSessionChange(refreshed);
        } else if (refreshRes.status === 401 || refreshRes.status === 403) {
          handleSessionChange(null);
        }
      } catch {
        // Keep persisted session if the auth service is temporarily unreachable.
      }
    }

    void validateOrRefreshSession(initialSession);
    return () => {
      active = false;
    };
  }, [handleSessionChange]);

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
          <DashboardPage session={session} onSessionChange={handleSessionChange} />
        )}
        {activePage === "events" && <EventsPage session={session} />}
        {activePage === "incidents" && <IncidentsPage session={session} />}
        {activePage === "vulnerabilities" && <VulnerabilitiesPage session={session} />}
        {activePage === "assistant" && <AssistantPage session={session} />}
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
