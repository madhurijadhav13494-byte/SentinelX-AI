import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App, { AUTH_SESSION_STORAGE_KEY } from "./App";
import { THEME_STORAGE_KEY } from "./theme";

function createMemoryStorage(): Storage {
  let store: Record<string, string> = {};
  return {
    get length() {
      return Object.keys(store).length;
    },
    clear() {
      store = {};
    },
    getItem(key: string) {
      return Object.prototype.hasOwnProperty.call(store, key) ? store[key] : null;
    },
    key(index: number) {
      return Object.keys(store)[index] ?? null;
    },
    removeItem(key: string) {
      delete store[key];
    },
    setItem(key: string, value: string) {
      store[key] = String(value);
    },
  };
}

beforeEach(() => {
  vi.stubGlobal("localStorage", createMemoryStorage());
  document.documentElement.classList.remove("light", "dark");
  document.documentElement.removeAttribute("data-theme");
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("App", () => {
  it("renders the SentinelX AI landing heading, subtitle, and dashboard", () => {
    render(<App />);
    expect(screen.getByRole("heading", { name: "SentinelX AI" })).toBeTruthy();
    expect(screen.getByText("Enterprise Security Operations Platform")).toBeTruthy();
    expect(screen.getByTestId("sentinelx-root")).toBeTruthy();
    expect(screen.getByTestId("sentinelx-dashboard")).toBeTruthy();
    expect(screen.getByTestId("technology-stack-summary")).toBeTruthy();
  });

  it("switches between Dashboard, Events, Incidents, Sign In, and Register pages", () => {
    render(<App />);
    fireEvent.click(screen.getByTestId("nav-events"));
    expect(screen.getByTestId("sentinelx-events-page")).toBeTruthy();

    fireEvent.click(screen.getByTestId("nav-incidents"));
    expect(screen.getByTestId("sentinelx-incidents-page")).toBeTruthy();

    fireEvent.click(screen.getByTestId("nav-vulnerabilities"));
    expect(screen.getByTestId("sentinelx-vulnerabilities-page")).toBeTruthy();

    fireEvent.click(screen.getByTestId("nav-assistant"));
    expect(screen.getByTestId("sentinelx-assistant-page")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "AI Security Assistant" })).toBeTruthy();

    fireEvent.click(screen.getByTestId("nav-login"));
    expect(screen.getByTestId("sentinelx-login-page")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Sign In to SentinelX AI" })).toBeTruthy();

    fireEvent.click(screen.getByTestId("nav-register"));
    expect(screen.getByTestId("sentinelx-register-page")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Create SentinelX AI Account" })).toBeTruthy();
  });

  it("toggles between dark and light mode and persists preference", () => {
    render(<App />);
    const toggle = screen.getByTestId("theme-toggle");

    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    expect(toggle.getAttribute("aria-label")).toBe("Switch to light mode");

    fireEvent.click(toggle);
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
    expect(document.documentElement.classList.contains("light")).toBe(true);
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe("light");
    expect(toggle.getAttribute("aria-label")).toBe("Switch to dark mode");

    fireEvent.click(toggle);
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe("dark");
  });

  it("restores persisted light mode and handles storage errors gracefully", () => {
    window.localStorage.setItem(THEME_STORAGE_KEY, "light");
    render(<App />);
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");

    cleanup();
    vi.stubGlobal("localStorage", {
      getItem: () => {
        throw new Error("Storage blocked");
      },
      setItem: () => {
        throw new Error("Storage blocked");
      },
    });

    render(<App />);
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
    fireEvent.click(screen.getByTestId("theme-toggle"));
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
  });

  it("persists auth session across page refreshes and clears it on sign out", async () => {
    const mockFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/api/v1/auth/login") {
        return new Response(
          JSON.stringify({
            access_token: "access-1",
            refresh_token: "refresh-1",
            role: "admin",
            user: {
              id: "user-1",
              email: "analyst@acme.test",
              full_name: "Alex Mercer",
              mfa_enabled: false,
            },
            organization: {
              id: "org-1",
              name: "Acme SecOps",
              slug: "acme-secops",
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url === "/api/v1/auth/me") {
        return new Response(
          JSON.stringify({ last_login_at: "2026-12-15T10:00:00Z", last_active_at: "2026-12-15T10:01:00Z" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url === "/api/v1/auth/logout") {
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({}), { status: 200, headers: { "Content-Type": "application/json" } });
    });
    vi.stubGlobal("fetch", mockFetch);

    render(<App />);
    fireEvent.click(screen.getByTestId("nav-login"));
    fireEvent.change(screen.getByTestId("login-email-input"), { target: { value: "analyst@acme.test" } });
    fireEvent.change(screen.getByTestId("login-password-input"), { target: { value: "StrongPass123!" } });
    fireEvent.click(screen.getByTestId("login-submit-button"));

    await waitFor(() => {
      expect(screen.getByTestId("auth-session-summary")).toBeTruthy();
    });
    expect(screen.getByTestId("header-session-badge").textContent).toContain("Acme SecOps (admin)");
    expect(window.localStorage.getItem(AUTH_SESSION_STORAGE_KEY)).toContain("access-1");

    // Simulate page refresh by unmounting and remounting App
    cleanup();
    render(<App />);
    expect(screen.getByTestId("auth-session-summary")).toBeTruthy();
    expect(screen.getByTestId("header-session-badge").textContent).toContain("Acme SecOps (admin)");

    // Sign out clears persisted session
    fireEvent.click(screen.getByTestId("auth-logout-button"));
    await waitFor(() => {
      expect(screen.queryByTestId("auth-session-summary")).toBeNull();
    });
    expect(window.localStorage.getItem(AUTH_SESSION_STORAGE_KEY)).toBeNull();

    cleanup();
    render(<App />);
    expect(screen.queryByTestId("auth-session-summary")).toBeNull();
  });

  it("refreshes expired access token on mount and clears revoked sessions", async () => {
    const storedSession = {
      accessToken: "expired-access",
      refreshToken: "valid-refresh",
      role: "admin",
      user: {
        id: "user-1",
        email: "analyst@acme.test",
        full_name: "Alex Mercer",
        mfa_enabled: false,
      },
      organization: {
        id: "org-1",
        name: "Acme SecOps",
        slug: "acme-secops",
      },
    };
    window.localStorage.setItem(AUTH_SESSION_STORAGE_KEY, JSON.stringify(storedSession));

    const refreshFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        return new Response(JSON.stringify({ detail: "Token expired" }), { status: 401 });
      }
      if (url === "/api/v1/auth/refresh") {
        return new Response(
          JSON.stringify({
            access_token: "fresh-access",
            refresh_token: "fresh-refresh",
            role: "admin",
            user: storedSession.user,
            organization: storedSession.organization,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });
    vi.stubGlobal("fetch", refreshFetch);

    render(<App />);
    await waitFor(() => {
      expect(window.localStorage.getItem(AUTH_SESSION_STORAGE_KEY)).toContain("fresh-access");
    });

    // Now simulate revoked refresh token on next page refresh
    cleanup();
    const revokedFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/api/v1/auth/me" || url === "/api/v1/auth/refresh") {
        return new Response(JSON.stringify({ detail: "Session revoked" }), { status: 401 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });
    vi.stubGlobal("fetch", revokedFetch);

    render(<App />);
    await waitFor(() => {
      expect(screen.queryByTestId("auth-session-summary")).toBeNull();
    });
    expect(window.localStorage.getItem(AUTH_SESSION_STORAGE_KEY)).toBeNull();
  });

  it("ignores corrupted persisted session JSON", () => {
    window.localStorage.setItem(AUTH_SESSION_STORAGE_KEY, "{not-valid-json");
    render(<App />);
    expect(screen.queryByTestId("auth-session-summary")).toBeNull();
  });
});
