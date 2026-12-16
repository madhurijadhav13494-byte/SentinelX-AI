
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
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
  });

  it("switches between Dashboard, Events, Incidents, Sign In, and Register pages", () => {
    render(<App />);
    fireEvent.click(screen.getByTestId("nav-events"));
    expect(screen.getByTestId("sentinelx-events-page")).toBeTruthy();

    fireEvent.click(screen.getByTestId("nav-incidents"));
    expect(screen.getByTestId("sentinelx-incidents-page")).toBeTruthy();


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
});
