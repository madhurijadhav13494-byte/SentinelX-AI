
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import App from "./App";

afterEach(() => {
  cleanup();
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
});
