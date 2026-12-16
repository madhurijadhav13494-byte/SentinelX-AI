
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

  it("switches between Dashboard, Events, and Incidents pages", () => {
    render(<App />);
    fireEvent.click(screen.getByTestId("nav-events"));
    expect(screen.getByTestId("sentinelx-events-page")).toBeTruthy();

    fireEvent.click(screen.getByTestId("nav-incidents"));
    expect(screen.getByTestId("sentinelx-incidents-page")).toBeTruthy();

  });
});
