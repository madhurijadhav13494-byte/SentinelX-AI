import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import App from "./App";

describe("App", () => {
  it("renders the SentinelX AI landing heading and subtitle", () => {
    render(<App />);
    const root = screen.getByTestId("sentinelx-root");
    expect(root.querySelector("h1")?.textContent).toBe("SentinelX AI");
    expect(root.textContent).toContain("Enterprise Security Operations Platform");
  });
});
