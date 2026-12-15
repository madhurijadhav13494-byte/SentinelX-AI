import { expect, test } from "@playwright/test";

test.describe("SentinelX AI smoke suite", () => {
  test("renders dashboard with live backend status and navigates between pages", async ({ page }) => {
    await page.goto("/");

    await expect(page.getByRole("heading", { name: "SentinelX AI" })).toBeVisible();
    await expect(page.getByText("Enterprise Security Operations Platform")).toBeVisible();
    await expect(page.getByTestId("sentinelx-dashboard")).toBeVisible();

    await expect(page.getByTestId("backend-status-panel")).toBeVisible();
    await expect(page.getByTestId("backend-overall-status")).toHaveText("ok");
    await expect(page.getByTestId("service-status-postgresql")).toContainText("ok");
    await expect(page.getByTestId("service-status-redis")).toContainText("ok");
    await expect(page.getByTestId("auth-panel")).toBeVisible();

    await page.getByTestId("nav-events").click();
    await expect(page.getByTestId("sentinelx-events-page")).toBeVisible();

    await page.getByTestId("nav-incidents").click();
    await expect(page.getByTestId("sentinelx-incidents-page")).toBeVisible();

    await page.getByTestId("nav-login").click();
    await expect(page.getByTestId("sentinelx-login-page")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Sign In to SentinelX AI" })).toBeVisible();

    await page.getByTestId("nav-register").click();
    await expect(page.getByTestId("sentinelx-register-page")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Create SentinelX AI Account" })).toBeVisible();
  });
});
