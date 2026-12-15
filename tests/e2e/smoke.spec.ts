import { expect, test } from "@playwright/test";

test.describe("SentinelX AI smoke suite", () => {
  test("renders dashboard and navigates between skeleton pages", async ({ page }) => {
    await page.goto("/");

    await expect(page.getByRole("heading", { name: "SentinelX AI" })).toBeVisible();
    await expect(page.getByText("Enterprise Security Operations Platform")).toBeVisible();
    await expect(page.getByTestId("sentinelx-dashboard")).toBeVisible();

    await page.getByTestId("nav-events").click();
    await expect(page.getByTestId("sentinelx-events-page")).toBeVisible();

    await page.getByTestId("nav-incidents").click();
    await expect(page.getByTestId("sentinelx-incidents-page")).toBeVisible();
  });
});
