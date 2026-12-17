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
    await expect(page.getByTestId("service-status-storage")).toContainText("ok");
    await expect(page.getByTestId("technology-stack-summary")).toBeVisible();
    await expect(page.getByTestId("technology-stack-summary")).toContainText("pgvector");
    await expect(page.getByTestId("auth-panel")).toBeVisible();

    await page.getByTestId("nav-events").click();
    await expect(page.getByTestId("sentinelx-events-page")).toBeVisible();

    await page.getByTestId("nav-incidents").click();
    await expect(page.getByTestId("sentinelx-incidents-page")).toBeVisible();

    await page.getByTestId("nav-vulnerabilities").click();
    await expect(page.getByTestId("sentinelx-vulnerabilities-page")).toBeVisible();

    await page.getByTestId("nav-assistant").click();
    await expect(page.getByTestId("sentinelx-assistant-page")).toBeVisible();
    await expect(page.getByRole("heading", { name: "AI Security Assistant" })).toBeVisible();

    await page.getByTestId("nav-login").click();
    await expect(page.getByTestId("sentinelx-login-page")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Sign In to SentinelX AI" })).toBeVisible();

    await page.getByTestId("nav-register").click();
    await expect(page.getByTestId("sentinelx-register-page")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Create SentinelX AI Account" })).toBeVisible();
  });

  test("toggles between light and dark mode and persists across reloads", async ({ page }) => {
    await page.goto("/");

    const html = page.locator("html");
    const toggle = page.getByTestId("theme-toggle");

    await expect(toggle).toBeVisible();
    await expect(html).toHaveAttribute("data-theme", "dark");

    await toggle.click();
    await expect(html).toHaveAttribute("data-theme", "light");

    await page.reload();
    await expect(html).toHaveAttribute("data-theme", "light");

    await page.getByTestId("theme-toggle").click();
    await expect(html).toHaveAttribute("data-theme", "dark");
  });

  test("registers, logs out, signs in, and displays active session and activity", async ({ page }) => {
    const uniqueEmail = `e2e-${Date.now()}@sentinelx.test`;
    await page.goto("/");

    await page.getByTestId("nav-register").click();
    await expect(page.getByTestId("sentinelx-register-page")).toBeVisible();

    await page.getByTestId("register-fullname-input").fill("E2E Security Admin");
    await page.getByTestId("register-email-input").fill(uniqueEmail);
    await page.getByTestId("register-password-input").fill("StrongPass123!");
    await page.getByTestId("register-org-input").fill("E2E SecOps Org");
    await page.getByTestId("register-submit-button").click();

    await expect(page.getByTestId("sentinelx-dashboard")).toBeVisible();
    await expect(page.getByTestId("auth-session-summary")).toBeVisible();
    await expect(page.getByTestId("observability-status-panel")).toBeVisible();
    await expect(page.getByTestId("observability-status-panel")).toContainText("JSON");
    await expect(page.getByTestId("header-session-badge")).toContainText("E2E SecOps Org");
    await expect(page.getByTestId("active-sessions-panel")).toBeVisible();
    await expect(page.getByTestId("user-activity-summary")).toBeVisible();

    await page.getByTestId("auth-logout-button").click();
    await expect(page.getByTestId("auth-session-summary")).toHaveCount(0);

    await page.getByTestId("nav-login").click();
    await expect(page.getByTestId("sentinelx-login-page")).toBeVisible();
    await page.getByTestId("login-email-input").fill(uniqueEmail);
    await page.getByTestId("login-password-input").fill("StrongPass123!");
    await page.getByTestId("login-submit-button").click();

    await expect(page.getByTestId("auth-session-summary")).toBeVisible();
    await expect(page.getByTestId("active-sessions-panel")).toBeVisible();

    await page.reload();
    await expect(page.getByTestId("auth-session-summary")).toBeVisible();
    await expect(page.getByTestId("header-session-badge")).toContainText("E2E SecOps Org");
    await expect(page.getByTestId("active-sessions-panel")).toBeVisible();

    await page.getByTestId("nav-events").click();
    await expect(page.getByTestId("sentinelx-events-page")).toBeVisible();
    await expect(page.getByTestId("asset-inventory-panel")).toBeVisible();
    await expect(page.getByTestId("event-ingest-panel")).toBeVisible();

    const hostname = `e2e-host-${Date.now()}`;
    await page.getByTestId("asset-hostname-input").fill(hostname);
    await page.getByTestId("asset-owner-email-input").fill("secops@sentinelx.test");
    await page.getByTestId("asset-create-button").click();
    await expect(page.getByTestId(`asset-row-${hostname}`)).toBeVisible();

    await page.getByTestId("event-hostname-input").fill(hostname);
    await page.getByTestId("event-ingest-button").click();
    await expect(page.getByTestId("event-row-suspicious_process").first()).toBeVisible();

    await page.getByTestId("events-search-input").fill("suspicious_process");
    await page.getByTestId("events-severity-filter").selectOption("high");
    await page.getByTestId("events-sort-by-select").selectOption("severity");
    await page.getByTestId("events-filter-apply-button").click();
    await expect(page.getByTestId("event-row-suspicious_process").first()).toBeVisible();

    await page.getByTestId("event-row-suspicious_process").first().getByRole("button", { name: "Inspect" }).click();
    await expect(page.getByTestId("event-detail-panel")).toBeVisible();
    await page.getByTestId("event-detail-close").click();
    await expect(page.getByTestId("event-detail-panel")).toHaveCount(0);

    await expect(page.getByTestId("detection-rules-panel")).toBeVisible();
    await expect(page.getByTestId("security-alerts-panel")).toBeVisible();

    const ruleName = `E2E Brute Force ${Date.now()}`;
    await page.getByTestId("rule-name-input").fill(ruleName);
    await page.getByTestId("rule-technique-select").selectOption("brute_force");
    await page.getByTestId("rule-severity-select").selectOption("high");
    await page.getByTestId("rule-create-button").click();
    await expect(page.getByTestId(`detection-rule-row-${ruleName}`)).toBeVisible();
    await expect(page.getByTestId("alert-row-suspicious_file_process").first()).toBeVisible();

    await page.getByTestId("nav-incidents").click();
    await expect(page.getByTestId("sentinelx-incidents-page")).toBeVisible();
    const incidentTitle = `E2E Incident ${Date.now()}`;
    await page.getByTestId("incident-title-input").fill(incidentTitle);
    await page.getByTestId("incident-description-input").fill("Automated E2E incident triage");
    await page.getByTestId("incident-create-button").click();
    await expect(page.getByTestId("incident-detail-panel")).toBeVisible();

    await page.getByTestId("incident-note-input").fill("Initial E2E investigation note");
    await page.getByTestId("incident-note-submit").click();
    await expect(page.getByTestId("incident-notes-list")).toContainText("Initial E2E investigation note");

    await page.getByTestId("incident-evidence-title-input").fill("E2E Evidence Artifact");
    await page.getByTestId("incident-evidence-submit").click();
    await expect(page.getByTestId("incident-evidence-list")).toContainText("E2E Evidence Artifact");

    await page.getByTestId("incident-detail-status-select").selectOption("investigating");
    await page.getByTestId("incident-detail-status-reason").fill("E2E triage started");
    await page.getByTestId("incident-detail-status-button").click();
    await expect(page.getByTestId("incident-detail-status")).toHaveText("investigating");
    await expect(page.getByTestId("incident-timeline-list")).toContainText("Status changed from open to investigating");

    const playbookName = `E2E Containment ${Date.now()}`;
    await expect(page.getByTestId("response-playbooks-panel")).toBeVisible();
    await page.getByTestId("playbook-name-input").fill(playbookName);
    await page.getByTestId("playbook-create-button").click();
    await expect(page.getByTestId(`playbook-row-${playbookName}`)).toBeVisible();
    await page.getByTestId(`playbook-trigger-button-${playbookName}`).click();
    await expect(page.getByTestId("approvals-list")).toContainText("pending");
    await page.getByTestId("approval-approve-button").first().click();
    await expect(page.getByTestId("approvals-list")).toContainText("approved");

    await page.getByTestId("nav-vulnerabilities").click();
    await expect(page.getByTestId("sentinelx-vulnerabilities-page")).toBeVisible();
    await page.getByTestId("vuln-cve-input").fill("CVE-2024-3094");
    await page.getByTestId("vuln-cvss-input").fill("10.0");
    await page.getByTestId("vuln-hostname-input").fill(hostname);
    await page.getByTestId("vuln-scan-submit-button").click();
    await expect(page.getByTestId("vuln-row-CVE-2024-3094")).toBeVisible();
    await page.getByTestId("vuln-remediate-button-CVE-2024-3094").click();
    await expect(page.getByTestId("remediation-task-row-CVE-2024-3094")).toBeVisible();
    await page.getByTestId("vuln-report-button").click();
    await expect(page.getByTestId("vuln-report-panel")).toBeVisible();

    await page.getByTestId("nav-assistant").click();
    await expect(page.getByTestId("sentinelx-assistant-page")).toBeVisible();
    await page.getByTestId("assistant-query-input").fill("Summarize this security incident");
    await page.getByTestId("assistant-send-button").click();
    await expect(page.getByTestId("assistant-reply").first()).toBeVisible();
    await expect(page.getByTestId("assistant-reliability-panel")).toBeVisible();
    await expect(page.getByTestId("assistant-executions-panel")).toContainText("security_orchestrator");

    await page.getByTestId("nav-dashboard").click();
    await expect(page.getByTestId("soc-analytics-section")).toBeVisible();
    await expect(page.getByTestId("analytics-total-events")).toBeVisible();
    await expect(page.getByTestId("analytics-mttd")).toBeVisible();
    await expect(page.getByTestId("analytics-mttr")).toBeVisible();
    await expect(page.getByTestId("threat-trends-chart")).toBeVisible();
    await expect(page.getByTestId("vulnerability-distribution-chart")).toBeVisible();
    await expect(page.getByTestId("report-export-panel")).toBeVisible();
    await page.getByTestId("generate-report-button").click();
    await expect(page.getByTestId("report-export-status")).toBeVisible();
    await expect(page.getByTestId("notifications-workflow-panel")).toBeVisible();
  });
});
