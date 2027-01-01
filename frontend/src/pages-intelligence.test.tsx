// @vitest-environment jsdom
import { describe, it, expect, vi, afterEach } from "vitest";
import {
  render,
  screen,
  fireEvent,
  waitFor,
  cleanup,
} from "@testing-library/react";
import DashboardPage from "./DashboardPage";
import BreachesPage from "./BreachesPage";
import AccountsPage from "./AccountsPage";
import ReportsPage from "./ReportsPage";
import { mockApiFetch } from "./testUtils";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("DashboardPage interactive coverage", () => {
  it("renders outcome KPIs, category bars, filtered actions, checklist, and navigation", async () => {
    const onNavigate = vi.fn();
    const onDismissChecklist = vi.fn();
    const onOpenOnboarding = vi.fn();
    const { calls } = mockApiFetch({
      "GET /dashboard": {
        outcomes: {
          confirmed_exposures: 3,
          possible_matches: 1,
          verified_removals: 2,
          broker_reported_removals: 1,
          open_breaches: 1,
          resolved_breaches: 2,
          tracked_accounts: 4,
          accounts_closure_pending: 1,
          reappeared_exposures: 1,
          investigated_brokers: 6,
          uninvestigated_brokers: 1003,
        },
        discovery: { due_rechecks: 2 },
        observed_categories: [
          {
            category: "email",
            label: "Email addresses",
            exposure_count: 2,
            breach_count: 1,
            total: 3,
          },
          {
            category: "phone",
            label: "Phone numbers",
            exposure_count: 0,
            breach_count: 0,
            total: 0,
          },
        ],
        action_center: {
          total: 1,
          items: [
            {
              id: "act-1",
              priority: "high",
              category: "breach",
              title: "Unresolved breach: Example",
              detail: "Rotate password",
              destination: "breaches",
              action_label: "Track Remediation",
            },
          ],
        },
        awaiting_approval: 2,
        pending_responses: 1,
        confirmed: 2,
        delivery_uncertain: 0,
      },
      "GET /profiles": [{ id: 7, name: "Alex Synthetic" }],
      "GET /action-center": {
        total: 1,
        items: [
          {
            id: "act-filtered",
            priority: "medium",
            category: "discovery",
            title: "Filtered action for Alex",
            detail: "Confirm match",
            destination: "discovery",
            action_label: "Review Match",
          },
        ],
      },
    });

    render(
      <DashboardPage
        tick={0}
        onNavigate={onNavigate}
        onboarding={{
          dismissed: false,
          checklist: {
            responsible_use_acknowledged: true,
            profile_created: true,
            discovery_started: false,
            drafts_prepared: false,
            request_approved: false,
            mail_safety_or_help_reviewed: false,
          },
        }}
        onOpenOnboarding={onOpenOnboarding}
        onDismissChecklist={onDismissChecklist}
      />,
    );

    expect(await screen.findByText(/Confirmed exposures/i)).toBeTruthy();
    expect(screen.getByText("Unresolved breach: Example")).toBeTruthy();
    expect(screen.getByText("2 of 6 steps completed")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Track Remediation" }));
    expect(onNavigate).toHaveBeenCalledWith("Data Breaches");

    fireEvent.change(screen.getByLabelText("Filter actions by profile"), {
      target: { value: "7" },
    });
    await waitFor(() =>
      expect(screen.getByText("Filtered action for Alex")).toBeTruthy(),
    );
    expect(
      calls.some((c) => c.url.includes("/action-center?profile_id=7")),
    ).toBe(true);

    fireEvent.click(screen.getByRole("button", { name: "Hide checklist" }));
    expect(onDismissChecklist).toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Full Report" }));
    expect(onNavigate).toHaveBeenCalledWith("Reports");
  });

  it("renders empty-state guidance and API error alert", async () => {
    mockApiFetch({
      "GET /dashboard": { __status: 500, __body: { detail: "DB offline" } },
      "GET /profiles": [],
    });
    render(
      <DashboardPage
        tick={0}
        onNavigate={() => {}}
        onboarding={null}
        onOpenOnboarding={() => {}}
        onDismissChecklist={() => {}}
      />,
    );
    expect(await screen.findByRole("alert")).toBeTruthy();
  });
});

describe("BreachesPage interactive coverage", () => {
  it("handles preview, disclosure approval gate, manual record, status update, and delete", async () => {
    const onNavigateSettings = vi.fn();
    const { calls } = mockApiFetch({
      "GET /profiles": [
        { id: 1, name: "Alex Synthetic", email: "alex@example.com" },
      ],
      "GET /breaches": [
        {
          id: 10,
          profile_id: 1,
          profile_name: "Alex Synthetic",
          source: "manual",
          breach_name: "Old Notice",
          breach_domain: "old.example",
          breach_date: "2024-01-01",
          data_classes: ["email", "phone"],
          description: "Desc",
          remediation_notes: "Rotate credentials",
          status: "open",
        },
      ],
      "GET /integrations/hibp-key": { configured: false, source: "none" },
      "POST /breaches/check-preview": (_u: string, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body || "{}"));
        if (body.source === "hibp") {
          return {
            provider_label: "Have I Been Pwned API v3",
            destination_url: "https://haveibeenpwned.com/...",
            disclosed_values: { email: "alex@example.com" },
            caveat: "Metadata only.",
            ready: false,
            blocker: "HIBP API key required in Settings.",
          };
        }
        return {
          provider_label: "XposedOrNot Public API v1",
          destination_url: "https://api.xposedornot.com/v1/check-email/alex",
          disclosed_values: { email: "alex@example.com" },
          caveat: "Metadata only.",
          ready: true,
        };
      },
      "POST /breaches/check-execute": { note: "Checked 0 breaches." },
      "POST /breaches": { id: 11 },
      "PUT /breaches/10": { id: 10, status: "resolved" },
      "DELETE /breaches/10": { ok: true },
    });

    const action = async (fn: () => Promise<any>) => {
      await fn();
    };

    render(
      <BreachesPage
        tick={0}
        action={action}
        onNavigateSettings={onNavigateSettings}
      />,
    );

    expect(await screen.findByText("Old Notice")).toBeTruthy();

    // Configure HIBP button navigates to Settings
    fireEvent.click(screen.getByRole("button", { name: "Configure HIBP Key" }));
    expect(onNavigateSettings).toHaveBeenCalled();

    // XposedOrNot preview -> execute requires checkbox
    fireEvent.click(screen.getByRole("button", { name: "Preview Disclosure" }));
    expect(
      await screen.findByText("XposedOrNot Public API v1"),
    ).toBeTruthy();
    const execBtn = screen.getByRole("button", {
      name: "Execute Breach Check",
    }) as HTMLButtonElement;
    expect(execBtn.disabled).toBe(true);
    fireEvent.click(screen.getByRole("checkbox"));
    expect(execBtn.disabled).toBe(false);
    fireEvent.click(execBtn);
    await waitFor(() =>
      expect(
        calls.some((c) => c.url.includes("/breaches/check-execute")),
      ).toBe(true),
    );

    // Manual breach form
    fireEvent.click(screen.getByRole("button", { name: "Add Manual Record" }));
    fireEvent.change(screen.getByLabelText("Incident / Service Name"), {
      target: { value: "Manual Breach 2025" },
    });
    fireEvent.click(screen.getByRole("checkbox", { name: "Phone numbers" }));
    fireEvent.click(
      screen.getByRole("button", { name: "Save Breach Incident" }),
    );
    await waitFor(() =>
      expect(calls.some((c) => c.method === "POST" && c.url.endsWith("/breaches"))).toBe(
        true,
      ),
    );

    // Status update & delete
    fireEvent.change(screen.getByLabelText("Status for Old Notice"), {
      target: { value: "resolved" },
    });
    await waitFor(() =>
      expect(calls.some((c) => c.method === "PUT" && c.url.endsWith("/breaches/10"))).toBe(
        true,
      ),
    );
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(
        calls.some((c) => c.method === "DELETE" && c.url.endsWith("/breaches/10")),
      ).toBe(true),
    );
  });
});

describe("AccountsPage interactive coverage", () => {
  it("supports creating, editing, using templates, and deleting accounts", async () => {
    const { calls } = mockApiFetch({
      "GET /profiles": [{ id: 1, name: "Alex Synthetic" }],
      "GET /accounts": [
        {
          id: 5,
          profile_id: 1,
          profile_name: "Alex Synthetic",
          service_name: "Existing Cloud",
          website: "https://cloud.example",
          identifier: "alias@example.com",
          created_date: "2022-01",
          activity_status: "active",
          privacy_reviewed: 1,
          export_available: 1,
          closure_url: "https://cloud.example/close",
          deletion_status: "none",
          notes: "Old note",
        },
      ],
      "GET /accounts/closure-guides": {
        distinction_notice: "Closing is not deleting.",
        guides: [
          {
            service: "GitHub",
            website: "https://github.com",
            closure_url: "https://github.com/settings/admin",
            note: "Download repos first.",
          },
        ],
      },
      "POST /accounts": { id: 6 },
      "PUT /accounts/5": { id: 5 },
      "DELETE /accounts/5": { ok: true },
    });

    render(
      <AccountsPage
        tick={0}
        action={async (fn) => {
          await fn();
        }}
      />,
    );

    expect(await screen.findByText("Existing Cloud")).toBeTruthy();

    // Template prefill
    fireEvent.click(screen.getByRole("button", { name: "Use Template" }));
    expect(
      (screen.getByLabelText("Service Name") as HTMLInputElement).value,
    ).toBe("GitHub");

    // Fill account form fields & submit
    fireEvent.change(screen.getByLabelText("Website (https://)"), {
      target: { value: "https://github.com" },
    });
    fireEvent.change(screen.getByLabelText("Account Email / Alias (encrypted)"), {
      target: { value: "gh@example.com" },
    });
    fireEvent.change(screen.getByLabelText("Created Date (optional)"), {
      target: { value: "2020-01" },
    });
    fireEvent.change(screen.getByLabelText("Account Activity Status"), {
      target: { value: "dormant" },
    });
    fireEvent.change(screen.getByLabelText("Data Deletion Status"), {
      target: { value: "requested" },
    });
    fireEvent.change(screen.getByLabelText("Review Reminder (days)"), {
      target: { value: "14" },
    });
    fireEvent.click(screen.getByRole("checkbox", { name: "Privacy settings reviewed" }));
    fireEvent.click(
      screen.getByRole("checkbox", { name: /Data export available/i }),
    );
    fireEvent.change(screen.getByLabelText(/Notes \(encrypted/i), {
      target: { value: "Synthetic account note" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save Account" }));
    await waitFor(() =>
      expect(calls.some((c) => c.method === "POST" && c.url.endsWith("/accounts"))).toBe(
        true,
      ),
    );

    // Edit & cancel & update
    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    expect(screen.getByRole("button", { name: "Update Account" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Update Account" }));
    await waitFor(() =>
      expect(calls.some((c) => c.method === "PUT" && c.url.endsWith("/accounts/5"))).toBe(
        true,
      ),
    );

    // Delete
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(
        calls.some((c) => c.method === "DELETE" && c.url.endsWith("/accounts/5")),
      ).toBe(true),
    );
  });
});

describe("ReportsPage interactive coverage", () => {
  it("renders exposure report, profile filter, redacted/sensitive export links, and print", async () => {
    const printSpy = vi.spyOn(window, "print").mockImplementation(() => {});
    mockApiFetch({
      "GET /profiles": [{ id: 1, name: "Alex Synthetic" }],
      "GET /reports/exposure": {
        provenance_notice: "Observations only.",
        observed_categories: [
          {
            category: "email",
            label: "Email addresses",
            exposure_count: 1,
            breach_count: 1,
            total: 2,
          },
        ],
        exposures: [{ id: 1 }],
        breaches: [{ id: 2, status: "open" }],
        accounts: [{ id: 3, activity_status: "closed" }],
        reappearances: [{ id: 1 }],
        timeline: [
          {
            id: 9,
            broker_name: "Broker A",
            new_status: "reappeared",
            event_type: "verification:reappeared",
            created_at: "2026-12-18T00:00:00Z",
          },
        ],
        profiles: [
          { id: 1, name: "Alex Synthetic", place: "california", requests: 4, confirmed: 2 },
        ],
      },
    });

    render(<ReportsPage tick={0} />);
    expect(await screen.findByText("Personal Data Exposure Report")).toBeTruthy();
    expect(screen.getByText("Broker A — reappeared")).toBeTruthy();

    // Default redacted export link
    const jsonLink = screen.getByRole("link", {
      name: "Export Redacted JSON",
    }) as HTMLAnchorElement;
    expect(jsonLink.getAttribute("href")).toContain("include_sensitive=false");

    // Toggle sensitive export authorization
    fireEvent.click(screen.getByRole("checkbox"));
    const fullLink = screen.getByRole("link", {
      name: "Export Full JSON",
    }) as HTMLAnchorElement;
    expect(fullLink.getAttribute("href")).toContain("include_sensitive=true");
    expect(fullLink.getAttribute("href")).toContain("confirm_sensitive=true");

    // Profile filter updates href
    fireEvent.change(screen.getByLabelText("Filter report by profile"), {
      target: { value: "1" },
    });
    await waitFor(() =>
      expect(
        screen
          .getByRole("link", { name: "Export Full JSON" })
          .getAttribute("href"),
      ).toContain("profile_id=1"),
    );

    // Print
    fireEvent.click(screen.getByRole("button", { name: "Print Report" }));
    expect(printSpy).toHaveBeenCalled();
  });
});
