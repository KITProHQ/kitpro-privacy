// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import BreachesPage from "./BreachesPage";
import DashboardPage from "./DashboardPage";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function mockFetch(routes: Record<string, any>) {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const url = String(input);
    const path = url.replace(/^\/api\/v1/, "");
    const payload = routes[path];
    if (payload === undefined) {
      return new Response(JSON.stringify({ detail: "Not found" }), {
        status: 404,
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response(JSON.stringify(payload), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  });
}

describe("Phase 17 Breach Intelligence & Unified Recommendations", () => {
  it("renders enriched breach cards, filters, expands detail, and completes remediation step", async () => {
    const detailPayload = {
      id: 10,
      profile_id: 1,
      profile_name: "Ada Synthetic",
      source: "xposedornot",
      breach_name: "ExampleCloud",
      affected_service: "Example Cloud",
      breach_domain: "examplecloud.test",
      breach_date: "2024-03-10",
      discovery_date: "2024-03-15",
      data_classes: ["email", "other"],
      raw_data_classes: ["Email addresses", "Passwords"],
      credential_exposure: "passwords_reported",
      verification_status: "source_reported",
      source_attribution: "XposedOrNot Public API v1",
      source_limitations: "Metadata describes overall breach.",
      official_disclosures: [
        { label: "Advisory", url: "https://examplecloud.test/notice" },
      ],
      official_resources: [],
      enrichment_status: "enriched",
      explanation_summary:
        "xposedornot reported a historical data breach involving Example Cloud.",
      description: "Official advisory",
      remediation_notes: "",
      status: "open",
      is_verified: 1,
      discovered_at: "2026-12-18T00:00:00Z",
      resolved_at: "",
      recheck_due_at: "",
      updated_at: "2026-12-18T00:00:00Z",
      remediation_summary: {
        total: 1,
        completed: 0,
        pending: 1,
        skipped: 0,
        deferred: 0,
        high_pending: 1,
      },
      linked_accounts_count: 0,
      suggested_accounts_count: 1,
      overlap_count: 1,
      remediation_steps: [
        {
          id: 101,
          breach_id: 10,
          step_key: "change_password",
          category: "credentials",
          priority: "high",
          title: "Change your Example Cloud password",
          description: "Set a new unique password.",
          rationale: "Passwords reported",
          resource_url: "",
          resource_label: "",
          status: "pending",
          completion_basis: "none",
          deferred_until: "",
          notes: "",
          completed_at: "",
          updated_at: "2026-12-18T00:00:00Z",
        },
      ],
      account_links: [
        {
          id: 50,
          breach_id: 10,
          account_id: 7,
          link_status: "suggested",
          match_reason: "Matching domain (examplecloud.test)",
          confidence: "likely",
          service_name: "Example Cloud",
          website: "https://examplecloud.test",
          activity_status: "active",
          closure_url: "",
        },
      ],
      suggested_new_account: {
        service_name: "Example Cloud",
        website: "https://examplecloud.test",
        closure_url: "",
        notes: "Added from breach record: ExampleCloud",
      },
      overlapping_incidents: [
        {
          id: 11,
          source: "hibp",
          breach_name: "ExampleCloudInc",
          breach_domain: "examplecloud.test",
          breach_date: "2024-03-10",
          status: "open",
          discovered_at: "2026-12-18T00:00:00Z",
        },
      ],
      events: [
        {
          id: 1,
          breach_id: 10,
          event_type: "discovered",
          summary: "Discovered via xposedornot.",
          detail: "",
          created_at: "2026-12-18T00:00:00Z",
        },
      ],
    };

    const updatedDetail = {
      ...detailPayload,
      status: "in_progress",
      remediation_summary: {
        total: 1,
        completed: 1,
        pending: 0,
        skipped: 0,
        deferred: 0,
        high_pending: 0,
      },
      remediation_steps: [
        {
          ...detailPayload.remediation_steps[0],
          status: "completed",
          completion_basis: "user_reported",
        },
      ],
    };

    mockFetch({
      "/profiles": [{ id: 1, name: "Ada Synthetic", email: "ada@example.test" }],
      "/breaches": [detailPayload],
      "/integrations/hibp-key": { configured: false, source: "none" },
      "/breaches/10": detailPayload,
      "/breaches/10/steps/101": updatedDetail,
    });

    render(
      <BreachesPage
        tick={0}
        action={async (fn) => {
          await fn();
        }}
        onNavigateSettings={() => {}}
        onNavigate={() => {}}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText("Example Cloud")).toBeTruthy();
    });
    expect(screen.getAllByText("Passwords Reported").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText("Checklist 0/1")).toBeTruthy();
    expect(screen.getByText("Also reported by another source")).toBeTruthy();

    // Filter out by search query
    const search = screen.getByLabelText("Search breach incidents");
    fireEvent.change(search, { target: { value: "NonExistent" } });
    expect(screen.getByText(/No breach incidents match/)).toBeTruthy();
    fireEvent.change(search, { target: { value: "" } });

    // Expand detail panel
    fireEvent.click(screen.getByRole("button", { name: /Inspect & Remediate/i }));
    await waitFor(() => {
      expect(screen.getByText("What Happened & What It Means")).toBeTruthy();
    });
    expect(screen.getByText("Change your Example Cloud password")).toBeTruthy();
    expect(screen.getByText(/Matching domain/)).toBeTruthy();

    // Mark step completed
    fireEvent.click(screen.getByRole("button", { name: "Mark Completed" }));
    await waitFor(() => {
      expect(screen.getByText("user-reported")).toBeTruthy();
    });
  });

  it("displays deterministic recommendation basis on DashboardPage", async () => {
    mockFetch({
      "/profiles": [{ id: 1, name: "Ada Synthetic", email: "ada@example.test" }],
      "/dashboard": {
        outcomes: {
          open_breaches: 1,
          breach_remediation_completed: 2,
          breach_remediation_total: 6,
        },
        observed_categories: [],
        action_center: {
          total: 1,
          items: [
            {
              id: "breach-10",
              priority: "high",
              category: "breach",
              title: "Unresolved breach: Example Cloud",
              detail: "Passwords reported — prioritize unique password & MFA checklist.",
              reason: "Incident status is 'open' with credential exposure 'passwords_reported'.",
              destination: "breaches",
              action_label: "Open Remediation",
            },
          ],
        },
      },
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

    await waitFor(() => {
      expect(screen.getByText("Unresolved breach: Example Cloud")).toBeTruthy();
    });
    expect(
      screen.getByText(/Basis: Incident status is 'open' with credential exposure/),
    ).toBeTruthy();
    expect(screen.getByText(/2\/6 steps done/)).toBeTruthy();
  });
});
