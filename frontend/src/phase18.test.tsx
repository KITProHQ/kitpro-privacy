// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import BreachesPage from "./BreachesPage";
import DashboardPage from "./DashboardPage";
import ReportsPage from "./ReportsPage";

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

describe("Phase 18 Intelligence, Action Center & UX", () => {
  it("renders Credential Status Unknown KPI, Action Center controls, and Recent Privacy Developments on Dashboard", async () => {
    mockFetch({
      "/profiles": [{ id: 1, name: "Ada Synthetic", email: "ada@example.test" }],
      "/dashboard": {
        outcomes: {
          open_breaches: 1,
          reported_credential_breaches: 0,
          unknown_credential_breaches: 1,
        },
        observed_categories: [],
        recent_events: [
          {
            id: 1,
            event_type: "breach_recorded",
            summary: "Breach incident recorded from xposedornot metadata.",
            created_at: "2026-12-18T00:00:00Z",
          },
        ],
        action_center: {
          total: 1,
          items: [
            {
              id: "breach-broker-1",
              priority: "medium",
              category: "discovery",
              title: "Investigate Acxiom in Privacy Discovery",
              detail: "Breach 'Acxiom' matches data broker Acxiom.",
              reason: "Organization matched an active broker registry entry.",
              destination: "breaches",
              action_label: "Start Broker Discovery",
              external_disclosure_required: true,
              outcome_note: "Requires your explicit disclosure approval before any external transmission.",
              status: "active",
            },
          ],
        },
      },
      "/action-center/breach-broker-1/state": { ok: true, status: "completed" },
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
      expect(screen.getByText(/1 unknown status \(not proven clean\)/i)).toBeTruthy();
    });
    expect(screen.getByText("Disclosure approval")).toBeTruthy();
    expect(screen.getByText("Recent Privacy Developments")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Done" }));
  });

  it("renders org-type badge, unknown-credential KPI, and Broker Discovery Pathway on BreachesPage", async () => {
    const incident = {
      id: 22,
      profile_id: 1,
      profile_name: "Ada Synthetic",
      source: "xposedornot",
      breach_name: "Acxiom",
      affected_service: "Acxiom",
      breach_domain: "acxiom.com",
      breach_date: "2024",
      data_classes: ["email", "address"],
      raw_data_classes: ["Email addresses", "Physical addresses"],
      credential_exposure: "unknown",
      organization_type: "data_broker",
      classification_rationale: "Matched broker registry entry.",
      implies_user_account: 0,
      enrichment_status: "enriched",
      description: "Marketing data broker.",
      remediation_notes: "",
      status: "open",
      is_verified: 1,
      discovered_at: "2026-12-18T00:00:00Z",
      resolved_at: "",
      recheck_due_at: "",
      updated_at: "2026-12-18T00:00:00Z",
      matched_brokers: [
        {
          rel_id: 5,
          broker_id: "acxiom",
          rel_status: "suggested",
          confidence: "likely",
          explanation: "Exact normalized domain match (acxiom.com)",
          broker_name: "Acxiom",
          website: "https://acxiom.com",
        },
      ],
      remediation_steps: [],
      account_links: [],
      suggested_new_account: { service_name: "Acxiom", website: "", closure_url: "", notes: "" },
      overlapping_incidents: [],
      events: [],
    };

    mockFetch({
      "/profiles": [{ id: 1, name: "Ada Synthetic", email: "ada@example.test" }],
      "/breaches": [incident],
      "/integrations/hibp-key": { configured: false, source: "none" },
      "/breaches/22": incident,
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
      expect(screen.getByText("Acxiom")).toBeTruthy();
    });
    expect(screen.getByText("Broker match (1)")).toBeTruthy();
    expect(screen.getByText("Incomplete metadata (not proven clean)")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /Inspect & Remediate/i }));
    await waitFor(() => {
      expect(screen.getByText("Broker Discovery Pathway")).toBeTruthy();
    });
    expect(screen.getByRole("button", { name: "Start Broker Discovery" })).toBeTruthy();
  });

  it("renders Discovery Coverage & Uncertainties on ReportsPage", async () => {
    mockFetch({
      "/profiles": [],
      "/reports/exposure": {
        provenance_notice: "Persistent observations only.",
        observed_categories: [],
        exposures: [],
        breaches: [],
        accounts: [],
        reappearances: [],
        timeline: [],
        profiles: [],
        discovery_coverage: { active_brokers: 3, investigated_brokers: 2, uninvestigated_brokers: 1 },
        unknown_credential_breaches: 2,
      },
    });

    render(<ReportsPage tick={0} />);
    await waitFor(() => {
      expect(screen.getByText("2/3")).toBeTruthy();
    });
    expect(screen.getByText(/2 breach\(es\) with unknown credential status/i)).toBeTruthy();
  });
});
