// @vitest-environment jsdom
import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import DiscoverySessionPanel from "./DiscoverySessionPanel";
import { mockApiFetch } from "./testUtils";

describe("Exposure Discovery Session UI", () => {
  it("plans a session, starts it, enforces authorization, skips, and prepares campaign", async () => {
    const sampleSession = {
      id: 10,
      profile_id: 1,
      profile_name: "Synthetic One",
      name: "Exposure Assessment — Synthetic One",
      status: "active",
      counts: {
        total: 1,
        pending: 1,
        investigated: 0,
        possible_match: 0,
        confirmed_exposure: 0,
        no_public_match: 0,
        lookup_unavailable: 0,
        lookup_failed: 0,
        failed: 0,
        unavailable: 0,
        skipped: 0,
        completed_items: 0,
      },
      coverage_note:
        "Session covers only investigated brokers in this queue; skipped, failed, unavailable, and unqueued brokers remain uninvestigated.",
      items: [
        {
          id: 101,
          session_id: 10,
          broker_id: "b1",
          broker_name: "Example Search",
          position: 1,
          capability: "public_lookup",
          programmatic_lookup: true,
          lookup_url: "https://example.com/search",
          discovery_note: "Public people-search site",
          status: "pending",
          exposure_id: null,
          exposure_status: "",
          result_note: "",
        },
      ],
    };

    const { spy } = mockApiFetch({
      "GET /api/v1/discovery/sessions?profile_id=1": [],
      "POST /api/v1/discovery/sessions/plan": {
        profile_id: 1,
        counts_by_capability: {
          public_lookup: 19,
          official_lookup: 200,
          manual_investigation: 500,
          no_public_lookup: 290,
        },
        excluded_already_investigated: 1,
        total_eligible: 219,
        items: [{ broker_id: "b1", broker_name: "Example Search" }],
      },
      "POST /api/v1/discovery/sessions": sampleSession,
      "GET /api/v1/discovery/sessions/10/items/101/preview": {
        target_url: "https://example.com/search",
        disclosed_values: { name: "Synthetic One" },
        disclosure_digest: "abc123digest",
      },
      "POST /api/v1/discovery/sessions/10/items/101/act": {
        ...sampleSession,
        status: "completed",
        counts: { ...sampleSession.counts, pending: 0, skipped: 1 },
        items: [{ ...sampleSession.items[0], status: "skipped" }],
      },
      "POST /api/v1/discovery/sessions/10/create-campaign": { id: 5 },
    });

    const onNavCampaigns = vi.fn();
    render(
      <DiscoverySessionPanel
        profileId="1"
        tick={0}
        action={async (fn) => {
          await fn();
        }}
        onNavigateCampaigns={onNavCampaigns}
      />,
    );

    await screen.findByText(/Plan ready:/);
    fireEvent.click(screen.getByRole("button", { name: /Discover my exposure/i }));

    await screen.findByText(/Exposure Assessment — Synthetic One/);
    await screen.findByText(/Session covers only investigated brokers/);
    await screen.findByText(/External disclosure preview:/);

    const lookupBtn = screen.getByRole("button", { name: /Run authorized lookup/i }) as HTMLButtonElement;
    expect(lookupBtn.disabled).toBe(true);

    fireEvent.click(screen.getByRole("button", { name: /Skip/i }));
    await waitFor(() =>
      expect(spy).toHaveBeenCalledWith(
        "/api/v1/discovery/sessions/10/items/101/act",
        expect.objectContaining({ method: "POST" }),
      ),
    );

    fireEvent.click(
      screen.getByRole("button", {
        name: /Prepare campaign from confirmed exposures/i,
      }),
    );
    await waitFor(() => expect(onNavCampaigns).toHaveBeenCalled());
  });
});
