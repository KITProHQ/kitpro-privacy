// @vitest-environment jsdom
import { describe, it, expect, vi, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import AutoDiscoveryPanel from "./AutoDiscoveryPanel";
import AutomationPage from "./AutomationPage";
import CustomExposuresPanel from "./CustomExposuresPanel";
import NotificationBell from "./NotificationBell";

function mockRoutes(routes: Record<string, any>) {
  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = (init?.method || "GET").toUpperCase();
    const key = `${method} ${url}`;
    for (const [pattern, val] of Object.entries(routes)) {
      if (key.includes(pattern) || url.includes(pattern)) {
        const body = typeof val === "function" ? val(url, init) : val;
        return new Response(JSON.stringify(body), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
    }
    return new Response(JSON.stringify([]), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  });
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("Phase 16 UI components", () => {
  it("renders AutoDiscoveryPanel disclosure plan gating and candidate findings", async () => {
    const fetchMock = mockRoutes({
      "/discovery/adapters": {
        adapters: [
          {
            id: "github_public_profile",
            name: "GitHub Public User API",
            capability_tier: "automated_api",
          },
        ],
      },
      "/discovery/auto-scan/plan": {
        planned_count: 1,
        skipped_count: 0,
        estimated_seconds: 2,
        plan_digest: "abc123def4567890abc123def4567890",
        planned_items: [
          {
            destination_name: "GitHub Public User API (@alex-synth)",
            disclosed_fields: ["username"],
          },
        ],
        skipped_items: [],
      },
      "/automation/jobs": [],
      "/discovery/findings": [
        {
          id: 5,
          source_name: "GitHub Public User API",
          source_url: "https://github.com/alex-synth",
          summary: "Public GitHub profile 'alex-synth' found.",
          status: "candidate",
          exposed_categories_list: ["username"],
          extracted_fields: { login: "alex-synth" },
        },
      ],
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <AutoDiscoveryPanel
        profileId="1"
        tick={0}
        action={async (fn) => {
          await fn();
        }}
      />,
    );

    expect(
      await screen.findByText(/GitHub Public User API \(@alex-synth\)/),
    ).toBeTruthy();
    const startBtn = screen.getByRole("button", {
      name: /Start Background Scan/i,
    }) as HTMLButtonElement;
    expect(startBtn.disabled).toBe(true);

    const approveBox = screen.getByLabelText(
      /I approve querying these exact destinations/i,
    );
    fireEvent.click(approveBox);
    expect(startBtn.disabled).toBe(false);

    expect(
      await screen.findByText("Public GitHub profile 'alex-synth' found."),
    ).toBeTruthy();
  });

  it("renders NotificationBell unread count and popover items", async () => {
    vi.stubGlobal(
      "fetch",
      mockRoutes({
        "/notifications?limit=25": {
          unread_count: 1,
          items: [
            {
              id: 1,
              title: "Discovery scan finished",
              body: "Review 2 candidate findings.",
              severity: "action_required",
              destination: "Privacy Discovery",
              read_at: "",
              created_at: "2026-12-18T22:00:00Z",
            },
          ],
        },
      }),
    );

    const onNav = vi.fn();
    render(
      <NotificationBell
        tick={0}
        onNavigate={onNav}
        action={async (fn) => {
          await fn();
        }}
      />,
    );

    const trigger = await screen.findByRole("button", {
      name: /Notifications \(1 unread\)/i,
    });
    fireEvent.click(trigger);
    expect(await screen.findByText("Discovery scan finished")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Open" }));
    expect(onNav).toHaveBeenCalledWith("Privacy Discovery");
  });

  it("renders AutomationPage emergency controls, schedules, and jobs", async () => {
    const fetchMock = mockRoutes({
      "/automation/status": { paused: false, job_counts: {}, schedules_enabled: 1 },
      "/automation/jobs": [
        {
          id: 9,
          job_type: "auto_discovery_scan",
          profile_name: "Alex",
          status: "completed",
          completed_items: 4,
          total_items: 4,
          findings_count: 2,
          finished_at: "2026-12-18T22:00:00Z",
        },
      ],
      "/automation/schedules/preview": {
        requires_approval: true,
        ready: true,
        destination_url: "https://api.xposedornot.com/v1/check-email/alex%40synthetic.example",
        disclosed_fields: ["email"],
        plan_digest: "scheddigest1234567890",
      },
      "/automation/schedules": [
        {
          id: 3,
          schedule_type: "breach_monitor",
          profile_name: "Alex",
          cadence_hours: 168,
          enabled: 1,
          next_run_at: "2026-12-25T22:00:00Z",
        },
      ],
      "/profiles": [{ id: 1, name: "Alex" }],
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <AutomationPage
        tick={0}
        action={async (fn) => {
          await fn();
        }}
      />,
    );

    expect(await screen.findByText("Breach Metadata Monitor")).toBeTruthy();
    expect(await screen.findByText("#9")).toBeTruthy();
    fireEvent.click(
      screen.getByRole("button", { name: /Emergency Pause All/i }),
    );
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.some((c) =>
          String(c[0]).includes("/automation/emergency-stop"),
        ),
      ).toBe(true),
    );
  });

  it("renders CustomExposuresPanel form and tracked sources", async () => {
    vi.stubGlobal(
      "fetch",
      mockRoutes({
        "/custom-exposures": [
          {
            id: 7,
            site_name: "Niche Forum",
            status: "draft_prepared",
            draft_subject: "Deletion Request",
            draft_body: "Please delete my record.",
          },
        ],
      }),
    );

    render(
      <CustomExposuresPanel
        profileId="1"
        tick={0}
        action={async (fn) => {
          await fn();
        }}
      />,
    );

    expect(await screen.findByText("Niche Forum")).toBeTruthy();
    expect(screen.getByRole("link", { name: /Export \.eml/i })).toBeTruthy();
  });
});
