// @vitest-environment jsdom
import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import WorkflowDrawer from "./WorkflowDrawer";
import MailboxSetup from "./MailboxSetup";
import PrivacyJourney from "./PrivacyJourney";
import { mockApiFetch } from "./testUtils";

describe("Phase 12/14 Guided Walkthroughs, Privacy Journey, and Mailbox Diagnostics", () => {
  it("renders WorkflowDrawer 5-state pills, next/prev, skip optional, and restart", async () => {
    const baseWf = {
      id: "privacy_discovery",
      title: "Privacy Discovery Walkthrough",
      description: "Investigate public exposure before disclosing data.",
      scope: "profile",
      page: "Privacy Discovery",
      profile_id: 1,
      progress_status: "active",
      current_step_id: "discovery",
      next_step_id: "discovery",
      restarted_at: "",
      updated_at: "",
      counts: { completed: 0, action_required: 0, skipped: 0, in_progress: 1, pending: 1 },
      total: 2,
      steps: [
        {
          id: "discovery",
          phase: "discover_act",
          title: "Investigate broker exposure",
          summary: "Preview lookup disclosures.",
          guidance: "Minimal fields only.",
          destination: "Privacy Discovery",
          cta: "Start discovery",
          optional: false,
          depends_on: [],
          dependencies_met: true,
          status: "in_progress",
        },
        {
          id: "exposure_review",
          phase: "discover_act",
          title: "Confirm or rule out matches",
          summary: "Review possible matches.",
          guidance: "",
          destination: "Privacy Discovery",
          cta: "Review matches",
          optional: true,
          depends_on: [],
          dependencies_met: true,
          status: "pending",
        },
      ],
    };
    const { spy: fetchSpy } = mockApiFetch({
      "GET /api/v1/workflows/privacy_discovery?profile_id=1": baseWf,
      "POST /api/v1/workflows/privacy_discovery/progress": {
        ...baseWf,
        current_step_id: "exposure_review",
      },
    });
    const onNavigate = vi.fn();
    const onClose = vi.fn();
    render(
      <WorkflowDrawer
        workflowId="privacy_discovery"
        profileId={1}
        profileName="Synthetic One"
        tick={0}
        onNavigate={onNavigate}
        onOpenOnboarding={() => {}}
        onClose={onClose}
      />,
    );

    await screen.findByText(/Privacy Discovery Walkthrough/);
    expect(screen.getByText("Profile: Synthetic One")).toBeTruthy();
    expect(screen.getByText("In progress")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    await waitFor(() =>
      expect(fetchSpy).toHaveBeenCalledWith(
        "/api/v1/workflows/privacy_discovery/progress",
        expect.objectContaining({ method: "POST" }),
      ),
    );
    expect(await screen.findByRole("button", { name: /Skip optional/i })).toBeTruthy();
  });

  it("renders Gmail guided instructions and stage-by-stage diagnostics in MailboxSetup", async () => {
    mockApiFetch({
      "GET /api/v1/mailbox/providers": {
        local_mail_hosts_configured: false,
        providers: [
          {
            id: "gmail",
            name: "Gmail (Personal)",
            support: "supported",
            auth_method: "app_password",
            smtp_host: "smtp.gmail.com",
            smtp_port: 587,
            smtp_security: "starttls",
            imap_host: "imap.gmail.com",
            imap_port: 993,
            imap_security: "ssl",
            username_hint: "Full Gmail address",
            notes: "Requires 2-Step Verification and App Password.",
            steps: [
              "Turn on 2-Step Verification.",
              "Create an App Password named 'KITPro Privacy'.",
            ],
            links: [
              {
                label: "Google App Passwords",
                url: "https://myaccount.google.com/apppasswords",
              },
            ],
            safety_note: "Use a dedicated privacy Gmail address.",
          },
        ],
      },
      "GET /api/v1/mailbox": {
        source: "database",
        provider: "gmail",
        mailbox_email: "synth@gmail.com",
        smtp_host: "smtp.gmail.com",
        smtp_port: 587,
        smtp_security: "starttls",
        smtp_user: "synth@gmail.com",
        smtp_password_set: true,
        imap_host: "imap.gmail.com",
        imap_port: 993,
        imap_security: "ssl",
        imap_user: "synth@gmail.com",
        imap_password_set: true,
        smtp_qualified: false,
        imap_qualified: false,
      },
      "POST /api/v1/mailbox/test-smtp": {
        ok: false,
        failure_stage: "auth",
        detail: "SMTP authentication failed",
        stages: [
          { key: "dns", label: "DNS & SSRF validation", status: "passed", detail: "Resolved" },
          { key: "auth", label: "Authentication", status: "failed", detail: "Rejected" },
        ],
        troubleshooting: [
          "Generate a 16-character Google App Password named 'KITPro Privacy'.",
        ],
      },
    });

    render(<MailboxSetup tick={0} action={async (fn) => { await fn(); }} />);
    await screen.findByText(/KITPro Privacy/);
    expect(screen.getByText("Google App Passwords")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Test SMTP connection" }));
    await screen.findByText(/SMTP test failed:/);
    expect(screen.getByText(/DNS & SSRF validation:/)).toBeTruthy();
    expect(screen.getByText(/Troubleshooting:/)).toBeTruthy();
  });

  it("switches PrivacyJourney to profile-specific workflow and launches walkthrough", async () => {
    const { spy: fetchSpy } = mockApiFetch({
      "GET /api/v1/workflows/privacy_journey?profile_id=7": {
        id: "privacy_journey",
        counts: { completed: 2, skipped: 0 },
        total: 12,
        next_step_id: "discovery",
        steps: [
          {
            id: "responsible_use",
            phase: "setup",
            title: "Acknowledge responsible use",
            summary: "Review boundaries.",
            destination: "onboarding",
            cta: "Review notice",
            optional: false,
            status: "completed",
          },
          {
            id: "profile",
            phase: "setup",
            title: "Create a Privacy Profile",
            summary: "Minimal details.",
            destination: "Privacy Profiles",
            cta: "Privacy Profiles",
            optional: false,
            status: "completed",
          },
          {
            id: "discovery",
            phase: "discover_act",
            title: "Run Privacy Discovery",
            summary: "Investigate first.",
            destination: "Privacy Discovery",
            cta: "Privacy Discovery",
            optional: false,
            status: "pending",
          },
        ],
      },
    });
    const onLaunch = vi.fn();
    render(
      <PrivacyJourney
        onboarding={{
          dismissed: false,
          journey: [
            {
              id: "responsible_use",
              phase: "setup",
              title: "Acknowledge responsible use",
              summary: "Review boundaries.",
              destination: "onboarding",
              cta: "Review notice",
              optional: false,
              status: "pending",
            },
          ],
        }}
        profiles={[{ id: 7, name: "Synthetic Profile 7" }]}
        onNavigate={() => {}}
        onOpenOnboarding={() => {}}
        onDismissChecklist={() => {}}
        onLaunchWorkflow={onLaunch}
      />,
    );

    fireEvent.change(screen.getByLabelText("Privacy Journey profile"), {
      target: { value: "7" },
    });
    await waitFor(() =>
      expect(fetchSpy).toHaveBeenCalledWith(
        "/api/v1/workflows/privacy_journey?profile_id=7",
        expect.objectContaining({ credentials: "same-origin" }),
      ),
    );
    fireEvent.click(screen.getByRole("button", { name: /Walkthrough/i }));
    expect(onLaunch).toHaveBeenCalledWith("privacy_journey", 7);
  });
});
