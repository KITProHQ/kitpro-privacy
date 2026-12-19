// @vitest-environment jsdom
import { describe, it, expect, vi, afterEach } from "vitest";
import {
  render,
  screen,
  fireEvent,
  waitFor,
  cleanup,
} from "@testing-library/react";
import DiscoveryPage from "./DiscoveryPage";
import CampaignsPage from "./CampaignsPage";
import MailboxSetup from "./MailboxSetup";
import DisclosurePreview from "./DisclosurePreview";
import ManualActions from "./ManualActions";
import RegistryManager from "./RegistryManager";
import EvidenceModal from "./EvidenceModal";
import OnboardingModal from "./OnboardingModal";
import HelpTip from "./HelpTip";
import HelpCenterPage from "./HelpCenterPage";
import { mockApiFetch } from "./testUtils";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("DiscoveryPage interactive coverage", () => {
  it("loads summary, records exposure with categories, confirms match, verifies, and previews username", async () => {
    const { calls } = mockApiFetch({
      "GET /discovery/adapters": {
        adapters: [
          {
            id: "public_username_preview",
            version: "1.0.0",
            name: "Public Username Footprint Preview",
            description: "Local preview",
            allowed_domains: ["github.com"],
            required_fields: ["username"],
          },
        ],
      },
      "GET /profiles": [{ id: 1, name: "Alex Synthetic", place: "california" }],
      "GET /discovery/summary": {
        confirmed_exposure: 1,
        possible_match: 1,
        investigated: 2,
        no_public_match: 0,
        lookup_unavailable: 0,
        unsupported_discovery: 61,
        confirmed_requiring_action: 1,
        due_rechecks: 1,
      },
      "GET /exposures": [
        {
          id: 21,
          profile_id: 1,
          broker_id: "brk-1",
          broker_name: "Broker One",
          profile_name: "Alex Synthetic",
          status: "possible_match",
          provenance: "manual",
          discovery_capability: "official_lookup",
          exposed_categories_list: ["name", "phone"],
          removal_attempts: 1,
          updated_at: "2026-12-18T00:00:00Z",
        },
      ],
      "GET /exposures/21": {
        id: 21,
        profile_id: 1,
        broker_id: "brk-1",
        broker_name: "Broker One",
        profile_name: "Alex Synthetic",
        status: "possible_match",
        source_url: "https://broker.example/1",
        evidence_notes: "Matched city",
        discovery_capability: "official_lookup",
        exposed_categories_list: ["name", "phone"],
        removal_attempts: 1,
        events: [
          {
            id: 1,
            event_type: "manual_record",
            new_status: "possible_match",
            notes: "Initial",
            created_at: "2026-12-18T00:00:00Z",
          },
        ],
      },
      "GET /brokers": [
        {
          id: "brk-1",
          name: "Broker One",
          discovery_capability: "official_lookup",
          lookup_url: "https://broker.example/lookup",
        },
      ],
      "POST /exposures": { id: 21 },
      "POST /exposures/21/confirm-match": { ok: true },
      "POST /exposures/21/verify": { ok: true },
      "POST /discovery/username-preview": {
        username: "alex-synthetic",
        warning: "Zero requests sent.",
        targets: [
          { platform: "GitHub", url: "https://github.com/alex-synthetic" },
        ],
      },
    });

    render(
      <DiscoveryPage
        tick={0}
        action={async (fn) => {
          await fn();
        }}
        onNavigateRequests={() => {}}
        onNavigateDirectory={() => {}}
      />,
    );

    expect(await screen.findByText("Broker One")).toBeTruthy();
    expect(
      screen.getByText("Public Username Footprint Preview"),
    ).toBeTruthy();

    // Record manual exposure
    fireEvent.change(screen.getByLabelText("Manual exposure state"), {
      target: { value: "confirmed_exposure" },
    });
    fireEvent.change(screen.getByLabelText("Evidence source URL"), {
      target: { value: "https://broker.example/listing" },
    });
    fireEvent.change(screen.getByLabelText("Redacted observation notes"), {
      target: { value: "Matched city and name" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Save exposure record/i }));
    await waitFor(() =>
      expect(calls.some((c) => c.method === "POST" && c.url.endsWith("/exposures"))).toBe(
        true,
      ),
    );

    // Detail card renders categories, removal attempts, confirm match, and verify
    expect(await screen.findByText("Repeat attempts: 1")).toBeTruthy();
    fireEvent.click(
      screen.getByRole("button", { name: "Open Broker Directory" }),
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Confirm match belongs to profile" }),
    );
    await waitFor(() =>
      expect(
        calls.some((c) => c.url.endsWith("/exposures/21/confirm-match")),
      ).toBe(true),
    );

    // Username preview
    fireEvent.change(screen.getByLabelText("Username to preview"), {
      target: { value: "alex-synthetic" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Preview Links" }));
    expect(
      await screen.findByText("https://github.com/alex-synthetic"),
    ).toBeTruthy();

    // Verification recheck form
    fireEvent.change(screen.getByLabelText(/Verification outcome/i), {
      target: { value: "reappeared" },
    });
    fireEvent.change(screen.getByPlaceholderText(/Rechecked public search/i), {
      target: { value: "Listing reappeared on recheck" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Record verification" }));
    await waitFor(() =>
      expect(calls.some((c) => c.url.endsWith("/exposures/21/verify"))).toBe(
        true,
      ),
    );
  });
});

describe("CampaignsPage interactive coverage", () => {
  it("loads campaign detail, switches queues, opens Add brokers, and saves edits", async () => {
    const { calls } = mockApiFetch({
      "GET /mail/safety": { delivery_enabled: false, suspended: false },
      "GET /campaigns": [
        {
          id: 3,
          name: "Q4 Cleanup",
          profile_name: "Alex Synthetic",
          progress: {
            total: 2,
            draft: 1,
            approved: 1,
            sent: 0,
            responded: 0,
            confirmed: 0,
            rejected: 0,
            delivery_uncertain: 0,
            manual_form_count: 0,
            unverified_count: 0,
          },
        },
      ],
      "GET /campaigns/3": {
        id: 3,
        profile_id: 1,
        name: "Q4 Cleanup",
        profile_name: "Alex Synthetic",
        notes: "Campaign note",
        progress: {
          total: 2,
          draft: 1,
          approved: 1,
          sent: 0,
          responded: 0,
          confirmed: 0,
          rejected: 0,
          delivery_uncertain: 0,
          manual_form_count: 0,
          unverified_count: 0,
        },
        requests: [
          {
            id: 101,
            ref: "REQ-101",
            broker_name: "Broker Draft",
            status: "draft",
            method: "email",
            recipient: "privacy@draft.example",
            subject: "Delete my data",
            body: "Please delete.",
            contact_quality: "verified",
            exposure_status: "confirmed_exposure",
            manual_steps: [],
          },
          {
            id: 102,
            ref: "REQ-102",
            broker_name: "Broker Approved",
            status: "approved",
            method: "email",
            recipient: "privacy@app.example",
            subject: "Delete my data",
            body: "Please delete.",
            contact_quality: "verified",
            exposure_status: "confirmed_exposure",
            manual_steps: [],
          },
        ],
      },
      "GET /requests/101/disclosure-preview": {
        request_id: 101,
        broker_name: "Broker Draft",
        recipient: "privacy@draft.example",
        contact_quality: "verified",
        exposure_status: "confirmed_exposure",
        purpose: "Deletion request",
        included_fields: ["name", "email"],
        optional_fields: ["city"],
        subject: "Delete my data",
        body: "Please delete.",
        disclosed_values: { name: "Alex", email: "alex@example.com" },
        unknown_exposure_warning: false,
      },
      "GET /brokers": [
        {
          id: "brk-99",
          name: "New Eligible Broker",
          opt_out_method: "email",
          existing_request: false,
        },
      ],
      "POST /campaigns/3/add-brokers": { created_count: 1, skipped: [] },
      "GET /requests/101": {
        id: 101,
        ref: "REQ-101",
        broker_name: "Broker Draft",
        status: "draft",
        method: "email",
        recipient: "privacy@draft.example",
        subject: "Updated Deletion Subject",
        body: "Updated synthetic body",
        contact_quality: "verified",
        exposure_status: "confirmed_exposure",
        manual_steps: [],
      },
      "PUT /requests/101/draft": { ok: true },
      "POST /requests/101/approve": { ok: true },
    });

    render(
      <CampaignsPage
        tick={0}
        action={async (fn) => {
          await fn();
        }}
        onGoDirectory={() => {}}
      />,
    );

    expect(await screen.findByText("Q4 Cleanup")).toBeTruthy();

    // Open Add brokers panel and submit
    fireEvent.click(
      await screen.findByRole("button", { name: "Add brokers" }),
    );
    expect(await screen.findByText("New Eligible Broker")).toBeTruthy();
    fireEvent.click(
      screen.getByRole("checkbox", { name: "New Eligible Broker" }),
    );
    fireEvent.click(
      screen.getByRole("checkbox", {
        name: /preparing drafts for brokers with unknown exposure/i,
      }),
    );
    fireEvent.click(screen.getByRole("button", { name: "Add Selected (1)" }));
    await waitFor(() =>
      expect(
        calls.some((c) => c.url.endsWith("/campaigns/3/add-brokers")),
      ).toBe(true),
    );

    // Queue tabs + draft edit + approve
    fireEvent.click(screen.getByRole("tab", { name: /Ready to Deliver/i }));
    fireEvent.click(screen.getByRole("tab", { name: /Review Drafts/i }));
    fireEvent.change(screen.getByLabelText("Subject"), {
      target: { value: "Updated Deletion Subject" },
    });
    fireEvent.change(screen.getByLabelText("Message"), {
      target: { value: "Updated synthetic body" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save draft" }));
    await waitFor(() =>
      expect(
        calls.some(
          (c) => c.method === "PUT" && c.url.endsWith("/requests/101/draft"),
        ),
      ).toBe(true),
    );
    fireEvent.click(screen.getByRole("button", { name: "Approve request" }));
    await waitFor(() =>
      expect(calls.some((c) => c.url.endsWith("/requests/101/approve"))).toBe(
        true,
      ),
    );
    fireEvent.click(
      screen.getByRole("button", { name: "New campaign from Broker Directory" }),
    );
  });
});

describe("MailboxSetup, DisclosurePreview, ManualActions, RegistryManager & Modals", () => {
  it("exercises MailboxSetup provider switching, advanced toggle, save, and tests", async () => {
    const { calls } = mockApiFetch({
      "GET /mailbox/providers": {
        local_mail_hosts_configured: false,
        providers: [
          {
            id: "gmail",
            label: "Gmail",
            support: "app_password",
            auth_method: "app_password",
            smtp_host: "smtp.gmail.com",
            smtp_port: 587,
            smtp_security: "starttls",
            imap_host: "imap.gmail.com",
            imap_port: 993,
            imap_security: "ssl",
            notes: "Requires Google App Password.",
          },
          {
            id: "outlook_com",
            label: "Outlook.com",
            support: "oauth_required",
            auth_method: "oauth2",
            notes: "OAuth2 required.",
          },
        ],
      },
      "GET /mailbox": {
        source: "database",
        configured: true,
        provider: "gmail",
        mailbox_email: "box@example.com",
        smtp_host: "smtp.gmail.com",
        smtp_port: 587,
        smtp_security: "starttls",
        smtp_user: "box@example.com",
        imap_host: "imap.gmail.com",
        imap_port: 993,
        imap_security: "ssl",
        imap_user: "box@example.com",
        smtp_password_set: true,
        imap_password_set: true,
        active: true,
      },
      "PUT /mailbox": { configured: true },
      "POST /mailbox/test-smtp": { ok: true, detail: "SMTP OK" },
      "POST /mailbox/test-imap": { ok: true, detail: "IMAP OK" },
      "DELETE /mailbox": { ok: true },
    });

    render(
      <MailboxSetup
        tick={0}
        action={async (fn) => {
          await fn();
        }}
      />,
    );

    expect(
      await screen.findByLabelText("Mailbox address"),
    ).toBeTruthy();

    fireEvent.click(
      screen.getByRole("button", { name: /Show advanced SMTP \/ IMAP/i }),
    );
    expect(screen.getByDisplayValue("smtp.gmail.com")).toBeTruthy();

    fireEvent.click(
      screen.getByRole("button", { name: "Test SMTP connection" }),
    );
    await waitFor(() =>
      expect(calls.some((c) => c.url.endsWith("/mailbox/test-smtp"))).toBe(
        true,
      ),
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Test IMAP connection" }),
    );
    await waitFor(() =>
      expect(calls.some((c) => c.url.endsWith("/mailbox/test-imap"))).toBe(
        true,
      ),
    );

    // Save & Remove mailbox
    fireEvent.click(
      screen.getByRole("button", { name: "Save / update mailbox" }),
    );
    await waitFor(() =>
      expect(calls.some((c) => c.method === "PUT" && c.url.endsWith("/mailbox"))).toBe(
        true,
      ),
    );
    vi.spyOn(window, "confirm").mockReturnValue(true);
    fireEvent.click(screen.getByRole("button", { name: "Remove mailbox" }));
    await waitFor(() =>
      expect(
        calls.some((c) => c.method === "DELETE" && c.url.endsWith("/mailbox")),
      ).toBe(true),
    );

    // Switch to OAuth-blocked provider
    fireEvent.change(screen.getByLabelText("Email provider"), {
      target: { value: "outlook_com" },
    });
    expect(screen.getByText(/OAuth2 required/i)).toBeTruthy();
  });

  it("exercises DisclosurePreview, ManualActions, RegistryManager, EvidenceModal, OnboardingModal, HelpTip, HelpCenterPage", async () => {
    const onRegenerated = vi.fn(async () => {});
    const { calls } = mockApiFetch({
      "GET /requests/1/disclosure": {
        request_id: 1,
        broker_name: "Broker X",
        recipient: "privacy@x.example",
        contact_quality: "unverified",
        exposure_status: "not_investigated",
        purpose: "Opt-out",
        included_fields: ["name", "email"],
        optional_fields: ["city"],
        disclosed_values: { name: "Alex", email: "alex@example.com" },
        unknown_exposure_warning: true,
      },
      "PUT /requests/1/minimize": { ok: true },
      "POST /requests/1/manual-step": { ok: true },
      "GET /registry/status": {
        shipped: "abc1234",
        active: "abc1234",
        history: [],
      },
      "POST /registry/preview": {
        import_id: 7,
        source_name: "Synthetic test fixture",
        revision: "example-1",
        digest: "def5678",
        counts: { new: 1, updated: 0, unchanged: 0 },
        changes: [{ id: "brk-a", name: "Broker A", change: "new" }],
        duplicates: [
          {
            id: "brk-a",
            name: "Broker A",
            similar_to: "Broker B",
          },
        ],
      },
      "GET /registry/imports": [],
      "POST /registry/imports/7/apply": { ok: true, applied: 1 },
      "POST /registry/imports/7/rollback": { ok: true },
    });

    render(
      <>
        <DisclosurePreview
          requestId={1}
          requestStatus="draft"
          tick={0}
          action={async (fn) => {
            await fn();
          }}
          onRegenerated={onRegenerated}
        />
        <ManualActions
          request={{
            id: 1,
            status: "approved",
            recipient: "https://x.example/optout",
            manual_steps: [],
          }}
          onChanged={() => {}}
        />
        <RegistryManager onChanged={() => {}} />
        <HelpTip label="Help">Tip body</HelpTip>
        <HelpCenterPage onVisited={() => {}} onOpenOnboarding={() => {}} />
      </>,
    );

    expect(await screen.findByText(/privacy@x.example/)).toBeTruthy();
    expect(screen.getByText(/Unknown exposure/i)).toBeTruthy();

    // HelpTip toggle
    fireEvent.click(screen.getByRole("button", { name: "Help" }));
    expect(screen.getByText("Tip body")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Import history" }));
    await waitFor(() =>
      expect(calls.some((c) => c.url.endsWith("/registry/imports"))).toBe(true),
    );
    // Registry preview + apply
    fireEvent.change(screen.getByLabelText("Preview JSON file"), {
      target: {
        files: [new File([JSON.stringify({ source_name: "Synthetic test fixture", revision: "example-1", brokers: [] })], "synthetic.json", { type: "application/json" })],
      },
    });
    await waitFor(() =>
      expect(calls.some((c) => c.url.includes("/registry/preview"))).toBe(
        true,
      ),
    );
    fireEvent.click(
      await screen.findByRole("checkbox", {
        name: /I reviewed similar names/i,
      }),
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Apply reviewed import" }),
    );
    await waitFor(() =>
      expect(
        calls.some((c) => c.url.includes("/registry/imports/7/apply")),
      ).toBe(true),
    );

    // DisclosurePreview hide/show & minimize
    fireEvent.click(
      screen.getByRole("button", { name: "Hide disclosure" }),
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Show disclosure" }),
    );
    fireEvent.click(screen.getByRole("checkbox", { name: "City" }));
    fireEvent.click(
      screen.getByRole("button", { name: /Minimize & regenerate draft/i }),
    );
    await waitFor(() =>
      expect(calls.some((c) => c.url.endsWith("/requests/1/minimize"))).toBe(
        true,
      ),
    );

    // ManualActions record step
    fireEvent.change(
      screen.getByPlaceholderText(/Record a confirmation number/i),
      { target: { value: "Submitted form #123" } },
    );
    fireEvent.click(screen.getByRole("button", { name: /Record progress/i }));
    await waitFor(() =>
      expect(calls.some((c) => c.url.endsWith("/requests/1/manual-step"))).toBe(
        true,
      ),
    );

    // HelpCenter search
    fireEvent.change(screen.getByPlaceholderText(/Search/i), {
      target: { value: "breach" },
    });
    expect(screen.getByText(/Data breach monitoring/i)).toBeTruthy();
  });

  it("exercises EvidenceModal and OnboardingModal callbacks", async () => {
    const onSubmit = vi.fn(async () => {});
    const onClose = vi.fn();
    const onAck = vi.fn(async () => {});
    const onOpenHelp = vi.fn();
    render(
      <>
        <EvidenceModal
          config={{
            title: "Confirm action",
            description: "Provide note",
            fieldLabel: "Note",
            placeholder: "Reason",
            submitLabel: "Submit",
            confirmText: "I confirm",
            onSubmit,
          }}
          onClose={onClose}
        />
        <OnboardingModal
          open={true}
          acknowledgedAt=""
          onAcknowledge={onAck}
          onClose={() => {}}
          onOpenHelp={onOpenHelp}
        />
      </>,
    );

    fireEvent.change(screen.getByLabelText("Note"), {
      target: { value: "Synthetic evidence" },
    });
    fireEvent.click(screen.getByRole("checkbox", { name: "I confirm" }));
    fireEvent.click(screen.getByRole("button", { name: "Submit" }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledWith("Synthetic evidence"));
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(onClose).toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Open Help Center" }));
    expect(onOpenHelp).toHaveBeenCalled();

    fireEvent.click(
      screen.getByRole("checkbox", {
        name: /I understand these responsibilities/i,
      }),
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Acknowledge & continue" }),
    );
    await waitFor(() => expect(onAck).toHaveBeenCalled());
  });
});
