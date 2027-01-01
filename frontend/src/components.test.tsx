import { describe, it, expect } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import ManualActions from "./ManualActions";
import RegistryManager from "./RegistryManager";
import EvidenceModal from "./EvidenceModal";
import KitproMark from "./KitproMark";
import CampaignsPage from "./CampaignsPage";
import HelpTip from "./HelpTip";
import OnboardingModal from "./OnboardingModal";
import HelpCenterPage, { filterHelpTopics } from "./HelpCenterPage";
import DiscoveryPage from "./DiscoveryPage";
import DisclosurePreview from "./DisclosurePreview";
import MailboxSetup from "./MailboxSetup";

describe("UI components", () => {
  it("renders ManualActions with no auto-submit claim and conditional form", () => {
    const draftHtml = renderToStaticMarkup(
      <ManualActions
        request={{
          id: 1,
          status: "draft",
          recipient: "https://example.test/optout",
          manual_steps: [],
        }}
        onChanged={() => {}}
      />,
    );
    expect(draftHtml).toContain("Open broker page");
    expect(draftHtml).not.toContain("Record progress");

    const approvedHtml = renderToStaticMarkup(
      <ManualActions
        request={{
          id: 1,
          status: "approved",
          recipient: "https://example.test/optout",
          manual_steps: [
            {
              id: 7,
              step: "opened",
              evidence: "Synthetic visit",
              created_at: "2026-12-17T00:00:00Z",
            },
          ],
        }}
        onChanged={() => {}}
      />,
    );
    expect(approvedHtml).toContain("Record progress");
    expect(approvedHtml).toContain("Form submitted manually");
    expect(approvedHtml).toContain("Synthetic visit");
  });

  it("renders RegistryManager controls", () => {
    const html = renderToStaticMarkup(<RegistryManager onChanged={() => {}} />);
    expect(html).toContain("independently corroborated organizations");
    expect(html).toContain("Preview JSON file");
    expect(html).toContain("Import history");
  });

  it("renders EvidenceModal when configured and nothing when null", () => {
    expect(
      renderToStaticMarkup(<EvidenceModal config={null} onClose={() => {}} />),
    ).toBe("");
    const html = renderToStaticMarkup(
      <EvidenceModal
        config={{
          title: "Confirm removal",
          description: "Record independent verification",
          fieldLabel: "Confirmation evidence",
          submitLabel: "Confirm removal",
          onSubmit: async () => {},
        }}
        onClose={() => {}}
      />,
    );
    expect(html).toContain('role="dialog"');
    expect(html).toContain("Confirmation evidence");
  });

  it("renders KitproMark SVG and CampaignsPage loading shell", () => {
    const markHtml = renderToStaticMarkup(<KitproMark size={32} />);
    expect(markHtml).toContain("<svg");
    expect(markHtml).toContain("var(--warning-mark)");

    const campHtml = renderToStaticMarkup(
      <CampaignsPage
        tick={0}
        action={async () => {}}
        onGoDirectory={() => {}}
      />,
    );
    expect(campHtml).toContain("New campaign from Broker Directory");
    expect(campHtml).toContain("Loading campaigns");
  });

  it("renders HelpTip, OnboardingModal, and searchable HelpCenterPage", () => {
    const tipHtml = renderToStaticMarkup(
      <HelpTip label="Help info">Helpful disclosure text</HelpTip>,
    );
    expect(tipHtml).toContain('aria-label="Help info"');
    expect(tipHtml).toContain('aria-expanded="false"');

    const modalHtml = renderToStaticMarkup(
      <OnboardingModal
        open={true}
        acknowledgedAt=""
        onAcknowledge={async () => {}}
        onClose={() => {}}
        onOpenHelp={() => {}}
      />,
    );
    expect(modalHtml).toContain('role="dialog"');
    expect(modalHtml).toContain("Acknowledge &amp; continue");
    expect(modalHtml).toContain("You are the sender");

    const helpHtml = renderToStaticMarkup(
      <HelpCenterPage onVisited={() => {}} onOpenOnboarding={() => {}} />,
    );
    expect(helpHtml).toContain("Searchable Help Center");
    expect(helpHtml).toContain("https://privacy.ca.gov/drop/");
    expect(filterHelpTopics("suspension").length).toBe(1);
    expect(filterHelpTopics("proactive opt-outs").length).toBe(1);
    expect(filterHelpTopics("app passwords").length).toBe(1);
    expect(filterHelpTopics("nonexistent-xyz-query")).toHaveLength(0);

    const mbHtml = renderToStaticMarkup(
      <MailboxSetup tick={0} action={async () => {}} />,
    );
    expect(mbHtml).toContain("Mailbox configuration");
    expect(mbHtml).toContain("Email provider");

    const discHtml = renderToStaticMarkup(
      <DiscoveryPage
        tick={0}
        action={async () => {}}
        onNavigateRequests={() => {}}
        onNavigateDirectory={() => {}}
      />,
    );
    expect(discHtml).toContain("Discovery overview");
    expect(discHtml).toContain("Record manual exposure evidence");

    expect(
      renderToStaticMarkup(
        <DisclosurePreview
          requestId={1}
          requestStatus="draft"
          tick={0}
          action={async () => {}}
          onRegenerated={async () => {}}
        />,
      ),
    ).toBe("");
  });
});
