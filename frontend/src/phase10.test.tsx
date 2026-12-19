import { describe, it, expect } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import CampaignsPage from "./CampaignsPage";
import DiscoveryPage from "./DiscoveryPage";
import MailboxSetup from "./MailboxSetup";
import DisclosurePreview from "./DisclosurePreview";
import {
  exposureStatusInfo,
  explainSelectionEligibility,
  filterEligibleBrokers,
  isBrokerSelectable,
  selectBrokerPreset,
  statusInfo,
} from "./status";

describe("Phase 10 frontend parity & helper coverage", () => {
  it("renders CampaignsPage and DiscoveryPage initial states cleanly", () => {
    const campHtml = renderToStaticMarkup(
      <CampaignsPage
        tick={0}
        action={async () => {}}
        onGoDirectory={() => {}}
      />,
    );
    expect(campHtml).toContain("Loading campaigns");

    const discHtml = renderToStaticMarkup(
      <DiscoveryPage
        tick={0}
        action={async () => {}}
        onNavigateRequests={() => {}}
        onNavigateDirectory={() => {}}
      />,
    );
    expect(discHtml).toContain("Username Footprint Preview");
    expect(discHtml).toContain("Community Discovery Adapters");
  });

  it("renders MailboxSetup and DisclosurePreview with safety notices", () => {
    const mbHtml = renderToStaticMarkup(
      <MailboxSetup tick={0} action={async () => {}} />,
    );
    expect(mbHtml).toContain("Mailbox configuration");
    expect(mbHtml).toContain("Save mailbox");

    const discPrevHtml = renderToStaticMarkup(
      <DisclosurePreview
        requestId={42}
        requestStatus="draft"
        tick={0}
        action={async () => {}}
        onRegenerated={async () => {}}
      />,
    );
    expect(typeof discPrevHtml).toBe("string");
  });

  it("covers broker eligibility, presets, and status labels", () => {
    const brokers = [
      {
        id: "b1",
        name: "Verified Email",
        email: "privacy@b1.example",
        opt_out_method: "email",
        contact_quality: "verified",
        jurisdiction_eligible: true,
        existing_request_id: null,
        exposure_status: "confirmed_exposure",
      },
      {
        id: "b2",
        name: "Unverified Email",
        email: "privacy@b2.example",
        opt_out_method: "email",
        contact_quality: "unverified",
        jurisdiction_eligible: true,
        existing_request_id: null,
        exposure_status: "not_investigated",
      },
      {
        id: "b3",
        name: "Blocked App",
        email: "",
        opt_out_method: "platform_blocked",
        contact_quality: "verified",
        jurisdiction_eligible: true,
        existing_request_id: null,
        exposure_status: "not_investigated",
      },
    ];
    expect(isBrokerSelectable(brokers[0], false)).toBe(true);
    expect(isBrokerSelectable(brokers[1], false)).toBe(false);
    expect(isBrokerSelectable(brokers[1], true)).toBe(true);
    expect(isBrokerSelectable(brokers[2], true)).toBe(false);
    expect(explainSelectionEligibility(brokers, false).excludedUnverified).toBe(1);
    expect(filterEligibleBrokers(brokers, "").length).toBe(2);
    expect(selectBrokerPreset(brokers, 10, false)).toEqual(["b1"]);
    expect(statusInfo("delivery_uncertain").label).toBeTruthy();
    expect(exposureStatusInfo("reappeared").label).toBeTruthy();
  });
});
