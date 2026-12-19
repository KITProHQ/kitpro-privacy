import { describe, it, expect } from "vitest";
import {
  availableManualSteps,
  CLASSIFICATION_LABELS,
  DISCOVERY_CAPABILITY_LABELS,
  EXPOSURE_STATUS_INFO,
  explainSelectionEligibility,
  exposureStatusInfo,
  filterEligibleBrokers,
  isBrokerSelectable,
  selectBrokerPreset,
  selectEligibleBrokerIds,
  SELECTION_PRESETS,
  STATUS_INFO,
  statusInfo,
} from "./status";

describe("status and broker helpers", () => {
  it("keeps sent and confirmed distinct and documents delivery_uncertain", () => {
    expect(Object.keys(STATUS_INFO)).toEqual([
      "draft",
      "approved",
      "sending",
      "sent",
      "responded",
      "confirmed",
      "rejected",
      "delivery_uncertain",
    ]);
    expect(statusInfo("sent").label).toContain("unverified");
    expect(statusInfo("confirmed").label).toContain("Confirmed");
    expect(statusInfo("delivery_uncertain").guidance).toContain(
      "Automatic retry is disabled",
    );
    expect(statusInfo("unknown_state").label).toBe("unknown state");
  });

  it("filters out app-* platform brokers and brokers without contact methods", () => {
    const list = [
      { id: "app-social", name: "Platform App", website: "https://example.test" },
      { id: "no-contact", name: "No Contact" },
      { id: "email-broker", name: "Alpha Broker", email: "privacy@example.test" },
      { id: "form-broker", name: "Beta Form", delete_url: "https://example.test/del" },
    ];
    expect(filterEligibleBrokers(list, "").map((b) => b.id)).toEqual([
      "email-broker",
      "form-broker",
    ]);
    expect(filterEligibleBrokers(list, "beta").map((b) => b.id)).toEqual([
      "form-broker",
    ]);
  });

  it("only allows manual 'submitted' step while status is approved", () => {
    expect(availableManualSteps("approved").map(([k]) => k)).toContain(
      "submitted",
    );
    expect(availableManualSteps("sent").map(([k]) => k)).not.toContain(
      "submitted",
    );
    expect(CLASSIFICATION_LABELS.done).toContain("unverified");
  });

  it("excludes unverified, duplicate, platform, and ineligible brokers from default campaign selection", () => {
    const brokers = [
      {
        id: "verified-1",
        name: "Verified Email",
        email: "privacy@example.test",
        opt_out_method: "email",
        contact_quality: "registry_listed",
        jurisdiction_eligible: true,
      },
      {
        id: "unverified-1",
        name: "Unverified Generic",
        email: "info@example.test",
        opt_out_method: "email",
        contact_quality: "unverified",
        jurisdiction_eligible: true,
      },
      {
        id: "dup-1",
        name: "Already Requested",
        email: "privacy@dup.example.test",
        opt_out_method: "email",
        contact_quality: "registry_listed",
        existing_request_id: 42,
        jurisdiction_eligible: true,
      },
      {
        id: "app-social",
        name: "Platform App",
        website: "https://example.test",
        opt_out_method: "platform_blocked",
        contact_quality: "unverified",
      },
      {
        id: "other-jurisdiction",
        name: "Other State",
        email: "privacy@other.test",
        opt_out_method: "email",
        contact_quality: "registry_listed",
        jurisdiction_eligible: false,
      },
    ];

    expect(selectEligibleBrokerIds(brokers, false)).toEqual(["verified-1"]);
    expect(selectEligibleBrokerIds(brokers, true)).toEqual([
      "verified-1",
      "unverified-1",
    ]);
    expect(isBrokerSelectable(brokers[2], true)).toBe(false);
    expect(isBrokerSelectable(brokers[3], true)).toBe(false);
    expect(isBrokerSelectable(brokers[4], true)).toBe(false);
  });

  it("deterministically slices preset and custom counts and explains exclusions", () => {
    expect(SELECTION_PRESETS).toEqual([10, 25, 50, 100]);
    const brokers = Array.from({ length: 15 }, (_, idx) => ({
      id: `b-${String(idx + 1).padStart(2, "0")}`,
      name: `Broker ${String(idx + 1).padStart(2, "0")}`,
      email: `privacy${idx + 1}@example.test`,
      opt_out_method: "email",
      contact_quality: idx === 1 ? "unverified" : "registry_listed",
      existing_request_id: idx === 2 ? 99 : null,
      jurisdiction_eligible: idx !== 3,
    }));

    expect(selectBrokerPreset(brokers, 10, false)).toHaveLength(10);
    expect(selectBrokerPreset(brokers, 7, false)).toEqual([
      "b-01",
      "b-05",
      "b-06",
      "b-07",
      "b-08",
      "b-09",
      "b-10",
    ]);
    expect(selectBrokerPreset(brokers, 0, false)).toEqual([]);
    expect(selectBrokerPreset(brokers, 100, false)).toHaveLength(12);
    expect(selectBrokerPreset(brokers, 100, true)).toHaveLength(13);

    const summary = explainSelectionEligibility(brokers, false);
    expect(summary).toEqual({
      total: 15,
      eligible: 12,
      excludedExisting: 1,
      excludedJurisdiction: 1,
      excludedUnverified: 1,
      excludedUnsupported: 0,
    });
  });

  it("documents all 10 exposure states and 5 discovery capabilities", () => {
    expect(Object.keys(EXPOSURE_STATUS_INFO)).toHaveLength(10);
    expect(exposureStatusInfo("confirmed_exposure").label).toBe(
      "Confirmed exposure",
    );
    expect(exposureStatusInfo("lookup_unavailable").guidance).toContain(
      "Absence is not proof",
    );
    expect(Object.keys(DISCOVERY_CAPABILITY_LABELS)).toEqual([
      "public_lookup",
      "official_lookup",
      "manual_investigation",
      "no_public_lookup",
      "unsupported",
    ]);
  });
});
