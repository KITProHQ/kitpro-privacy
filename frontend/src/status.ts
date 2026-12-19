export type RequestStatus =
  | "draft"
  | "approved"
  | "sending"
  | "sent"
  | "responded"
  | "confirmed"
  | "rejected"
  | "delivery_uncertain";

export interface StatusInfo {
  label: string;
  guidance: string;
}

export const STATUS_INFO: Record<RequestStatus, StatusInfo> = {
  draft: {
    label: "Draft",
    guidance:
      "Review and edit the letter, then approve it. Nothing has been sent.",
  },
  approved: {
    label: "Approved",
    guidance:
      "Ready for delivery. Export .eml, send via SMTP, or record a manual submission.",
  },
  sending: {
    label: "Sending",
    guidance: "Delivery attempt is currently in progress.",
  },
  sent: {
    label: "Sent (unverified)",
    guidance:
      "Delivery was recorded, but deletion is not verified. Wait for a reply or follow up when due.",
  },
  responded: {
    label: "Responded (needs review)",
    guidance:
      "A broker reply was recorded. Review the response and verify removal independently before confirming.",
  },
  confirmed: {
    label: "Confirmed removed",
    guidance:
      "Operator recorded independent confirmation of removal. Brokers may still recollect data later.",
  },
  rejected: {
    label: "Rejected",
    guidance:
      "Operator recorded that the request was declined or blocked with evidence.",
  },
  delivery_uncertain: {
    label: "Delivery uncertain",
    guidance:
      "The SMTP attempt failed or timed out. Automatic retry is disabled. Inspect mail provider logs before resolving.",
  },
};

export function statusInfo(status: string): StatusInfo {
  return (
    STATUS_INFO[status as RequestStatus] || {
      label: status.replaceAll("_", " "),
      guidance: "Inspect request history for details.",
    }
  );
}

export const CLASSIFICATION_LABELS: Record<string, string> = {
  unclear: "Unclear — manual review needed",
  received: "Acknowledged receipt",
  done: "Broker claims deleted (unverified)",
  no_record: "Broker claims no record (unverified)",
  suppressed: "Broker claims suppressed (unverified)",
  refused: "Refused",
  wants_id: "Requests identity verification",
  wants_details: "Requests more details",
  use_form: "Directs to web form",
  bounced: "Bounced / undeliverable",
  moved: "Contact moved",
  other: "Other",
};

export interface BrokerSummary {
  id: string;
  name: string;
  email?: string;
  rights_url?: string;
  delete_url?: string;
  website?: string;
  opt_out_method?: string;
  provenance_tier?: string;
  contact_quality?: string;
  contact_warning?: string;
  default_selectable?: boolean;
  existing_request_id?: number | null;
  existing_request_ref?: string | null;
  existing_request_status?: string | null;
  jurisdiction_eligible?: boolean;
}

export function isBrokerSelectable(
  broker: BrokerSummary,
  includeUnverified: boolean,
): boolean {
  if (broker.id.startsWith("app-")) return false;
  if (broker.opt_out_method === "none" || broker.opt_out_method === "platform_blocked") {
    return false;
  }
  if (broker.existing_request_id) return false;
  if (broker.jurisdiction_eligible === false) return false;
  if (broker.contact_quality === "unverified" && !includeUnverified) return false;
  return Boolean(broker.email || broker.rights_url || broker.delete_url || broker.website);
}

export const SELECTION_PRESETS = [10, 25, 50, 100] as const;

export function selectEligibleBrokerIds(
  brokers: BrokerSummary[],
  includeUnverified: boolean,
): string[] {
  return brokers
    .filter((b) => isBrokerSelectable(b, includeUnverified))
    .map((b) => b.id);
}

export function selectBrokerPreset(
  brokers: BrokerSummary[],
  count: number,
  includeUnverified: boolean,
): string[] {
  const limit = Math.max(0, Math.floor(Number.isFinite(count) ? count : 0));
  if (limit === 0) return [];
  return selectEligibleBrokerIds(brokers, includeUnverified).slice(0, limit);
}

export interface SelectionEligibilitySummary {
  total: number;
  eligible: number;
  excludedExisting: number;
  excludedJurisdiction: number;
  excludedUnverified: number;
  excludedUnsupported: number;
}

export function explainSelectionEligibility(
  brokers: BrokerSummary[],
  includeUnverified: boolean,
): SelectionEligibilitySummary {
  let eligible = 0;
  let excludedExisting = 0;
  let excludedJurisdiction = 0;
  let excludedUnverified = 0;
  let excludedUnsupported = 0;

  for (const b of brokers) {
    if (
      b.id.startsWith("app-") ||
      b.opt_out_method === "none" ||
      b.opt_out_method === "platform_blocked" ||
      !(b.email || b.rights_url || b.delete_url || b.website)
    ) {
      excludedUnsupported += 1;
      continue;
    }
    if (b.existing_request_id) {
      excludedExisting += 1;
      continue;
    }
    if (b.jurisdiction_eligible === false) {
      excludedJurisdiction += 1;
      continue;
    }
    if (b.contact_quality === "unverified" && !includeUnverified) {
      excludedUnverified += 1;
      continue;
    }
    eligible += 1;
  }

  return {
    total: brokers.length,
    eligible,
    excludedExisting,
    excludedJurisdiction,
    excludedUnverified,
    excludedUnsupported,
  };
}

export function filterEligibleBrokers(
  brokers: BrokerSummary[],
  search: string,
): BrokerSummary[] {
  const needle = search.trim().toLowerCase();
  return brokers.filter(
    (b) =>
      !b.id.startsWith("app-") &&
      Boolean(b.email || b.rights_url || b.delete_url || b.website) &&
      (!needle || b.name.toLowerCase().includes(needle)),
  );
}

export const MANUAL_STEPS: [string, string][] = [
  ["opened", "Form opened"],
  ["verification_requested", "Verification requested"],
  ["verification_completed", "Verification completed outside app"],
  ["blocked_identity_document", "Blocked by identity document demand"],
  ["blocked_other", "Other blocker"],
  ["submitted", "Form submitted manually"],
];

export function availableManualSteps(status: string): [string, string][] {
  return MANUAL_STEPS.filter(
    ([value]) => value !== "submitted" || status === "approved",
  );
}

export const EXPOSURE_STATUS_INFO: Record<string, StatusInfo> = {
  not_investigated: {
    label: "Not investigated",
    guidance:
      "No exposure check has been recorded. Investigating first avoids disclosing data to brokers that do not hold it.",
  },
  investigation_pending: {
    label: "Investigation pending",
    guidance: "Lookup or manual review is in progress.",
  },
  possible_match: {
    label: "Possible match",
    guidance:
      "A potential listing or correspondence match was found. Confirm whether it belongs to this profile.",
  },
  confirmed_exposure: {
    label: "Confirmed exposure",
    guidance:
      "Operator confirmed this broker holds data for the profile. Recommended for targeted removal.",
  },
  no_public_match: {
    label: "No public match found",
    guidance:
      "No public listing was matched. Non-public broker records may still exist.",
  },
  lookup_unavailable: {
    label: "Lookup unavailable",
    guidance:
      "Public lookup was blocked, timed out, or is unsupported. Absence is not proof of no data.",
  },
  removal_requested: {
    label: "Removal requested",
    guidance: "Removal has been requested; monitor for completion and reappearance.",
  },
  broker_reported_removal: {
    label: "Broker-reported removal",
    guidance:
      "Broker claims deletion; verify independently before marking verified removal.",
  },
  verified_removal: {
    label: "Verified removal",
    guidance:
      "Listing was no longer found on recheck. Schedule periodic rechecks for reappearance.",
  },
  reappeared: {
    label: "Reappeared",
    guidance: "Previously removed data was observed again. Prepare a follow-up or new removal.",
  },
};

export function exposureStatusInfo(status: string): StatusInfo {
  return (
    EXPOSURE_STATUS_INFO[status] || {
      label: status.replaceAll("_", " "),
      guidance: "Review exposure evidence and verification history.",
    }
  );
}

export const DISCOVERY_CAPABILITY_LABELS: Record<string, string> = {
  public_lookup: "Public lookup available",
  official_lookup: "Official lookup available",
  manual_investigation: "Manual investigation required",
  no_public_lookup: "No known public lookup",
  unsupported: "Discovery unsupported",
};
