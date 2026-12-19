export let csrf = "";
export function setCsrf(value: string) {
  csrf = value;
}
export async function api<T = any>(
  path: string,
  method = "GET",
  body?: unknown,
): Promise<T> {
  const res = await fetch("/api/v1" + path, {
    method,
    credentials: "same-origin",
    headers: {
      ...(body ? { "Content-Type": "application/json" } : {}),
      ...(csrf ? { "X-CSRF-Token": csrf } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const value = await res.json();
      message = value.detail || message;
    } catch {
      throw new Error(message);
    }
    throw new Error(message);
  }
  return res.json();
}

export const EXPOSURE_CATEGORIES = [
  { id: "name", label: "Full names" },
  { id: "email", label: "Email addresses" },
  { id: "phone", label: "Phone numbers" },
  { id: "address", label: "Physical addresses" },
  { id: "employment", label: "Employment & job info" },
  { id: "family", label: "Family & relatives" },
  { id: "username", label: "Usernames & handles" },
  { id: "other", label: "Other attributes" },
] as const;

export interface ActionCenterItem {
  id: string;
  priority: "high" | "medium" | "low";
  category: string;
  title: string;
  detail: string;
  what_to_do?: string;
  reason?: string;
  destination: string;
  action_label: string;
  external_disclosure_required?: boolean;
  outcome_note?: string;
  status?: "active" | "completed" | "deferred" | "dismissed";
  deferred_until?: string;
  dismiss_reason?: string;
  profile_id?: number | null;
  related_entity_type?: string;
  related_entity_id?: number | null;
}

export interface MatchedBroker {
  rel_id: number;
  broker_id: string;
  rel_status: "suggested" | "confirmed" | "rejected";
  confidence: string;
  explanation: string;
  broker_name: string;
  website: string;
}

export interface DomainEvent {
  id: number;
  event_type: string;
  profile_id: number | null;
  profile_name?: string;
  entity_type: string;
  entity_id: string;
  summary: string;
  created_at: string;
}

export interface ObservedCategoryItem {
  category: string;
  label: string;
  exposure_count: number;
  breach_count: number;
  total: number;
}

export interface RemediationSummary {
  total: number;
  completed: number;
  pending: number;
  skipped: number;
  deferred: number;
  high_pending: number;
}

export interface BreachResourceLink {
  label: string;
  url: string;
  kind?: string;
}

export interface BreachRemediationStep {
  id: number;
  breach_id: number;
  step_key: string;
  category: string;
  priority: "high" | "medium" | "low";
  title: string;
  description: string;
  rationale: string;
  resource_url: string;
  resource_label: string;
  status: "pending" | "completed" | "skipped" | "deferred";
  completion_basis: "none" | "user_reported";
  deferred_until: string;
  notes: string;
  completed_at: string;
  updated_at: string;
}

export interface BreachAccountLink {
  id: number;
  breach_id: number;
  account_id: number;
  link_status: "suggested" | "confirmed" | "dismissed";
  match_reason: string;
  confidence: string;
  service_name: string;
  website: string;
  activity_status: string;
  closure_url: string;
}

export interface BreachEvent {
  id: number;
  breach_id: number;
  event_type: string;
  summary: string;
  detail: string;
  created_at: string;
}

export interface BreachIncident {
  id: number;
  profile_id: number;
  profile_name?: string;
  source: string;
  breach_name: string;
  affected_service?: string;
  breach_domain: string;
  breach_date: string;
  discovery_date?: string;
  data_classes: string[];
  raw_data_classes?: string[];
  credential_exposure?:
    | "plaintext_or_weak"
    | "hashed_or_encrypted"
    | "passwords_reported"
    | "no_passwords_reported"
    | "unknown";
  password_risk?: string;
  verification_status?:
    | "source_reported"
    | "source_unverified"
    | "user_confirmed_affected"
    | "user_disputed_or_not_affected";
  source_attribution?: string;
  source_limitations?: string;
  official_disclosures?: BreachResourceLink[];
  official_resources?: BreachResourceLink[];
  enrichment_status?: string;
  enriched_at?: string;
  enrichment_sources?: string[];
  overlap_group_key?: string;
  first_seen_at?: string;
  last_seen_at?: string;
  pwn_count?: number;
  explanation_summary?: string;
  description: string;
  remediation_notes: string;
  status: "open" | "in_progress" | "resolved" | "dismissed";
  is_verified: number;
  discovered_at: string;
  resolved_at: string;
  recheck_due_at: string;
  updated_at: string;
  remediation_summary?: RemediationSummary;
  linked_accounts_count?: number;
  suggested_accounts_count?: number;
  overlap_count?: number;
  organization_type?: string;
  organization_key?: string;
  classification_rationale?: string;
  implies_user_account?: number;
  catalog_identifier?: string;
  matched_brokers?: MatchedBroker[];
}

export interface BreachDetail extends BreachIncident {
  remediation_steps: BreachRemediationStep[];
  account_links: BreachAccountLink[];
  suggested_new_account: {
    service_name: string;
    website: string;
    closure_url: string;
    notes: string;
  };
  overlapping_incidents: Array<{
    id: number;
    source: string;
    breach_name: string;
    breach_domain: string;
    breach_date: string;
    status: string;
    discovered_at: string;
  }>;
  events: BreachEvent[];
}

export interface OnlineAccount {
  id: number;
  profile_id: number;
  profile_name?: string;
  service_name: string;
  website: string;
  identifier: string;
  created_date: string;
  activity_status:
    | "active"
    | "dormant"
    | "closure_requested"
    | "closed"
    | "data_deleted";
  privacy_reviewed: number;
  export_available: number;
  closure_url: string;
  deletion_status: "none" | "requested" | "broker_reported" | "verified";
  notes: string;
  recheck_due_at: string;
  created_at: string;
  updated_at: string;
  linked_breach_count?: number;
  open_linked_breach_count?: number;
}
