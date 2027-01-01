import { useEffect, useState } from "react";
import { ActionCenterItem, ObservedCategoryItem, api } from "./api";
import {
  AutomationStatusSnapshot,
  EditorialFigures,
  StateTag,
  StatusNotice,
} from "./LedgerPrimitives";
import PrivacyJourney from "./PrivacyJourney";

const DEST_TO_PAGE: Record<string, string> = {
  discovery: "Privacy Discovery",
  breaches: "Data Breaches",
  accounts: "Online Accounts",
  campaigns: "Campaigns",
  requests: "Removal Requests",
  inbox: "Inbox",
  followups: "Follow-Ups",
  settings: "Settings",
  profiles: "Privacy Profiles",
  brokers: "Broker Directory",
  reports: "Reports",
  automation: "Automation",
};

export default function DashboardPage({
  tick,
  onNavigate,
  onboarding,
  onOpenOnboarding,
  onDismissChecklist,
  onUpdateOnboarding,
  onLaunchWorkflow,
  automationStatus,
  onResumeAutomation,
}: {
  tick: number;
  onNavigate: (page: any) => void;
  onboarding: any;
  onOpenOnboarding: () => void;
  onDismissChecklist: () => void;
  onUpdateOnboarding?: (next: any) => void;
  onLaunchWorkflow?: (workflowId: string, profileId?: number) => void;
  automationStatus?: AutomationStatusSnapshot | null;
  onResumeAutomation?: () => Promise<void>;
}) {
  const [data, setData] = useState<any>(null);
  const [profiles, setProfiles] = useState<any[]>([]);
  const [actionProfileId, setActionProfileId] = useState<string>("");
  const [showActionHistory, setShowActionHistory] = useState(false);
  const [showAllActions, setShowAllActions] = useState(false);
  const [localTick, setLocalTick] = useState(0);
  const [filteredActions, setFilteredActions] = useState<{
    total: number;
    items: ActionCenterItem[];
  } | null>(null);
  const [error, setError] = useState("");
  const [resuming, setResuming] = useState(false);

  useEffect(() => {
    let alive = true;
    Promise.all([api<any>("/dashboard"), api<any[]>("/profiles")])
      .then(([res, profs]) => {
        if (alive) {
          setData(res);
          setProfiles(profs || []);
          setError("");
        }
      })
      .catch((e) => {
        if (alive) setError(e.message || "Failed to load dashboard");
      });
    return () => {
      alive = false;
    };
  }, [tick, localTick]);

  useEffect(() => {
    if (!actionProfileId && !showActionHistory) {
      setFilteredActions(null);
      return;
    }
    let alive = true;
    const params = new URLSearchParams();
    if (actionProfileId) params.set("profile_id", actionProfileId);
    if (showActionHistory) params.set("include_resolved", "true");
    api<{ total: number; items: ActionCenterItem[] }>(
      `/action-center?${params.toString()}`,
    )
      .then((res) => {
        if (alive) setFilteredActions(res);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [actionProfileId, showActionHistory, tick, localTick]);

  async function updateActionState(
    recKey: string,
    status: "active" | "completed" | "deferred" | "dismissed",
  ) {
    try {
      await api(`/action-center/${encodeURIComponent(recKey)}/state`, "POST", {
        status,
        defer_days: status === "deferred" ? 14 : undefined,
        profile_id: actionProfileId ? Number(actionProfileId) : null,
      });
      setLocalTick((t) => t + 1);
    } catch {
      // ignore transient error
    }
  }

  if (error) {
    return (
      <StatusNotice tone="danger" title="Could not load dashboard">
        {error}
      </StatusNotice>
    );
  }
  if (!data) {
    return (
      <p className="muted" role="status">
        Loading dashboard…
      </p>
    );
  }

  const outcomes = data.outcomes || {};
  const categories: ObservedCategoryItem[] = data.observed_categories || [];
  const maxCat = Math.max(1, ...categories.map((c) => c.total || 0));
  const anyObserved = categories.some((c) => c.total > 0);
  const activeActionCenter = filteredActions ?? data.action_center;
  const actions: ActionCenterItem[] = activeActionCenter?.items || [];

  const checklist = onboarding?.checklist;
  const checklistItems: {
    done: boolean;
    label: string;
    cta: string;
    onClick: () => void;
  }[] = checklist
    ? [
        {
          done: Boolean(checklist.responsible_use_acknowledged),
          label: "Review and acknowledge the responsible-use notice",
          cta: "Review notice",
          onClick: onOpenOnboarding,
        },
        {
          done: Boolean(checklist.profile_created),
          label: "Create a Privacy Profile with minimum required details",
          cta: "Privacy Profiles",
          onClick: () => onNavigate("Privacy Profiles"),
        },
        {
          done: Boolean(checklist.discovery_started),
          label: "Investigate potential exposure in Privacy Discovery first",
          cta: "Privacy Discovery",
          onClick: () => onNavigate("Privacy Discovery"),
        },
        {
          done: Boolean(checklist.drafts_prepared),
          label: "Select eligible brokers and prepare minimized local drafts",
          cta: "Broker Directory",
          onClick: () => onNavigate("Broker Directory"),
        },
        {
          done: Boolean(checklist.request_approved),
          label: "Review and approve a draft individually before delivery",
          cta: "Removal Requests",
          onClick: () => onNavigate("Removal Requests"),
        },
        {
          done: Boolean(checklist.mail_safety_or_help_reviewed),
          label: "Review Help Center or mail safety settings",
          cta: "Help Center",
          onClick: () => onNavigate("Help Center"),
        },
      ]
    : [];
  const completedSteps = checklistItems.filter((i) => i.done).length;

  const heldJobs =
    (automationStatus?.job_counts?.queued ?? 0) +
    (automationStatus?.job_counts?.paused ?? 0);

  return (
    <div className="dashboard-shell">
      {automationStatus?.paused && (
        <StatusNotice
          tone="warning"
          title="Global automation pause is active"
          actions={
            <>
              <button
                type="button"
                className="button secondary sm"
                onClick={() => onNavigate("Automation")}
              >
                Open Automation
              </button>
              {onResumeAutomation && (
                <button
                  type="button"
                  className="button sm"
                  disabled={resuming}
                  onClick={async () => {
                    setResuming(true);
                    try {
                      await onResumeAutomation();
                    } finally {
                      setResuming(false);
                    }
                  }}
                >
                  {resuming ? "Resuming…" : "Resume automation"}
                </button>
              )}
            </>
          }
        >
          {heldJobs > 0
            ? `${heldJobs} background job(s) are held because Emergency Pause stops all queued scans and schedules. `
            : "All background scans and monitoring schedules are paused until resumed. "}
          Outbound removal emails are never automated.
        </StatusNotice>
      )}

      {profiles.length === 0 && (
        <StatusNotice
          tone="info"
          title="Start by creating a Privacy Profile"
          actions={
            <button
              type="button"
              className="button sm"
              onClick={() => onNavigate("Privacy Profiles")}
            >
              Create profile
            </button>
          }
        >
          Add only the minimum personal details needed to investigate exposures
          and prepare deletion drafts. Nothing leaves this server without your
          approval.
        </StatusNotice>
      )}

      <EditorialFigures
        label="Privacy outcome metrics"
        items={[
          {
            label: "Confirmed exposures",
            value: outcomes.confirmed_exposures ?? 0,
            note: `${outcomes.possible_matches ?? 0} possible match(es) awaiting review`,
            tone: (outcomes.confirmed_exposures ?? 0) > 0 ? "danger" : "default",
          },
          {
            label: "Verified removals",
            value: outcomes.verified_removals ?? 0,
            note: `${outcomes.broker_reported_removals ?? 0} broker-reported pending check`,
            tone: (outcomes.verified_removals ?? 0) > 0 ? "success" : "default",
          },
          {
            label: "Open breach incidents",
            value: outcomes.open_breaches ?? 0,
            note: `${outcomes.reported_credential_breaches ?? 0} reported credential, ${outcomes.unknown_credential_breaches ?? 0} unknown status (not proven clean)${
              outcomes.breach_remediation_total
                ? ` — ${outcomes.breach_remediation_completed ?? 0}/${outcomes.breach_remediation_total} steps done`
                : ""
            }`,
            tone:
              (outcomes.reported_credential_breaches ?? 0) > 0
                ? "danger"
                : (outcomes.open_breaches ?? 0) > 0
                  ? "warning"
                  : "default",
          },
          {
            label: "Drafts awaiting review",
            value: data.awaiting_approval ?? 0,
            note: `${data.delivery_uncertain ?? 0} delivery uncertain`,
          },
        ]}
      />

      <div className="figures-subline" aria-label="Additional workspace counts">
        <span>
          Brokers investigated: <strong>{outcomes.investigated_brokers ?? 0}</strong>{" "}
          ({outcomes.uninvestigated_brokers ?? 0} unknown)
        </span>
        <span>
          Tracked accounts: <strong>{outcomes.tracked_accounts ?? 0}</strong>
          {outcomes.accounts_closure_pending
            ? ` (${outcomes.accounts_closure_pending} closing)`
            : ""}
        </span>
        <span>
          Candidate findings: <strong>{outcomes.candidate_findings ?? 0}</strong>
        </span>
        <span>
          Reappeared records: <strong>{outcomes.reappeared_exposures ?? 0}</strong>
          {data.discovery?.due_rechecks
            ? ` (${data.discovery.due_rechecks} recheck due)`
            : ""}
        </span>
      </div>

      {Array.isArray(data.household_summary) &&
        data.household_summary.length > 1 && (
          <section className="section-rule" aria-label="Household Privacy Overview">
            <h2>Household overview</h2>
            <div className="findings-grid">
              {data.household_summary.map((h: any) => (
                <div key={h.id} className="finding-card">
                  <div className="row-between">
                    <strong>{h.name}</strong>
                    {h.household_group && <StateTag>{h.household_group}</StateTag>}
                  </div>
                  <p className="muted small" style={{ marginTop: 6, marginBottom: 0 }}>
                    {h.confirmed_exposures} confirmed, {h.candidate_findings} candidate(s),{" "}
                    {h.open_breaches} open breach(es)
                  </p>
                </div>
              ))}
            </div>
          </section>
        )}

      <div className="spread">
        <div>
          <section className="section-rule" aria-labelledby="observed-cat-heading">
            <div className="row-between">
              <div>
                <h2 id="observed-cat-heading">Observed Exposure by Category</h2>
                <p className="muted small">
                  Counts reflect recorded broker exposures and open breach
                  incidents only. Zero observed records never proves absence of
                  exposure.
                </p>
              </div>
              <button
                type="button"
                className="button secondary sm"
                onClick={() => onNavigate("Reports")}
              >
                Full Report
              </button>
            </div>
            <div className="bar-legend" aria-hidden="true">
              <span className="bar-legend-item">
                <span className="legend-swatch" /> Broker exposures
              </span>
              <span className="bar-legend-item">
                <span className="legend-swatch breach" /> Breach incidents
              </span>
            </div>
            <div className="bar-chart">
              {categories.map((cat) => {
                const expPct = Math.round((cat.exposure_count / maxCat) * 100);
                const brPct = Math.round((cat.breach_count / maxCat) * 100);
                return (
                  <div key={cat.category} className="bar-row">
                    <span className="bar-label">{cat.label}</span>
                    <div
                      className="bar-track"
                      role="img"
                      aria-label={`${cat.label}: ${cat.total} observed (${cat.exposure_count} broker, ${cat.breach_count} breach)`}
                    >
                      {cat.exposure_count > 0 && (
                        <div
                          className="bar-fill"
                          style={{ width: `${Math.max(4, expPct)}%` }}
                        />
                      )}
                      {cat.breach_count > 0 && (
                        <div
                          className="bar-fill breach"
                          style={{ width: `${Math.max(4, brPct)}%` }}
                        />
                      )}
                    </div>
                    <span className="bar-count">{cat.total}</span>
                  </div>
                );
              })}
            </div>
            {!anyObserved && (
              <p className="muted small" style={{ marginTop: 14 }}>
                No categorized exposures or breaches recorded yet. Start in{" "}
                <button
                  type="button"
                  className="link-btn"
                  onClick={() => onNavigate("Privacy Discovery")}
                >
                  Privacy Discovery
                </button>{" "}
                or{" "}
                <button
                  type="button"
                  className="link-btn"
                  onClick={() => onNavigate("Data Breaches")}
                >
                  Data Breaches
                </button>
                .
              </p>
            )}
          </section>

          <section className="section-rule">
            <div className="row-between">
              <h2>Removal Request Pipeline</h2>
              <button
                type="button"
                className="button secondary sm"
                onClick={() => onNavigate("Removal Requests")}
              >
                Open requests
              </button>
            </div>
            <EditorialFigures
              compact
              label="Removal pipeline totals"
              items={[
                { label: "Drafts awaiting review", value: data.awaiting_approval ?? 0 },
                {
                  label: "Sent / pending reply",
                  value: data.pending_responses ?? 0,
                  tone: (data.pending_responses ?? 0) > 0 ? "accent" : "default",
                },
                {
                  label: "Confirmed removals",
                  value: data.confirmed ?? 0,
                  tone: (data.confirmed ?? 0) > 0 ? "success" : "default",
                },
                {
                  label: "Delivery uncertain",
                  value: data.delivery_uncertain ?? 0,
                  tone: (data.delivery_uncertain ?? 0) > 0 ? "warning" : "default",
                },
              ]}
            />
          </section>

          {Array.isArray(data.recent_events) && data.recent_events.length > 0 && (
            <section className="section-rule" aria-label="Recent Privacy Developments">
              <h2>Recent developments</h2>
              <ul className="breach-history-list">
                {data.recent_events.slice(0, 6).map((ev: any) => (
                  <li key={ev.id}>
                    <span className="mono muted small">
                      {String(ev.created_at || "").slice(0, 10)}
                    </span>{" "}
                    <strong>{ev.event_type}</strong>: {ev.summary}
                  </li>
                ))}
              </ul>
            </section>
          )}
        </div>

        <aside className="section-rule" aria-labelledby="action-center-heading">
          <div className="row-between" style={{ marginBottom: 8 }}>
            <h2 id="action-center-heading" style={{ marginBottom: 0 }}>
              Recommended Actions ({activeActionCenter?.total ?? 0})
            </h2>
            <button
              type="button"
              className="button quiet sm"
              onClick={() => setShowActionHistory((v) => !v)}
            >
              {showActionHistory ? "Hide history" : "History"}
            </button>
          </div>
          {profiles.length > 0 && (
            <div style={{ marginBottom: 12 }}>
              <select
                aria-label="Filter actions by profile"
                value={actionProfileId}
                onChange={(e) => setActionProfileId(e.target.value)}
              >
                <option value="">All profiles</option>
                {profiles.map((p) => (
                  <option key={p.id} value={String(p.id)}>
                    {p.name}
                  </option>
                ))}
              </select>
            </div>
          )}
          <div className="actions wrap" style={{ marginTop: 0, marginBottom: 16 }}>
            <button
              type="button"
              className="button sm"
              onClick={() => onNavigate("Privacy Discovery")}
            >
              Plan discovery scan
            </button>
            <button
              type="button"
              className="button secondary sm"
              onClick={() => onNavigate("Automation")}
            >
              Automation
            </button>
          </div>

          {actions.length === 0 ? (
            <div className="empty">
              No pending actions right now. Run a discovery check, add an online
              account, or check breach notifications to build your privacy
              record.
            </div>
          ) : (
            <div className="action-list">
              {(showAllActions ? actions : actions.slice(0, 4)).map((item) => (
                <div key={item.id} className="action-item">
                  <div className="action-item-body">
                    <div className="action-item-title">
                      <span>{item.title}</span>
                      <StateTag
                        tone={
                          item.external_disclosure_required ? "warning" : "neutral"
                        }
                      >
                        {item.external_disclosure_required
                          ? "Disclosure approval"
                          : "Local only"}
                      </StateTag>
                      {item.status && item.status !== "active" && (
                        <StateTag>{item.status}</StateTag>
                      )}
                    </div>
                    <div className="action-item-detail">{item.detail}</div>
                    {item.reason && (
                      <div className="muted small" style={{ marginTop: 2 }}>
                        Basis: {item.reason}
                      </div>
                    )}
                    {item.outcome_note && (
                      <div className="muted small" style={{ marginTop: 2 }}>
                        {item.outcome_note}
                      </div>
                    )}
                  </div>
                  <div className="actions wrap" style={{ marginTop: 4 }}>
                    <button
                      type="button"
                      className="button secondary sm"
                      onClick={() =>
                        onNavigate(DEST_TO_PAGE[item.destination] || "Dashboard")
                      }
                    >
                      {item.action_label}
                    </button>
                    {item.status === "active" || !item.status ? (
                      <>
                        <button
                          type="button"
                          className="button quiet sm"
                          onClick={() => updateActionState(item.id, "completed")}
                        >
                          Done
                        </button>
                        <button
                          type="button"
                          className="button quiet sm"
                          onClick={() => updateActionState(item.id, "deferred")}
                        >
                          Defer 14d
                        </button>
                        <button
                          type="button"
                          className="button quiet sm"
                          onClick={() => updateActionState(item.id, "dismissed")}
                        >
                          Dismiss
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        className="button quiet sm"
                        onClick={() => updateActionState(item.id, "active")}
                      >
                        Reopen
                      </button>
                    )}
                  </div>
                </div>
              ))}
              {actions.length > 4 && (
                <div style={{ paddingTop: 12 }}>
                  <button
                    type="button"
                    className="button secondary sm"
                    onClick={() => setShowAllActions((v) => !v)}
                  >
                    {showAllActions
                      ? "Show fewer"
                      : `Show all (${actions.length})`}
                  </button>
                </div>
              )}
            </div>
          )}
        </aside>
      </div>

      {onboarding && Array.isArray(onboarding.journey) ? (
        <PrivacyJourney
          onboarding={onboarding}
          profiles={profiles}
          onNavigate={onNavigate}
          onOpenOnboarding={onOpenOnboarding}
          onDismissChecklist={onDismissChecklist}
          onUpdateOnboarding={onUpdateOnboarding}
          onLaunchWorkflow={onLaunchWorkflow}
        />
      ) : (
        onboarding &&
        !onboarding.dismissed &&
        checklistItems.length > 0 && (
          <section className="section-rule">
            <div className="row-between">
              <div>
                <h2>Getting started</h2>
                <p className="muted small">
                  {completedSteps} of {checklistItems.length} steps completed
                </p>
              </div>
              <button
                type="button"
                className="button secondary sm"
                onClick={onDismissChecklist}
              >
                Hide checklist
              </button>
            </div>
            <div className="checklist">
              {checklistItems.map((item) => (
                <div
                  key={item.label}
                  className={"checklist-item " + (item.done ? "done" : "")}
                >
                  <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                    <span className="check-mark">{item.done ? "✓" : "○"}</span>
                    <span>{item.label}</span>
                  </div>
                  <button
                    type="button"
                    className="button secondary sm"
                    onClick={item.onClick}
                  >
                    {item.cta}
                  </button>
                </div>
              ))}
            </div>
          </section>
        )
      )}
    </div>
  );
}
