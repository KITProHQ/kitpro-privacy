import { useEffect, useState } from "react";
import { ActionCenterItem, ObservedCategoryItem, api } from "./api";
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
}: {
  tick: number;
  onNavigate: (page: any) => void;
  onboarding: any;
  onOpenOnboarding: () => void;
  onDismissChecklist: () => void;
  onUpdateOnboarding?: (next: any) => void;
  onLaunchWorkflow?: (workflowId: string, profileId?: number) => void;
}) {
  const [data, setData] = useState<any>(null);
  const [profiles, setProfiles] = useState<any[]>([]);
  const [actionProfileId, setActionProfileId] = useState<string>("");
  const [showActionHistory, setShowActionHistory] = useState(false);
  const [localTick, setLocalTick] = useState(0);
  const [filteredActions, setFilteredActions] = useState<{
    total: number;
    items: ActionCenterItem[];
  } | null>(null);
  const [error, setError] = useState("");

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

  if (error) return <p role="alert">{error}</p>;
  if (!data) return <p>Loading dashboard…</p>;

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

  return (
    <div className="dashboard-shell">
      <section className="panel steel" aria-label="Quick Privacy Actions">
        <div className="response-head">
          <div>
            <h2>Privacy Operations</h2>
            <p className="muted" style={{ marginBottom: 0 }}>
              {outcomes.candidate_findings
                ? `${outcomes.candidate_findings} automated discovery finding(s) awaiting your review.`
                : "Run an authorized automated discovery scan or monitor ongoing removals."}
              {outcomes.active_automation_jobs
                ? ` · ${outcomes.active_automation_jobs} background job(s) active.`
                : ""}
            </p>
          </div>
          <div className="actions" style={{ marginTop: 0 }}>
            <button
              type="button"
              className="button"
              onClick={() => onNavigate("Privacy Discovery")}
            >
              Run Auto-Discovery Scan
            </button>
            <button
              type="button"
              className="button secondary"
              onClick={() => onNavigate("Automation")}
            >
              Automation &amp; Schedules
            </button>
          </div>
        </div>
      </section>

      <div className="footprint-kpis" aria-label="Privacy outcome metrics">
        <div className="kpi-card danger">
          <span className="kpi-card-label">Confirmed Exposures</span>
          <strong className="kpi-card-value">
            {outcomes.confirmed_exposures ?? 0}
          </strong>
          <span className="kpi-card-sub">
            {outcomes.possible_matches ?? 0} possible match(es) awaiting review
          </span>
        </div>
        <div className="kpi-card success">
          <span className="kpi-card-label">Verified Removals</span>
          <strong className="kpi-card-value">
            {outcomes.verified_removals ?? 0}
          </strong>
          <span className="kpi-card-sub">
            {outcomes.broker_reported_removals ?? 0} broker-reported removal(s)
          </span>
        </div>
        <div className="kpi-card warning">
          <span className="kpi-card-label">Open Breach Incidents</span>
          <strong className="kpi-card-value">
            {outcomes.open_breaches ?? 0}
          </strong>
          <span className="kpi-card-sub">
            {outcomes.resolved_breaches ?? 0} resolved incident(s)
            {outcomes.breach_remediation_total
              ? ` · ${outcomes.breach_remediation_completed ?? 0}/${outcomes.breach_remediation_total} steps done`
              : ""}
          </span>
        </div>
        <div
          className={`kpi-card ${(outcomes.reported_credential_breaches ?? 0) > 0 ? "danger" : (outcomes.unknown_credential_breaches ?? 0) > 0 ? "warning" : ""}`}
        >
          <span className="kpi-card-label">Credential Exposure</span>
          <strong className="kpi-card-value">
            {outcomes.reported_credential_breaches ?? 0}
          </strong>
          <span className="kpi-card-sub">
            {outcomes.unknown_credential_breaches ?? 0} unknown status (not
            proven clean)
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-card-label">Tracked Online Accounts</span>
          <strong className="kpi-card-value">
            {outcomes.tracked_accounts ?? 0}
          </strong>
          <span className="kpi-card-sub">
            {outcomes.accounts_closure_pending ?? 0} closure(s) in progress
          </span>
        </div>
        <div className="kpi-card danger">
          <span className="kpi-card-label">Reappeared Records</span>
          <strong className="kpi-card-value">
            {outcomes.reappeared_exposures ?? 0}
          </strong>
          <span className="kpi-card-sub">
            {data.discovery?.due_rechecks ?? 0} scheduled recheck(s) due
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-card-label">Brokers Investigated</span>
          <strong className="kpi-card-value">
            {outcomes.investigated_brokers ?? 0}
          </strong>
          <span className="kpi-card-sub">
            {outcomes.uninvestigated_brokers ?? 0} uninvestigated (unknown
            status)
          </span>
        </div>
        <div className="kpi-card warning">
          <span className="kpi-card-label">Candidate Findings</span>
          <strong className="kpi-card-value">
            {outcomes.candidate_findings ?? 0}
          </strong>
          <span className="kpi-card-sub">
            {outcomes.custom_exposures_open ?? 0} custom exposure(s) open
          </span>
        </div>
      </div>

      {Array.isArray(data.household_summary) &&
        data.household_summary.length > 1 && (
          <section className="panel" aria-label="Household Privacy Overview">
            <h3>Household Privacy Overview</h3>
            <div className="findings-grid">
              {data.household_summary.map((h: any) => (
                <div key={h.id} className="finding-card">
                  <strong>{h.name}</strong>{" "}
                  {h.household_group && (
                    <span className="pill">{h.household_group}</span>
                  )}
                  <p className="muted" style={{ marginTop: 4, marginBottom: 0 }}>
                    {h.confirmed_exposures} confirmed · {h.candidate_findings}{" "}
                    candidate(s) · {h.open_breaches} open breach(es)
                  </p>
                </div>
              ))}
            </div>
          </section>
        )}

      <div className="dashboard-intelligence-grid">
        <section className="panel" aria-labelledby="observed-cat-heading">
          <div className="row-between">
            <div>
              <h2 id="observed-cat-heading">Observed Exposure by Category</h2>
              <p className="muted">
                Counts reflect recorded broker exposures and open breach
                incidents only. Zero observed records does not prove absence of
                exposure.
              </p>
            </div>
            <button
              type="button"
              className="button secondary"
              onClick={() => onNavigate("Reports")}
            >
              Full Report
            </button>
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
            <p className="muted" style={{ marginTop: 12 }}>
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

        <section className="panel" aria-labelledby="action-center-heading">
          <div className="row-between">
            <div>
              <h2 id="action-center-heading">
                Recommended Actions ({activeActionCenter?.total ?? 0})
              </h2>
              <p className="muted">
                Prioritized next steps based on your current discovery, breach,
                account, and request state.
              </p>
            </div>
            <div className="actions wrap" style={{ marginTop: 0 }}>
              <button
                type="button"
                className="button secondary sm"
                onClick={() => setShowActionHistory((v) => !v)}
              >
                {showActionHistory ? "Hide History" : "Show History"}
              </button>
              {profiles.length > 0 && (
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
              )}
            </div>
          </div>
          {actions.length === 0 ? (
            <div className="empty" style={{ marginTop: 12 }}>
              No pending actions right now. Run a discovery check, add an online
              account, or check breach notifications to build your privacy
              picture.
            </div>
          ) : (
            <div className="action-list">
              {actions.slice(0, 7).map((item) => (
                <div
                  key={item.id}
                  className={`action-item ${item.priority}`}
                >
                  <div className="action-item-body">
                    <div className="action-item-title">
                      {item.title}{" "}
                      <span className="pill">
                        {item.external_disclosure_required
                          ? "Disclosure approval"
                          : "Local only"}
                      </span>
                      {item.status && item.status !== "active" && (
                        <span className="pill">{item.status}</span>
                      )}
                    </div>
                    <div className="action-item-detail">{item.detail}</div>
                    {item.reason && (
                      <div
                        className="muted"
                        style={{ fontSize: 12, marginTop: 2 }}
                      >
                        Basis: {item.reason}
                      </div>
                    )}
                    {item.outcome_note && (
                      <div
                        className="muted"
                        style={{ fontSize: 11.5, marginTop: 2 }}
                      >
                        {item.outcome_note}
                      </div>
                    )}
                  </div>
                  <div className="actions wrap" style={{ marginTop: 0 }}>
                    <button
                      type="button"
                      className="button secondary"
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
                          className="button secondary sm"
                          onClick={() => updateActionState(item.id, "completed")}
                        >
                          Done
                        </button>
                        <button
                          type="button"
                          className="button secondary sm"
                          onClick={() => updateActionState(item.id, "deferred")}
                        >
                          Defer 14d
                        </button>
                        <button
                          type="button"
                          className="button secondary sm"
                          onClick={() => updateActionState(item.id, "dismissed")}
                        >
                          Dismiss
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        className="button secondary sm"
                        onClick={() => updateActionState(item.id, "active")}
                      >
                        Reopen
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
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
          <section className="panel">
            <div className="row-between">
              <div>
                <h2>Getting Started</h2>
                <p className="muted">
                  {completedSteps} of {checklistItems.length} steps completed
                </p>
              </div>
              <button
                type="button"
                className="button secondary"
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
                  <div>
                    <span className="check-mark">{item.done ? "✓" : "○"}</span>
                    <span>{item.label}</span>
                  </div>
                  <button
                    type="button"
                    className="button secondary"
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

      <section className="panel">
        <h2>Removal Request Pipeline</h2>
        <div className="metrics" style={{ marginTop: 12, marginBottom: 0 }}>
          <div className="metric">
            <span>Drafts Awaiting Review</span>
            <strong>{data.awaiting_approval ?? 0}</strong>
          </div>
          <div className="metric">
            <span>Sent / Pending Reply</span>
            <strong>{data.pending_responses ?? 0}</strong>
          </div>
          <div className="metric">
            <span>Confirmed Removals</span>
            <strong>{data.confirmed ?? 0}</strong>
          </div>
          <div className="metric">
            <span>Delivery Uncertain</span>
            <strong>{data.delivery_uncertain ?? 0}</strong>
          </div>
        </div>
      </section>

      {Array.isArray(data.recent_events) && data.recent_events.length > 0 && (
        <section className="panel" aria-label="Recent Privacy Developments">
          <h2>Recent Privacy Developments</h2>
          <ul className="breach-history-list" style={{ marginTop: 8 }}>
            {data.recent_events.slice(0, 6).map((ev: any) => (
              <li key={ev.id}>
                <code>{String(ev.created_at || "").slice(0, 10)}</code> ·{" "}
                <strong>{ev.event_type}</strong>: {ev.summary}
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
