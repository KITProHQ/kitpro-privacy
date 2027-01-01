import { useCallback, useEffect, useState } from "react";
import {
  CheckCircle2,
  ExternalLink,
  Pause,
  Play,
  RefreshCw,
  ShieldAlert,
  UserCheck,
  XCircle,
} from "lucide-react";
import { api } from "./api";
import {
  AutomationStatusSnapshot,
  StateTag,
  StateTone,
  StatusNotice,
} from "./LedgerPrimitives";

function scanTone(status: string): StateTone {
  switch (status) {
    case "completed":
      return "success";
    case "running":
    case "queued":
      return "accent";
    case "paused":
    case "interrupted":
    case "rate_limited":
    case "waiting":
      return "warning";
    case "failed":
    case "unavailable":
      return "danger";
    default:
      return "neutral";
  }
}

function scanLabel(status: string): string {
  switch (status) {
    case "queued":
      return "Queued";
    case "running":
      return "Running";
    case "paused":
      return "Paused";
    case "interrupted":
      return "Interrupted";
    case "waiting":
      return "Waiting";
    case "completed":
      return "Completed";
    case "cancelled":
      return "Cancelled";
    case "failed":
      return "Failed";
    case "rate_limited":
      return "Rate limited";
    case "unavailable":
      return "Unavailable";
    default:
      return status.replaceAll("_", " ");
  }
}

export default function AutoDiscoveryPanel({
  profileId,
  tick,
  action,
  onNavigateProfiles,
  automationStatus,
  onResumeAutomation,
  onNavigateAutomation,
}: {
  profileId: string;
  tick: number;
  action: (fn: () => Promise<any>, message?: string) => Promise<void>;
  onNavigateProfiles?: () => void;
  automationStatus?: AutomationStatusSnapshot | null;
  onResumeAutomation?: () => Promise<void>;
  onNavigateAutomation?: () => void;
}) {
  const [adapters, setAdapters] = useState<any[]>([]);
  const [selectedAdapters, setSelectedAdapters] = useState<string[]>([
    "github_public_profile",
    "gitlab_public_profile",
    "hackernews_public_profile",
    "keybase_public_profile",
    "gravatar_email_hash",
    "npm_public_profile",
  ]);
  const [breachSources, setBreachSources] = useState<string[]>(["xposedornot"]);
  const [plan, setPlan] = useState<any | null>(null);
  const [approvedPlan, setApprovedPlan] = useState(false);
  const [resumingGlobal, setResumingGlobal] = useState(false);

  const [jobs, setJobs] = useState<any[]>([]);
  const [findings, setFindings] = useState<any[]>([]);
  const [findingFilter, setFindingFilter] = useState("candidate");

  const automatedAdapters = adapters.filter(
    (a) =>
      a.capability_tier === "automated_api" ||
      a.capability_tier === "automated_public_profile",
  );

  const loadData = useCallback(async () => {
    if (!profileId) return;
    try {
      const [jobList, findingList] = await Promise.all([
        api<any[]>(
          `/automation/jobs?profile_id=${encodeURIComponent(profileId)}&limit=10`,
        ),
        api<any[]>(
          `/discovery/findings?profile_id=${encodeURIComponent(profileId)}${findingFilter ? `&status=${encodeURIComponent(findingFilter)}` : ""}`,
        ),
      ]);
      setJobs(jobList || []);
      setFindings(findingList || []);
    } catch {
      // ignore transient poll errors
    }
  }, [profileId, findingFilter]);

  useEffect(() => {
    api<{ adapters: any[] }>("/discovery/adapters")
      .then((res) => setAdapters(res.adapters || []))
      .catch(() => setAdapters([]));
  }, [tick]);

  useEffect(() => {
    loadData();
  }, [loadData, tick]);

  useEffect(() => {
    setApprovedPlan(false);
    if (!profileId) {
      setPlan(null);
      return;
    }
    api<any>("/discovery/auto-scan/plan", "POST", {
      profile_id: Number(profileId),
      adapter_ids: selectedAdapters,
      breach_sources: breachSources,
    })
      .then(setPlan)
      .catch(() => setPlan(null));
  }, [profileId, selectedAdapters, breachSources, tick]);

  const activeJob = jobs.find((j) =>
    ["queued", "running", "paused", "rate_limited"].includes(j.status),
  );
  const latestJob = activeJob || jobs[0] || null;
  const isPolling = Boolean(
    activeJob &&
      ["queued", "running"].includes(activeJob.status) &&
      !automationStatus?.paused,
  );

  useEffect(() => {
    if (!isPolling) return;
    const timer = window.setInterval(loadData, 2000);
    return () => window.clearInterval(timer);
  }, [isPolling, loadData]);

  const toggleAdapter = (id: string) => {
    setSelectedAdapters((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    );
  };

  const toggleBreach = (src: string) => {
    setBreachSources((prev) =>
      prev.includes(src) ? prev.filter((x) => x !== src) : [...prev, src],
    );
  };

  if (!profileId) {
    return (
      <section className="section-rule" aria-label="Automated Discovery Scan">
        <h2>Automated discovery scan</h2>
        <p className="muted">
          Select or create a Privacy Profile above to preview and authorize an
          automated discovery scan.
        </p>
      </section>
    );
  }

  return (
    <div className="auto-discovery-stack">
      {automationStatus?.paused && (
        <StatusNotice
          tone="warning"
          title="Global automation pause is active"
          actions={
            <>
              {onNavigateAutomation && (
                <button
                  type="button"
                  className="button secondary sm"
                  onClick={onNavigateAutomation}
                >
                  Open Automation
                </button>
              )}
              {onResumeAutomation && (
                <button
                  type="button"
                  className="button sm"
                  disabled={resumingGlobal}
                  onClick={async () => {
                    setResumingGlobal(true);
                    try {
                      await onResumeAutomation();
                      await loadData();
                    } finally {
                      setResumingGlobal(false);
                    }
                  }}
                >
                  {resumingGlobal ? "Resuming…" : "Resume automation"}
                </button>
              )}
            </>
          }
        >
          Queued and paused scans will not execute until global automation is
          resumed. This is a workspace-wide Emergency Pause, not a scan error.
          Completed results remain saved.
        </StatusNotice>
      )}

      {latestJob && (
        <section className="section-rule" aria-label="Active or Recent Scan Progress">
          <div className="response-head">
            <div>
              <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10 }}>
                <h2 style={{ marginBottom: 0 }}>Scan #{latestJob.id}</h2>
                <StateTag tone={scanTone(latestJob.status)}>
                  {automationStatus?.paused &&
                  ["queued", "paused"].includes(latestJob.status)
                    ? `${scanLabel(latestJob.status)} (global pause)`
                    : scanLabel(latestJob.status)}
                </StateTag>
              </div>
              <p className="muted small" style={{ marginTop: 6, marginBottom: 0 }}>
                {latestJob.completed_items} of {latestJob.total_items} source(s)
                checked, {latestJob.findings_count} candidate finding(s)
                {latestJob.plan_digest ? (
                  <>
                    {" "}
                    — digest{" "}
                    <span className="mono">
                      {String(latestJob.plan_digest).slice(0, 18)}
                    </span>
                  </>
                ) : null}
              </p>
              {latestJob.error_detail && (
                <p className="warning-text" style={{ marginTop: 6, marginBottom: 0 }}>
                  {latestJob.error_detail}
                </p>
              )}
            </div>
            <div className="actions" style={{ marginTop: 0 }}>
              <button
                type="button"
                className="button secondary sm"
                onClick={loadData}
              >
                <RefreshCw size={14} aria-hidden="true" /> Refresh
              </button>
              {["queued", "running"].includes(latestJob.status) && (
                <button
                  type="button"
                  className="button secondary sm"
                  onClick={() =>
                    action(async () => {
                      await api(`/automation/jobs/${latestJob.id}/action`, "POST", {
                        action: "pause",
                      });
                      await loadData();
                    }, "Scan paused")
                  }
                >
                  <Pause size={14} aria-hidden="true" /> Pause
                </button>
              )}
              {["paused", "interrupted", "rate_limited"].includes(
                latestJob.status,
              ) && (
                <button
                  type="button"
                  className="button sm"
                  onClick={() =>
                    action(async () => {
                      await api(`/automation/jobs/${latestJob.id}/action`, "POST", {
                        action: "resume",
                      });
                      await loadData();
                    }, "Scan resumed")
                  }
                >
                  <Play size={14} aria-hidden="true" /> Resume
                </button>
              )}
              {["queued", "running", "paused", "rate_limited"].includes(
                latestJob.status,
              ) && (
                <button
                  type="button"
                  className="button quiet sm"
                  onClick={() =>
                    action(async () => {
                      await api(`/automation/jobs/${latestJob.id}/action`, "POST", {
                        action: "cancel",
                      });
                      await loadData();
                    }, "Scan cancelled")
                  }
                >
                  <XCircle size={14} aria-hidden="true" /> Cancel
                </button>
              )}
            </div>
          </div>
          <div
            className={`progress-track${
              latestJob.status === "paused" || automationStatus?.paused
                ? " paused"
                : ""
            }`}
            aria-hidden="true"
          >
            <div
              className="progress-fill"
              style={{
                width: `${
                  latestJob.total_items > 0
                    ? Math.round(
                        (latestJob.completed_items / latestJob.total_items) * 100,
                      )
                    : 0
                }%`,
              }}
            />
          </div>
        </section>
      )}

      <section className="section-rule" aria-label="Configure Automated Discovery Scan">
        <div className="response-head">
          <div>
            <h2>Automated Discovery Scan</h2>
            <p className="muted small">
              Inspect every destination and identifier disclosed before starting
              a background scan. Zero broker-specific automated lookups are
              currently qualified in the registry.
            </p>
          </div>
          {onNavigateProfiles && (
            <button
              type="button"
              className="button secondary sm"
              onClick={onNavigateProfiles}
            >
              Edit profile usernames
            </button>
          )}
        </div>

        <div className="spread" style={{ marginTop: 16 }}>
          <div>
            <h3>1. Select sources</h3>
            <p className="muted small">
              Public developer and identity APIs (require usernames on your
              profile, except Gravatar which hashes your email locally):
            </p>
            <div className="checks-col">
              {automatedAdapters.map((ad) => (
                <label key={ad.id} className="check">
                  <input
                    type="checkbox"
                    checked={selectedAdapters.includes(ad.id)}
                    onChange={() => toggleAdapter(ad.id)}
                  />
                  <span>
                    <strong>{ad.name}</strong>{" "}
                    <span className="muted small">({ad.capability_tier})</span>
                  </span>
                </label>
              ))}
            </div>
            <h3 style={{ marginTop: 16 }}>Breach metadata sources</h3>
            <div className="checks-col">
              <label className="check">
                <input
                  type="checkbox"
                  checked={breachSources.includes("xposedornot")}
                  onChange={() => toggleBreach("xposedornot")}
                />
                <span>XposedOrNot Public API (primary email)</span>
              </label>
              <label className="check">
                <input
                  type="checkbox"
                  checked={breachSources.includes("hibp")}
                  onChange={() => toggleBreach("hibp")}
                />
                <span>Have I Been Pwned v3 (requires API key in Settings)</span>
              </label>
            </div>
          </div>

          <div className="detail-sheet">
            <h3 style={{ marginBottom: 8 }}>2. Review exact disclosure plan</h3>
            {!plan ? (
              <p className="muted small">Calculating disclosure plan…</p>
            ) : (
              <>
                <p className="small">
                  <strong>{plan.planned_count}</strong> destination(s) ready,{" "}
                  <strong>{plan.skipped_count}</strong> skipped. Estimated
                  runtime: {plan.estimated_seconds}s.
                </p>
                {plan.planned_items.length > 0 ? (
                  <div className="table-wrap" style={{ marginTop: 10 }}>
                    <table style={{ minWidth: 0 }}>
                      <thead>
                        <tr>
                          <th>Destination</th>
                          <th>Discloses</th>
                        </tr>
                      </thead>
                      <tbody>
                        {plan.planned_items.map((item: any, idx: number) => (
                          <tr key={idx}>
                            <td>
                              <strong>{item.destination_name}</strong>
                            </td>
                            <td className="mono small">
                              {item.disclosed_fields.join(", ")}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="muted small">
                    No ready targets. Add public usernames to your profile or
                    enable a breach source.
                  </p>
                )}
                {plan.skipped_items.length > 0 && (
                  <details style={{ marginTop: 12 }}>
                    <summary className="muted small">
                      Skipped sources ({plan.skipped_items.length})
                    </summary>
                    <ul className="compact-list small">
                      {plan.skipped_items.map((s: any, i: number) => (
                        <li key={i} className="muted">
                          {s.target}: {s.reason}
                        </li>
                      ))}
                    </ul>
                  </details>
                )}
                <p className="muted mono small" style={{ marginTop: 12 }}>
                  Plan digest: {String(plan.plan_digest || "").slice(0, 20)}…
                </p>
                <label className="check" style={{ marginTop: 12 }}>
                  <input
                    type="checkbox"
                    checked={approvedPlan}
                    onChange={(e) => setApprovedPlan(e.target.checked)}
                    disabled={plan.planned_count === 0}
                  />
                  <span>
                    I approve querying these exact destinations with the listed
                    identifiers.
                  </span>
                </label>
                <div className="actions">
                  <button
                    type="button"
                    className="button"
                    disabled={!approvedPlan || plan.planned_count === 0}
                    onClick={() =>
                      action(async () => {
                        await api("/discovery/auto-scan/start", "POST", {
                          profile_id: Number(profileId),
                          adapter_ids: selectedAdapters,
                          breach_sources: breachSources,
                          approved_plan_digest: plan.plan_digest,
                        });
                        setApprovedPlan(false);
                        await loadData();
                      }, "Automated discovery scan queued")
                    }
                  >
                    Start Background Scan
                  </button>
                </div>
              </>
            )}
          </div>
        </div>
      </section>

      <section className="section-rule" aria-label="Candidate Discovery Findings">
        <div className="response-head">
          <div>
            <h2>Candidate Findings Review</h2>
            <p className="muted small">
              Automated scans never auto-confirm matches. Review extracted
              fields and confirm genuine exposures, track as an online account,
              or dismiss.
            </p>
          </div>
          <select
            aria-label="Filter findings by status"
            value={findingFilter}
            style={{ width: "auto", minWidth: 190 }}
            onChange={(e) => setFindingFilter(e.target.value)}
          >
            <option value="candidate">Pending Review</option>
            <option value="converted_to_exposure">Confirmed Exposures</option>
            <option value="converted_to_account">Tracked Accounts</option>
            <option value="dismissed">Dismissed</option>
            <option value="">All Findings</option>
          </select>
        </div>

        {findings.length === 0 ? (
          <div className="empty">
            No findings in this view. Run an automated scan or change the status
            filter.
          </div>
        ) : (
          <div className="findings-grid">
            {findings.map((f) => (
              <article key={f.id} className="finding-card">
                <div className="response-head">
                  <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 6 }}>
                    <strong>{f.source_name}</strong>
                    <StateTag
                      tone={
                        f.status === "converted_to_exposure"
                          ? "danger"
                          : f.status === "converted_to_account"
                            ? "accent"
                            : "neutral"
                      }
                    >
                      {f.status.replaceAll("_", " ")}
                    </StateTag>
                  </div>
                  {f.source_url && (
                    <a
                      href={f.source_url}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="button secondary sm"
                    >
                      Inspect <ExternalLink size={13} aria-hidden="true" />
                    </a>
                  )}
                </div>
                <p style={{ marginTop: 8 }}>{f.summary}</p>
                {f.exposed_categories_list?.length > 0 && (
                  <p className="muted small">
                    Categories:{" "}
                    {f.exposed_categories_list.map((c: string) => (
                      <span key={c} className="tag-chip">
                        {c}
                      </span>
                    ))}
                  </p>
                )}
                {f.extracted_fields &&
                  Object.keys(f.extracted_fields).length > 0 && (
                    <pre className="finding-meta">
                      {JSON.stringify(f.extracted_fields, null, 2)}
                    </pre>
                  )}
                {f.status === "candidate" && (
                  <div className="actions wrap" style={{ marginTop: 12 }}>
                    <button
                      type="button"
                      className="button sm"
                      onClick={() =>
                        action(async () => {
                          await api(`/discovery/findings/${f.id}/decision`, "POST", {
                            decision: "confirm_exposure",
                          });
                          await loadData();
                        }, "Confirmed as exposure")
                      }
                    >
                      <ShieldAlert size={14} aria-hidden="true" /> Confirm Exposure
                    </button>
                    <button
                      type="button"
                      className="button secondary sm"
                      onClick={() =>
                        action(async () => {
                          await api(`/discovery/findings/${f.id}/decision`, "POST", {
                            decision: "track_account",
                          });
                          await loadData();
                        }, "Added to Online Accounts")
                      }
                    >
                      <UserCheck size={14} aria-hidden="true" /> Track Account
                    </button>
                    <button
                      type="button"
                      className="button quiet sm"
                      onClick={() =>
                        action(async () => {
                          await api(`/discovery/findings/${f.id}/decision`, "POST", {
                            decision: "dismiss",
                          });
                          await loadData();
                        }, "Finding dismissed")
                      }
                    >
                      <CheckCircle2 size={14} aria-hidden="true" /> Dismiss
                    </button>
                  </div>
                )}
              </article>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
