import { useCallback, useEffect, useState } from "react";
import {
  CheckCircle2,
  ExternalLink,
  Pause,
  Play,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  UserCheck,
  XCircle,
} from "lucide-react";
import { api } from "./api";

export default function AutoDiscoveryPanel({
  profileId,
  tick,
  action,
  onNavigateProfiles,
}: {
  profileId: string;
  tick: number;
  action: (fn: () => Promise<any>, message?: string) => Promise<void>;
  onNavigateProfiles?: () => void;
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
    activeJob && ["queued", "running"].includes(activeJob.status),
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
      <section className="panel" aria-label="Automated Discovery Scan">
        <h2>Automated Privacy Scan</h2>
        <p className="muted">
          Select or create a Privacy Profile above to preview and launch an
          automated discovery scan.
        </p>
      </section>
    );
  }

  return (
    <div className="auto-discovery-stack">
      <section className="panel" aria-label="Configure Automated Discovery Scan">
        <div className="response-head">
          <div>
            <h2>
              <Sparkles size={18} /> Automated Discovery Scan
            </h2>
            <p className="muted">
              Query documented public APIs and email-hash/breach metadata
              asynchronously with conservative pacing. You can leave this page
              while approved work continues.
            </p>
          </div>
          {onNavigateProfiles && (
            <button
              type="button"
              className="button secondary sm"
              onClick={onNavigateProfiles}
            >
              Edit Profile Usernames
            </button>
          )}
        </div>

        <div className="grid-2" style={{ marginTop: 12 }}>
          <div className="session-planner">
            <h3>1. Select Automated Sources</h3>
            <p className="muted">
              Public developer & identity APIs (require usernames on your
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
                    <span className="muted">({ad.capability_tier})</span>
                  </span>
                </label>
              ))}
            </div>
            <h3 style={{ marginTop: 14 }}>Breach Metadata Sources</h3>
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

          <div className="session-planner">
            <h3>2. Review Exact Disclosure Plan</h3>
            {!plan ? (
              <p className="muted">Calculating disclosure plan…</p>
            ) : (
              <>
                <p>
                  <strong>{plan.planned_count}</strong> destination(s) ready ·{" "}
                  <strong>{plan.skipped_count}</strong> skipped · Est.{" "}
                  {plan.estimated_seconds}s
                </p>
                {plan.planned_items.length > 0 ? (
                  <ul className="compact-list">
                    {plan.planned_items.map((item: any, idx: number) => (
                      <li key={idx}>
                        <strong>{item.destination_name}</strong> — discloses{" "}
                        <code>{item.disclosed_fields.join(", ")}</code>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="muted">
                    No ready targets. Add public usernames to your profile or
                    enable a breach source.
                  </p>
                )}
                {plan.skipped_items.length > 0 && (
                  <details style={{ marginTop: 8 }}>
                    <summary className="muted">
                      Skipped sources ({plan.skipped_items.length})
                    </summary>
                    <ul className="compact-list">
                      {plan.skipped_items.map((s: any, i: number) => (
                        <li key={i} className="muted">
                          {s.target}: {s.reason}
                        </li>
                      ))}
                    </ul>
                  </details>
                )}
                <p className="muted mono" style={{ marginTop: 8, fontSize: "0.78rem" }}>
                  Plan digest: {String(plan.plan_digest || "").slice(0, 20)}…
                </p>
                <label className="check" style={{ marginTop: 8 }}>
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
                <div className="actions" style={{ marginTop: 10 }}>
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

      {latestJob && (
        <section className="panel" aria-label="Active or Recent Scan Progress">
          <div className="response-head">
            <div>
              <h3>
                Scan #{latestJob.id} —{" "}
                <span className={`pill ${latestJob.status}`}>
                  {latestJob.status}
                </span>
              </h3>
              <p className="muted">
                Progress: {latestJob.completed_items} / {latestJob.total_items}{" "}
                source(s) checked · {latestJob.findings_count} candidate
                finding(s)
              </p>
              {latestJob.error_detail && (
                <p className="warning-text">{latestJob.error_detail}</p>
              )}
            </div>
            <div className="actions">
              <button
                type="button"
                className="button secondary sm"
                onClick={loadData}
              >
                <RefreshCw size={14} /> Refresh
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
                  <Pause size={14} /> Pause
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
                  <Play size={14} /> Resume
                </button>
              )}
              {["queued", "running", "paused", "rate_limited"].includes(
                latestJob.status,
              ) && (
                <button
                  type="button"
                  className="button secondary sm"
                  onClick={() =>
                    action(async () => {
                      await api(`/automation/jobs/${latestJob.id}/action`, "POST", {
                        action: "cancel",
                      });
                      await loadData();
                    }, "Scan cancelled")
                  }
                >
                  <XCircle size={14} /> Cancel
                </button>
              )}
            </div>
          </div>
          <div className="progress-track" aria-hidden="true">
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

      <section className="panel" aria-label="Candidate Discovery Findings">
        <div className="response-head">
          <div>
            <h3>Candidate Findings Review</h3>
            <p className="muted">
              Automated scans never auto-confirm matches. Review extracted
              fields and confirm genuine exposures, track as an online account,
              or dismiss.
            </p>
          </div>
          <select
            aria-label="Filter findings by status"
            value={findingFilter}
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
                  <div>
                    <strong>{f.source_name}</strong>{" "}
                    <span className={`pill ${f.status}`}>{f.status}</span>
                  </div>
                  {f.source_url && (
                    <a
                      href={f.source_url}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="button secondary sm"
                    >
                      Inspect <ExternalLink size={13} />
                    </a>
                  )}
                </div>
                <p>{f.summary}</p>
                {f.exposed_categories_list?.length > 0 && (
                  <p className="muted">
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
                  <div className="actions" style={{ marginTop: 8 }}>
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
                      <ShieldAlert size={14} /> Confirm Exposure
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
                      <UserCheck size={14} /> Track Account
                    </button>
                    <button
                      type="button"
                      className="button secondary sm"
                      onClick={() =>
                        action(async () => {
                          await api(`/discovery/findings/${f.id}/decision`, "POST", {
                            decision: "dismiss",
                          });
                          await loadData();
                        }, "Finding dismissed")
                      }
                    >
                      <CheckCircle2 size={14} /> Dismiss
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
