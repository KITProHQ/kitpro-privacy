import { useCallback, useEffect, useState } from "react";
import {
  AlertOctagon,
  Clock,
  Pause,
  Play,
  RefreshCw,
  RotateCcw,
  Trash2,
  XCircle,
} from "lucide-react";
import { api } from "./api";
import { StateTag, StatusNotice } from "./LedgerPrimitives";

const SCHEDULE_LABELS: Record<string, string> = {
  breach_monitor: "Breach Metadata Monitor",
  imap_sync: "Read-Only IMAP Reply Sync",
  exposure_recheck: "Removal Verification Recheck Alerts",
  auto_discovery_scan: "Recurring Automated Discovery",
};

export default function AutomationPage({
  tick,
  action,
}: {
  tick: number;
  action: (fn: () => Promise<any>, message?: string) => Promise<void>;
}) {
  const [status, setStatus] = useState<any | null>(null);
  const [jobs, setJobs] = useState<any[]>([]);
  const [schedules, setSchedules] = useState<any[]>([]);
  const [profiles, setProfiles] = useState<any[]>([]);

  const [schedProfileId, setSchedProfileId] = useState("");
  const [schedType, setSchedType] = useState("breach_monitor");
  const [schedCadence, setSchedCadence] = useState("168");
  const [schedSource, setSchedSource] = useState("xposedornot");
  const [schedPreview, setSchedPreview] = useState<any | null>(null);
  const [schedApproved, setSchedApproved] = useState(false);

  const load = useCallback(async () => {
    try {
      const [st, jList, sList, pList] = await Promise.all([
        api<any>("/automation/status"),
        api<any[]>("/automation/jobs?limit=50"),
        api<any[]>("/automation/schedules"),
        api<any[]>("/profiles"),
      ]);
      setStatus(st);
      setJobs(jList || []);
      setSchedules(sList || []);
      setProfiles(pList || []);
      if (pList?.length && !schedProfileId) {
        setSchedProfileId(String(pList[0].id));
      }
    } catch {
      // ignore transient error
    }
  }, [schedProfileId]);

  useEffect(() => {
    load();
  }, [load, tick]);

  useEffect(() => {
    setSchedApproved(false);
    if (schedType !== "breach_monitor") {
      setSchedPreview({ requires_approval: false, plan_digest: "" });
      return;
    }
    if (!schedProfileId) {
      setSchedPreview(null);
      return;
    }
    api<any>("/automation/schedules/preview", "POST", {
      profile_id: Number(schedProfileId),
      schedule_type: schedType,
      cadence_hours: Number(schedCadence) || 168,
      source: schedSource,
    })
      .then(setSchedPreview)
      .catch(() => setSchedPreview(null));
  }, [schedType, schedProfileId, schedSource, schedCadence, tick]);

  const hasActive = jobs.some((j) =>
    ["queued", "running"].includes(j.status),
  );
  useEffect(() => {
    if (!hasActive) return;
    const id = window.setInterval(load, 2500);
    return () => window.clearInterval(id);
  }, [hasActive, load]);

  return (
    <div className="auto-discovery-stack">
      <section className="panel" aria-label="Automation Controls">
        <div className="response-head">
          <div>
            <h2>Automation &amp; Monitoring Center</h2>
            <p className="muted">
              Manage persistent background discovery scans, recurring monitoring
              schedules, and conservative rate-limit pacing. Outbound removal
              emails are never sent automatically.
            </p>
          </div>
          <div className="actions">
            <button
              type="button"
              className="button secondary"
              onClick={load}
            >
              <RefreshCw size={15} /> Refresh
            </button>
            {status?.paused ? (
              <button
                type="button"
                className="button"
                onClick={() =>
                  action(async () => {
                    await api("/automation/resume", "POST", {});
                    await load();
                  }, "Automation resumed")
                }
              >
                <Play size={15} /> Resume Automation
              </button>
            ) : (
              <button
                type="button"
                className="button danger"
                onClick={() =>
                  action(async () => {
                    await api("/automation/emergency-stop", "POST", {});
                    await load();
                  }, "Emergency pause activated")
                }
              >
                <AlertOctagon size={15} /> Emergency Pause All
              </button>
            )}
          </div>
        </div>
        {status?.paused && (
          <StatusNotice tone="warning" title="Emergency Pause Active">
            All queued and scheduled background operations are paused until you
            click Resume Automation. Outbound removal emails are never automated.
          </StatusNotice>
        )}
      </section>

      <section className="panel" aria-label="Recurring Monitoring Schedules">
        <h3>Recurring Monitoring Schedules</h3>
        <form
          className="form-grid"
          style={{ marginBottom: 14 }}
          onSubmit={(e) => {
            e.preventDefault();
            action(async () => {
              await api("/automation/schedules", "POST", {
                profile_id:
                  schedType === "breach_monitor" ||
                  schedType === "exposure_recheck"
                    ? Number(schedProfileId) || null
                    : null,
                schedule_type: schedType,
                cadence_hours: Number(schedCadence) || 168,
                source: schedSource,
                approved_plan_digest: schedPreview?.plan_digest || "",
              });
              setSchedApproved(false);
              await load();
            }, "Monitoring schedule saved");
          }}
        >
          <label>
            Monitor Type
            <select
              value={schedType}
              onChange={(e) => setSchedType(e.target.value)}
            >
              <option value="breach_monitor">Breach Metadata Monitor</option>
              <option value="exposure_recheck">
                Exposure Recheck Reminders
              </option>
              <option value="imap_sync">
                Read-Only IMAP Reply Sync (if enabled)
              </option>
            </select>
          </label>
          {schedType !== "imap_sync" && (
            <label>
              Privacy Profile
              <select
                value={schedProfileId}
                onChange={(e) => setSchedProfileId(e.target.value)}
              >
                {profiles.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </label>
          )}
          <label>
            Cadence
            <select
              value={schedCadence}
              onChange={(e) => setSchedCadence(e.target.value)}
            >
              <option value="24">Daily (24h)</option>
              <option value="168">Weekly (7 days)</option>
              <option value="720">Monthly (30 days)</option>
            </select>
          </label>
          {schedType === "breach_monitor" && (
            <label>
              Breach Provider
              <select
                value={schedSource}
                onChange={(e) => setSchedSource(e.target.value)}
              >
                <option value="xposedornot">XposedOrNot Public API</option>
                <option value="hibp">Have I Been Pwned (API key)</option>
              </select>
            </label>
          )}
          {schedType === "breach_monitor" && schedPreview?.requires_approval && (
            <div className="full-span banner-warning" style={{ marginTop: 0 }}>
              <p style={{ margin: "0 0 6px" }}>
                <strong>Recurring Disclosure Preview:</strong> Queries{" "}
                <code>{schedPreview.destination_url}</code> with{" "}
                <code>
                  {(schedPreview.disclosed_fields || []).join(", ")}
                </code>
                . If your profile email changes, this schedule pauses until
                re-authorized.
              </p>
              {!schedPreview.ready && schedPreview.blocker ? (
                <p className="warning-text" style={{ margin: 0 }}>
                  {schedPreview.blocker}
                </p>
              ) : (
                <label className="check">
                  <input
                    type="checkbox"
                    checked={schedApproved}
                    onChange={(e) => setSchedApproved(e.target.checked)}
                  />
                  <span>
                    I authorize recurring breach checks to this exact
                    destination.
                  </span>
                </label>
              )}
            </div>
          )}
          <div className="actions" style={{ alignSelf: "end" }}>
            <button
              type="submit"
              className="button"
              disabled={
                schedType === "breach_monitor" &&
                (!schedPreview?.ready || !schedApproved)
              }
            >
              <Clock size={15} /> Add Schedule
            </button>
          </div>
        </form>

        {schedules.length === 0 ? (
          <div className="empty">No recurring monitoring schedules yet.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Monitor</th>
                  <th>Profile</th>
                  <th>Cadence</th>
                  <th>Status</th>
                  <th>Next Run</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {schedules.map((s) => (
                  <tr key={s.id}>
                    <td>
                      {SCHEDULE_LABELS[s.schedule_type] || s.schedule_type}
                    </td>
                    <td>{s.profile_name || "Global"}</td>
                    <td>{s.cadence_hours}h</td>
                    <td>
                      <StateTag
                        tone={
                          s.enabled
                            ? "success"
                            : s.last_status === "reauth_required"
                              ? "danger"
                              : "warning"
                        }
                      >
                        {s.enabled
                          ? "Enabled"
                          : s.last_status === "reauth_required"
                            ? "Re-auth required"
                            : "Paused"}
                      </StateTag>
                    </td>
                    <td className="mono">
                      {String(s.next_run_at || "").slice(0, 16).replace("T", " ")}
                    </td>
                    <td>
                      <div className="actions">
                        <button
                          type="button"
                          className="button secondary sm"
                          onClick={() =>
                            action(async () => {
                              await api(
                                `/automation/schedules/${s.id}/run-now`,
                                "POST",
                                {},
                              );
                              await load();
                            }, "Queued immediate run")
                          }
                        >
                          Run Now
                        </button>
                        <button
                          type="button"
                          className="button secondary sm"
                          onClick={() =>
                            action(async () => {
                              await api(`/automation/schedules/${s.id}`, "PUT", {
                                enabled: !s.enabled,
                              });
                              await load();
                            }, s.enabled ? "Schedule paused" : "Schedule enabled")
                          }
                        >
                          {s.enabled ? "Pause" : "Enable"}
                        </button>
                        <button
                          type="button"
                          className="button secondary sm"
                          aria-label={`Delete schedule ${s.id}`}
                          onClick={() =>
                            action(async () => {
                              await api(
                                `/automation/schedules/${s.id}`,
                                "DELETE",
                              );
                              await load();
                            }, "Schedule deleted")
                          }
                        >
                          <Trash2 size={13} />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="panel" aria-label="Background Job Queue and History">
        <h3>Background Jobs ({jobs.length})</h3>
        {jobs.length === 0 ? (
          <div className="empty">No background jobs recorded yet.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Type</th>
                  <th>Profile</th>
                  <th>Status</th>
                  <th>Progress</th>
                  <th>Findings</th>
                  <th>Detail</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {jobs.map((j) => (
                  <tr key={j.id}>
                    <td className="mono">#{j.id}</td>
                    <td>{j.job_type}</td>
                    <td>{j.profile_name || "Global"}</td>
                    <td>
                      <span className={`pill ${j.status}`}>{j.status}</span>
                    </td>
                    <td className="mono">
                      {j.completed_items}/{j.total_items}
                    </td>
                    <td className="mono">{j.findings_count}</td>
                    <td className="muted">
                      {j.error_detail || (j.finished_at ? "Done" : "Queued")}
                    </td>
                    <td>
                      <div className="actions">
                        {["queued", "running"].includes(j.status) && (
                          <button
                            type="button"
                            className="button secondary sm"
                            onClick={() =>
                              action(async () => {
                                await api(
                                  `/automation/jobs/${j.id}/action`,
                                  "POST",
                                  { action: "pause" },
                                );
                                await load();
                              })
                            }
                          >
                            <Pause size={13} /> Pause
                          </button>
                        )}
                        {["paused", "interrupted", "rate_limited"].includes(
                          j.status,
                        ) && (
                          <button
                            type="button"
                            className="button sm"
                            onClick={() =>
                              action(async () => {
                                await api(
                                  `/automation/jobs/${j.id}/action`,
                                  "POST",
                                  { action: "resume" },
                                );
                                await load();
                              })
                            }
                          >
                            <Play size={13} /> Resume
                          </button>
                        )}
                        {["failed", "cancelled"].includes(j.status) && (
                          <button
                            type="button"
                            className="button secondary sm"
                            onClick={() =>
                              action(async () => {
                                await api(
                                  `/automation/jobs/${j.id}/action`,
                                  "POST",
                                  { action: "retry" },
                                );
                                await load();
                              })
                            }
                          >
                            <RotateCcw size={13} /> Retry
                          </button>
                        )}
                        {["queued", "running", "paused", "rate_limited"].includes(
                          j.status,
                        ) && (
                          <button
                            type="button"
                            className="button secondary sm"
                            onClick={() =>
                              action(async () => {
                                await api(
                                  `/automation/jobs/${j.id}/action`,
                                  "POST",
                                  { action: "cancel" },
                                );
                                await load();
                              })
                            }
                          >
                            <XCircle size={13} /> Cancel
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
