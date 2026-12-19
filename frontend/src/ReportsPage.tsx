import { useEffect, useState } from "react";
import { ObservedCategoryItem, api } from "./api";

export default function ReportsPage({ tick }: { tick: number }) {
  const [report, setReport] = useState<any>(null);
  const [profilesList, setProfilesList] = useState<any[]>([]);
  const [profileId, setProfileId] = useState("");
  const [error, setError] = useState("");
  const [includeSensitive, setIncludeSensitive] = useState(false);

  useEffect(() => {
    let alive = true;
    const q = profileId ? `?profile_id=${encodeURIComponent(profileId)}` : "";
    Promise.all([api<any>(`/reports/exposure${q}`), api<any[]>("/profiles")])
      .then(([res, profs]) => {
        if (alive) {
          setReport(res);
          setProfilesList(profs || []);
          setError("");
        }
      })
      .catch((e) => {
        if (alive) setError(e.message || "Failed to load exposure report");
      });
    return () => {
      alive = false;
    };
  }, [tick, profileId]);

  if (error) return <p role="alert">{error}</p>;
  if (!report) return <p>Loading exposure report…</p>;

  const categories: ObservedCategoryItem[] = report.observed_categories || [];
  const maxCat = Math.max(1, ...categories.map((c) => c.total || 0));
  const exposures: any[] = report.exposures || [];
  const breaches: any[] = report.breaches || [];
  const accounts: any[] = report.accounts || [];
  const reappearances: any[] = report.reappearances || [];
  const timeline: any[] = report.timeline || [];

  function exportHref(format: "json" | "csv") {
    const params = new URLSearchParams({
      format,
      include_sensitive: includeSensitive ? "true" : "false",
      confirm_sensitive: includeSensitive ? "true" : "false",
    });
    if (profileId) params.set("profile_id", profileId);
    return `/api/v1/reports/exposure/export?${params.toString()}`;
  }

  return (
    <div>
      <div className="panel steel">
        <div className="row-between">
          <div>
            <h2>Personal Data Exposure Report</h2>
            <p className="muted" style={{ marginTop: 4 }}>
              {report.provenance_notice}
            </p>
          </div>
          <div className="actions wrap no-print" style={{ marginTop: 0 }}>
            {profilesList.length > 0 && (
              <select
                aria-label="Filter report by profile"
                value={profileId}
                onChange={(e) => setProfileId(e.target.value)}
              >
                <option value="">All profiles</option>
                {profilesList.map((p) => (
                  <option key={p.id} value={String(p.id)}>
                    {p.name}
                  </option>
                ))}
              </select>
            )}
            <button
              type="button"
              className="button secondary"
              onClick={() => window.print()}
            >
              Print Report
            </button>
            <a
              className="button secondary"
              href="/api/v1/reports/export?format=csv"
              download="kitpro-request-ledger.csv"
            >
              Request Ledger CSV
            </a>
            <a
              className="button secondary"
              href={exportHref("json")}
              download="kitpro-exposure-report.json"
            >
              Export {includeSensitive ? "Full" : "Redacted"} JSON
            </a>
            <a
              className="button"
              href={exportHref("csv")}
              download="kitpro-exposure-report.csv"
            >
              Export {includeSensitive ? "Full" : "Redacted"} CSV
            </a>
          </div>
        </div>
        <label
          className="chip-check no-print"
          style={{ marginTop: 12, display: "inline-flex" }}
        >
          <input
            type="checkbox"
            checked={includeSensitive}
            onChange={(e) => setIncludeSensitive(e.target.checked)}
          />
          <span>
            I authorize including sensitive personal identifiers (account
            aliases & notes) in exported files (redacted by default)
          </span>
        </label>
      </div>

      <div className="footprint-kpis">
        <div className="kpi-card">
          <span className="kpi-card-label">Broker Exposures Recorded</span>
          <strong className="kpi-card-value">{exposures.length}</strong>
          <span className="kpi-card-sub">
            {reappearances.length} with reappearance or repeat attempts
          </span>
        </div>
        <div className="kpi-card warning">
          <span className="kpi-card-label">Breach Incidents</span>
          <strong className="kpi-card-value">{breaches.length}</strong>
          <span className="kpi-card-sub">
            {breaches.filter((b) => b.status === "open").length} currently open
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-card-label">Online Accounts Tracked</span>
          <strong className="kpi-card-value">{accounts.length}</strong>
          <span className="kpi-card-sub">
            {
              accounts.filter(
                (a) =>
                  a.activity_status === "closed" ||
                  a.activity_status === "data_deleted",
              ).length
            }{" "}
            closed / deleted
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-card-label">Discovery Coverage</span>
          <strong className="kpi-card-value">
            {report.discovery_coverage?.investigated_brokers ?? 0}/
            {report.discovery_coverage?.active_brokers ?? 0}
          </strong>
          <span className="kpi-card-sub">
            {report.unknown_credential_breaches ?? 0} breach(es) with unknown
            credential status
          </span>
        </div>
      </div>

      <div className="two-col">
        <section className="panel">
          <h2>Observed Exposure by Data Category</h2>
          <div className="bar-chart">
            {categories.map((cat) => {
              const pct = Math.round((cat.total / maxCat) * 100);
              return (
                <div key={cat.category} className="bar-row">
                  <span className="bar-label">{cat.label}</span>
                  <div className="bar-track">
                    {cat.total > 0 && (
                      <div
                        className="bar-fill"
                        style={{ width: `${Math.max(4, pct)}%` }}
                      />
                    )}
                  </div>
                  <span className="bar-count">{cat.total}</span>
                </div>
              );
            })}
          </div>
        </section>

        <section className="panel">
          <h2>Recent Exposure & Verification Timeline</h2>
          {timeline.length === 0 ? (
            <div className="empty" style={{ marginTop: 12 }}>
              No exposure verification events recorded yet.
            </div>
          ) : (
            <div className="action-list">
              {timeline.slice(0, 8).map((ev) => (
                <div key={ev.id} className="action-item">
                  <div className="action-item-body">
                    <div className="action-item-title">
                      {ev.broker_name} — {ev.new_status}
                    </div>
                    <div className="action-item-detail">
                      {ev.event_type} · {ev.created_at?.slice(0, 10)}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {breaches.length > 0 && (
        <section className="panel">
          <h2>Recorded Breach Incidents &amp; Remediation Progress</h2>
          <div className="table-wrap" style={{ marginTop: 12 }}>
            <table>
              <thead>
                <tr>
                  <th>Service / Incident</th>
                  <th>Source</th>
                  <th>Credential Exposure</th>
                  <th>Status</th>
                  <th>Checklist</th>
                </tr>
              </thead>
              <tbody>
                {breaches.map((b: any) => (
                  <tr key={b.id}>
                    <td>
                      <strong>{b.affected_service || b.breach_name}</strong>
                      {b.breach_date ? ` (${b.breach_date})` : ""}
                    </td>
                    <td>{b.source}</td>
                    <td>{b.credential_exposure || "unknown"}</td>
                    <td>{b.status}</td>
                    <td>
                      {b.remediation_total
                        ? `${b.remediation_completed ?? 0}/${b.remediation_total}`
                        : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <section className="panel">
        <h2>Removal Request Progress by Profile</h2>
        {report.profiles?.length === 0 ? (
          <div className="empty" style={{ marginTop: 12 }}>
            No profiles created yet.
          </div>
        ) : (
          <div className="table-wrap" style={{ marginTop: 12 }}>
            <table>
              <thead>
                <tr>
                  <th>Profile</th>
                  <th>Jurisdiction</th>
                  <th>Total Requests</th>
                  <th>Confirmed Removals</th>
                </tr>
              </thead>
              <tbody>
                {(report.profiles || []).map((p: any) => (
                  <tr key={p.id}>
                    <td>{p.name}</td>
                    <td>{p.place}</td>
                    <td>{p.requests}</td>
                    <td>{p.confirmed}</td>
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
