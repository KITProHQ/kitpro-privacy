import { useEffect, useMemo, useState } from "react";
import { BreachIncident, EXPOSURE_CATEGORIES, api } from "./api";
import BreachDetailPanel from "./BreachDetailPanel";

const CRED_BADGE_LABELS: Record<string, { label: string; cls: string }> = {
  plaintext_or_weak: { label: "Weak/Plaintext Passwords", cls: "danger" },
  hashed_or_encrypted: { label: "Hashed Passwords", cls: "warning" },
  passwords_reported: { label: "Passwords Reported", cls: "danger" },
  no_passwords_reported: { label: "No Passwords Listed", cls: "neutral" },
  unknown: { label: "Credential Status Unknown", cls: "unknown" },
};

const ORG_BADGE_LABELS: Record<string, string> = {
  data_broker: "Data Broker",
  people_search: "People Search",
  data_aggregator: "Data Aggregator",
  credential_collection: "Credential Collection",
  scraped_dataset: "Scraped Dataset",
  online_service: "Online Service",
  social_media: "Social Media",
  retailer: "Retailer",
  financial_service: "Financial",
  public_directory: "Public Directory",
  breach_provider: "Breach Provider",
  unknown: "Unclassified Org",
};

export default function BreachesPage({
  tick,
  action,
  onNavigateSettings,
  onNavigate,
}: {
  tick: number;
  action: (fn: () => Promise<void>, message?: string) => Promise<void>;
  onNavigateSettings: () => void;
  onNavigate?: (page: string) => void;
}) {
  const [profiles, setProfiles] = useState<any[]>([]);
  const [incidents, setIncidents] = useState<BreachIncident[]>([]);
  const [hibpStatus, setHibpStatus] = useState<{
    configured: boolean;
    source: string;
  }>({ configured: false, source: "none" });
  const [error, setError] = useState("");
  const [localTick, setLocalTick] = useState(0);

  // Filters
  const [searchQuery, setSearchQuery] = useState("");
  const [filterProfileId, setFilterProfileId] = useState<string>("");
  const [filterStatus, setFilterStatus] = useState<string>("");
  const [filterCred, setFilterCred] = useState<string>("");
  const [filterSource, setFilterSource] = useState<string>("");
  const [filterOrgType, setFilterOrgType] = useState<string>("");

  // Expanded incident IDs
  const [expandedIds, setExpandedIds] = useState<number[]>([]);

  // External breach check state
  const [checkProfileId, setCheckProfileId] = useState<number>(0);
  const [checkSource, setCheckSource] = useState<"xposedornot" | "hibp">(
    "xposedornot",
  );
  const [preview, setPreview] = useState<any>(null);
  const [approvedDisclosure, setApprovedDisclosure] = useState(false);

  // Manual breach record form
  const [manualOpen, setManualOpen] = useState(false);
  const [breachName, setBreachName] = useState("");
  const [breachDomain, setBreachDomain] = useState("");
  const [breachDate, setBreachDate] = useState("");
  const [description, setDescription] = useState("");
  const [remediationNotes, setRemediationNotes] = useState("");
  const [selectedCategories, setSelectedCategories] = useState<string[]>([
    "email",
  ]);

  useEffect(() => {
    let alive = true;
    Promise.all([
      api<any[]>("/profiles"),
      api<BreachIncident[]>("/breaches"),
      api<{ configured: boolean; source: string }>("/integrations/hibp-key"),
    ])
      .then(([p, b, h]) => {
        if (!alive) return;
        setProfiles(p);
        setIncidents(b);
        setHibpStatus(h);
        if (p.length && !checkProfileId) {
          setCheckProfileId(p[0].id);
        }
        setError("");
      })
      .catch((e) => {
        if (alive) setError(e.message || "Failed to load breach data");
      });
    return () => {
      alive = false;
    };
  }, [tick, localTick]);

  function toggleCategory(cat: string) {
    setSelectedCategories((prev) =>
      prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat],
    );
  }

  function toggleExpanded(id: number) {
    setExpandedIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    );
  }

  const filteredIncidents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return incidents.filter((inc) => {
      if (filterProfileId && String(inc.profile_id) !== filterProfileId) {
        return false;
      }
      if (filterStatus && inc.status !== filterStatus) return false;
      if (
        filterCred &&
        (inc.credential_exposure || "unknown") !== filterCred
      ) {
        return false;
      }
      if (filterSource && inc.source !== filterSource) return false;
      if (
        filterOrgType &&
        (inc.organization_type || "unknown") !== filterOrgType
      ) {
        return false;
      }
      if (q) {
        const hay = [
          inc.breach_name,
          inc.affected_service,
          inc.breach_domain,
          inc.description,
          ...(inc.raw_data_classes || inc.data_classes || []),
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [
    incidents,
    searchQuery,
    filterProfileId,
    filterStatus,
    filterCred,
    filterSource,
    filterOrgType,
  ]);

  const metrics = useMemo(() => {
    let openCount = 0;
    let credCount = 0;
    let unknownCredCount = 0;
    let stepsDone = 0;
    let stepsTotal = 0;
    let linkedCount = 0;
    for (const inc of incidents) {
      if (inc.status === "open" || inc.status === "in_progress") openCount++;
      const c = inc.credential_exposure || "unknown";
      if (
        c === "plaintext_or_weak" ||
        c === "hashed_or_encrypted" ||
        c === "passwords_reported"
      ) {
        credCount++;
      } else if (c === "unknown") {
        unknownCredCount++;
      }
      stepsDone += inc.remediation_summary?.completed || 0;
      stepsTotal += inc.remediation_summary?.total || 0;
      linkedCount += inc.linked_accounts_count || 0;
    }
    return {
      openCount,
      credCount,
      unknownCredCount,
      stepsDone,
      stepsTotal,
      linkedCount,
    };
  }, [incidents]);

  return (
    <div>
      {error && (
        <div role="alert" className="alert error">
          {error}
        </div>
      )}

      <div className="panel steel">
        <div className="row-between">
          <div>
            <h2>Breach Intelligence &amp; Guided Remediation</h2>
            <p className="muted" style={{ marginTop: 6, marginBottom: 0 }}>
              KITPro Privacy checks public breach metadata (incident name, date,
              and reported data categories). It never downloads stolen databases
              or retrieves leaked passwords. Source reports describe the overall
              breach, not proof that every listed category applied to you.
              Securing your accounts protects you going forward; it does not
              delete historical breach records.
            </p>
          </div>
          <div className="actions wrap" style={{ marginTop: 0 }}>
            <button
              type="button"
              className="button secondary"
              disabled={incidents.length === 0}
              onClick={() =>
                action(async () => {
                  await api("/breaches/enrich-all", "POST", {});
                  setLocalTick((t) => t + 1);
                }, "Background metadata enrichment queued")
              }
            >
              Refresh Public Metadata
            </button>
            {onNavigate && (
              <button
                type="button"
                className="button secondary"
                onClick={() => onNavigate("Automation")}
              >
                Recurring Schedules
              </button>
            )}
          </div>
        </div>
      </div>

      <div className="footprint-kpis" aria-label="Breach summary metrics">
        <div className="kpi-card">
          <span className="kpi-card-label">Recorded Incidents</span>
          <strong className="kpi-card-value">{incidents.length}</strong>
          <span className="kpi-card-sub">
            Across {profiles.length} privacy profile(s)
          </span>
        </div>
        <div className="kpi-card warning">
          <span className="kpi-card-label">Unresolved Incidents</span>
          <strong className="kpi-card-value">{metrics.openCount}</strong>
          <span className="kpi-card-sub">Open or in progress</span>
        </div>
        <div className="kpi-card danger">
          <span className="kpi-card-label">Credential Exposure</span>
          <strong className="kpi-card-value">{metrics.credCount}</strong>
          <span className="kpi-card-sub">
            Incidents reporting passwords or auth tokens
          </span>
        </div>
        <div
          className={`kpi-card ${metrics.unknownCredCount > 0 ? "warning" : ""}`}
        >
          <span className="kpi-card-label">Credential Status Unknown</span>
          <strong className="kpi-card-value">{metrics.unknownCredCount}</strong>
          <span className="kpi-card-sub">
            Incomplete metadata (not proven clean)
          </span>
        </div>
        <div className="kpi-card success">
          <span className="kpi-card-label">Remediation Progress</span>
          <strong className="kpi-card-value">
            {metrics.stepsDone}/{metrics.stepsTotal}
          </strong>
          <span className="kpi-card-sub">
            User-reported checklist steps completed
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-card-label">Linked Accounts</span>
          <strong className="kpi-card-value">{metrics.linkedCount}</strong>
          <span className="kpi-card-sub">
            Confirmed in Online Accounts inventory
          </span>
        </div>
      </div>

      <div className="two-col">
        <section className="panel">
          <h2>Run Approved Email Breach Check</h2>
          <p className="muted">
            Preview the exact email address and destination before transmitting
            anything externally.
          </p>
          <div className="form-grid" style={{ marginTop: 12 }}>
            <label>
              Privacy Profile
              <select
                value={checkProfileId}
                onChange={(e) => {
                  setCheckProfileId(Number(e.target.value));
                  setPreview(null);
                  setApprovedDisclosure(false);
                }}
              >
                {profiles.length === 0 && <option value={0}>No profiles</option>}
                {profiles.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.email})
                  </option>
                ))}
              </select>
            </label>
            <label>
              Breach Metadata Source
              <select
                value={checkSource}
                onChange={(e) => {
                  setCheckSource(e.target.value as "xposedornot" | "hibp");
                  setPreview(null);
                  setApprovedDisclosure(false);
                }}
              >
                <option value="xposedornot">
                  XposedOrNot (Free keyless public metadata)
                </option>
                <option value="hibp">
                  Have I Been Pwned API v3 (
                  {hibpStatus.configured
                    ? "Key configured"
                    : "Requires API key in Settings"}
                  )
                </option>
              </select>
            </label>
          </div>
          <div className="actions wrap">
            <button
              type="button"
              className="button"
              disabled={!checkProfileId}
              onClick={() =>
                action(async () => {
                  const res = await api("/breaches/check-preview", "POST", {
                    profile_id: checkProfileId,
                    source: checkSource,
                  });
                  setPreview(res);
                  setApprovedDisclosure(false);
                })
              }
            >
              Preview Disclosure
            </button>
            {!hibpStatus.configured && (
              <button
                type="button"
                className="button secondary"
                onClick={onNavigateSettings}
              >
                Configure HIBP Key
              </button>
            )}
          </div>

          {preview && (
            <div className="panel" style={{ marginTop: 14, marginBottom: 0 }}>
              <h3>Disclosure Preview</h3>
              <p className="muted" style={{ marginTop: 4 }}>
                <strong>Provider:</strong> {preview.provider_label}
                <br />
                <strong>Destination:</strong>{" "}
                <code>{preview.destination_url}</code>
                <br />
                <strong>Disclosed Email:</strong>{" "}
                <code>{preview.disclosed_values?.email}</code>
              </p>
              <p className="muted" style={{ marginTop: 6 }}>
                {preview.caveat}
              </p>
              {!preview.ready ? (
                <div className="alert warning" style={{ marginTop: 10 }}>
                  {preview.blocker}
                </div>
              ) : (
                <>
                  <label className="chip-check" style={{ marginTop: 10 }}>
                    <input
                      type="checkbox"
                      checked={approvedDisclosure}
                      onChange={(e) => setApprovedDisclosure(e.target.checked)}
                    />
                    <span>
                      I authorize transmitting this email address to{" "}
                      {preview.provider_label}.
                    </span>
                  </label>
                  <div className="actions">
                    <button
                      type="button"
                      className="button"
                      disabled={!approvedDisclosure}
                      onClick={() =>
                        action(async () => {
                          const res = await api(
                            "/breaches/check-execute",
                            "POST",
                            {
                              profile_id: checkProfileId,
                              source: checkSource,
                              approved_disclosure: true,
                            },
                          );
                          setPreview(null);
                          setApprovedDisclosure(false);
                          setLocalTick((t) => t + 1);
                          return res.note;
                        }, "Breach check completed")
                      }
                    >
                      Execute Breach Check
                    </button>
                  </div>
                </>
              )}
            </div>
          )}
        </section>

        <section className="panel">
          <div className="row-between">
            <div>
              <h2>Record Breach Notification Manually</h2>
              <p className="muted">
                Log vendor breach letters, state notices, or password-manager
                alerts offline without external lookups.
              </p>
            </div>
            <button
              type="button"
              className="button secondary"
              onClick={() => setManualOpen((v) => !v)}
            >
              {manualOpen ? "Close" : "Add Manual Record"}
            </button>
          </div>
          {manualOpen && (
            <form
              style={{ marginTop: 12 }}
              onSubmit={(e) => {
                e.preventDefault();
                action(async () => {
                  await api("/breaches", "POST", {
                    profile_id: checkProfileId,
                    breach_name: breachName,
                    breach_domain: breachDomain,
                    breach_date: breachDate,
                    data_classes: selectedCategories,
                    description,
                    remediation_notes: remediationNotes,
                    status: "open",
                  });
                  setBreachName("");
                  setBreachDomain("");
                  setBreachDate("");
                  setDescription("");
                  setRemediationNotes("");
                  setManualOpen(false);
                  setLocalTick((t) => t + 1);
                }, "Breach incident recorded");
              }}
            >
              <div className="form-grid">
                <label>
                  Incident / Service Name
                  <input
                    required
                    value={breachName}
                    onChange={(e) => setBreachName(e.target.value)}
                    placeholder="e.g. Example Retail 2025 Notice"
                  />
                </label>
                <label>
                  Domain (optional)
                  <input
                    value={breachDomain}
                    onChange={(e) => setBreachDomain(e.target.value)}
                    placeholder="example.com"
                  />
                </label>
                <label>
                  Breach Date (optional)
                  <input
                    value={breachDate}
                    onChange={(e) => setBreachDate(e.target.value)}
                    placeholder="2025-02-14"
                  />
                </label>
              </div>
              <div style={{ marginTop: 10 }}>
                <span className="muted">Exposed data categories:</span>
                <div className="category-chips">
                  {EXPOSURE_CATEGORIES.map((cat) => (
                    <label key={cat.id} className="chip-check">
                      <input
                        type="checkbox"
                        checked={selectedCategories.includes(cat.id)}
                        onChange={() => toggleCategory(cat.id)}
                      />
                      <span>{cat.label}</span>
                    </label>
                  ))}
                </div>
              </div>
              <label style={{ marginTop: 10, display: "block" }}>
                Summary / Notice Details (encrypted)
                <textarea
                  rows={2}
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                />
              </label>
              <label style={{ marginTop: 10, display: "block" }}>
                Remediation Notes (encrypted)
                <textarea
                  rows={2}
                  value={remediationNotes}
                  onChange={(e) => setRemediationNotes(e.target.value)}
                  placeholder="Optional — leave blank for default guidance"
                />
              </label>
              <div className="actions">
                <button
                  type="submit"
                  className="button"
                  disabled={!checkProfileId || !breachName.trim()}
                >
                  Save Breach Incident
                </button>
              </div>
            </form>
          )}
        </section>
      </div>

      <section className="panel">
        <div className="row-between">
          <h2>
            Recorded Breach Incidents ({filteredIncidents.length}
            {filteredIncidents.length !== incidents.length
              ? ` of ${incidents.length}`
              : ""}
            )
          </h2>
        </div>

        <div className="breach-filter-bar" aria-label="Filter breach incidents">
          <input
            aria-label="Search breach incidents"
            placeholder="Search service, domain, or data type…"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
          {profiles.length > 1 && (
            <select
              aria-label="Filter by profile"
              value={filterProfileId}
              onChange={(e) => setFilterProfileId(e.target.value)}
            >
              <option value="">All profiles</option>
              {profiles.map((p) => (
                <option key={p.id} value={String(p.id)}>
                  {p.name}
                </option>
              ))}
            </select>
          )}
          <select
            aria-label="Filter by status"
            value={filterStatus}
            onChange={(e) => setFilterStatus(e.target.value)}
          >
            <option value="">All statuses</option>
            <option value="open">Open</option>
            <option value="in_progress">In Progress</option>
            <option value="resolved">Resolved</option>
            <option value="dismissed">Dismissed</option>
          </select>
          <select
            aria-label="Filter by credential exposure"
            value={filterCred}
            onChange={(e) => setFilterCred(e.target.value)}
          >
            <option value="">All credential states</option>
            <option value="plaintext_or_weak">Plaintext / Weak Passwords</option>
            <option value="hashed_or_encrypted">Hashed / Encrypted</option>
            <option value="passwords_reported">Passwords Reported</option>
            <option value="no_passwords_reported">No Passwords Listed</option>
            <option value="unknown">Unknown</option>
          </select>
          <select
            aria-label="Filter by source"
            value={filterSource}
            onChange={(e) => setFilterSource(e.target.value)}
          >
            <option value="">All sources</option>
            <option value="xposedornot">XposedOrNot</option>
            <option value="hibp">HIBP</option>
            <option value="manual">Manual</option>
          </select>
          <select
            aria-label="Filter by organization type"
            value={filterOrgType}
            onChange={(e) => setFilterOrgType(e.target.value)}
          >
            <option value="">All organization types</option>
            <option value="data_broker">Data Broker</option>
            <option value="people_search">People Search</option>
            <option value="data_aggregator">Data Aggregator</option>
            <option value="credential_collection">Credential Collection</option>
            <option value="scraped_dataset">Scraped Dataset</option>
            <option value="online_service">Online Service</option>
            <option value="social_media">Social Media</option>
            <option value="retailer">Retailer</option>
            <option value="financial_service">Financial</option>
            <option value="unknown">Unclassified</option>
          </select>
        </div>

        {filteredIncidents.length === 0 ? (
          <div className="empty" style={{ marginTop: 12 }}>
            {incidents.length === 0
              ? "No breach incidents recorded yet. Run an approved email check or log a breach notice manually."
              : "No breach incidents match your current filters."}
          </div>
        ) : (
          <div className="action-list">
            {filteredIncidents.map((inc) => {
              const isExpanded = expandedIds.includes(inc.id);
              const cred =
                CRED_BADGE_LABELS[inc.credential_exposure || "unknown"] ||
                CRED_BADGE_LABELS.unknown;
              const rem = inc.remediation_summary;
              return (
                <div key={inc.id} className="panel breach-card">
                  <div className="row-between">
                    <div className="breach-card-summary">
                      <div className="breach-card-title-row">
                        <strong>
                          {inc.affected_service || inc.breach_name}
                        </strong>
                        <span className="pill">{inc.source}</span>
                        <span className="pill">
                          {ORG_BADGE_LABELS[inc.organization_type || "unknown"] ||
                            inc.organization_type}
                        </span>
                        <span className={`cred-badge ${cred.cls}`}>
                          {cred.label}
                        </span>
                        {inc.enrichment_status === "pending" && (
                          <span className="pill">Incomplete metadata</span>
                        )}
                        {(inc.matched_brokers?.length || 0) > 0 && (
                          <span className="pill">
                            Broker match ({inc.matched_brokers?.length})
                          </span>
                        )}
                        {rem && rem.total > 0 && (
                          <span className="pill">
                            Checklist {rem.completed}/{rem.total}
                          </span>
                        )}
                        {(inc.linked_accounts_count || 0) > 0 && (
                          <span className="pill success">
                            {inc.linked_accounts_count} linked account(s)
                          </span>
                        )}
                        {(inc.suggested_accounts_count || 0) > 0 && (
                          <span className="pill">
                            {inc.suggested_accounts_count} suggested link
                          </span>
                        )}
                        {(inc.overlap_count || 0) > 0 && (
                          <span className="pill">
                            Also reported by another source
                          </span>
                        )}
                      </div>
                      <div className="muted" style={{ marginTop: 4, fontSize: 13 }}>
                        {inc.breach_domain ? `${inc.breach_domain} · ` : ""}
                        {inc.breach_date
                          ? `Incident ${inc.breach_date}`
                          : "Date unreported"}
                        {inc.profile_name ? ` · ${inc.profile_name}` : ""}
                        {inc.last_seen_at
                          ? ` · Last checked ${inc.last_seen_at.slice(0, 10)}`
                          : ""}
                      </div>
                    </div>
                    <div className="actions wrap" style={{ marginTop: 0 }}>
                      <button
                        type="button"
                        className="button secondary"
                        aria-expanded={isExpanded}
                        onClick={() => toggleExpanded(inc.id)}
                      >
                        {isExpanded ? "Hide Details" : "Inspect & Remediate"}
                      </button>
                      <select
                        aria-label={`Status for ${inc.breach_name}`}
                        value={inc.status}
                        onChange={(e) =>
                          action(async () => {
                            await api(`/breaches/${inc.id}`, "PUT", {
                              status: e.target.value,
                            });
                            setLocalTick((t) => t + 1);
                          }, "Breach status updated")
                        }
                      >
                        <option value="open">Open</option>
                        <option value="in_progress">In Progress</option>
                        <option value="resolved">Resolved</option>
                        <option value="dismissed">Dismissed</option>
                      </select>
                      <button
                        type="button"
                        className="button secondary"
                        onClick={() =>
                          action(async () => {
                            await api(`/breaches/${inc.id}`, "DELETE");
                            setLocalTick((t) => t + 1);
                          }, "Breach incident removed")
                        }
                      >
                        Delete
                      </button>
                    </div>
                  </div>
                  {inc.data_classes?.length > 0 && (
                    <div className="category-chips" style={{ marginTop: 8 }}>
                      {inc.data_classes.map((dc) => (
                        <span key={dc} className="pill">
                          {dc}
                        </span>
                      ))}
                    </div>
                  )}
                  {isExpanded && (
                    <BreachDetailPanel
                      breachId={inc.id}
                      tick={tick + localTick}
                      action={action}
                      onNavigate={onNavigate}
                      onUpdated={() => setLocalTick((t) => t + 1)}
                    />
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
