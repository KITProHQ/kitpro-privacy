import { useEffect, useState } from "react";
import { ExternalLink, Search } from "lucide-react";
import { EXPOSURE_CATEGORIES, api } from "./api";
import AutoDiscoveryPanel from "./AutoDiscoveryPanel";
import CustomExposuresPanel from "./CustomExposuresPanel";
import DiscoverySessionPanel from "./DiscoverySessionPanel";
import HelpTip from "./HelpTip";
import {
  DISCOVERY_CAPABILITY_LABELS,
  EXPOSURE_STATUS_INFO,
  exposureStatusInfo,
} from "./status";
import { AutomationStatusSnapshot } from "./LedgerPrimitives";

export default function DiscoveryPage({
  tick,
  action,
  onNavigateRequests,
  onNavigateDirectory,
  onNavigateCampaigns,
  automationStatus,
  onResumeAutomation,
  onNavigateAutomation,
}: {
  tick: number;
  action: (fn: () => Promise<any>, message?: string) => Promise<void>;
  onNavigateRequests: () => void;
  onNavigateDirectory: () => void;
  onNavigateCampaigns?: () => void;
  automationStatus?: AutomationStatusSnapshot | null;
  onResumeAutomation?: () => Promise<void>;
  onNavigateAutomation?: () => void;
}) {
  const [profiles, setProfiles] = useState<any[] | null>(null);
  const [profileId, setProfileId] = useState("");
  const [activeTab, setActiveTab] = useState<
    "all" | "auto" | "sessions" | "custom" | "ledger"
  >("all");
  const [statusFilter, setStatusFilter] = useState("");
  const [summary, setSummary] = useState<any | null>(null);
  const [exposures, setExposures] = useState<any[] | null>(null);
  const [selectedExp, setSelectedExp] = useState<any | null>(null);

  const [brokerSearch, setBrokerSearch] = useState("");
  const [brokers, setBrokers] = useState<any[]>([]);
  const [brokerId, setBrokerId] = useState("");
  const [lookupPreview, setLookupPreview] = useState<any | null>(null);
  const [lookupApproved, setLookupApproved] = useState(false);

  const [manualStatus, setManualStatus] = useState("possible_match");
  const [sourceUrl, setSourceUrl] = useState("");
  const [evidenceNotes, setEvidenceNotes] = useState("");
  const [recheckDays, setRecheckDays] = useState("30");
  const [exposedCategories, setExposedCategories] = useState<string[]>([
    "name",
  ]);
  const [adaptersList, setAdaptersList] = useState<any[]>([]);
  const [usernameInput, setUsernameInput] = useState("");
  const [usernamePreview, setUsernamePreview] = useState<any | null>(null);

  const [verifyOutcome, setVerifyOutcome] = useState("listing_still_present");
  const [verifyUrl, setVerifyUrl] = useState("");
  const [verifyNotes, setVerifyNotes] = useState("");
  const [verifyDays, setVerifyDays] = useState("30");

  useEffect(() => {
    api<any>("/discovery/adapters")
      .then((res) => setAdaptersList(res.adapters || []))
      .catch(() => setAdaptersList([]));
  }, [tick]);

  useEffect(() => {
    api<any[]>("/profiles")
      .then((list) => {
        setProfiles(list);
        if (list.length > 0 && !profileId) {
          setProfileId(String(list[0].id));
        }
      })
      .catch(() => setProfiles([]));
  }, [tick, profileId]);

  useEffect(() => {
    const q = profileId ? `?profile_id=${encodeURIComponent(profileId)}` : "";
    api<any>(`/discovery/summary${q}`)
      .then(setSummary)
      .catch(() => {});
    const expQ = new URLSearchParams();
    if (profileId) expQ.set("profile_id", profileId);
    if (statusFilter) expQ.set("status", statusFilter);
    const expQuery = expQ.toString() ? `?${expQ.toString()}` : "";
    api<any[]>(`/exposures${expQuery}`)
      .then(setExposures)
      .catch(() => setExposures([]));
  }, [profileId, statusFilter, tick]);

  useEffect(() => {
    const q = new URLSearchParams();
    if (brokerSearch) q.set("q", brokerSearch);
    if (profileId) q.set("profile_id", profileId);
    api<any[]>(`/brokers?${q.toString()}`)
      .then((list) => {
        setBrokers(list.slice(0, 60));
        if (list.length && !list.some((b) => b.id === brokerId)) {
          setBrokerId(list[0].id);
          setLookupPreview(null);
          setLookupApproved(false);
        }
      })
      .catch(() => setBrokers([]));
  }, [brokerSearch, profileId, tick, brokerId]);

  const loadDetail = async (id: number) => {
    try {
      setSelectedExp(await api<any>(`/exposures/${id}`));
    } catch {
      setSelectedExp(null);
    }
  };

  const chosenBroker = brokers.find((b) => b.id === brokerId);

  return (
    <>
      <section className="panel steel">
        <div className="response-head">
          <div>
            <h2>
              Discovery overview{" "}
              <HelpTip label="About privacy discovery">
                Discovery checks whether a broker already holds your data before
                you send a removal request. Metrics reflect recorded evidence
                only—never guessed exposure scores.
              </HelpTip>
            </h2>
            <p className="muted" style={{ marginBottom: 0 }}>
              Investigate potential exposure first so you do not disclose personal
              details to brokers that have no record of you.
            </p>
          </div>
          <div className="actions" style={{ marginTop: 0 }}>
            <label style={{ marginBottom: 0, minWidth: 200 }}>
              <select
                aria-label="Discovery profile"
                value={profileId}
                onChange={(e) => {
                  setProfileId(e.target.value);
                  setSelectedExp(null);
                  setLookupPreview(null);
                }}
              >
                <option value="">All profiles</option>
                {profiles?.map((p) => (
                  <option key={p.id} value={String(p.id)}>
                    {p.name}
                  </option>
                ))}
              </select>
            </label>
            <button
              type="button"
              className="button secondary"
              onClick={onNavigateDirectory}
            >
              Open Broker Directory
            </button>
          </div>
        </div>
        {summary && (
          <div className="metrics" style={{ marginTop: 14, marginBottom: 0 }}>
            <div className="metric">
              <span>Confirmed exposures</span>
              <strong>{summary.confirmed_exposure}</strong>
            </div>
            <div className="metric">
              <span>Possible matches</span>
              <strong>{summary.possible_match}</strong>
            </div>
            <div className="metric">
              <span>Brokers investigated</span>
              <strong>{summary.investigated}</strong>
            </div>
            <div className="metric">
              <span>No public match</span>
              <strong>{summary.no_public_match}</strong>
            </div>
            <div className="metric">
              <span>Without public lookup</span>
              <strong>{summary.unsupported_discovery}</strong>
            </div>
            <div className="metric">
              <span>Confirmed needing action</span>
              <strong>{summary.confirmed_requiring_action}</strong>
            </div>
            <div className="metric">
              <span>Due rechecks</span>
              <strong>{summary.due_rechecks}</strong>
            </div>
          </div>
        )}
        <div
          className="tab-bar"
          role="tablist"
          aria-label="Discovery views"
          style={{ marginTop: 14 }}
        >
          {(
            [
              ["all", "All Discovery"],
              ["auto", "Automatic Scan"],
              ["sessions", "Broker Sessions"],
              ["custom", "Custom Sources"],
              ["ledger", "Exposure Ledger"],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={activeTab === key}
              className={`tab-btn${activeTab === key ? " active" : ""}`}
              onClick={() => setActiveTab(key)}
            >
              {label}
            </button>
          ))}
        </div>
      </section>

      {(activeTab === "all" || activeTab === "auto") && (
        <AutoDiscoveryPanel
          profileId={profileId}
          tick={tick}
          action={action}
          automationStatus={automationStatus}
          onResumeAutomation={onResumeAutomation}
          onNavigateAutomation={onNavigateAutomation}
        />
      )}

      {(activeTab === "all" || activeTab === "sessions") && (
        <DiscoverySessionPanel
          profileId={profileId}
          tick={tick}
          action={action}
          onNavigateCampaigns={onNavigateCampaigns}
        />
      )}

      {(activeTab === "all" || activeTab === "custom") && (
        <CustomExposuresPanel
          profileId={profileId}
          tick={tick}
          action={action}
        />
      )}

      {(activeTab === "all" || activeTab === "ledger") && (
      <details open style={{ marginTop: 16 }}>
        <summary className="panel" style={{ cursor: "pointer", marginBottom: 12 }}>
          <strong>Individual broker lookup &amp; manual evidence (standalone)</strong>
        </summary>
        <div className="two-col">
        <section className="panel">
          <h2>Investigate a broker</h2>
          <p className="muted">
            Preview what a lookup would disclose before opening a broker page or
            running a controlled check. Failed or unavailable checks never prove
            a broker lacks your data.
          </p>
          <label className="search" style={{ marginBottom: 10 }}>
            <Search size={16} aria-hidden="true" />
            <input
              aria-label="Filter discovery brokers"
              placeholder="Filter imported broker contacts"
              value={brokerSearch}
              onChange={(e) => setBrokerSearch(e.target.value)}
            />
          </label>
          <label>
            Broker
            <select
              aria-label="Discovery broker"
              value={brokerId}
              onChange={(e) => {
                setBrokerId(e.target.value);
                setLookupPreview(null);
                setLookupApproved(false);
              }}
            >
              {brokers.map((b) => (
                <option key={b.id} value={b.id}>
                  {b.name} —{" "}
                  {DISCOVERY_CAPABILITY_LABELS[b.discovery_capability] ||
                    b.discovery_capability}
                </option>
              ))}
            </select>
          </label>
          {chosenBroker && (
            <p className="status-guidance">
              <strong>
                {DISCOVERY_CAPABILITY_LABELS[chosenBroker.discovery_capability]}:
              </strong>{" "}
              {chosenBroker.discovery_note}
            </p>
          )}
          <div className="actions wrap">
            <button
              type="button"
              className="button secondary"
              disabled={!profileId || !brokerId}
              onClick={async () => {
                const res = await api<any>("/discovery/lookup-preview", "POST", {
                  profile_id: Number(profileId),
                  broker_id: brokerId,
                });
                setLookupPreview(res);
                setLookupApproved(false);
              }}
            >
              Preview lookup disclosure
            </button>
            {chosenBroker?.lookup_url && (
              <a
                className="button secondary"
                href={chosenBroker.lookup_url}
                target="_blank"
                rel="noreferrer"
              >
                Open lookup page <ExternalLink size={14} aria-hidden="true" />
              </a>
            )}
          </div>
          {lookupPreview && (
            <div className="disclosure-box panel steel" style={{ marginTop: 12 }}>
              <p role="note" className="warning">
                <strong>External search warning:</strong>{" "}
                {lookupPreview.warning}
              </p>
              <dl className="disclosure-dl">
                <dt>Target URL</dt>
                <dd className="mono">
                  {lookupPreview.target_url || "No public URL listed"}
                </dd>
                <dt>Suggested query</dt>
                <dd>{lookupPreview.suggested_query || "—"}</dd>
                <dt>Fields disclosed</dt>
                <dd>{(lookupPreview.included_fields || []).join(", ")}</dd>
              </dl>
              {lookupPreview.target_url && (
                <>
                  <label className="check" style={{ marginTop: 8 }}>
                    <input
                      type="checkbox"
                      checked={lookupApproved}
                      onChange={(e) => setLookupApproved(e.target.checked)}
                    />
                    I approve disclosing these minimal terms for a controlled
                    lookup check.
                  </label>
                  <button
                    type="button"
                    className="button"
                    disabled={!lookupApproved || !lookupPreview?.disclosure_digest}
                    onClick={() =>
                      action(async () => {
                        const out = await api<any>(
                          "/discovery/lookup-execute",
                          "POST",
                          {
                            profile_id: Number(profileId),
                            broker_id: brokerId,
                            target_url: lookupPreview.target_url,
                            included_fields: lookupPreview.included_fields,
                            approved_disclosure: true,
                            disclosure_digest: lookupPreview.disclosure_digest,
                          },
                        );
                        await loadDetail(out.exposure_id);
                      }, "Controlled lookup recorded")
                    }
                  >
                    Run controlled lookup
                  </button>
                </>
              )}
            </div>
          )}
        </section>

        <section className="panel">
          <h2>Record manual exposure evidence</h2>
          <p className="muted">
            Log findings from manual searches, official lookup portals, or
            received broker emails. Evidence URLs and notes are encrypted at
            rest.
          </p>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (!profileId || !brokerId) return;
              action(async () => {
                const created = await api<any>("/exposures", "POST", {
                  profile_id: Number(profileId),
                  broker_id: brokerId,
                  status: manualStatus,
                  source_url: sourceUrl,
                  evidence_notes: evidenceNotes,
                  provenance: "manual",
                  recheck_days: recheckDays ? Number(recheckDays) : null,
                  exposed_categories: exposedCategories,
                });
                setSourceUrl("");
                setEvidenceNotes("");
                await loadDetail(created.id);
              }, "Exposure evidence recorded");
            }}
          >
            <label>
              Exposure state
              <select
                aria-label="Manual exposure state"
                value={manualStatus}
                onChange={(e) => setManualStatus(e.target.value)}
              >
                <option value="possible_match">Possible match</option>
                <option value="confirmed_exposure">Confirmed exposure</option>
                <option value="no_public_match">No public match found</option>
                <option value="lookup_unavailable">Lookup unavailable</option>
                <option value="investigation_pending">
                  Investigation pending
                </option>
                <option value="reappeared">Reappeared</option>
              </select>
            </label>
            <label>
              Evidence source URL (optional)
              <input
                aria-label="Evidence source URL"
                placeholder="https://example.com/listing"
                value={sourceUrl}
                onChange={(e) => setSourceUrl(e.target.value)}
              />
            </label>
            <label>
              Redacted observation notes
              <textarea
                aria-label="Redacted observation notes"
                rows={3}
                placeholder="e.g., Public listing matched city and age range"
                value={evidenceNotes}
                onChange={(e) => setEvidenceNotes(e.target.value)}
              />
            </label>
            <label>
              Verification recheck reminder (days)
              <input
                type="number"
                min={1}
                max={365}
                value={recheckDays}
                onChange={(e) => setRecheckDays(e.target.value)}
              />
            </label>
            <div style={{ marginTop: 10, marginBottom: 10 }}>
              <span className="muted">Observed exposed data categories:</span>
              <div className="category-chips">
                {EXPOSURE_CATEGORIES.map((cat) => (
                  <label key={cat.id} className="chip-check">
                    <input
                      type="checkbox"
                      checked={exposedCategories.includes(cat.id)}
                      onChange={() =>
                        setExposedCategories((prev) =>
                          prev.includes(cat.id)
                            ? prev.filter((c) => c !== cat.id)
                            : [...prev, cat.id],
                        )
                      }
                    />
                    <span>{cat.label}</span>
                  </label>
                ))}
              </div>
            </div>
            <button
              type="submit"
              className="button"
              disabled={!profileId || !brokerId}
            >
              Save exposure record
            </button>
          </form>
        </section>
      </div>
      </details>
      )}

      <div className="directory request-layout" style={{ marginTop: 16 }}>
        <section className="panel">
          <div className="response-head">
            <h2>Exposure records</h2>
            <select
              aria-label="Filter exposure status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              style={{ width: "auto", marginBottom: 0 }}
            >
              <option value="">All states</option>
              {Object.entries(EXPOSURE_STATUS_INFO).map(([k, v]) => (
                <option key={k} value={k}>
                  {v.label}
                </option>
              ))}
            </select>
          </div>
          {exposures?.length ? (
            <div className="list" style={{ marginTop: 10 }}>
              {exposures.map((x) => (
                <button
                  key={x.id}
                  className={
                    "request-row " + (selectedExp?.id === x.id ? "chosen" : "")
                  }
                  onClick={() => loadDetail(x.id)}
                >
                  <span>
                    <strong>{x.broker_name}</strong>
                    <small>
                      {x.profile_name} · {x.provenance}
                      {x.request_ref ? ` · ${x.request_ref}` : ""}
                    </small>
                  </span>
                  <span className="pill">
                    {exposureStatusInfo(x.status).label}
                  </span>
                </button>
              ))}
            </div>
          ) : (
            <div className="empty" style={{ marginTop: 10 }}>
              No exposure records yet. Select a profile and record an
              investigation above.
            </div>
          )}
        </section>

        <section className="panel detail">
          <h2>
            {selectedExp
              ? `${selectedExp.broker_name}`
              : "Select an exposure record"}
          </h2>
          {selectedExp ? (
            <>
              <div className="request-meta">
                <span className="pill">
                  {exposureStatusInfo(selectedExp.status).label}
                </span>
                <span>{selectedExp.profile_name}</span>
              </div>
              <p className="status-guidance">
                {exposureStatusInfo(selectedExp.status).guidance}
              </p>
              {selectedExp.evidence_notes && (
                <p className="muted">{selectedExp.evidence_notes}</p>
              )}
              {(selectedExp.exposed_categories_list?.length > 0 ||
                selectedExp.removal_attempts > 0) && (
                <div className="category-chips" style={{ marginBottom: 10 }}>
                  {(selectedExp.exposed_categories_list || []).map(
                    (cat: string) => (
                      <span key={cat} className="pill">
                        {cat}
                      </span>
                    ),
                  )}
                  {selectedExp.removal_attempts > 0 && (
                    <span className="pill warning-pill">
                      Repeat attempts: {selectedExp.removal_attempts}
                    </span>
                  )}
                </div>
              )}
              {selectedExp.source_url && (
                <p>
                  <a
                    href={selectedExp.source_url}
                    target="_blank"
                    rel="noreferrer"
                  >
                    Open evidence URL <ExternalLink size={13} />
                  </a>
                </p>
              )}

              {selectedExp.status === "possible_match" && (
                <div className="actions wrap" style={{ marginBottom: 14 }}>
                  <button
                    type="button"
                    className="button"
                    onClick={() =>
                      action(async () => {
                        await api(
                          `/exposures/${selectedExp.id}/confirm-match`,
                          "POST",
                          { confirm: true },
                        );
                        await loadDetail(selectedExp.id);
                      }, "Match confirmed as exposure")
                    }
                  >
                    Confirm match belongs to profile
                  </button>
                  <button
                    type="button"
                    className="button secondary"
                    onClick={() =>
                      action(async () => {
                        await api(
                          `/exposures/${selectedExp.id}/confirm-match`,
                          "POST",
                          { confirm: false },
                        );
                        await loadDetail(selectedExp.id);
                      }, "Marked as not a match")
                    }
                  >
                    Not a match
                  </button>
                </div>
              )}

              {(selectedExp.status === "confirmed_exposure" ||
                selectedExp.status === "reappeared") &&
                !selectedExp.request && (
                  <div style={{ marginBottom: 14 }}>
                    <button
                      type="button"
                      className="button"
                      onClick={() =>
                        action(async () => {
                          await api("/requests", "POST", {
                            profile_id: selectedExp.profile_id,
                            broker_id: selectedExp.broker_id,
                            included_fields: ["name", "email"],
                          });
                          await loadDetail(selectedExp.id);
                          onNavigateRequests();
                        }, "Minimized draft created")
                      }
                    >
                      Prepare minimized removal draft
                    </button>
                  </div>
                )}

              <hr style={{ border: 0, borderTop: "1px solid var(--line)", margin: "14px 0" }} />
              <h3>Verification &amp; reappearance check</h3>
              <p className="muted" style={{ fontSize: 12 }}>
                A missing public listing does not prove all underlying broker
                records have been deleted. Schedule periodic rechecks.
              </p>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  action(async () => {
                    await api(`/exposures/${selectedExp.id}/verify`, "POST", {
                      outcome: verifyOutcome,
                      source_url: verifyUrl,
                      notes: verifyNotes,
                      recheck_days: verifyDays ? Number(verifyDays) : null,
                    });
                    setVerifyNotes("");
                    setVerifyUrl("");
                    await loadDetail(selectedExp.id);
                  }, "Verification recorded");
                }}
              >
                <label>
                  Outcome
                  <select
                    aria-label="Verification outcome"
                    value={verifyOutcome}
                    onChange={(e) => setVerifyOutcome(e.target.value)}
                  >
                    <option value="listing_still_present">
                      Public listing still present
                    </option>
                    <option value="listing_not_found">
                      Public listing no longer found
                    </option>
                    <option value="broker_reports_deletion">
                      Broker reports deletion
                    </option>
                    <option value="verification_unavailable">
                      Verification unavailable
                    </option>
                    <option value="reappeared">
                      Information has reappeared
                    </option>
                  </select>
                </label>
                <label>
                  Verification notes
                  <input
                    required
                    minLength={3}
                    placeholder="e.g., Rechecked public search page on 2026-12-18"
                    value={verifyNotes}
                    onChange={(e) => setVerifyNotes(e.target.value)}
                  />
                </label>
                <div className="form-grid">
                  <label>
                    Checked URL (optional)
                    <input
                      value={verifyUrl}
                      onChange={(e) => setVerifyUrl(e.target.value)}
                    />
                  </label>
                  <label>
                    Next recheck (days)
                    <input
                      type="number"
                      min={1}
                      max={365}
                      value={verifyDays}
                      onChange={(e) => setVerifyDays(e.target.value)}
                    />
                  </label>
                </div>
                <button type="submit" className="button secondary">
                  Record verification
                </button>
              </form>

              {selectedExp.events?.length > 0 && (
                <div style={{ marginTop: 16 }}>
                  <h3>Verification history</h3>
                  <div className="list">
                    {selectedExp.events.map((ev: any) => (
                      <div className="list-row" key={ev.id}>
                        <div>
                          <strong>{ev.event_type}</strong> ({ev.new_status})
                          {ev.notes && <small>{ev.notes}</small>}
                        </div>
                        <small>{new Date(ev.created_at).toLocaleString()}</small>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </>
          ) : (
            <p className="muted">
              Select an exposure record to confirm matches, schedule rechecks,
              or prepare a minimized removal draft.
            </p>
          )}
        </section>
      </div>

      <div className="two-col" style={{ marginTop: 18 }}>
        <section className="panel">
          <h2>Username Footprint Preview</h2>
          <p className="muted">
            Prepare candidate public profile URLs locally for deliberate review.
            No external requests are sent automatically.
          </p>
          <form
            style={{ marginTop: 12 }}
            onSubmit={(e) => {
              e.preventDefault();
              if (!usernameInput.trim()) return;
              action(async () => {
                const res = await api<any>(
                  "/discovery/username-preview",
                  "POST",
                  { username: usernameInput.trim() },
                );
                setUsernamePreview(res);
              });
            }}
          >
            <div className="row" style={{ gap: 8 }}>
              <input
                aria-label="Username to preview"
                placeholder="e.g. alex-example"
                value={usernameInput}
                onChange={(e) => setUsernameInput(e.target.value)}
              />
              <button type="submit" className="button">
                Preview Links
              </button>
            </div>
          </form>
          {usernamePreview && (
            <div style={{ marginTop: 12 }}>
              <p className="muted">{usernamePreview.warning}</p>
              <div className="action-list">
                {(usernamePreview.targets || []).map((t: any) => (
                  <div key={t.platform} className="action-item">
                    <div className="action-item-body">
                      <div className="action-item-title">{t.platform}</div>
                      <div className="action-item-detail">{t.url}</div>
                    </div>
                    <a
                      href={t.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="button secondary"
                    >
                      Open
                    </a>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>

        <section className="panel">
          <h2>Community Discovery Adapters</h2>
          <p className="muted">
            Statically reviewed, domain-allowlisted discovery adapters. Untrusted
            runtime code loading is disabled.
          </p>
          <div className="action-list">
            {adaptersList.map((ad) => (
              <div key={ad.id} className="action-item">
                <div className="action-item-body">
                  <div className="action-item-title">
                    {ad.name}{" "}
                    <span className="pill">v{ad.version}</span>
                  </div>
                  <div className="action-item-detail">{ad.description}</div>
                  <div className="action-item-detail">
                    <strong>Allowed domains:</strong>{" "}
                    {(ad.allowed_domains || []).join(", ")} ·{" "}
                    <strong>Fields:</strong>{" "}
                    {(ad.required_fields || []).join(", ")}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>
    </>
  );
}
