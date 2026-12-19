import { useEffect, useState } from "react";
import { BreachDetail, BreachRemediationStep, api } from "./api";

const CREDENTIAL_LABELS: Record<string, string> = {
  plaintext_or_weak: "Plaintext / Weak Passwords Reported",
  hashed_or_encrypted: "Hashed / Encrypted Passwords Reported",
  passwords_reported: "Passwords / Auth Credentials Reported",
  no_passwords_reported: "No Passwords Reported",
  unknown: "Credential Status Unknown",
};

const VERIFICATION_OPTIONS = [
  { value: "source_reported", label: "Source-reported breach" },
  { value: "source_unverified", label: "Unverified source report" },
  { value: "user_confirmed_affected", label: "Confirmed I had an account" },
  { value: "user_disputed_or_not_affected", label: "Not affected / disputed" },
];

const ORG_TYPE_LABELS: Record<string, string> = {
  data_broker: "Data Broker",
  people_search: "People-Search Service",
  data_aggregator: "Data Aggregator",
  credential_collection: "Credential Collection",
  scraped_dataset: "Scraped Dataset",
  online_service: "Online Service",
  social_media: "Social Media",
  retailer: "Retailer",
  financial_service: "Financial Service",
  public_directory: "Public Directory",
  breach_provider: "Breach Provider",
  unknown: "Unclassified Organization",
};

export default function BreachDetailPanel({
  breachId,
  tick,
  action,
  onNavigate,
  onUpdated,
}: {
  breachId: number;
  tick: number;
  action: (fn: () => Promise<void>, message?: string) => Promise<void>;
  onNavigate?: (page: string) => void;
  onUpdated?: () => void;
}) {
  const [detail, setDetail] = useState<BreachDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState("");
  const [editingNoteStepId, setEditingNoteStepId] = useState<number | null>(
    null,
  );
  const [stepNoteDraft, setStepNoteDraft] = useState("");
  const [createAccountOpen, setCreateAccountOpen] = useState(false);
  const [newSvcName, setNewSvcName] = useState("");
  const [newSvcWebsite, setNewSvcWebsite] = useState("");
  const [newSvcClosure, setNewSvcClosure] = useState("");
  const [newSvcNotes, setNewSvcNotes] = useState("");

  async function loadDetail() {
    setLoading(true);
    try {
      const res = await api<BreachDetail>(`/breaches/${breachId}`);
      setDetail(res);
      setNewSvcName(res.suggested_new_account?.service_name || "");
      setNewSvcWebsite(res.suggested_new_account?.website || "");
      setNewSvcClosure(res.suggested_new_account?.closure_url || "");
      setNewSvcNotes(res.suggested_new_account?.notes || "");
      setErr("");
    } catch (e: any) {
      setErr(e.message || "Failed to load incident details");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadDetail();
  }, [breachId, tick]);

  if (loading && !detail) {
    return (
      <div className="breach-detail">
        <p className="muted">Loading breach intelligence and checklist…</p>
      </div>
    );
  }

  if (err) {
    return (
      <div className="breach-detail">
        <div role="alert" className="alert error">
          {err}
        </div>
      </div>
    );
  }

  if (!detail) return null;

  async function updateStep(
    step: BreachRemediationStep,
    status: BreachRemediationStep["status"],
    extra: { defer_days?: number; notes?: string } = {},
  ) {
    await action(async () => {
      const updated = await api<BreachDetail>(
        `/breaches/${breachId}/steps/${step.id}`,
        "PUT",
        { status, ...extra },
      );
      setDetail(updated);
      setEditingNoteStepId(null);
      onUpdated?.();
    }, `Step marked ${status}`);
  }

  const credKey = detail.credential_exposure || "unknown";
  const rawClasses = detail.raw_data_classes?.length
    ? detail.raw_data_classes
    : detail.data_classes || [];

  return (
    <div className="breach-detail">
      <div className="breach-explanation-box">
        <div className="row-between">
          <strong>What Happened &amp; What It Means</strong>
          <div className="actions" style={{ marginTop: 0 }}>
            <button
              type="button"
              className="button secondary"
              onClick={() =>
                action(async () => {
                  const updated = await api<BreachDetail>(
                    `/breaches/${breachId}/enrich`,
                    "POST",
                  );
                  setDetail(updated);
                  onUpdated?.();
                }, "Public breach metadata refreshed")
              }
            >
              Refresh Metadata
            </button>
            {onNavigate && (
              <button
                type="button"
                className="button secondary"
                onClick={() => onNavigate("Privacy Discovery")}
              >
                Check Brokers
              </button>
            )}
          </div>
        </div>
        <p style={{ marginTop: 8, marginBottom: 8 }}>
          {detail.explanation_summary ||
            detail.description ||
            "No additional summary provided by source."}
        </p>
        <div className="breach-meta-grid">
          <div>
            <span className="meta-label">Affected Service / Domain</span>
            <div>
              {detail.affected_service || detail.breach_name}
              {detail.breach_domain ? ` (${detail.breach_domain})` : ""}
            </div>
          </div>
          <div>
            <span className="meta-label">Incident Date / Discovery</span>
            <div>
              {detail.breach_date || "Date unreported"}
              {detail.discovery_date
                ? ` · Indexed ${detail.discovery_date.slice(0, 10)}`
                : ""}
            </div>
          </div>
          <div>
            <span className="meta-label">Credential Exposure</span>
            <div>{CREDENTIAL_LABELS[credKey] || credKey}</div>
          </div>
          <div>
            <span className="meta-label">Verification Basis</span>
            <div>
              <select
                aria-label={`Verification status for ${detail.breach_name}`}
                value={detail.verification_status || "source_reported"}
                onChange={(e) =>
                  action(async () => {
                    await api(`/breaches/${breachId}`, "PUT", {
                      status: detail.status,
                      verification_status: e.target.value,
                    });
                    await loadDetail();
                    onUpdated?.();
                  }, "Verification status updated")
                }
              >
                {VERIFICATION_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div>
            <span className="meta-label">Source Attribution</span>
            <div>
              {detail.source_attribution || detail.source}
              {detail.pwn_count
                ? ` · ${detail.pwn_count.toLocaleString()} reported records`
                : ""}
            </div>
          </div>
          <div>
            <span className="meta-label">Reported Data Categories</span>
            <div>{rawClasses.length ? rawClasses.join(", ") : "Unspecified"}</div>
          </div>
          <div>
            <span className="meta-label">Organization Classification</span>
            <div>
              {ORG_TYPE_LABELS[detail.organization_type || "unknown"] ||
                detail.organization_type}
              {detail.implies_user_account === 0
                ? " (Does not imply account login)"
                : ""}
            </div>
          </div>
        </div>
        {detail.classification_rationale && (
          <p className="muted" style={{ marginTop: 6, marginBottom: 0, fontSize: 13 }}>
            <strong>Classification Basis:</strong> {detail.classification_rationale}
          </p>
        )}
        {detail.source_limitations && (
          <p className="muted" style={{ marginTop: 8, marginBottom: 0, fontSize: 13 }}>
            <strong>Limitation:</strong> {detail.source_limitations}
          </p>
        )}
      </div>

      {detail.overlapping_incidents?.length > 0 && (
        <div className="alert info" style={{ marginTop: 12, marginBottom: 0 }}>
          <strong>Cross-Provider Overlap:</strong> Another source also reported
          a matching incident (
          {detail.overlapping_incidents
            .map((o) => `${o.source}: ${o.breach_name}`)
            .join("; ")}
          ). Separate records are preserved to retain each provider's
          provenance.
        </div>
      )}

      {detail.matched_brokers && detail.matched_brokers.length > 0 && (
        <div className="breach-subsection">
          <div className="row-between">
            <div>
              <h4>Broker Discovery Pathway</h4>
              <p className="muted" style={{ marginTop: 2, fontSize: 13 }}>
                Matching broker registry entry found. Inclusion in a historical
                breach does not prove current broker listing; run Privacy
                Discovery to investigate first.
              </p>
            </div>
            <button
              type="button"
              className="button"
              onClick={() =>
                action(async () => {
                  await api<{ note: string }>(
                    `/breaches/${breachId}/start-broker-discovery`,
                    "POST",
                  );
                  onUpdated?.();
                  onNavigate?.("Privacy Discovery");
                }, "Broker discovery session created")
              }
            >
              Start Broker Discovery
            </button>
          </div>
          <div className="remediation-list" style={{ marginTop: 6 }}>
            {detail.matched_brokers.map((mb) => (
              <div key={mb.rel_id} className="remediation-step">
                <strong>{mb.broker_name}</strong>{" "}
                <span className="pill">{mb.confidence}</span>{" "}
                <span className="muted" style={{ fontSize: 13 }}>
                  {mb.explanation}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {(detail.official_disclosures?.length ||
        detail.official_resources?.length) ? (
        <div className="breach-subsection">
          <h4>Official Disclosures &amp; Account Security Resources</h4>
          <div className="actions wrap" style={{ marginTop: 6 }}>
            {(detail.official_disclosures || []).map((d) => (
              <a
                key={d.url}
                href={d.url}
                target="_blank"
                rel="noopener noreferrer"
                className="button secondary"
              >
                {d.label}
              </a>
            ))}
            {(detail.official_resources || []).map((r) => (
              <a
                key={r.url}
                href={r.url}
                target="_blank"
                rel="noopener noreferrer"
                className="button secondary"
              >
                {r.label}
              </a>
            ))}
          </div>
        </div>
      ) : null}

      <div className="breach-subsection">
        <div className="row-between">
          <h4>
            Personalized Remediation Checklist (
            {detail.remediation_summary?.completed ?? 0}/
            {detail.remediation_summary?.total ?? 0} completed)
          </h4>
          <span className="muted" style={{ fontSize: 12 }}>
            Completion is user-reported and secures accounts going forward; it
            does not delete historical breach records.
          </span>
        </div>
        <div className="remediation-list">
          {detail.remediation_steps.map((step) => (
            <div
              key={step.id}
              className={`remediation-step status-${step.status}`}
            >
              <div className="row-between">
                <div className="remediation-step-head">
                  <span className={`pill prio-${step.priority}`}>
                    {step.priority}
                  </span>
                  <strong>{step.title}</strong>
                  <span className="pill">{step.status}</span>
                  {step.completion_basis === "user_reported" && (
                    <span className="pill success">user-reported</span>
                  )}
                </div>
                <div className="actions wrap" style={{ marginTop: 0 }}>
                  {step.status !== "completed" ? (
                    <button
                      type="button"
                      className="button"
                      onClick={() => updateStep(step, "completed")}
                    >
                      Mark Completed
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="button secondary"
                      onClick={() => updateStep(step, "pending")}
                    >
                      Reopen
                    </button>
                  )}
                  {step.status !== "deferred" && step.status !== "completed" && (
                    <button
                      type="button"
                      className="button secondary"
                      onClick={() =>
                        updateStep(step, "deferred", { defer_days: 14 })
                      }
                    >
                      Defer 14d
                    </button>
                  )}
                  {step.status !== "skipped" && step.status !== "completed" && (
                    <button
                      type="button"
                      className="button secondary"
                      onClick={() => updateStep(step, "skipped")}
                    >
                      Skip
                    </button>
                  )}
                  <button
                    type="button"
                    className="button secondary"
                    onClick={() => {
                      setEditingNoteStepId(
                        editingNoteStepId === step.id ? null : step.id,
                      );
                      setStepNoteDraft(step.notes || "");
                    }}
                  >
                    {step.notes ? "Edit Note" : "Add Note"}
                  </button>
                </div>
              </div>
              <p className="muted" style={{ marginTop: 6, marginBottom: 4 }}>
                {step.description}
              </p>
              <div className="remediation-step-meta">
                {step.rationale && (
                  <span className="muted">Why: {step.rationale}</span>
                )}
                {step.deferred_until && step.status === "deferred" && (
                  <span className="muted">
                    Deferred until {step.deferred_until.slice(0, 10)}
                  </span>
                )}
                {step.resource_url && (
                  <a
                    href={step.resource_url}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    {step.resource_label || "Official resource"}
                  </a>
                )}
              </div>
              {step.notes && editingNoteStepId !== step.id && (
                <p className="muted" style={{ marginTop: 6, marginBottom: 0 }}>
                  <strong>Note:</strong> {step.notes}
                </p>
              )}
              {editingNoteStepId === step.id && (
                <div className="actions" style={{ marginTop: 8 }}>
                  <input
                    aria-label={`Personal note for ${step.title}`}
                    value={stepNoteDraft}
                    onChange={(e) => setStepNoteDraft(e.target.value)}
                    placeholder="Encrypted personal note (never store passwords)"
                  />
                  <button
                    type="button"
                    className="button"
                    onClick={() =>
                      updateStep(step, step.status, { notes: stepNoteDraft })
                    }
                  >
                    Save Note
                  </button>
                </div>
              )}
            </div>
          ))}
        </div>
      </div>

      <div className="breach-subsection">
        <div className="row-between">
          <h4>Related Online Accounts</h4>
          <button
            type="button"
            className="button secondary"
            onClick={() => setCreateAccountOpen((v) => !v)}
          >
            {createAccountOpen ? "Cancel" : "Add to Online Accounts"}
          </button>
        </div>
        <p className="muted" style={{ marginTop: 4, fontSize: 13 }}>
          KITPro Privacy never assumes you still hold an account at a breached
          service. Confirm suggested matches or add an inventory record below.
        </p>

        {detail.account_links.length > 0 && (
          <div className="remediation-list" style={{ marginTop: 8 }}>
            {detail.account_links.map((lnk) => (
              <div key={lnk.id} className="remediation-step">
                <div className="row-between">
                  <div>
                    <strong>{lnk.service_name}</strong>{" "}
                    <span className="pill">{lnk.link_status}</span>{" "}
                    <span className="pill">{lnk.activity_status}</span>
                    <div className="muted" style={{ fontSize: 13, marginTop: 2 }}>
                      {lnk.match_reason}
                    </div>
                  </div>
                  <div className="actions" style={{ marginTop: 0 }}>
                    {lnk.link_status !== "confirmed" && (
                      <button
                        type="button"
                        className="button"
                        onClick={() =>
                          action(async () => {
                            const updated = await api<BreachDetail>(
                              `/breaches/${breachId}/account-links`,
                              "POST",
                              { account_id: lnk.account_id, link_status: "confirmed" },
                            );
                            setDetail(updated);
                            onUpdated?.();
                          }, "Account link confirmed")
                        }
                      >
                        Confirm Link
                      </button>
                    )}
                    {lnk.link_status !== "dismissed" && (
                      <button
                        type="button"
                        className="button secondary"
                        onClick={() =>
                          action(async () => {
                            const updated = await api<BreachDetail>(
                              `/breaches/${breachId}/account-links`,
                              "POST",
                              { account_id: lnk.account_id, link_status: "dismissed" },
                            );
                            setDetail(updated);
                            onUpdated?.();
                          }, "Account link dismissed")
                        }
                      >
                        Dismiss
                      </button>
                    )}
                    {onNavigate && lnk.link_status === "confirmed" && (
                      <button
                        type="button"
                        className="button secondary"
                        onClick={() => onNavigate("Online Accounts")}
                      >
                        Open Online Accounts
                      </button>
                    )}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}

        {createAccountOpen && (
          <form
            className="panel"
            style={{ marginTop: 10, marginBottom: 0 }}
            onSubmit={(e) => {
              e.preventDefault();
              action(async () => {
                const updated = await api<BreachDetail>(
                  `/breaches/${breachId}/create-account`,
                  "POST",
                  {
                    service_name: newSvcName,
                    website: newSvcWebsite,
                    closure_url: newSvcClosure,
                    notes: newSvcNotes,
                  },
                );
                setDetail(updated);
                setCreateAccountOpen(false);
                onUpdated?.();
              }, "Online account created and linked");
            }}
          >
            <div className="form-grid">
              <label>
                Service Name
                <input
                  required
                  value={newSvcName}
                  onChange={(e) => setNewSvcName(e.target.value)}
                />
              </label>
              <label>
                Website
                <input
                  value={newSvcWebsite}
                  onChange={(e) => setNewSvcWebsite(e.target.value)}
                  placeholder="https://example.com"
                />
              </label>
              <label>
                Closure URL (optional)
                <input
                  value={newSvcClosure}
                  onChange={(e) => setNewSvcClosure(e.target.value)}
                />
              </label>
            </div>
            <label style={{ display: "block", marginTop: 8 }}>
              Notes (encrypted, never store passwords)
              <input
                value={newSvcNotes}
                onChange={(e) => setNewSvcNotes(e.target.value)}
              />
            </label>
            <div className="actions">
              <button type="submit" className="button">
                Confirm &amp; Add Account
              </button>
            </div>
          </form>
        )}
      </div>

      {detail.events?.length > 0 && (
        <div className="breach-subsection">
          <h4>Incident History ({detail.events.length})</h4>
          <ul className="breach-history-list">
            {detail.events.slice(0, 12).map((ev) => (
              <li key={ev.id}>
                <code>{ev.created_at.slice(0, 10)}</code> ·{" "}
                <strong>{ev.event_type}</strong>: {ev.summary}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
