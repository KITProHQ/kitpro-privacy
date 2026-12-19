import { useEffect, useState } from "react";
import { OnlineAccount, api } from "./api";

export default function AccountsPage({
  tick,
  action,
  onNavigate,
}: {
  tick: number;
  action: (fn: () => Promise<void>, message?: string) => Promise<void>;
  onNavigate?: (page: string) => void;
}) {
  const [profiles, setProfiles] = useState<any[]>([]);
  const [accounts, setAccounts] = useState<OnlineAccount[]>([]);
  const [guides, setGuides] = useState<any[]>([]);
  const [distinctionNotice, setDistinctionNotice] = useState("");
  const [error, setError] = useState("");

  const [profileId, setProfileId] = useState<number>(0);
  const [editingId, setEditingId] = useState<number | null>(null);
  const [serviceName, setServiceName] = useState("");
  const [website, setWebsite] = useState("");
  const [identifier, setIdentifier] = useState("");
  const [createdDate, setCreatedDate] = useState("");
  const [activityStatus, setActivityStatus] =
    useState<OnlineAccount["activity_status"]>("active");
  const [privacyReviewed, setPrivacyReviewed] = useState(false);
  const [exportAvailable, setExportAvailable] = useState(false);
  const [closureUrl, setClosureUrl] = useState("");
  const [deletionStatus, setDeletionStatus] =
    useState<OnlineAccount["deletion_status"]>("none");
  const [recheckDays, setRecheckDays] = useState<number>(30);
  const [notes, setNotes] = useState("");

  useEffect(() => {
    let alive = true;
    Promise.all([
      api<any[]>("/profiles"),
      api<OnlineAccount[]>("/accounts"),
      api<{ guides: any[]; distinction_notice: string }>(
        "/accounts/closure-guides",
      ),
    ])
      .then(([p, a, g]) => {
        if (!alive) return;
        setProfiles(p);
        setAccounts(a);
        setGuides(g.guides || []);
        setDistinctionNotice(g.distinction_notice || "");
        if (p.length && !profileId) setProfileId(p[0].id);
        setError("");
      })
      .catch((e) => {
        if (alive) setError(e.message || "Failed to load accounts");
      });
    return () => {
      alive = false;
    };
  }, [tick]);

  function resetForm() {
    setEditingId(null);
    setServiceName("");
    setWebsite("");
    setIdentifier("");
    setCreatedDate("");
    setActivityStatus("active");
    setPrivacyReviewed(false);
    setExportAvailable(false);
    setClosureUrl("");
    setDeletionStatus("none");
    setRecheckDays(30);
    setNotes("");
  }

  function startEdit(acc: OnlineAccount) {
    setEditingId(acc.id);
    setProfileId(acc.profile_id);
    setServiceName(acc.service_name);
    setWebsite(acc.website || "");
    setIdentifier(acc.identifier || "");
    setCreatedDate(acc.created_date || "");
    setActivityStatus(acc.activity_status);
    setPrivacyReviewed(Boolean(acc.privacy_reviewed));
    setExportAvailable(Boolean(acc.export_available));
    setClosureUrl(acc.closure_url || "");
    setDeletionStatus(acc.deletion_status);
    setNotes(acc.notes || "");
  }

  return (
    <div>
      {error && (
        <div role="alert" className="alert error">
          {error}
        </div>
      )}

      <div className="panel steel">
        <h2>Account Inventory & Data Deletion Distinction</h2>
        <p className="muted" style={{ marginTop: 6 }}>
          {distinctionNotice ||
            "Closing an account does not automatically delete all associated personal data."}
          {" "}
          Never store passwords or passkeys in KITPro Privacy.
        </p>
      </div>

      <div className="two-col">
        <section className="panel">
          <h2>{editingId ? "Edit Online Account" : "Add Online Account"}</h2>
          <form
            style={{ marginTop: 12 }}
            onSubmit={(e) => {
              e.preventDefault();
              action(async () => {
                const payload = {
                  profile_id: profileId,
                  service_name: serviceName,
                  website,
                  identifier,
                  created_date: createdDate,
                  activity_status: activityStatus,
                  privacy_reviewed: privacyReviewed,
                  export_available: exportAvailable,
                  closure_url: closureUrl,
                  deletion_status: deletionStatus,
                  notes,
                  recheck_days: recheckDays || null,
                };
                if (editingId) {
                  await api(`/accounts/${editingId}`, "PUT", payload);
                } else {
                  await api("/accounts", "POST", payload);
                }
                resetForm();
              }, editingId ? "Online account updated" : "Online account added");
            }}
          >
            <div className="form-grid">
              <label>
                Privacy Profile
                <select
                  value={profileId}
                  onChange={(e) => setProfileId(Number(e.target.value))}
                >
                  {profiles.length === 0 && <option value={0}>No profiles</option>}
                  {profiles.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Service Name
                <input
                  required
                  value={serviceName}
                  onChange={(e) => setServiceName(e.target.value)}
                  placeholder="e.g. Example Cloud"
                />
              </label>
              <label>
                Website (https://)
                <input
                  value={website}
                  onChange={(e) => setWebsite(e.target.value)}
                  placeholder="https://example.com"
                />
              </label>
              <label>
                Account Email / Alias (encrypted)
                <input
                  value={identifier}
                  onChange={(e) => setIdentifier(e.target.value)}
                  placeholder="alias@example.com"
                />
              </label>
              <label>
                Created Date (optional)
                <input
                  value={createdDate}
                  onChange={(e) => setCreatedDate(e.target.value)}
                  placeholder="2021-06"
                />
              </label>
              <label>
                Account Activity Status
                <select
                  value={activityStatus}
                  onChange={(e) =>
                    setActivityStatus(
                      e.target.value as OnlineAccount["activity_status"],
                    )
                  }
                >
                  <option value="active">Active</option>
                  <option value="dormant">Dormant</option>
                  <option value="closure_requested">Closure Requested</option>
                  <option value="closed">Closed</option>
                  <option value="data_deleted">Data Deleted</option>
                </select>
              </label>
              <label>
                Data Deletion Status
                <select
                  value={deletionStatus}
                  onChange={(e) =>
                    setDeletionStatus(
                      e.target.value as OnlineAccount["deletion_status"],
                    )
                  }
                >
                  <option value="none">None</option>
                  <option value="requested">Requested</option>
                  <option value="broker_reported">Service Reported</option>
                  <option value="verified">Verified</option>
                </select>
              </label>
              <label>
                Closure Instructions URL
                <input
                  value={closureUrl}
                  onChange={(e) => setClosureUrl(e.target.value)}
                  placeholder="https://example.com/privacy/delete"
                />
              </label>
              <label>
                Review Reminder (days)
                <input
                  type="number"
                  min={1}
                  max={365}
                  value={recheckDays}
                  onChange={(e) => setRecheckDays(Number(e.target.value))}
                />
              </label>
            </div>
            <div className="category-chips" style={{ marginTop: 10 }}>
              <label className="chip-check">
                <input
                  type="checkbox"
                  checked={privacyReviewed}
                  onChange={(e) => setPrivacyReviewed(e.target.checked)}
                />
                <span>Privacy settings reviewed</span>
              </label>
              <label className="chip-check">
                <input
                  type="checkbox"
                  checked={exportAvailable}
                  onChange={(e) => setExportAvailable(e.target.checked)}
                />
                <span>Data export available / downloaded</span>
              </label>
            </div>
            <label style={{ marginTop: 10, display: "block" }}>
              Notes (encrypted — never store passwords)
              <textarea
                rows={2}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
              />
            </label>
            <div className="actions">
              <button
                type="submit"
                className="button"
                disabled={!profileId || !serviceName.trim()}
              >
                {editingId ? "Update Account" : "Save Account"}
              </button>
              {editingId && (
                <button
                  type="button"
                  className="button secondary"
                  onClick={resetForm}
                >
                  Cancel
                </button>
              )}
            </div>
          </form>
        </section>

        <section className="panel">
          <h2>Official Account Closure Guides</h2>
          <p className="muted">
            Deliberate external links to official privacy & closure portals.
          </p>
          <div className="action-list">
            {guides.map((g) => (
              <div key={g.service} className="action-item">
                <div className="action-item-body">
                  <div className="action-item-title">{g.service}</div>
                  <div className="action-item-detail">{g.note}</div>
                </div>
                <div className="actions" style={{ marginTop: 0 }}>
                  <a
                    href={g.closure_url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="button secondary"
                  >
                    Closure Portal
                  </a>
                  <button
                    type="button"
                    className="button secondary"
                    onClick={() => {
                      setServiceName(g.service);
                      setWebsite(g.website);
                      setClosureUrl(g.closure_url);
                    }}
                  >
                    Use Template
                  </button>
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>

      <section className="panel">
        <h2>Tracked Online Accounts ({accounts.length})</h2>
        {accounts.length === 0 ? (
          <div className="empty" style={{ marginTop: 12 }}>
            No online accounts tracked yet. Add accounts you want to audit,
            export, or close.
          </div>
        ) : (
          <div className="table-wrap" style={{ marginTop: 12 }}>
            <table>
              <thead>
                <tr>
                  <th>Service</th>
                  <th>Identifier</th>
                  <th>Activity</th>
                  <th>Deletion</th>
                  <th>Privacy / Export</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {accounts.map((acc) => (
                  <tr key={acc.id}>
                    <td>
                      <strong>{acc.service_name}</strong>
                      {acc.profile_name && (
                        <div className="muted">{acc.profile_name}</div>
                      )}
                      {(acc.linked_breach_count || 0) > 0 && (
                        <div style={{ marginTop: 4 }}>
                          <span className="pill">
                            {acc.linked_breach_count} linked breach(es)
                            {(acc.open_linked_breach_count || 0) > 0
                              ? ` (${acc.open_linked_breach_count} open)`
                              : ""}
                          </span>{" "}
                          {onNavigate && (
                            <button
                              type="button"
                              className="link-btn"
                              onClick={() => onNavigate("Data Breaches")}
                            >
                              View
                            </button>
                          )}
                        </div>
                      )}
                    </td>
                    <td>{acc.identifier || "—"}</td>
                    <td>
                      <span className="pill">{acc.activity_status}</span>
                    </td>
                    <td>
                      <span className="pill">{acc.deletion_status}</span>
                    </td>
                    <td>
                      {acc.privacy_reviewed ? "Reviewed" : "Needs review"} ·{" "}
                      {acc.export_available ? "Exported/Avail" : "No export"}
                    </td>
                    <td>
                      <div className="actions" style={{ marginTop: 0 }}>
                        <button
                          type="button"
                          className="button secondary"
                          onClick={() => startEdit(acc)}
                        >
                          Edit
                        </button>
                        <button
                          type="button"
                          className="button secondary"
                          onClick={() =>
                            action(async () => {
                              await api(`/accounts/${acc.id}`, "DELETE");
                            }, "Account removed")
                          }
                        >
                          Delete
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
    </div>
  );
}
