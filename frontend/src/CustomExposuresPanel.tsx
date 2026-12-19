import { useCallback, useEffect, useState } from "react";
import { Download, ExternalLink, FileText, Plus, Trash2 } from "lucide-react";
import { EXPOSURE_CATEGORIES, api } from "./api";

export default function CustomExposuresPanel({
  profileId,
  tick,
  action,
}: {
  profileId: string;
  tick: number;
  action: (fn: () => Promise<any>, message?: string) => Promise<void>;
}) {
  const [items, setItems] = useState<any[]>([]);
  const [siteName, setSiteName] = useState("");
  const [sourceUrl, setSourceUrl] = useState("");
  const [contactEmail, setContactEmail] = useState("");
  const [removalUrl, setRemovalUrl] = useState("");
  const [notes, setNotes] = useState("");
  const [categories, setCategories] = useState<string[]>(["name"]);
  const [prepareDraft, setPrepareDraft] = useState(true);
  const [expandedDraftId, setExpandedDraftId] = useState<number | null>(null);

  const load = useCallback(() => {
    if (!profileId) {
      setItems([]);
      return;
    }
    api<any[]>(`/custom-exposures?profile_id=${encodeURIComponent(profileId)}`)
      .then(setItems)
      .catch(() => setItems([]));
  }, [profileId]);

  useEffect(() => {
    load();
  }, [load, tick]);

  const toggleCat = (id: string) => {
    setCategories((prev) =>
      prev.includes(id) ? prev.filter((c) => c !== id) : [...prev, id],
    );
  };

  if (!profileId) {
    return (
      <section className="panel" aria-label="Custom Exposure Sources">
        <h2>Custom Exposure Sources</h2>
        <p className="muted">
          Select a Privacy Profile above to track exposures on sites outside the
          locally imported broker directory.
        </p>
      </section>
    );
  }

  return (
    <div className="auto-discovery-stack">
      <section className="panel" aria-label="Add Custom Exposure Source">
        <h2>Add Custom Exposure Source</h2>
        <p className="muted">
          Found your personal info on a niche forum, local directory, or site
          not in the broker registry? Track it here and generate a minimized
          local statutory deletion draft.
        </p>
        <form
          className="form-grid"
          onSubmit={(e) => {
            e.preventDefault();
            action(async () => {
              await api("/custom-exposures", "POST", {
                profile_id: Number(profileId),
                site_name: siteName,
                source_url: sourceUrl,
                contact_email: contactEmail,
                removal_url: removalUrl,
                exposed_categories: categories,
                notes,
                prepare_draft: prepareDraft,
              });
              setSiteName("");
              setSourceUrl("");
              setContactEmail("");
              setRemovalUrl("");
              setNotes("");
              load();
            }, "Custom exposure recorded");
          }}
        >
          <label>
            Site or Service Name *
            <input
              required
              value={siteName}
              onChange={(e) => setSiteName(e.target.value)}
              placeholder="e.g. Example Alumni Directory"
            />
          </label>
          <label>
            Exposed Listing URL
            <input
              value={sourceUrl}
              onChange={(e) => setSourceUrl(e.target.value)}
              placeholder="https://example.org/directory/..."
            />
          </label>
          <label>
            Privacy Contact Email (optional)
            <input
              value={contactEmail}
              onChange={(e) => setContactEmail(e.target.value)}
              placeholder="privacy@example.org"
            />
          </label>
          <label>
            Official Removal Form URL (optional)
            <input
              value={removalUrl}
              onChange={(e) => setRemovalUrl(e.target.value)}
              placeholder="https://example.org/opt-out"
            />
          </label>
          <div className="full-span">
            <span className="field-label">Exposed Data Categories</span>
            <div className="chip-row">
              {EXPOSURE_CATEGORIES.map((cat) => (
                <label key={cat.id} className="check inline-check">
                  <input
                    type="checkbox"
                    checked={categories.includes(cat.id)}
                    onChange={() => toggleCat(cat.id)}
                  />
                  <span>{cat.label}</span>
                </label>
              ))}
            </div>
          </div>
          <label className="full-span">
            Evidence Notes
            <textarea
              rows={2}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Describe what personal details appear on the page"
            />
          </label>
          <label className="check full-span">
            <input
              type="checkbox"
              checked={prepareDraft}
              onChange={(e) => setPrepareDraft(e.target.checked)}
            />
            <span>
              Automatically prepare a local statutory deletion draft (never
              sent without your review)
            </span>
          </label>
          <div className="actions full-span">
            <button type="submit" className="button">
              <Plus size={15} /> Add Custom Source
            </button>
          </div>
        </form>
      </section>

      <section className="panel" aria-label="Tracked Custom Exposures">
        <h3>Tracked Custom Exposures ({items.length})</h3>
        {items.length === 0 ? (
          <div className="empty">No custom exposure sources recorded yet.</div>
        ) : (
          <div className="findings-grid">
            {items.map((item) => (
              <article key={item.id} className="finding-card">
                <div className="response-head">
                  <div>
                    <strong>{item.site_name}</strong>{" "}
                    <span className={`pill ${item.status}`}>{item.status}</span>
                  </div>
                  <div className="actions">
                    {item.source_url && (
                      <a
                        href={item.source_url}
                        target="_blank"
                        rel="noreferrer noopener"
                        className="button secondary sm"
                      >
                        Listing <ExternalLink size={13} />
                      </a>
                    )}
                    <button
                      type="button"
                      className="button secondary sm"
                      aria-label={`Delete ${item.site_name}`}
                      onClick={() =>
                        action(async () => {
                          await api(`/custom-exposures/${item.id}`, "DELETE");
                          load();
                        }, "Custom exposure deleted")
                      }
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                </div>
                {item.notes && <p className="muted">{item.notes}</p>}
                <div className="actions" style={{ marginTop: 8 }}>
                  <select
                    aria-label={`Status for ${item.site_name}`}
                    value={item.status}
                    onChange={(e) =>
                      action(async () => {
                        await api(`/custom-exposures/${item.id}`, "PUT", {
                          status: e.target.value,
                        });
                        load();
                      }, "Status updated")
                    }
                  >
                    <option value="identified">Identified</option>
                    <option value="draft_prepared">Draft Prepared</option>
                    <option value="request_sent">Request Sent</option>
                    <option value="verified_removed">Verified Removed</option>
                    <option value="reappeared">Reappeared</option>
                  </select>
                  <button
                    type="button"
                    className="button secondary sm"
                    onClick={() =>
                      action(async () => {
                        await api(
                          `/custom-exposures/${item.id}/prepare-draft`,
                          "POST",
                          {},
                        );
                        setExpandedDraftId(item.id);
                        load();
                      }, "Local removal draft prepared")
                    }
                  >
                    <FileText size={14} />{" "}
                    {item.draft_body ? "Regenerate Draft" : "Prepare Draft"}
                  </button>
                  {item.draft_body && (
                    <>
                      <button
                        type="button"
                        className="button secondary sm"
                        onClick={() =>
                          setExpandedDraftId(
                            expandedDraftId === item.id ? null : item.id,
                          )
                        }
                      >
                        {expandedDraftId === item.id
                          ? "Hide Draft"
                          : "View Draft"}
                      </button>
                      <a
                        href={`/api/v1/custom-exposures/${item.id}/export-eml`}
                        className="button sm"
                      >
                        <Download size={14} /> Export .eml
                      </a>
                    </>
                  )}
                </div>
                {expandedDraftId === item.id && item.draft_body && (
                  <pre className="finding-meta" style={{ marginTop: 10 }}>
                    Subject: {item.draft_subject}
                    {"\n\n"}
                    {item.draft_body}
                  </pre>
                )}
              </article>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
