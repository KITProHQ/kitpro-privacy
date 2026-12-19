import { useEffect, useState } from "react";
import { api } from "./api";
import { exposureStatusInfo } from "./status";

const OPTIONAL_FIELD_LABELS: [string, string][] = [
  ["email2", "Secondary email"],
  ["city", "City"],
  ["region", "Region / State"],
  ["country", "Country"],
];

export default function DisclosurePreview({
  requestId,
  requestStatus,
  tick,
  action,
  onRegenerated,
}: {
  requestId: number;
  requestStatus: string;
  tick: number;
  action: (fn: () => Promise<any>, message?: string) => Promise<void>;
  onRegenerated: () => Promise<void>;
}) {
  const [preview, setPreview] = useState<any | null>(null);
  const [selectedFields, setSelectedFields] = useState<string[]>([
    "name",
    "email",
  ]);
  const [expanded, setExpanded] = useState(true);

  useEffect(() => {
    api<any>(`/requests/${requestId}/disclosure`)
      .then((res) => {
        setPreview(res);
        setSelectedFields(res.included_fields || ["name", "email"]);
      })
      .catch(() => setPreview(null));
  }, [requestId, requestStatus, tick]);

  if (!preview) return null;

  const canMinimize = ["draft", "approved"].includes(requestStatus);
  const expInfo = exposureStatusInfo(preview.exposure_status);

  const toggleOptional = (field: string) => {
    setSelectedFields((prev) =>
      prev.includes(field) ? prev.filter((f) => f !== field) : [...prev, field],
    );
  };

  return (
    <section className="panel steel disclosure-box" aria-label="Disclosure preview">
      <div className="response-head">
        <div>
          <h3>Personal information disclosure preview</h3>
          <small className="muted">
            Destination: <strong>{preview.destination}</strong> ({preview.recipient}) ·{" "}
            {preview.contact_quality === "unverified"
              ? "Unverified contact"
              : "Registry-listed contact"}
          </small>
        </div>
        <button
          type="button"
          className="button secondary"
          onClick={() => setExpanded((v) => !v)}
        >
          {expanded ? "Hide disclosure" : "Show disclosure"}
        </button>
      </div>

      {preview.unknown_exposure_warning && (
        <p role="note" className="warning" style={{ marginTop: 10 }}>
          <strong>Unknown exposure warning:</strong>{" "}
          {preview.unknown_exposure_warning}
        </p>
      )}

      {expanded && (
        <div style={{ marginTop: 10 }}>
          <dl className="disclosure-dl">
            <dt>Exposure status</dt>
            <dd>
              <strong>{expInfo.label}</strong>
              {preview.exposure_evidence ? ` — ${preview.exposure_evidence}` : ""}
            </dd>
            <dt>Purpose</dt>
            <dd>{preview.purpose}</dd>
            <dt>Fields included in draft</dt>
            <dd>
              {Object.entries(preview.included_values || {}).map(([k, v]) => (
                <span key={k} className="pill" style={{ marginRight: 6 }}>
                  {k}: {String(v)}
                </span>
              ))}
            </dd>
            <dt>Additional info requested</dt>
            <dd>{preview.additional_info_requested}</dd>
          </dl>

          {canMinimize && (
            <div className="minimize-bar">
              <div className="actions wrap" style={{ marginTop: 0 }}>
                <span className="muted" style={{ fontSize: 12.5 }}>
                  Minimal defaults (<code>name</code>, <code>email</code>) + optional
                  fields:
                </span>
                {OPTIONAL_FIELD_LABELS.map(([field, label]) => (
                  <label key={field} className="check" style={{ marginBottom: 0 }}>
                    <input
                      type="checkbox"
                      checked={selectedFields.includes(field)}
                      onChange={() => toggleOptional(field)}
                    />
                    {label}
                  </label>
                ))}
              </div>
              <button
                type="button"
                className="button secondary"
                onClick={() =>
                  action(async () => {
                    await api(`/requests/${requestId}/minimize`, "PUT", {
                      included_fields: selectedFields,
                    });
                    await onRegenerated();
                  }, "Draft regenerated with minimized fields (re-approval required)")
                }
              >
                Minimize &amp; regenerate draft
              </button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
