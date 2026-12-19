import { useEffect, useState } from "react";

export type PromptConfig = {
  title: string;
  description: string;
  fieldLabel: string;
  placeholder?: string;
  submitLabel: string;
  kind?: "text" | "number";
  min?: number;
  max?: number;
  confirmText?: string;
  onSubmit: (value: string) => Promise<void>;
};

export default function EvidenceModal({
  config,
  onClose,
}: {
  config: PromptConfig | null;
  onClose: () => void;
}) {
  const [value, setValue] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    setValue("");
    setConfirmed(false);
    setError("");
    setBusy(false);
  }, [config]);

  useEffect(() => {
    if (!config) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !busy) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [config, busy, onClose]);

  if (!config) return null;

  return (
    <div
      className="modal-back"
      onClick={(event) => {
        if (event.target === event.currentTarget && !busy) onClose();
      }}
    >
      <div
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="evidence-modal-title"
      >
        <div className="modal-head">
          <h2 id="evidence-modal-title">{config.title}</h2>
          <button
            type="button"
            className="icon"
            aria-label="Close dialog"
            disabled={busy}
            onClick={onClose}
          >
            ×
          </button>
        </div>
        <p className="muted">{config.description}</p>
        <form
          onSubmit={async (event) => {
            event.preventDefault();
            setError("");
            setBusy(true);
            try {
              await config.onSubmit(value.trim());
              onClose();
            } catch (cause) {
              setError(
                cause instanceof Error ? cause.message : "Action failed",
              );
            } finally {
              setBusy(false);
            }
          }}
        >
          <label>
            {config.fieldLabel}
            {config.kind === "number" ? (
              <input
                type="number"
                required
                min={config.min ?? 1}
                max={config.max ?? 3650}
                value={value}
                onChange={(event) => setValue(event.target.value)}
                placeholder={config.placeholder}
                autoFocus
              />
            ) : (
              <textarea
                required
                minLength={3}
                maxLength={1000}
                rows={3}
                value={value}
                onChange={(event) => setValue(event.target.value)}
                placeholder={config.placeholder}
                autoFocus
              />
            )}
          </label>
          {config.confirmText && (
            <label className="check">
              <input
                type="checkbox"
                required
                checked={confirmed}
                onChange={(event) => setConfirmed(event.target.checked)}
              />
              <span>{config.confirmText}</span>
            </label>
          )}
          {error && (
            <p role="alert" className="error">
              {error}
            </p>
          )}
          <div className="actions">
            <button className="button" type="submit" disabled={busy}>
              {config.submitLabel}
            </button>
            <button
              className="button secondary"
              type="button"
              disabled={busy}
              onClick={onClose}
            >
              Cancel
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
