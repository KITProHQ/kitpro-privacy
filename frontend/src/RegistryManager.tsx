import { useState } from "react";
import { api } from "./api";

type Preview = {
  import_id: number;
  digest: string;
  source_name: string;
  revision: string;
  counts: Record<string, number>;
  duplicates: { id: string; similar_ids: string[] }[];
  changes: { id: string; name: string; change: string }[];
};

type History = {
  id: number;
  source_name: string;
  revision: string;
  status: string;
  created_at: string;
};

export default function RegistryManager({
  onChanged,
}: {
  onChanged: () => void;
}) {
  const [preview, setPreview] = useState<Preview | null>(null);
  const [history, setHistory] = useState<History[]>([]);
  const [accepted, setAccepted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  async function run(task: () => Promise<void>) {
    setError("");
    setNotice("");
    setBusy(true);
    try {
      await task();
      setHistory(await api<History[]>("/registry/imports"));
    } catch (cause) {
      setError(
        cause instanceof Error ? cause.message : "Registry action failed",
      );
    } finally {
      setBusy(false);
    }
  }

  async function previewFile(file?: File) {
    if (!file) return;
    await run(async () => {
      if (file.size > 5_000_000) throw new Error("Registry file exceeds 5 MB");
      const payload = JSON.parse(await file.text());
      setPreview(await api<Preview>("/registry/preview", "POST", payload));
      setAccepted(false);
      setNotice("Preview ready. Review changes before applying.");
    });
  }

  return (
    <section className="panel registry-manager">
      <div className="response-head">
        <div>
          <h2>Registry management</h2>
          <p className="muted">
            Preview a reviewed local JSON snapshot. This alpha preloads no broker contacts. Applying
            preserves request history; the latest import can be rolled back.
          </p>
        </div>
        <div className="actions wrap">
          <label className="button secondary file-button">
            Preview JSON file
            <input
              type="file"
              accept=".json,application/json"
              onChange={(event) => previewFile(event.target.files?.[0])}
            />
          </label>
          <button
            className="button secondary"
            disabled={busy}
            onClick={() =>
              run(async () => setHistory(await api("/registry/imports")))
            }
          >
            Import history
          </button>
        </div>
      </div>
      {error && (
        <p role="alert" className="error">
          {error}
        </p>
      )}
      {notice && (
        <p role="status" className="success-note">
          {notice}
        </p>
      )}
      {preview && (
        <div className="registry-preview">
          <h3>{preview.source_name}</h3>
          <p className="mono">
            Revision {preview.revision} · SHA-256 {preview.digest}
          </p>
          <p>
            {preview.counts.new} new · {preview.counts.updated} updated ·{" "}
            {preview.counts.unchanged} unchanged
          </p>
          {preview.duplicates.length > 0 && (
            <p role="status" className="warning">
              {preview.duplicates.length} names resemble existing broker IDs.
              Review these before accepting duplicates.
            </p>
          )}
          <div className="preview-list">
            {preview.changes
              .filter((item) => item.change !== "unchanged")
              .slice(0, 30)
              .map((item) => (
                <div className="list-row" key={item.id}>
                  <span>
                    {item.name} <small>{item.id}</small>
                  </span>
                  <span>{item.change}</span>
                </div>
              ))}
          </div>
          {preview.duplicates.length > 0 && (
            <label className="check">
              <input
                type="checkbox"
                checked={accepted}
                onChange={(e) => setAccepted(e.target.checked)}
              />
              I reviewed similar names and accept these distinct IDs
            </label>
          )}
          <button
            className="button"
            disabled={busy || (preview.duplicates.length > 0 && !accepted)}
            onClick={() =>
              run(async () => {
                await api(
                  `/registry/imports/${preview.import_id}/apply`,
                  "POST",
                  {
                    digest: preview.digest,
                    accept_duplicates: accepted,
                  },
                );
                setPreview(null);
                setNotice("Registry import applied.");
                onChanged();
              })
            }
          >
            Apply reviewed import
          </button>
        </div>
      )}
      {history.length > 0 && (
        <div className="registry-history">
          <h3>Import history</h3>
          {history.map((item, index) => (
            <div className="list-row" key={item.id}>
              <div>
                <strong>{item.source_name}</strong>
                <small>
                  {item.revision} · {item.status}
                </small>
              </div>
              {index === 0 && item.status === "applied" && (
                <button
                  className="button secondary"
                  disabled={busy}
                  onClick={() => {
                    if (
                      !confirm(
                        `Roll back import ${item.id}? Request history will be preserved.`,
                      )
                    )
                      return;
                    run(async () => {
                      await api(
                        `/registry/imports/${item.id}/rollback`,
                        "POST",
                      );
                      setNotice("Latest import rolled back.");
                      onChanged();
                    });
                  }}
                >
                  Roll back
                </button>
              )}
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
