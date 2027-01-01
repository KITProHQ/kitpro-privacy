import { useEffect, useState } from "react";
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

type OfficialStatus = {
  current_version: string;
  available_version: string;
  last_checked_at: string;
  last_success_at: string;
  last_error: string;
  update_enabled: number;
  cadence_hours: number;
  configured: boolean;
  last_import_id: number | null;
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
  const [official, setOfficial] = useState<OfficialStatus | null>(null);
  const [cadence, setCadence] = useState(24);

  useEffect(() => {
    api<OfficialStatus>("/registry/official/status").then((value) => {
      setOfficial(value);
      setCadence(value.cadence_hours);
    }).catch(() => undefined);
  }, []);

  async function run(task: () => Promise<void>) {
    setError("");
    setNotice("");
    setBusy(true);
    try {
      await task();
      setHistory(await api<History[]>("/registry/imports"));
      setOfficial(await api<OfficialStatus>("/registry/official/status"));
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
            The bundled KITPro registry starts with independently corroborated organizations.
            Local JSON imports remain reviewable and preserve request history.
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
      {official && (
        <div className="registry-preview">
          <h3>Official registry updates</h3>
          <p>Installed version: <strong>{official.current_version || "unknown"}</strong> · Last successful update: {official.last_success_at ? new Date(official.last_success_at).toLocaleString() : "bundled version"}</p>
          <p className="muted">Signed updates are data only. Checks send no profile information. {official.configured ? "A trusted update source is configured." : "Automatic updates await an approved signing trust root and official endpoint; the bundled registry works offline."}</p>
          {official.last_error && <p role="status" className="warning">Last update check: {official.last_error}</p>}
          <div className="actions wrap" style={{ alignItems: "center" }}>
            <label style={{ flexDirection: "row", alignItems: "center", gap: 8, whiteSpace: "nowrap" }}>
              Check every
              <input
                aria-label="Registry update cadence hours"
                type="number"
                min="6"
                max="720"
                style={{ width: 72, minHeight: 34 }}
                value={cadence}
                onChange={(event) => setCadence(Number(event.target.value))}
              />
              hours
            </label>
            <button className="button secondary" disabled={busy || !official.configured} onClick={() => run(async () => {
              await api("/registry/official/settings", "POST", { enabled: !official.update_enabled, cadence_hours: cadence });
              setNotice(official.update_enabled ? "Automatic checks paused." : "Automatic checks enabled.");
            })}>{official.update_enabled ? "Pause automatic checks" : "Enable automatic checks"}</button>
            <button className="button secondary" disabled={busy || !official.configured} onClick={() => run(async () => {
              const result = await api<{ status: string; changed?: number }>("/registry/official/check", "POST");
              setNotice(`Update check: ${result.status}${result.changed === undefined ? "" : ` · ${result.changed} records changed`}`);
              onChanged();
            })}>Check now</button>
            <button className="button secondary" disabled={busy || !official.last_import_id} onClick={() => run(async () => {
              if (!confirm("Roll back the latest trusted registry update? Local and historical records remain.")) return;
              await api("/registry/official/rollback", "POST");
              setNotice("Latest trusted registry update rolled back; replay protection remains active.");
              onChanged();
            })}>Roll back update</button>
          </div>
        </div>
      )}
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
