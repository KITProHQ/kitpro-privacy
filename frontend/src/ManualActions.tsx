import { useEffect, useState } from "react";
import { api } from "./api";
import { availableManualSteps } from "./status";

export default function ManualActions({
  request,
  onChanged,
}: {
  request: any;
  onChanged: (value: any) => void;
}) {
  const [step, setStep] = useState("opened");
  const [evidence, setEvidence] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const active = ["approved", "sent", "responded"].includes(request.status);
  useEffect(() => {
    if (request.status !== "approved" && step === "submitted")
      setStep("opened");
  }, [request.status, step]);
  return (
    <section className="manual-workflow">
      <h3>Manual form workflow</h3>
      <p className="muted">
        Check the broker domain yourself. Complete any form or verification in
        your browser; this application does not bypass verification or collect
        ID documents.
      </p>
      <a
        className="button secondary"
        href={request.recipient}
        target="_blank"
        rel="noreferrer"
      >
        Open broker page ↗
      </a>
      {active && (
        <form
          onSubmit={async (event) => {
            event.preventDefault();
            setError("");
            setBusy(true);
            try {
              await api(`/requests/${request.id}/manual-step`, "POST", {
                step,
                evidence,
              });
              onChanged(await api(`/requests/${request.id}`));
              setEvidence("");
            } catch (cause) {
              setError(
                cause instanceof Error
                  ? cause.message
                  : "Could not record progress",
              );
            } finally {
              setBusy(false);
            }
          }}
        >
          <label>
            Progress step
            <select
              value={step}
              onChange={(event) => setStep(event.target.value)}
            >
              {availableManualSteps(request.status).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
          </label>
          <label>
            Evidence or private note
            <textarea
              value={evidence}
              onChange={(event) => setEvidence(event.target.value)}
              required
              minLength={3}
              maxLength={1000}
              rows={3}
              placeholder="Record a confirmation number, date, or blocker. Do not paste identity documents."
            />
          </label>
          {error && (
            <p role="alert" className="error">
              {error}
            </p>
          )}
          <button className="button" type="submit" disabled={busy}>
            Record progress
          </button>
        </form>
      )}
      {request.manual_steps?.length > 0 && (
        <div className="list">
          {request.manual_steps.map((item: any) => (
            <div className="list-row" key={item.id}>
              <div>
                <strong>{item.step.replaceAll("_", " ")}</strong>
                <small>{item.evidence}</small>
              </div>
              <time>{new Date(item.created_at).toLocaleString()}</time>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
