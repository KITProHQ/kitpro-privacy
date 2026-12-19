import { useEffect, useState } from "react";
import { ShieldAlert, X } from "lucide-react";

export default function OnboardingModal({
  open,
  acknowledgedAt,
  onAcknowledge,
  onClose,
  onOpenHelp,
}: {
  open: boolean;
  acknowledgedAt: string;
  onAcknowledge: () => Promise<void>;
  onClose: () => void;
  onOpenHelp: () => void;
}) {
  const [checked, setChecked] = useState(Boolean(acknowledgedAt));
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setChecked(Boolean(acknowledgedAt));
  }, [acknowledgedAt, open]);

  useEffect(() => {
    if (!open || !acknowledgedAt) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, acknowledgedAt, onClose]);

  if (!open) return null;

  return (
    <div
      className="modal-back"
      onClick={(e) => {
        if (e.target === e.currentTarget && acknowledgedAt) onClose();
      }}
    >
      <div
        className="modal onboarding-modal"
        role="dialog"
        aria-modal="true"
        aria-label="Responsible use & getting started"
      >
        <div className="modal-head">
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <ShieldAlert size={18} aria-hidden="true" />
            <h2>Before you begin: Responsible use</h2>
          </div>
          {acknowledgedAt && (
            <button
              type="button"
              className="icon"
              aria-label="Close"
              onClick={onClose}
            >
              <X size={16} aria-hidden="true" />
            </button>
          )}
        </div>
        <p className="muted">
          KITPro Privacy helps you prepare, track, and follow up on data-broker
          opt-out requests locally. Review these safeguards before creating
          profiles or drafting requests:
        </p>
        <ul className="onboarding-points">
          <li>
            <strong>Discover exposure before disclosing data:</strong> A broker
            directory listing does not mean a broker holds your data. Use{" "}
            <strong>Privacy Discovery</strong> first to investigate and confirm
            exposure—sending requests to brokers with unknown exposure can
            provide them with personal information they did not previously hold.
          </li>
          <li>
            <strong>You are the sender:</strong> You are responsible for
            reviewing every recipient, disclosure preview, message, and minimal
            profile field before approving or sending. No email or external
            lookup is ever sent automatically.
          </li>
          <li>
            <strong>External disclosure &amp; unverified contacts:</strong>{" "}
            Sending a request shares your profile details with an external
            recipient. Unverified or generic contacts carry higher bounce or
            misdelivery risk and are excluded from default selections.
          </li>
          <li>
            <strong>Email provider limits:</strong> Consumer and workspace mail
            providers enforce strict anti-abuse and daily sending limits. Use a
            dedicated privacy correspondence mailbox when possible, or export{" "}
            <code>.eml</code> drafts to send manually.
          </li>
          <li>
            <strong>Own requests only:</strong> Authorized-agent request drafting
            is unavailable in this alpha.
          </li>
          <li>
            <strong>Jurisdiction &amp; identity verification limits:</strong>{" "}
            Statutory rights vary by location, and some brokers require web
            forms or identity verification outside this app. This tool is not
            legal advice and does not guarantee compliance.
          </li>
          <li>
            <strong>Submitted is not confirmed removal:</strong> Delivery (or
            even a broker reply) does not prove deletion. Brokers may also
            recollect data later, so periodic follow-up and independent checks
            remain important.
          </li>
        </ul>
        <p className="footnote" style={{ marginTop: 8 }}>
          This public alpha excludes the upstream broker dataset and uses
          first-person request wording. Attributed upstream code remains MIT licensed.
        </p>
        {!acknowledgedAt ? (
          <label className="check" style={{ marginTop: 12 }}>
            <input
              type="checkbox"
              checked={checked}
              onChange={(e) => setChecked(e.target.checked)}
            />
            I understand these responsibilities, email provider risks, and
            limitations, and will review each request before authorizing delivery.
          </label>
        ) : (
          <p className="status-guidance" style={{ marginTop: 12 }}>
            Responsible-use notice acknowledged on{" "}
            {new Date(acknowledgedAt).toLocaleString()}.
          </p>
        )}
        <div className="actions wrap" style={{ justifyContent: "space-between" }}>
          <button
            type="button"
            className="button secondary"
            onClick={() => {
              if (acknowledgedAt) onClose();
              onOpenHelp();
            }}
          >
            Open Help Center
          </button>
          <div className="actions" style={{ marginTop: 0 }}>
            {acknowledgedAt ? (
              <button type="button" className="button" onClick={onClose}>
                Close
              </button>
            ) : (
              <button
                type="button"
                className="button"
                disabled={!checked || busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await onAcknowledge();
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                {busy ? "Saving…" : "Acknowledge & continue"}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
