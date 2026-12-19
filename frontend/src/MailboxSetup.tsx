import { useEffect, useState } from "react";
import { ExternalLink } from "lucide-react";
import { api } from "./api";
import HelpTip from "./HelpTip";

function DiagnosticPanel({
  title,
  result,
}: {
  title: string;
  result: any;
}) {
  const stages: { key: string; label: string; status: string; detail: string }[] =
    Array.isArray(result?.stages) ? result.stages : [];
  const tips: string[] = Array.isArray(result?.troubleshooting)
    ? result.troubleshooting
    : [];
  return (
    <div
      role="status"
      className={result.ok ? "status-guidance diag-panel" : "warning diag-panel"}
      style={{ marginTop: 10 }}
    >
      <div>
        <strong>
          {title} {result.ok ? "passed" : "failed"}:
        </strong>{" "}
        {result.detail}
      </div>
      {stages.length > 0 ? (
        <ul className="diag-stages">
          {stages.map((st) => (
            <li key={st.key} className={`diag-stage diag-${st.status}`}>
              <span className="pill">{st.status}</span>{" "}
              <strong>{st.label}:</strong> {st.detail}
            </li>
          ))}
        </ul>
      ) : (
        <div className="muted" style={{ marginTop: 4 }}>
          DNS: {result.dns_ok ? "ok" : "fail"} · TLS:{" "}
          {result.tls_ok ? "ok" : "fail"} · Auth:{" "}
          {result.auth_ok ? "ok" : "fail"}
        </div>
      )}
      {tips.length > 0 && (
        <div style={{ marginTop: 8 }}>
          <strong>Troubleshooting:</strong>
          <ul style={{ margin: "4px 0 0 18px" }}>
            {tips.map((tip) => (
              <li key={tip}>{tip}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

export default function MailboxSetup({
  tick,
  action,
  onQualifiedChange,
}: {
  tick: number;
  action: (fn: () => Promise<any>, message?: string) => Promise<void>;
  onQualifiedChange?: () => void;
}) {
  const [providers, setProviders] = useState<any[]>([]);
  const [localAllowed, setLocalAllowed] = useState(false);
  const [current, setCurrent] = useState<any | null>(null);

  const [provider, setProvider] = useState("gmail");
  const [mailboxEmail, setMailboxEmail] = useState("");
  const [smtpHost, setSmtpHost] = useState("smtp.gmail.com");
  const [smtpPort, setSmtpPort] = useState("587");
  const [smtpSecurity, setSmtpSecurity] = useState("starttls");
  const [smtpUser, setSmtpUser] = useState("");
  const [smtpPassword, setSmtpPassword] = useState("");
  const [imapHost, setImapHost] = useState("imap.gmail.com");
  const [imapPort, setImapPort] = useState("993");
  const [imapSecurity, setImapSecurity] = useState("ssl");
  const [imapUser, setImapUser] = useState("");
  const [imapPassword, setImapPassword] = useState("");
  const [showAdvanced, setShowAdvanced] = useState(false);

  const [sendSelfTest, setSendSelfTest] = useState(false);
  const [confirmSelfTest, setConfirmSelfTest] = useState(false);
  const [smtpResult, setSmtpResult] = useState<any | null>(null);
  const [imapResult, setImapResult] = useState<any | null>(null);

  useEffect(() => {
    api<any>("/mailbox/providers")
      .then((res) => {
        setProviders(res.providers || []);
        setLocalAllowed(Boolean(res.local_mail_hosts_configured));
      })
      .catch(() => {});
    api<any>("/mailbox")
      .then((res) => {
        setCurrent(res);
        if (res.source === "database") {
          setProvider(res.provider || "custom");
          setMailboxEmail(res.mailbox_email || "");
          setSmtpHost(res.smtp_host || "");
          setSmtpPort(String(res.smtp_port || 587));
          setSmtpSecurity(res.smtp_security || "starttls");
          setSmtpUser(res.smtp_user || "");
          setImapHost(res.imap_host || "");
          setImapPort(String(res.imap_port || 993));
          setImapSecurity(res.imap_security || "ssl");
          setImapUser(res.imap_user || "");
        }
      })
      .catch(() => {});
  }, [tick]);

  const spec = providers.find((p) => p.id === provider);
  const isOAuth = spec?.support === "oauth_required";

  const onProviderChange = (nextId: string) => {
    setProvider(nextId);
    const next = providers.find((p) => p.id === nextId);
    if (next) {
      setSmtpHost(next.smtp_host || "");
      setSmtpPort(String(next.smtp_port || 587));
      setSmtpSecurity(next.smtp_security || "starttls");
      setImapHost(next.imap_host || "");
      setImapPort(String(next.imap_port || 993));
      setImapSecurity(next.imap_security || "ssl");
    }
  };

  return (
    <section className="panel" style={{ gridColumn: "1 / -1" }}>
      <div className="response-head">
        <div>
          <h2>
            Mailbox configuration{" "}
            <HelpTip label="About mailbox configuration">
              Configure a dedicated privacy mailbox in the app without editing
              server environment files. Credentials are encrypted with your
              external data key and never returned after saving.
            </HelpTip>
          </h2>
          <p className="muted" style={{ marginBottom: 0 }}>
            SMTP sends approved requests and follow-ups. IMAP reads replies into
            your Inbox (read-only). Consider using a dedicated privacy
            correspondence mailbox.
          </p>
        </div>
        {current?.source === "database" && (
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            <span className="pill">
              Configured: {current.mailbox_email} ({current.provider})
            </span>
            <span className="pill">
              {current.smtp_qualified ? "SMTP qualified" : "SMTP test required"}
            </span>
            {current.imap_host && (
              <span className="pill">
                {current.imap_qualified ? "IMAP qualified" : "IMAP test required"}
              </span>
            )}
          </div>
        )}
        {current?.source === "environment" && (
          <span className="pill">Using server environment config</span>
        )}
      </div>

      <div className="workflow-steps" aria-label="Mailbox setup steps">
        <span className="pill">
          1. Save encrypted credentials
        </span>
        <span className="pill">
          2. Pass SMTP &amp; IMAP diagnostics (no email sent)
        </span>
        <span className="pill">
          3. Acknowledge &amp; enable in Mail Delivery Safety
        </span>
      </div>

      <form
        style={{ marginTop: 14 }}
        onSubmit={(e) => {
          e.preventDefault();
          action(async () => {
            await api("/mailbox", "PUT", {
              provider,
              mailbox_email: mailboxEmail,
              smtp_host: smtpHost,
              smtp_port: Number(smtpPort),
              smtp_security: smtpSecurity,
              smtp_user: smtpUser || mailboxEmail,
              smtp_password: smtpPassword,
              imap_host: imapHost,
              imap_port: Number(imapPort || 993),
              imap_security: imapSecurity,
              imap_user: imapUser || smtpUser || mailboxEmail,
              imap_password: imapPassword,
              active: true,
            });
            setSmtpPassword("");
            setImapPassword("");
          }, "Mailbox credentials encrypted and saved");
        }}
      >
        <div className="form-grid">
          <label>
            Email provider
            <select
              aria-label="Email provider"
              value={provider}
              onChange={(e) => onProviderChange(e.target.value)}
            >
              {providers.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}{" "}
                  {p.support === "oauth_required"
                    ? "(OAuth 2.0 required)"
                    : p.support === "local_bridge"
                      ? "(Local Bridge)"
                      : ""}
                </option>
              ))}
            </select>
          </label>
          <label>
            Mailbox address (From)
            <input
              type="email"
              aria-label="Mailbox address"
              placeholder="privacy-box@example.com"
              value={mailboxEmail}
              required
              onChange={(e) => {
                setMailboxEmail(e.target.value);
                if (!smtpUser) setSmtpUser(e.target.value);
              }}
            />
          </label>
        </div>

        {spec && (
          <div
            role="note"
            className={isOAuth ? "warning provider-guide" : "status-guidance provider-guide"}
            style={{ marginBottom: 12 }}
          >
            <div>
              <strong>{spec.name}:</strong> {spec.notes}
            </div>
            {Array.isArray(spec.steps) && spec.steps.length > 0 && (
              <ol className="provider-steps">
                {spec.steps.map((step: string) => (
                  <li key={step}>{step}</li>
                ))}
              </ol>
            )}
            {spec.smtp_host && (
              <div className="muted" style={{ fontSize: "0.85rem", marginTop: 6 }}>
                Server defaults: SMTP <code>{spec.smtp_host}:{spec.smtp_port}</code> (
                {String(spec.smtp_security).toUpperCase()})
                {spec.imap_host && (
                  <>
                    {" "}
                    · IMAP <code>{spec.imap_host}:{spec.imap_port}</code> (
                    {String(spec.imap_security).toUpperCase()})
                  </>
                )}
              </div>
            )}
            {Array.isArray(spec.links) && spec.links.length > 0 ? (
              <div className="provider-links">
                {spec.links.map((lk: { label: string; url: string }) => (
                  <a
                    key={lk.url}
                    href={lk.url}
                    target="_blank"
                    rel="noreferrer"
                    className="provider-link"
                  >
                    {lk.label} <ExternalLink size={12} aria-hidden="true" />
                  </a>
                ))}
              </div>
            ) : (
              spec.docs_url && (
                <div className="provider-links">
                  <a
                    href={spec.docs_url}
                    target="_blank"
                    rel="noreferrer"
                    className="provider-link"
                  >
                    Official instructions{" "}
                    <ExternalLink size={12} aria-hidden="true" />
                  </a>
                </div>
              )
            )}
            {spec.safety_note && (
              <div className="muted" style={{ fontSize: "0.85rem", marginTop: 6 }}>
                {spec.safety_note}
              </div>
            )}
            {spec.support === "local_bridge" && !localAllowed && (
              <div style={{ marginTop: 4 }}>
                Note: <code>KITPRO_ALLOW_LOCAL_MAIL_HOSTS=127.0.0.1</code> is
                not currently set on the server.
              </div>
            )}
          </div>
        )}

        {!isOAuth && (
          <>
            <div className="form-grid">
              <label>
                SMTP username
                <input
                  aria-label="SMTP username"
                  placeholder={spec?.username_hint || "user@example.com"}
                  value={smtpUser}
                  required
                  onChange={(e) => setSmtpUser(e.target.value)}
                />
              </label>
              <label>
                SMTP password / App Password{" "}
                {current?.smtp_password_set && (
                  <small className="muted">(stored encrypted)</small>
                )}
                <input
                  type="password"
                  aria-label="SMTP password"
                  placeholder={
                    current?.smtp_password_set
                      ? "Leave blank to keep stored credential"
                      : "Enter app password"
                  }
                  value={smtpPassword}
                  required={!current?.smtp_password_set}
                  onChange={(e) => setSmtpPassword(e.target.value)}
                />
              </label>
            </div>

            <div style={{ marginBottom: 10 }}>
              <button
                type="button"
                className="button secondary"
                onClick={() => setShowAdvanced((v) => !v)}
              >
                {showAdvanced
                  ? "Hide advanced server settings"
                  : "Show advanced SMTP / IMAP settings"}
              </button>
            </div>

            {showAdvanced && (
              <div className="form-grid" style={{ marginBottom: 8 }}>
                <label>
                  SMTP host
                  <input
                    aria-label="SMTP host"
                    value={smtpHost}
                    required
                    onChange={(e) => setSmtpHost(e.target.value)}
                  />
                </label>
                <div className="form-grid">
                  <label>
                    SMTP port
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      aria-label="SMTP port"
                      value={smtpPort}
                      required
                      onChange={(e) => setSmtpPort(e.target.value)}
                    />
                  </label>
                  <label>
                    SMTP security
                    <select
                      aria-label="SMTP security"
                      value={smtpSecurity}
                      onChange={(e) => setSmtpSecurity(e.target.value)}
                    >
                      <option value="starttls">STARTTLS (587)</option>
                      <option value="ssl">SSL / TLS (465)</option>
                    </select>
                  </label>
                </div>
                <label>
                  IMAP host (optional)
                  <input
                    aria-label="IMAP host"
                    value={imapHost}
                    onChange={(e) => setImapHost(e.target.value)}
                  />
                </label>
                <div className="form-grid">
                  <label>
                    IMAP port
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      aria-label="IMAP port"
                      value={imapPort}
                      onChange={(e) => setImapPort(e.target.value)}
                    />
                  </label>
                  <label>
                    IMAP security
                    <select
                      aria-label="IMAP security"
                      value={imapSecurity}
                      onChange={(e) => setImapSecurity(e.target.value)}
                    >
                      <option value="ssl">SSL / TLS (993)</option>
                      <option value="starttls">STARTTLS (143/1143)</option>
                    </select>
                  </label>
                </div>
                <label>
                  IMAP username (defaults to SMTP username)
                  <input
                    aria-label="IMAP username"
                    value={imapUser}
                    onChange={(e) => setImapUser(e.target.value)}
                  />
                </label>
                <label>
                  IMAP password (defaults to SMTP password)
                  <input
                    type="password"
                    aria-label="IMAP password"
                    placeholder={
                      current?.imap_password_set
                        ? "Leave blank to keep stored credential"
                        : "Leave blank to reuse SMTP password"
                    }
                    value={imapPassword}
                    onChange={(e) => setImapPassword(e.target.value)}
                  />
                </label>
              </div>
            )}

            <div className="actions wrap">
              <button type="submit" className="button">
                {current?.source === "database"
                  ? "Save / update mailbox"
                  : "Save mailbox"}
              </button>
              {current?.source === "database" && (
                <button
                  type="button"
                  className="button secondary"
                  onClick={() => {
                    if (
                      confirm(
                        "Remove stored mailbox credentials and disable SMTP/IMAP?",
                      )
                    ) {
                      action(async () => {
                        await api("/mailbox", "DELETE");
                        setSmtpResult(null);
                        setImapResult(null);
                      }, "Mailbox removed and mail delivery disabled");
                    }
                  }}
                >
                  Remove mailbox
                </button>
              )}
            </div>
          </>
        )}
      </form>

      {(current?.smtp_password_set || current?.imap_password_set) && (
        <div
          style={{
            marginTop: 16,
            paddingTop: 14,
            borderTop: "1px solid var(--line)",
          }}
        >
          <h3>Connection diagnostics</h3>
          <div className="actions wrap" style={{ marginTop: 8 }}>
            <button
              type="button"
              className="button secondary"
              onClick={async () => {
                const res = await api<any>("/mailbox/test-smtp", "POST", {
                  send_self_test: sendSelfTest,
                  confirm_self_test: confirmSelfTest,
                });
                setSmtpResult(res);
                onQualifiedChange?.();
              }}
            >
              Test SMTP connection
            </button>
            <button
              type="button"
              className="button secondary"
              onClick={async () => {
                const res = await api<any>("/mailbox/test-imap", "POST");
                setImapResult(res);
                onQualifiedChange?.();
              }}
            >
              Test IMAP connection
            </button>
          </div>
          <label className="check" style={{ marginTop: 10 }}>
            <input
              type="checkbox"
              checked={sendSelfTest}
              onChange={(e) => {
                setSendSelfTest(e.target.checked);
                if (!e.target.checked) setConfirmSelfTest(false);
              }}
            />
            Send a clearly labeled test message to my own mailbox address (
            {current?.mailbox_email})
          </label>
          {sendSelfTest && (
            <label className="check">
              <input
                type="checkbox"
                checked={confirmSelfTest}
                onChange={(e) => setConfirmSelfTest(e.target.checked)}
              />
              I confirm sending a test email to {current?.mailbox_email}.
            </label>
          )}
          {smtpResult && <DiagnosticPanel title="SMTP test" result={smtpResult} />}
          {imapResult && <DiagnosticPanel title="IMAP test" result={imapResult} />}
        </div>
      )}
    </section>
  );
}
