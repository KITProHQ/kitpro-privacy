import { useEffect, useState } from "react";
import { ExternalLink, Search } from "lucide-react";

export interface HelpTopic {
  id: string;
  category: string;
  title: string;
  summary: string;
  details: string[];
}

export const HELP_TOPICS: HelpTopic[] = [
  {
    id: "getting-started",
    category: "Getting Started",
    title: "Discovery-first workflow from investigation to verified removal",
    summary:
      "Investigate exposure first, confirm matches manually, minimize disclosure, and track verification rechecks.",
    details: [
      "1. Create a Privacy Profile with only the minimum details needed.",
      "2. Open Privacy Discovery to check which brokers have public/official lookups, preview lookup disclosures, or record manual evidence.",
      "3. Confirm possible matches manually (matches are never auto-confirmed).",
      "4. Open Broker Directory, filter to Confirmed exposures (recommended), or explicitly acknowledge proactive opt-out disclosure risk before staging minimized drafts.",
      "5. Review the Disclosure Preview, approve each request individually, track delivery/replies, and schedule periodic rechecks for reappearance.",
    ],
  },
  {
    id: "discovery-vs-directory",
    category: "Privacy Discovery",
    title: "Broker directory vs. confirmed exposure & proactive opt-outs",
    summary:
      "Being listed in the broker directory does not mean a broker holds your data; proactive opt-outs carry disclosure risk.",
    details: [
      "Why discovery precedes disclosure: Sending a deletion request to a broker that has no record of you can hand them your name and email for the first time.",
      "Why not all brokers offer public lookups: B2B data aggregators and background services often have no public people-search page; a failed or unavailable lookup never proves a broker lacks your data.",
      "External search risks: Even searching a public people-search site discloses your query terms to that site and its logs—use minimal terms.",
      "Proactive opt-outs & data minimization: Where statutory rights permit proactive opt-outs, KITPro Privacy defaults to minimal fields (name and email) and lets you strip optional location/secondary-email fields.",
      "Public listing removal vs. underlying records: A listing disappearing from a public web page does not prove all underlying database records were deleted; schedule periodic verification rechecks.",
    ],
  },
  {
    id: "selection-presets",
    category: "Campaigns & Selection",
    title: "How broker selection presets (10, 25, 50, 100, custom) work",
    summary:
      "Presets select the first N eligible brokers in alphabetical order matching your active filters—never a ranking or sending recommendation.",
    details: [
      "Eligibility excludes brokers with an existing request for the selected profile, brokers outside the profile's jurisdiction, platform-blocked entries, and unverified contacts (unless you explicitly opt in).",
      "No popularity, importance, or broker risk scores are invented.",
      "Selected for local drafts means how many draft rows you are preparing locally—0 messages are transmitted when creating a campaign.",
    ],
  },
  {
    id: "mailbox-configuration",
    category: "Email Safety",
    title: "Integrated mailbox setup: SMTP vs. IMAP and App Passwords",
    summary:
      "Configure Gmail, Google Workspace, Yahoo, iCloud, Proton Bridge, or custom TLS servers directly in Settings.",
    details: [
      "SMTP sends approved requests and follow-ups; IMAP reads incoming replies into your Inbox (read-only, never marking mail read or deleting messages).",
      "Gmail, Google Workspace, Yahoo Mail, and iCloud Mail require 2-Step Verification and a provider-generated App Password.",
      "Outlook.com and Microsoft 365 retired Basic Authentication (passwords) in favor of OAuth 2.0 (SASL XOAUTH2). Password login is not supported; use .eml export or a supported privacy mailbox.",
      "Proton Mail requires a paid plan running Proton Mail Bridge locally with KITPRO_ALLOW_LOCAL_MAIL_HOSTS=127.0.0.1 set on the server.",
      "Saved credentials are AES-256-GCM encrypted with your external key, never returned by APIs, and never included in exports.",
    ],
  },
  {
    id: "email-safety",
    category: "Email Safety",
    title: "SMTP/IMAP safety gates, provider rejections, and delivery suspension",
    summary:
      "Mail integration is disabled by default and automatically suspends if a provider rejects or leaves a delivery uncertain.",
    details: [
      "Even when server environment variables are configured, SMTP sending and IMAP import remain off until you acknowledge the risks in Settings.",
      "Consumer and workspace providers (Gmail, Outlook/Microsoft 365, Proton Mail) enforce strict anti-spam and rolling 24-hour sending limits. No threshold guarantees account safety.",
      "If SMTP receives a provider restriction/rejection (such as 421, 450, 451, 452, 550, 554, or quota/rate/policy errors) or times out, the request becomes delivery_uncertain and application SMTP delivery suspends automatically.",
      "Automatic retry is never performed. Inspect your provider's Sent folder and logs, resolve every delivery_uncertain request, and explicitly resume in Settings—or pause SMTP anytime with the kill switch.",
    ],
  },
  {
    id: "dedicated-mailbox",
    category: "Email Safety",
    title: "Benefits and limitations of a dedicated privacy correspondence mailbox",
    summary:
      "Using a separate mailbox isolates broker replies and protects your primary account, with important caveats.",
    details: [
      "Benefits: Keeps broker replies, bounces, and follow-up threads separate from personal mail; limits disruption if a provider temporarily restricts sending.",
      "Limitations: Brand-new mailboxes often have lower initial sending reputations and stricter anti-abuse limits. Some brokers also require an email address they already hold on file to locate your record.",
      "Alternative: You can always export .eml drafts without configuring SMTP/IMAP in this app.",
    ],
  },
  {
    id: "manual-forms-id",
    category: "Manual Forms & ID",
    title: "Web-only opt-out forms and identity document demands",
    summary:
      "Some brokers do not accept email and require manual web forms, CAPTCHAs, or identity verification.",
    details: [
      "KITPro Privacy never bypasses CAPTCHAs or submits web forms automatically.",
      "Approve a manual-form draft to record steps: Form opened, Verification requested, Verification completed outside app, Blocked by identity document demand, or Form submitted manually.",
      "Never send government ID documents blindly by email. Check the broker's official privacy portal and redact unnecessary fields if verification is genuinely required by law.",
    ],
  },
  {
    id: "statuses",
    category: "Statuses & Tracking",
    title: "Understanding request statuses and why sent ≠ confirmed",
    summary:
      "Each status separates draft preparation, approval, delivery, broker reply, and independent confirmation.",
    details: [
      "Draft: Local only; edit or discard freely.",
      "Approved: Reviewed and authorized for export, manual submission, or single SMTP send.",
      "Sent (unverified): Delivery recorded, not proof of deletion.",
      "Responded (needs review): Imported or recorded broker reply; verify independently before confirming.",
      "Confirmed removed: Operator recorded independent verification. Brokers may still recollect data later.",
      "Delivery uncertain: SMTP failed or timed out; inspect provider logs and resolve manually.",
    ],
  },
  {
    id: "privacy-backups",
    category: "Privacy & Backups",
    title: "Local encryption, key custody, and backups",
    summary:
      "Sensitive profile fields, request bodies, and responses are encrypted at rest with an external key.",
    details: [
      "Personal fields in SQLite are encrypted using KITPRO_DATA_KEY_FILE / KITPRO_DATA_KEY, kept outside the database.",
      "Back up both the SQLite database and your external data key in separate secure locations. Losing the key prevents recovery.",
      "This application makes no telemetry calls, loads no external fonts/scripts/analytics, and only opens external links when you click them.",
    ],
  },
  {
    id: "responsible-use-legal",
    category: "Responsible Use & Legal Limits",
    title: "Jurisdiction limits and request disclaimers",
    summary:
      "KITPro Privacy is an organizational tool, not legal advice, and does not guarantee statutory compliance.",
    details: [
      "Request drafting in this alpha is limited to your own information; authorized-agent requests are unavailable.",
      "Statutory rights (such as CCPA/CPRA, GDPR, UK GDPR, or other regional laws) depend on residency and broker applicability.",
      "The public alpha bundles no broker contacts. Import only records you may lawfully use, and verify every recipient before sending.",
    ],
  },
  {
    id: "data-breach-monitoring",
    category: "Privacy Intelligence",
    title: "Data breach monitoring and limitations",
    summary:
      "Check email addresses for public breach metadata with explicit disclosure approval, or log breach notices manually.",
    details: [
      "External checks (XposedOrNot free public metadata or optional Have I Been Pwned API v3 key in Settings) require previewing and approving the exact email address sent.",
      "KITPro Privacy never downloads stolen databases, retrieves leaked passwords, or stores compromised credentials.",
      "Zero reported breaches does not prove an account has never been compromised; some incidents are private or unreported.",
    ],
  },
  {
    id: "online-account-inventory",
    category: "Privacy Intelligence",
    title: "Online account inventory vs. data deletion",
    summary:
      "Track active, dormant, and closed online accounts separately from full personal data deletion.",
    details: [
      "Closing or deactivating an account does not automatically delete all personal data retained for legal, billing, or backup reasons.",
      "Account identifiers and notes are encrypted at rest. Never store passwords or passkeys inside KITPro Privacy.",
      "Use the curated Official Account Closure Guides to locate data export and permanent deletion portals.",
    ],
  },
  {
    id: "footprint-and-adapters",
    category: "Privacy Intelligence",
    title: "Digital footprint previews and community discovery adapters",
    summary:
      "Inspect candidate public username URLs locally and review statically vetted discovery adapters.",
    details: [
      "Username Footprint Preview builds candidate public profile links locally without sending any background network requests.",
      "Shared usernames do not prove an account belongs to you—always verify before recording an exposure.",
      "Community Discovery Adapters declare exact allowed domains and required fields, and untrusted runtime code loading is disabled.",
    ],
  },
  {
    id: "reappearance-monitoring",
    category: "Privacy Intelligence",
    title: "Reappearance monitoring and local verification reminders",
    summary:
      "Schedule local recheck reminders and compare historical verification events to catch re-published listings.",
    details: [
      "Data brokers frequently refresh records from public or commercial sources, causing previously removed profiles to reappear.",
      "KITPro Privacy schedules local reminders by default and never runs silent unattended searches with your personal information.",
      "Use Verify Listing in Privacy Discovery to record whether a listing is still present, removed, or reappeared.",
    ],
  },
  {
    id: "exposure-reports-redaction",
    category: "Privacy Intelligence",
    title: "Personal data exposure reports and redacted exports",
    summary:
      "Generate printable, evidence-based exposure reports with redaction enabled by default.",
    details: [
      "Exposure Reports summarize observed data categories, broker exposures, breach incidents, online accounts, and reappearance history.",
      "JSON and CSV exports redact profile names and sensitive account identifiers by default unless you explicitly authorize a sensitive export.",
      "All metrics derive strictly from recorded observations—KITPro Privacy never invents privacy scores or risk rankings.",
    ],
  },
];

export const EXTERNAL_RESOURCES: {
  group: string;
  label: string;
  url: string;
  note: string;
}[] = [
  {
    group: "Official Privacy Portals",
    label: "California Privacy Protection Agency — DROP",
    url: "https://privacy.ca.gov/drop/",
    note: "Official California Delete Request and Opt-out Platform.",
  },
  {
    group: "Official Privacy Portals",
    label: "U.S. Federal Trade Commission — Consumer Privacy",
    url: "https://consumer.ftc.gov/identity-theft-and-online-security/protecting-your-privacy",
    note: "Federal guidance on data privacy and identity protection.",
  },
  {
    group: "Official Privacy Portals",
    label: "European Data Protection Board (EDPB)",
    url: "https://www.edpb.europa.eu/",
    note: "EU GDPR rights and national supervisory authorities.",
  },
  {
    group: "Official Privacy Portals",
    label: "UK Information Commissioner's Office (ICO)",
    url: "https://ico.org.uk/for-the-public/",
    note: "UK GDPR erasure and data subject rights guidance.",
  },
  {
    group: "Official Privacy Portals",
    label: "Office of the Australian Information Commissioner (OAIC)",
    url: "https://www.oaic.gov.au/privacy/your-privacy-rights",
    note: "Australian Privacy Principles and correction/deletion rights.",
  },
  {
    group: "Email Provider Safety Docs",
    label: "Google Workspace / Gmail Sending Limits",
    url: "https://support.google.com/a/answer/166852",
    note: "Official daily limits and temporary sending block rules.",
  },
  {
    group: "Email Provider Safety Docs",
    label: "Microsoft Outlook.com / 365 Sending Limits",
    url: "https://support.microsoft.com/en-us/office/sending-limits-in-outlook-com-279ee200-594c-40f0-9ec8-bb6af7735c2e",
    note: "Official recipient limits and anti-spam enforcement.",
  },
  {
    group: "Email Provider Safety Docs",
    label: "Proton Mail Sending Limits & Anti-Abuse Policy",
    url: "https://proton.me/support/email-sending-limits",
    note: "Hourly/daily caps and bulk-mail restrictions.",
  },
  {
    group: "Upstream Project",
    label: "f-ck_data_brokers (Upstream Repository & Policy)",
    url: "https://github.com/gary23w/f-ck_data_brokers",
    note: "Pinned MIT upstream code. Its broker dataset is excluded from this public alpha.",
  },
];

export function filterHelpTopics(query: string): HelpTopic[] {
  const needle = query.trim().toLowerCase();
  if (!needle) return HELP_TOPICS;
  return HELP_TOPICS.filter(
    (topic) =>
      topic.category.toLowerCase().includes(needle) ||
      topic.title.toLowerCase().includes(needle) ||
      topic.summary.toLowerCase().includes(needle) ||
      topic.details.some((line) => line.toLowerCase().includes(needle)),
  );
}

const WALKTHROUGH_LAUNCHERS = [
  { id: "privacy_journey", title: "Guided Privacy Journey", page: "Dashboard" },
  { id: "mailbox_setup", title: "Guided Mailbox Setup", page: "Settings" },
  { id: "privacy_discovery", title: "Privacy Discovery", page: "Privacy Discovery" },
  { id: "removal_campaigns", title: "Removal Campaigns", page: "Campaigns" },
  { id: "breach_monitoring", title: "Data Breach Monitoring", page: "Data Breaches" },
  { id: "account_inventory", title: "Online Account Inventory", page: "Online Accounts" },
  { id: "correspondence_verification", title: "Correspondence & Verification", page: "Inbox" },
  { id: "backups_recovery", title: "Encrypted Backups", page: "Settings" },
];

export default function HelpCenterPage({
  onVisited,
  onOpenOnboarding,
  onLaunchWorkflow,
}: {
  onVisited: () => void;
  onOpenOnboarding: () => void;
  onLaunchWorkflow?: (workflowId: string, profileId?: number) => void;
}) {
  const [query, setQuery] = useState("");
  const topics = filterHelpTopics(query);

  useEffect(() => {
    onVisited();
  }, [onVisited]);

  return (
    <>
      <section className="panel steel">
        <div className="response-head">
          <div>
            <h2>Searchable Help Center</h2>
            <p className="muted" style={{ marginBottom: 0 }}>
              Plain-language guidance on campaigns, email safety, manual forms,
              statuses, and responsible-use limits.
            </p>
          </div>
          <button
            type="button"
            className="button secondary"
            onClick={onOpenOnboarding}
          >
            Review responsible-use notice
          </button>
        </div>
        <label className="search" style={{ marginTop: 14, maxWidth: 460 }}>
          <Search size={16} aria-hidden="true" />
          <input
            aria-label="Search Help Center"
            placeholder="Search topics (e.g., presets, SMTP, suspension, ID, DROP)"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </label>
      </section>

      {onLaunchWorkflow && (
        <section className="panel" aria-label="Guided walkthroughs">
          <h2>Interactive guided walkthroughs</h2>
          <p className="muted">
            Launch, resume, or restart any feature walkthrough without affecting
            saved data.
          </p>
          <div className="actions wrap">
            {WALKTHROUGH_LAUNCHERS.map((wf) => (
              <button
                key={wf.id}
                type="button"
                className="button secondary"
                onClick={() => onLaunchWorkflow(wf.id)}
              >
                {wf.title}
              </button>
            ))}
          </div>
        </section>
      )}

      {topics.length === 0 ? (
        <section className="panel">
          <div className="empty">
            No help topics matched "{query}". Try searching for "email",
            "presets", "manual", or "backup".
          </div>
        </section>
      ) : (
        <div className="help-grid">
          {topics.map((topic) => (
            <section className="panel help-card" key={topic.id}>
              <span className="pill">{topic.category}</span>
              <h3 style={{ marginTop: 10 }}>{topic.title}</h3>
              <p className="muted">{topic.summary}</p>
              <ul className="help-list">
                {topic.details.map((line, idx) => (
                  <li key={idx}>{line}</li>
                ))}
              </ul>
            </section>
          ))}
        </div>
      )}

      <section className="panel">
        <h2>Authoritative external resources</h2>
        <p className="muted">
          External links open in a new tab only when you click them. No
          external scripts, fonts, or tracking are loaded by this application.
        </p>
        <div className="help-links">
          {EXTERNAL_RESOURCES.map((res) => (
            <a
              key={res.url}
              href={res.url}
              target="_blank"
              rel="noreferrer"
              className="help-link-card"
            >
              <div>
                <small className="muted">{res.group}</small>
                <strong>
                  {res.label} <ExternalLink size={13} aria-hidden="true" />
                </strong>
                <span className="muted">{res.note}</span>
              </div>
            </a>
          ))}
        </div>
      </section>
    </>
  );
}
