# Responsible Use, Privacy & Disclaimers

## Purpose and attribution

KITPro Privacy is a local-first workspace for organizing, drafting, and tracking data-broker opt-out requests. Published alpha.1 starts with zero broker contacts; the unpublished alpha.2 candidate includes 300 independently sourced directory organizations. Both use first-person, non-statutory request wording. A directory entry is not evidence that an organization holds your data, and a corroborated contact may change. Attributed MIT-licensed code from [`f-ck_data_brokers`](https://github.com/gary23w/f-ck_data_brokers) remains in `engine/`; its broker dataset is excluded from public packages. See `THIRD_PARTY_NOTICES.md`.

## Discovery-first privacy & data minimization

1. **Directory listing ≠ confirmed exposure:** A broker appearing in the directory does not mean it holds your personal data. Investigate exposure in **Privacy Discovery** before sending requests so you do not disclose personal information to brokers that did not previously possess it.
2. **External search disclosure:** Searching a public people-search site discloses your query terms to that website and its network logs. KITPro Privacy previews lookup terms locally and defaults to minimal fields.
3. **Unavailable lookups:** Not all brokers offer public lookups (especially B2B data aggregators). A failed, blocked, or unavailable lookup never proves a broker lacks your data.
4. **Proactive opt-outs & minimization:** Where statutory rights permit proactive opt-outs, KITPro Privacy requires explicit acknowledgment for unknown-exposure brokers and defaults drafts to minimal fields (`name`, `email`).
5. **Public listing removal ≠ underlying deletion:** When a public listing disappears, underlying non-public records may still exist or reappear later. Schedule periodic verification rechecks.

## User responsibility & acceptable use

1. **You are the sender.** You are solely responsible for reviewing every recipient address, subject, message body, and personal detail before approving or sending any request.
2. **Own requests only.** Authorized-agent request drafting is unavailable in this alpha. Use request workflows only for your own information.
3. **External disclosure.** Approving and sending a request transmits personal details in your profile to an external third-party recipient. Use only the minimum information required.
4. **Unverified contacts.** Generic or unverified broker addresses carry bounce and misdelivery risks. KITPro Privacy excludes unverified contacts from default selections; opting in requires deliberate action.
5. **No unattended automation or CAPTCHA bypass.** KITPro Privacy never submits web forms automatically, never bypasses CAPTCHAs or anti-bot checks, and never sends email without individual request approval and explicit operator action.
6. **Sent does not mean removed.** SMTP acceptance or manual submission only records delivery. Brokers may ignore, refuse, request identity verification, or recollect data later. Independent verification is required before marking a request `confirmed`.

## Email provider safety & dedicated privacy mailboxes

Consumer and workspace email providers (including Gmail/Google Workspace, Microsoft Outlook.com/365, and Proton Mail) enforce strict anti-abuse, anti-bulk, and rolling 24-hour sending limits. **No sending count or preset in this application guarantees mailbox safety or prevents provider rate-limiting.**

- **Default-off integration:** Even when `KITPRO_SMTP_*` or `KITPRO_IMAP_*` environment variables are configured on the server, SMTP sending and IMAP import remain disabled until the operator explicitly acknowledges these risks and enables them in **Settings -> Mail delivery safety**.
- **Automatic delivery suspension:** If SMTP receives a provider restriction/rejection (such as `421`, `450`, `451`, `452`, `550`, `554`, or quota/rate/policy errors) or leaves a delivery in `delivery_uncertain`, application SMTP delivery suspends automatically. Automatic retry is disabled. The operator must inspect provider logs, resolve all `delivery_uncertain` requests, and explicitly resume delivery.
- **Kill switch:** Operators can disable application SMTP delivery immediately from Settings or Removal Requests.
- **Dedicated privacy mailbox — benefits & limitations:**
  - *Benefits:* Isolates broker replies, bounces, and follow-up threads from primary personal or work email and limits disruption if a provider temporarily restricts sending.
  - *Limitations:* Newly created mailboxes often have lower initial sending reputations and tighter provider caps. In addition, some brokers require requests to originate from an email address already on file to locate a record.
  - *Manual fallback:* `.eml` draft export and manual submission tracking remain available without configuring SMTP or IMAP.

## Privacy & local data handling

- **Local-only processing:** Profiles, drafts, campaigns, responses, and audit logs are stored locally in SQLite with sensitive fields encrypted at rest using an external key (`KITPRO_DATA_KEY_FILE` / `KITPRO_DATA_KEY`).
- **Zero telemetry or external tracking:** The application makes no telemetry calls, loads no external fonts, scripts, or analytics, and only opens external reference links when the user clicks them.
- **Key custody:** Back up the database and the external encryption key separately. Losing the encryption key prevents recovery of encrypted records.

## No legal advice & no warranty

Adapted from upstream `engine/policy.md` (MIT):

- KITPro Privacy is provided **"AS IS"** without warranty of any kind.
- Nothing in the application, Help Center, status guidance, or generated letter templates constitutes legal advice, creates an attorney-client relationship, or guarantees statutory compliance (including CCPA/CPRA, GDPR, UK GDPR, or other regional privacy laws).
- Jurisdictional applicability, statutory response deadlines, and identity verification requirements vary by location and broker.

## Legal review status

No professional legal review has occurred. The following questions remain for a future expansion or hosted offering; the public alpha does not activate the uncleared statutory templates or authorized-agent workflow:

1. **Public Terms of Use and Liability Disclaimers:** Enforceability of the AS-IS warranty disclaimer, limitation of liability, and acceptable-use terms across target jurisdictions.
2. **Jurisdiction-Specific Statutory Templates:** Legal sufficiency of upstream wording under CCPA/CPRA, state privacy laws, EU/UK GDPR, and Australian Privacy Principles before any future activation.
3. **Authorized-Agent / Representation:** Whether a future workflow could meet applicable authorization and verification rules.
4. **Public Release Privacy Notice & Data-Handling Disclosures:** Formal privacy notice language if KITPro Privacy is distributed as a downloadable package or appliance.


## Phase 9 Responsible-Use Additions

- **Breach Monitoring Limitations:** Checking an email address for public breach metadata transmits that address to the chosen provider (`XposedOrNot` or `Have I Been Pwned`). Zero reported breaches never proves an account has not been compromised.
- **Account Closure vs. Data Deletion:** Closing or deactivating an online account does not automatically delete all personal data retained for legal, billing, or backup purposes. Submit separate deletion requests where applicable.
- **Username Footprint Previews:** Candidate public username URLs do not prove an account belongs to you. Verify ownership before recording an exposure.
- **Evidence-Based Metrics Only:** KITPro Privacy never invents privacy scores, risk rankings, or confidence percentages. All metrics reflect recorded observations only.
