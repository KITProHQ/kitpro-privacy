import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  LayoutDashboard,
  Building2,
  Layers,
  Send,
  Inbox,
  CalendarClock,
  Users,
  ChartNoAxesColumn,
  History,
  Settings,
  Menu,
  Sun,
  Moon,
  Plus,
  Search,
  LogOut,
  HelpCircle,
  SearchCheck,
  ShieldAlert,
  Globe,
  Cpu,
  Eye,
  EyeOff,
} from "lucide-react";
import { api, csrf, setCsrf } from "./api";
import {
  AutomationStatusChip,
  AutomationStatusSnapshot,
  MobileBottomNav,
  ProvenanceRail,
  requestToProvenanceStages,
} from "./LedgerPrimitives";
import AutomationPage from "./AutomationPage";
import NotificationBell from "./NotificationBell";
import RegistryManager from "./RegistryManager";
import ManualActions from "./ManualActions";
import EvidenceModal, { PromptConfig } from "./EvidenceModal";
import CampaignsPage from "./CampaignsPage";
import HelpCenterPage from "./HelpCenterPage";
import HelpTip from "./HelpTip";
import OnboardingModal from "./OnboardingModal";
import DiscoveryPage from "./DiscoveryPage";
import DashboardPage from "./DashboardPage";
import BreachesPage from "./BreachesPage";
import AccountsPage from "./AccountsPage";
import ReportsPage from "./ReportsPage";
import WorkflowDrawer from "./WorkflowDrawer";
import DisclosurePreview from "./DisclosurePreview";
import MailboxSetup from "./MailboxSetup";
import KitproMark from "./KitproMark";
import {
  CLASSIFICATION_LABELS,
  DISCOVERY_CAPABILITY_LABELS,
  SELECTION_PRESETS,
  explainSelectionEligibility,
  exposureStatusInfo,
  filterEligibleBrokers,
  isBrokerSelectable,
  selectBrokerPreset,
  selectEligibleBrokerIds,
  statusInfo,
} from "./status";
import "./style.css";

type Page =
  | "Dashboard"
  | "Privacy Discovery"
  | "Data Breaches"
  | "Online Accounts"
  | "Broker Directory"
  | "Campaigns"
  | "Removal Requests"
  | "Inbox"
  | "Follow-Ups"
  | "Privacy Profiles"
  | "Automation"
  | "Reports"
  | "Activity"
  | "Settings"
  | "Help Center";
const nav: [Page, React.ReactNode][] = [
  ["Dashboard", <LayoutDashboard />],
  ["Privacy Discovery", <SearchCheck />],
  ["Data Breaches", <ShieldAlert />],
  ["Online Accounts", <Globe />],
  ["Broker Directory", <Building2 />],
  ["Campaigns", <Layers />],
  ["Removal Requests", <Send />],
  ["Inbox", <Inbox />],
  ["Follow-Ups", <CalendarClock />],
  ["Privacy Profiles", <Users />],
  ["Automation", <Cpu />],
  ["Reports", <ChartNoAxesColumn />],
  ["Activity", <History />],
  ["Settings", <Settings />],
  ["Help Center", <HelpCircle />],
];
const NAV_GROUP_LABELS: Partial<Record<Page, string>> = {
  Dashboard: "Overview & intelligence",
  "Broker Directory": "Removal & correspondence",
  "Privacy Profiles": "Workspace",
};
const NAV_DIVIDERS = new Set<Page>(["Online Accounts", "Follow-Ups"]);
function useData<T>(path: string, refresh = 0) {
  const [data, setData] = useState<T | null>(null),
    [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    api<T>(path)
      .then((value) => {
        if (active) {
          setData(value);
          setError("");
        }
      })
      .catch((e) => {
        if (active) setError(e.message);
      });
    return () => {
      active = false;
    };
  }, [path, refresh]);
  return { data, error };
}
function Empty({ children }: { children: React.ReactNode }) {
  return <div className="empty">{children}</div>;
}
function Pill({ value }: { value: string }) {
  return (
    <span className={"pill " + value.replaceAll("_", "-")}>
      {statusInfo(value).label}
    </span>
  );
}
function Button({
  children,
  onClick,
  type = "button",
  secondary = false,
  disabled = false,
}: {
  children: React.ReactNode;
  onClick?: () => void;
  type?: "button" | "submit";
  secondary?: boolean;
  disabled?: boolean;
}) {
  return (
    <button
      type={type}
      onClick={onClick}
      disabled={disabled}
      className={secondary ? "button secondary" : "button"}
    >
      {children}
    </button>
  );
}
function App() {
  const [account, setAccount] = useState<any>(null),
    [setup, setSetup] = useState(false),
    [page, setPage] = useState<Page>("Dashboard"),
    [tick, setTick] = useState(0),
    [error, setError] = useState(""),
    [notice, setNotice] = useState(""),
    [menu, setMenu] = useState(false),
    [onboarding, setOnboarding] = useState<any>(null),
    [onboardingOpen, setOnboardingOpen] = useState(false),
    [activeWorkflow, setActiveWorkflow] = useState<{
      id: string;
      profileId: number;
      profileName?: string;
    } | null>(null),
    [journeyOffer, setJourneyOffer] = useState<{
      id: number;
      name: string;
    } | null>(null),
    [showPassword, setShowPassword] = useState(false),
    [automationStatus, setAutomationStatus] =
      useState<AutomationStatusSnapshot | null>(null),
    [automationUnavailable, setAutomationUnavailable] = useState(false),
    [theme, setTheme] = useState(
      localStorage.getItem("kitpro-theme") || "system",
    );
  const fetchAutomationStatus = () => {
    if (!account) return;
    api<AutomationStatusSnapshot>("/automation/status")
      .then((res) => {
        setAutomationStatus(res);
        setAutomationUnavailable(false);
      })
      .catch(() => {
        setAutomationUnavailable(true);
      });
  };
  useEffect(() => {
    if (!account) {
      setAutomationStatus(null);
      setAutomationUnavailable(false);
      return;
    }
    fetchAutomationStatus();
  }, [account, tick, page]);
  const handleResumeAutomation = async () => {
    await action(async () => {
      await api("/automation/resume", "POST", {});
      await fetchAutomationStatus();
    }, "Automation resumed");
  };
  const PAGE_WALKTHROUGH: Partial<Record<Page, string>> = {
    Dashboard: "privacy_journey",
    "Privacy Discovery": "privacy_discovery",
    Campaigns: "removal_campaigns",
    "Data Breaches": "breach_monitoring",
    "Online Accounts": "account_inventory",
    Inbox: "correspondence_verification",
    Settings: "mailbox_setup",
  };
  const launchWorkflow = async (
    workflowId: string,
    profileId = 0,
    profileName?: string,
  ) => {
    try {
      await api(`/workflows/${encodeURIComponent(workflowId)}/progress`, "POST", {
        profile_id: profileId,
        action: "start",
      });
    } catch {
      // Allow opening drawer even if progress post is deferred
    }
    setActiveWorkflow({ id: workflowId, profileId, profileName });
  };
  useEffect(() => {
    if (!account) {
      setOnboarding(null);
      setOnboardingOpen(false);
      return;
    }
    api<any>("/onboarding")
      .then((res) => {
        setOnboarding(res);
        if (!res.acknowledged_at) setOnboardingOpen(true);
      })
      .catch(() => {});
  }, [account, tick]);
  useEffect(() => {
    if (!menu) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMenu(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [menu]);
  useEffect(() => {
    api("/auth/me")
      .then((x: any) => {
        setAccount(x);
        setCsrf(x.csrf);
      })
      .catch(() =>
        api("/auth/state").then((x: any) => setSetup(x.setup_required)),
      );
  }, []);
  useEffect(() => {
    const isDark =
      theme === "dark" ||
      (theme === "system" &&
        matchMedia("(prefers-color-scheme: dark)").matches);
    document.documentElement.classList.toggle("dark", isDark);
    document.documentElement.setAttribute(
      "data-theme",
      isDark ? "dark" : "light",
    );
    localStorage.setItem("kitpro-theme", theme);
  }, [theme]);
  const reload = () => setTick((x) => x + 1);
  const action = async (fn: () => Promise<any>, message = "Saved") => {
    setError("");
    try {
      await fn();
      setNotice(message);
      reload();
    } catch (e: any) {
      setError(e.message);
    }
  };
  if (!account)
    return (
      <div className="auth-wrap">
        <div className="login-shell">
          <div className="login-thesis">
            <div className="auth-brand">
              <KitproMark size={32} />
              <span>KITPro Privacy</span>
            </div>
            <h1>Keep your personal data record under your own roof</h1>
            <p>
              A self-hosted ledger for investigating broker exposures,
              documenting breach incidents, and tracking every removal request
              from draft through independent verification.
            </p>
            <div className="login-ledger-facts">
              <div>
                <div className="login-fact-label">Local custody</div>
                <div className="login-fact-value">Self-hosted</div>
                <div className="login-fact-note">
                  Profiles and drafts stay on this server until you approve a
                  disclosure.
                </div>
              </div>
              <div>
                <div className="login-fact-label">Verification rule</div>
                <div className="login-fact-value">Evidence first</div>
                <div className="login-fact-note">
                  Sent requests and broker claims stay distinct from verified
                  removals.
                </div>
              </div>
            </div>
          </div>
          <div>
            <div className="auth-theme-row">
              <button
                type="button"
                className="button quiet sm"
                aria-label="Toggle theme"
                onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
              >
                {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
                <span>{theme === "dark" ? "Light mode" : "Dark mode"}</span>
              </button>
            </div>
            <div className="login-form-box">
              <h2>
                {setup ? "Create local workspace account" : "Sign in to local workspace"}
              </h2>
              <p className="muted small" style={{ marginBottom: 0 }}>
                Local authentication only. No cloud account, external fonts, or
                telemetry.
              </p>
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  const f = new FormData(e.currentTarget);
                  try {
                    const x: any = await api(
                      setup ? "/auth/setup" : "/auth/login",
                      "POST",
                      {
                        username: f.get("username"),
                        password: f.get("password"),
                        setup_token: setup ? f.get("setup_token") : undefined,
                      },
                    );
                    setCsrf(x.csrf);
                    setSetup(false);
                    setAccount(x);
                  } catch (e: any) {
                    setError(e.message);
                  }
                }}
              >
                <label>
                  Username
                  <input
                    name="username"
                    autoComplete="username"
                    required
                    minLength={3}
                  />
                </label>
                <div className="field-group">
                  <label htmlFor="auth-password">Password</label>
                  <div className="password-field">
                    <input
                      id="auth-password"
                      type={showPassword ? "text" : "password"}
                      name="password"
                      autoComplete={setup ? "new-password" : "current-password"}
                      required
                      minLength={12}
                    />
                    <button
                      type="button"
                      className="password-toggle"
                      aria-label={showPassword ? "Hide characters" : "Reveal characters"}
                      title={showPassword ? "Hide password" : "Show password"}
                      aria-pressed={showPassword}
                      onClick={() => setShowPassword((v) => !v)}
                    >
                      {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                    </button>
                  </div>
                </div>
                {setup && (
                  <label>
                    Private setup token
                    <input
                      type="password"
                      name="setup_token"
                      autoComplete="off"
                      required
                      aria-describedby="setup-hint"
                    />
                  </label>
                )}
                {error && (
                  <p role="alert" className="alert error" style={{ marginBottom: 0 }}>
                    {error}
                  </p>
                )}
                <Button type="submit">
                  {setup ? "Create local account" : "Sign in"}
                </Button>
              </form>
              <p className="small muted" id="setup-hint" style={{ marginBottom: 0 }}>
                {setup
                  ? "Create a password of at least 12 characters. Read the one-time setup token from your private .env file."
                  : "Credentials are checked strictly against this local server."}
              </p>
            </div>
          </div>
        </div>
      </div>
    );
  return (
    <div className="app-shell">
      {menu && (
        <div
          className="drawer-backdrop"
          aria-hidden="true"
          onClick={() => setMenu(false)}
        />
      )}
      <aside className={"sidebar " + (menu ? "open" : "")}>
        <div className="brand">
          <KitproMark size={30} />
          <div className="brand-text">
            <b>KITPro Privacy</b>
            <small>The Privacy Ledger</small>
          </div>
        </div>
        <nav aria-label="Primary navigation">
          {nav.map(([label, icon]) => (
            <React.Fragment key={label}>
              {NAV_GROUP_LABELS[label] && (
                <div className="nav-group-label" aria-hidden="true">
                  {NAV_GROUP_LABELS[label]}
                </div>
              )}
              <button
                className={page === label ? "active" : ""}
                aria-current={page === label ? "page" : undefined}
                onClick={() => {
                  setPage(label);
                  setMenu(false);
                  setError("");
                  setNotice("");
                }}
              >
                {icon}
                <span>{label}</span>
              </button>
              {NAV_DIVIDERS.has(label) && (
                <div className="nav-group-divider" role="separator" />
              )}
            </React.Fragment>
          ))}
        </nav>
        <div className="sidebar-footer">
          Local workspace
          <small>Data stays on this server</small>
        </div>
      </aside>
      <main>
        <header className="topbar">
          <div className="topbar-left">
            <button
              className="icon mobile"
              aria-label={menu ? "Close menu" : "Open menu"}
              aria-expanded={menu}
              onClick={() => setMenu(!menu)}
            >
              <Menu />
            </button>
            <span className="topbar-context">{page}</span>
          </div>
          <div className="top-actions">
            <AutomationStatusChip
              status={automationStatus}
              unavailable={automationUnavailable}
              onClick={() => {
                setPage("Automation");
                setMenu(false);
              }}
            />
            <NotificationBell
              tick={tick}
              onNavigate={setPage}
              action={action}
            />
            <button
              className="icon"
              aria-label="Toggle theme"
              title={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
              onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
            >
              {theme === "dark" ? <Sun /> : <Moon />}
            </button>
            <button
              className="icon"
              aria-label="Sign out"
              title="Sign out"
              onClick={() =>
                action(async () => {
                  await api("/auth/logout", "POST");
                  setAccount(null);
                  setCsrf("");
                  setMenu(false);
                  setPage("Dashboard");
                }, "")
              }
            >
              <LogOut />
            </button>
          </div>
        </header>
        <div className="content">
          <div className="page-heading">
            <div>
              <h1>{page}</h1>
              <p className="muted">{descriptions[page]}</p>
            </div>
            {PAGE_WALKTHROUGH[page] && (
              <Button
                secondary
                onClick={() => launchWorkflow(PAGE_WALKTHROUGH[page]!, 0)}
              >
                Guided walkthrough
              </Button>
            )}
          </div>
          {journeyOffer && (
            <div
              role="status"
              className="status-guidance row-between"
              style={{ marginBottom: 14 }}
            >
              <div>
                <strong>Profile created: {journeyOffer.name}</strong> — Start a
                guided Privacy Journey tailored to this profile?
              </div>
              <div className="actions" style={{ marginTop: 0 }}>
                <Button
                  onClick={() => {
                    const offer = journeyOffer;
                    setJourneyOffer(null);
                    launchWorkflow("privacy_journey", offer.id, offer.name);
                  }}
                >
                  Start Guided Privacy Journey
                </Button>
                <Button secondary onClick={() => setJourneyOffer(null)}>
                  Not now
                </Button>
              </div>
            </div>
          )}
          {activeWorkflow && (
            <WorkflowDrawer
              workflowId={activeWorkflow.id}
              profileId={activeWorkflow.profileId}
              profileName={activeWorkflow.profileName}
              tick={tick}
              onNavigate={setPage}
              onOpenOnboarding={() => setOnboardingOpen(true)}
              onClose={() => setActiveWorkflow(null)}
            />
          )}
          {error && (
            <div role="alert" className="alert error">
              {error}
            </div>
          )}
          {notice && (
            <div role="status" className="alert success">
              {notice}
              <button onClick={() => setNotice("")} aria-label="Dismiss">
                ×
              </button>
            </div>
          )}
          {page === "Dashboard" && (
            <DashboardPage
              tick={tick}
              onNavigate={setPage}
              onboarding={onboarding}
              onOpenOnboarding={() => setOnboardingOpen(true)}
              onDismissChecklist={() =>
                action(async () => {
                  const res = await api("/onboarding", "PUT", {
                    dismissed: true,
                  });
                  setOnboarding(res);
                }, "Privacy Journey hidden")
              }
              onUpdateOnboarding={setOnboarding}
              onLaunchWorkflow={(id, pid = 0) => launchWorkflow(id, pid)}
              automationStatus={automationStatus}
              onResumeAutomation={handleResumeAutomation}
            />
          )}
          {page === "Privacy Discovery" && (
            <DiscoveryPage
              tick={tick}
              action={action}
              onNavigateRequests={() => setPage("Removal Requests")}
              onNavigateDirectory={() => setPage("Broker Directory")}
              onNavigateCampaigns={() => setPage("Campaigns")}
              automationStatus={automationStatus}
              onResumeAutomation={handleResumeAutomation}
              onNavigateAutomation={() => setPage("Automation")}
            />
          )}
          {page === "Data Breaches" && (
            <BreachesPage
              tick={tick}
              action={action}
              onNavigateSettings={() => setPage("Settings")}
              onNavigate={(p) => setPage(p as Page)}
            />
          )}
          {page === "Online Accounts" && (
            <AccountsPage
              tick={tick}
              action={action}
              onNavigate={(p) => setPage(p as Page)}
            />
          )}
          {page === "Broker Directory" && (
            <Brokers
              tick={tick}
              action={action}
              onCampaignCreated={() => setPage("Campaigns")}
            />
          )}
          {page === "Campaigns" && (
            <CampaignsPage
              tick={tick}
              action={action}
              onGoDirectory={() => setPage("Broker Directory")}
            />
          )}
          {page === "Privacy Profiles" && (
            <Profiles
              tick={tick}
              action={action}
              onProfileCreated={(p: any) =>
                setJourneyOffer({ id: p.id, name: p.name })
              }
            />
          )}
          {page === "Automation" && (
            <AutomationPage tick={tick} action={action} />
          )}
          {page === "Removal Requests" && (
            <Requests tick={tick} action={action} />
          )}
          {page === "Inbox" && <InboxPage tick={tick} action={action} />}
          {page === "Follow-Ups" && <FollowUps tick={tick} action={action} />}
          {page === "Reports" && <ReportsPage tick={tick} />}
          {page === "Activity" && <Activity tick={tick} />}
          {page === "Settings" && (
            <SettingsPage
              tick={tick}
              action={action}
              theme={theme}
              setTheme={setTheme}
            />
          )}
          {page === "Help Center" && (
            <HelpCenterPage
              onVisited={() => {
                if (onboarding && !onboarding.help_reviewed_at) {
                  api("/onboarding", "PUT", { help_reviewed: true })
                    .then(setOnboarding)
                    .catch(() => {});
                }
              }}
              onOpenOnboarding={() => setOnboardingOpen(true)}
              onLaunchWorkflow={(id, pid = 0) => launchWorkflow(id, pid)}
            />
          )}
        </div>
      </main>
      <MobileBottomNav
        currentPage={page}
        menuOpen={menu}
        onNavigate={(next) => {
          setPage(next as Page);
          setMenu(false);
          setError("");
          setNotice("");
        }}
        onToggleMore={() => setMenu((v) => !v)}
      />
      <OnboardingModal
        open={onboardingOpen}
        acknowledgedAt={onboarding?.acknowledged_at || ""}
        onAcknowledge={async () => {
          const res = await api("/onboarding", "PUT", {
            acknowledge_responsible_use: true,
          });
          setOnboarding(res);
          setOnboardingOpen(false);
          setNotice("Responsible-use notice acknowledged");
        }}
        onClose={() => setOnboardingOpen(false)}
        onOpenHelp={() => setPage("Help Center")}
      />
    </div>
  );
}
const descriptions: Record<Page, string> = {
  Dashboard:
    "Your personal privacy overview: observed exposures, breach incidents, accounts, and recommended actions.",
  "Privacy Discovery":
    "Investigate potential exposure first, preview username footprints, and schedule verification rechecks.",
  "Data Breaches":
    "Run user-approved email breach metadata checks or log breach notifications and track remediation.",
  "Online Accounts":
    "Track services where you hold accounts, review privacy settings, and separate closure from data deletion.",
  "Broker Directory":
    "Filter the registry by exposure and contact provenance, and prepare targeted removal campaigns.",
  Campaigns:
    "Review individualized campaign drafts, approve each request, and track manual queues.",
  "Removal Requests": "Draft, review, approve, and track each request.",
  Inbox: "Record broker replies and correct their classification.",
  "Follow-Ups": "See due dates and prepare letters for review.",
  "Privacy Profiles": "Manage the minimum details used in requests.",
  Automation:
    "Manage background discovery scans, recurring monitoring schedules, and emergency pause controls.",
  Reports: "Review progress and export redacted summaries.",
  Activity: "An audit trail of actions in this workspace.",
  Settings: "Control preferences, email delivery safety, and deployment configuration.",
  "Help Center":
    "Searchable guides for campaigns, email safety, manual forms, and responsible use.",
};
function Brokers({
  tick,
  action,
  onCampaignCreated,
}: {
  tick: number;
  action: any;
  onCampaignCreated: () => void;
}) {
  const [q, setQ] = useState(""),
    [place, setPlace] = useState(""),
    [organizationType, setOrganizationType] = useState(""),
    [method, setMethod] = useState(""),
    [verification, setVerification] = useState(""),
    [exposureFilter, setExposureFilter] = useState(""),
    [profileId, setProfileId] = useState(""),
    [hideExisting, setHideExisting] = useState(true),
    [includeUnverified, setIncludeUnverified] = useState(false),
    [picked, setPicked] = useState<string[]>([]),
    [customCount, setCustomCount] = useState("15"),
    [showPreview, setShowPreview] = useState(false),
    [campaignName, setCampaignName] = useState(""),
    [campaignNotes, setCampaignNotes] = useState(""),
    [ackUnknown, setAckUnknown] = useState(false),
    [campaignModal, setCampaignModal] = useState(false),
    [selected, setSelected] = useState<any>(null);
  const { data: profiles } = useData<any[]>("/profiles", tick);
  const { data: places } = useData<any[]>("/places", 0);
  const { data: coverage } = useData<any>("/registry/official/coverage", tick);
  useEffect(() => {
    if (profiles?.length && !profileId) {
      setProfileId(String(profiles[0].id));
    }
  }, [profiles, profileId]);
  const query =
    "/brokers?q=" +
    encodeURIComponent(q) +
    "&place=" +
    encodeURIComponent(place) +
    "&method=" +
    encodeURIComponent(method) +
    "&organization_type=" +
    encodeURIComponent(organizationType) +
    "&verification=" +
    encodeURIComponent(verification) +
    "&exposure=" +
    encodeURIComponent(exposureFilter) +
    (profileId ? "&profile_id=" + encodeURIComponent(profileId) : "");
  const { data } = useData<any[]>(query, tick);
  const visible = (data || []).filter(
    (b) => !hideExisting || !b.existing_request_id,
  );
  const eligibleIds = selectEligibleBrokerIds(visible, includeUnverified);
  const eligibility = explainSelectionEligibility(visible, includeUnverified);
  const pickedSet = new Set(picked);
  const pickedBrokers = visible.filter((b) => pickedSet.has(b.id));
  const choose = (id: string) => api(`/brokers/${id}`).then(setSelected);
  const toggleOne = (id: string) => {
    setPicked((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    );
  };
  return (
    <>
      <section className="panel steel">
        <h2>Broker coverage</h2>
        <p><strong>{coverage?.organizations ?? "…"}</strong> independently sourced organizations · <strong>{coverage?.tier_a ?? "…"}</strong> with corroborated privacy channels · <strong>{coverage?.tier_b ?? "…"}</strong> directory-only</p>
        <p className="muted">{coverage?.email_contacts ?? "…"} role mailboxes · {coverage?.official_rights_urls ?? "…"} exact official rights links · {coverage?.automated_broker_lookups ?? 0} qualified automated broker lookups. Registration never proves your data is held.</p>
      </section>
      <section className="panel steel campaign-builder">
        <div className="campaign-filters">
          <label>
            Privacy profile
            <select
              aria-label="Campaign profile"
              value={profileId}
              onChange={(e) => {
                setProfileId(e.target.value);
                setPicked([]);
              }}
            >
              <option value="">All profiles (no duplicate check)</option>
              {profiles?.map((p: any) => (
                <option key={p.id} value={String(p.id)}>
                  {p.name}
                </option>
              ))}
            </select>
          </label>
          <label>
            Jurisdiction
            <select
              aria-label="Jurisdiction filter"
              value={place}
              onChange={(e) => setPlace(e.target.value)}
            >
              <option value="">All jurisdictions</option>
              {places?.map((p: any) => (
                <option key={p.key} value={p.key}>
                  {p.name}
                </option>
              ))}
            </select>
          </label>
          <label>
            Organization category
            <select aria-label="Organization category" value={organizationType} onChange={(e) => setOrganizationType(e.target.value)}>
              <option value="">All categories</option>
              {Object.keys(coverage?.categories || {}).sort().map((category) => <option key={category} value={category}>{category.replaceAll("_", " ")} ({coverage.categories[category]})</option>)}
            </select>
          </label>
          <label>
            Opt-out method
            <select
              aria-label="Opt-out method filter"
              value={method}
              onChange={(e) => setMethod(e.target.value)}
            >
              <option value="">All methods</option>
              <option value="email">Email</option>
              <option value="manual_form">Manual web form</option>
              <option value="platform_blocked">Platform (blocked)</option>
            </select>
          </label>
          <label>
            Contact verification{" "}
            <HelpTip label="About contact verification">
              KITPro official contacts are corroborated against a public registration.
              Directory-only and local imports need review before use. Link availability
              can change after verification.
            </HelpTip>
            <select
              aria-label="Contact verification filter"
              value={verification}
              onChange={(e) => setVerification(e.target.value)}
            >
              <option value="verified">Corroborated or reviewed</option>
              <option value="">All contacts</option>
              <option value="unverified">Unverified only</option>
            </select>
          </label>
          <label>
            Exposure status
            <select
              aria-label="Exposure status filter"
              value={exposureFilter}
              onChange={(e) => setExposureFilter(e.target.value)}
            >
              <option value="">All exposure states</option>
              <option value="confirmed">
                Confirmed exposures (recommended)
              </option>
              <option value="possible">Possible matches</option>
              <option value="unknown">Unknown / not investigated</option>
              <option value="investigated">Previously investigated</option>
            </select>
          </label>
          <label className="search">
            <Search size={16} aria-hidden="true" />
            <input
              aria-label="Search brokers"
              placeholder="Search broker names"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </label>
        </div>
        <div className="campaign-bar">
          <div className="actions wrap" style={{ marginTop: 0 }}>
            <label className="check" style={{ marginBottom: 0 }}>
              <input
                type="checkbox"
                checked={hideExisting}
                onChange={(e) => setHideExisting(e.target.checked)}
              />
              Hide brokers with existing request
            </label>
            <label className="check" style={{ marginBottom: 0 }}>
              <input
                type="checkbox"
                checked={includeUnverified}
                onChange={(e) => setIncludeUnverified(e.target.checked)}
              />
              Include unverified contacts in selection
            </label>
          </div>
          <div className="preset-bar">
            <span className="muted" style={{ fontSize: 13 }}>
              Selection presets{" "}
              <HelpTip label="How selection presets work">
                Presets pick the first N eligible brokers in alphabetical order
                matching your active filters. No popularity or importance scores
                are used. Presets only stage local drafts—0 messages are sent.
              </HelpTip>
              :
            </span>
            {SELECTION_PRESETS.map((n) => (
              <Button
                key={n}
                secondary
                disabled={eligibleIds.length === 0}
                onClick={() =>
                  setPicked(selectBrokerPreset(visible, n, includeUnverified))
                }
              >
                {n}
              </Button>
            ))}
            <Button
              secondary
              disabled={eligibleIds.length === 0}
              onClick={() => setPicked(eligibleIds)}
            >
              All eligible ({eligibleIds.length})
            </Button>
            <span className="preset-custom">
              <input
                type="number"
                min={1}
                max={Math.max(1, eligibleIds.length || 500)}
                aria-label="Custom broker count"
                value={customCount}
                onChange={(e) => setCustomCount(e.target.value)}
              />
              <Button
                secondary
                disabled={eligibleIds.length === 0}
                onClick={() =>
                  setPicked(
                    selectBrokerPreset(
                      visible,
                      Number(customCount),
                      includeUnverified,
                    ),
                  )
                }
              >
                Apply
              </Button>
            </span>
            {picked.length > 0 && (
              <Button secondary onClick={() => setPicked([])}>
                Clear ({picked.length})
              </Button>
            )}
          </div>
        </div>
        <div className="selection-summary">
          <div>
            <strong>Selected for local drafts: {picked.length}</strong> ·{" "}
            <span>
              Messages submitted: 0 (each draft requires individual review &amp;
              approval)
            </span>
            <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>
              Deterministic alphabetical selection from {eligibility.eligible}{" "}
              eligible brokers
              {eligibility.excludedExisting > 0
                ? ` · ${eligibility.excludedExisting} with existing requests excluded`
                : ""}
              {eligibility.excludedJurisdiction > 0
                ? ` · ${eligibility.excludedJurisdiction} outside jurisdiction excluded`
                : ""}
              {eligibility.excludedUnverified > 0
                ? ` · ${eligibility.excludedUnverified} unverified excluded`
                : ""}
              . Draft presets are organizational conveniences, not email sending
              recommendations.
            </div>
          </div>
          <div className="actions" style={{ marginTop: 0 }}>
            {picked.length > 0 && (
              <Button secondary onClick={() => setShowPreview((p) => !p)}>
                {showPreview ? "Hide preview" : `Preview (${picked.length})`}
              </Button>
            )}
            <Button
              disabled={!profileId || picked.length === 0}
              onClick={() => {
                setCampaignName(
                  `Removal campaign (${new Date().toISOString().slice(0, 10)})`,
                );
                setCampaignNotes("");
                setAckUnknown(false);
                setCampaignModal(true);
              }}
            >
              <Plus size={16} aria-hidden="true" /> Prepare campaign (
              {picked.length})
            </Button>
          </div>
        </div>
        {showPreview && pickedBrokers.length > 0 && (
          <div className="preview-chips" aria-label="Selected brokers preview">
            {pickedBrokers.map((b) => (
              <button
                key={b.id}
                type="button"
                className="preview-chip"
                onClick={() => toggleOne(b.id)}
                title={`Remove ${b.name} from selection`}
              >
                {b.name} ×
              </button>
            ))}
          </div>
        )}
      </section>
      <RegistryManager
        onChanged={() => action(async () => {}, "Registry updated")}
      />
      <div className="directory">
        <section className="panel table-panel">
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th className="col-check">Pick</th>
                  <th>Broker</th>
                  <th>Method</th>
                  <th>Provenance & Status</th>
                  <th>Requests</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((x) => {
                  const selectable = isBrokerSelectable(x, includeUnverified);
                  const checked = picked.includes(x.id);
                  return (
                    <tr
                      key={x.id}
                      className={selected?.id === x.id ? "chosen" : undefined}
                      aria-selected={selected?.id === x.id}
                      onClick={() => choose(x.id)}
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          choose(x.id);
                        }
                      }}
                    >
                      <td
                        className="col-check"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <input
                          type="checkbox"
                          aria-label={`Select ${x.name}`}
                          disabled={!selectable}
                          checked={checked}
                          onChange={() => toggleOne(x.id)}
                        />
                      </td>
                      <td>
                        <strong>{x.name}</strong>
                        <small>{x.id}</small>
                      </td>
                      <td>
                        {x.opt_out_method === "email"
                          ? "Email"
                          : x.opt_out_method === "manual_form"
                            ? "Manual form"
                            : "No qualified channel"}
                      </td>
                      <td>
                        <span>{x.source}</span>
                        <div style={{ marginTop: 4, display: "flex", gap: 6, flexWrap: "wrap" }}>
                          {x.exposure_status &&
                            x.exposure_status !== "not_investigated" && (
                              <span className="pill">
                                {exposureStatusInfo(x.exposure_status).label}
                              </span>
                            )}
                          {x.discovery_capability && (
                            <span className="pill">
                              {DISCOVERY_CAPABILITY_LABELS[
                                x.discovery_capability
                              ] || x.discovery_capability}
                            </span>
                          )}
                          {x.contact_quality === "unverified" && (
                            <span className="pill unverified">
                              {x.is_generic_email ? "Generic email" : "Unverified"}
                            </span>
                          )}
                          {x.existing_request_ref && (
                            <span className="pill warning-pill">
                              {x.existing_request_ref} · {x.existing_request_status}
                            </span>
                          )}
                          {x.jurisdiction_eligible === false && (
                            <span className="pill">Other jurisdiction</span>
                          )}
                        </div>
                      </td>
                      <td>{x.request_count}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {!data && <Empty>Loading registry…</Empty>}
          {data && visible.length === 0 && (
            <Empty>No matching brokers for the selected filters.</Empty>
          )}
        </section>
        <section className="panel detail">
          <h2>{selected?.name || "Select a broker"}</h2>
          {selected ? (
            <>
              <dl>
                <dt>Source</dt>
                <dd>{selected.source}</dd>
                {selected.registry_info?.schema === "broker-registry.v1" && <>
                  <dt>Legal organization</dt><dd>{selected.registry_info.legal_name}</dd>
                  <dt>Category</dt><dd>{selected.registry_info.organization_type?.replaceAll("_", " ")}</dd>
                  <dt>Verification tier</dt><dd>{selected.registry_info.verification_tier} · {selected.registry_info.privacy_channel_qualification?.replaceAll("_", " ")}</dd>
                  <dt>Discovery</dt><dd>Guided manual investigation. No automated broker lookup is qualified.</dd>
                  <dt>Registration period</dt><dd>{selected.registry_info.registration_period} California; current operating status unknown</dd>
                  <dt>Last corroborated</dt><dd>{selected.registry_info.last_verified_date}</dd>
                  <dt>Licensed source</dt><dd><a href={selected.registry_info.primary_source_url} target="_blank" rel="noreferrer">View attributed source ↗</a></dd>
                  <dt>Official reference</dt><dd><a href={selected.registry_info.official_reference_url} target="_blank" rel="noreferrer">View California registration file ↗</a></dd>
                </>}
                <dt>Email</dt>
                <dd>{selected.email || "No email listed"}</dd>
                <dt>Rights page</dt>
                <dd>
                  {selected.rights_url ? (
                    <a
                      href={selected.rights_url}
                      target="_blank"
                      rel="noreferrer"
                    >
                      Open opt-out page ↗
                    </a>
                  ) : (
                    "Not listed"
                  )}
                </dd>
                <dt>Website</dt>
                <dd>
                  {selected.website ? (
                    <a href={selected.website} target="_blank" rel="noreferrer">
                      Visit website ↗
                    </a>
                  ) : (
                    "Not listed"
                  )}
                </dd>
                <dt>Coverage</dt>
                <dd>
                  {selected.coverage === "[]"
                    ? "Not specified in bundled data"
                    : JSON.parse(selected.coverage).join(", ")}
                </dd>
                <dt>Revision</dt>
                <dd className="mono">
                  {selected.source_revision || "Legacy import"}
                </dd>
                <dt>Source page</dt>
                <dd>
                  {selected.source_url ? (
                    <a
                      href={selected.source_url}
                      target="_blank"
                      rel="noreferrer"
                    >
                      Open source ↗
                    </a>
                  ) : (
                    "Not recorded"
                  )}
                </dd>
                <dt>Delete page</dt>
                <dd>
                  {selected.delete_url ? (
                    <a
                      href={selected.delete_url}
                      target="_blank"
                      rel="noreferrer"
                    >
                      Open delete page ↗
                    </a>
                  ) : (
                    "Not listed"
                  )}
                </dd>
                <dt>Export page</dt>
                <dd>
                  {selected.export_url ? (
                    <a
                      href={selected.export_url}
                      target="_blank"
                      rel="noreferrer"
                    >
                      Open export page ↗
                    </a>
                  ) : (
                    "Not listed"
                  )}
                </dd>
                <dt>Imported</dt>
                <dd>{new Date(selected.updated_at).toLocaleDateString()}</dd>
                <dt>Request history</dt>
                <dd>{selected.requests?.length || 0} request(s)</dd>
              </dl>
              {selected.requests?.map((r: any) => (
                <div className="list-row" key={r.id}>
                  <span>{r.ref}</span>
                  <Pill value={r.status} />
                </div>
              ))}
              <p className="footnote">
                Confirm current contacts and review exactly what a request will disclose.
                A directory entry is never evidence that this organization holds your information.
              </p>
            </>
          ) : (
            <p className="muted">
              Choose a row to review its available contact methods and history.
            </p>
          )}
        </section>
      </div>
      {campaignModal && (
        <div
          className="modal-back"
          onClick={(e) => {
            if (e.target === e.currentTarget) setCampaignModal(false);
          }}
        >
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-label="Prepare removal campaign"
          >
            <div className="modal-head">
              <h2>Prepare removal campaign</h2>
              <button
                type="button"
                className="icon"
                aria-label="Close"
                onClick={() => setCampaignModal(false)}
              >
                ×
              </button>
            </div>
            <p className="muted">
              Prepares individualized local drafts for {picked.length} selected
              broker(s). Nothing is approved or transmitted until you review and
              approve each request.
            </p>
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                await action(async () => {
                  const unknownSelected = pickedBrokers.some(
                    (b) =>
                      !["confirmed_exposure", "reappeared"].includes(
                        b.exposure_status || "",
                      ),
                  );
                  const created = await api("/campaigns", "POST", {
                    name: campaignName,
                    profile_id: Number(profileId),
                    notes: campaignNotes,
                    broker_ids: picked,
                    include_unverified: includeUnverified,
                    acknowledge_unknown_exposure:
                      ackUnknown || !unknownSelected,
                    included_fields: ["name", "email"],
                  });
                  setPicked([]);
                  setCampaignModal(false);
                  onCampaignCreated();
                  return created;
                }, "Campaign drafts prepared locally");
              }}
            >
              {pickedBrokers.some(
                (b) =>
                  !["confirmed_exposure", "reappeared"].includes(
                    b.exposure_status || "",
                  ),
              ) && (
                <div className="warning" role="note" style={{ marginBottom: 12 }}>
                  <strong>Unknown exposure notice:</strong> One or more
                  selected brokers do not have confirmed exposure for this
                  profile. Preparing proactive opt-out drafts uses minimal
                  fields (<code>name</code>, <code>email</code>), but submitting
                  them may disclose personal details to brokers that did not
                  previously hold them.
                  <label className="check" style={{ marginTop: 8, marginBottom: 0 }}>
                    <input
                      type="checkbox"
                      checked={ackUnknown}
                      onChange={(e) => setAckUnknown(e.target.checked)}
                    />
                    I acknowledge proactive opt-out disclosure risk for
                    brokers with unknown exposure.
                  </label>
                </div>
              )}
              <label>
                Campaign name
                <input
                  required
                  minLength={2}
                  maxLength={120}
                  value={campaignName}
                  onChange={(e) => setCampaignName(e.target.value)}
                />
              </label>
              <label>
                Private notes (optional)
                <textarea
                  rows={3}
                  maxLength={1000}
                  value={campaignNotes}
                  onChange={(e) => setCampaignNotes(e.target.value)}
                />
              </label>
              <div className="actions">
                <Button type="submit">Prepare local drafts</Button>
                <Button secondary onClick={() => setCampaignModal(false)}>
                  Cancel
                </Button>
              </div>
            </form>
          </div>
        </div>
      )}
    </>
  );
}
function Profiles({
  tick,
  action,
  onProfileCreated,
}: {
  tick: number;
  action: any;
  onProfileCreated?: (p: any) => void;
}) {
  const { data } = useData<any[]>("/profiles", tick),
    { data: places } = useData<any[]>("/places", 0);
  const [editing, setEditing] = useState<any>(null),
    [open, setOpen] = useState(false),
    [modalError, setModalError] = useState("");
  useEffect(() => {
    if (!open) return;
    setModalError("");
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, editing]);
  return (
    <>
      <div className="toolbar right">
        <Button
          onClick={() => {
            setEditing(null);
            setOpen(true);
          }}
        >
          <Plus size={16} /> Add profile
        </Button>
      </div>
      {data?.length ? (
        <div className="cards">
          {data.map((x) => (
            <section className="panel profile-card" key={x.id}>
              <div className="avatar">{x.name[0]}</div>
              <h2>{x.name}</h2>
              <p>{x.email}</p>
              <p className="muted">
                {places?.find((p: any) => p.key === x.place)?.name || x.place}{" "}
                {x.represented ? "· Represented person" : ""}
              </p>
              <div className="actions">
                <Button
                  secondary
                  onClick={() => {
                    setEditing(x);
                    setOpen(true);
                  }}
                >
                  Edit
                </Button>
                <Button
                  secondary
                  onClick={() => {
                    if (
                      confirm(
                        `Permanently delete ${x.name} and all associated request history?`,
                      )
                    )
                      action(
                        () => api(`/profiles/${x.id}?force=true`, "DELETE"),
                        "Profile deleted",
                      );
                  }}
                >
                  Delete
                </Button>
              </div>
            </section>
          ))}
        </div>
      ) : (
        <Empty>
          No profiles yet. Add only details needed for the request you plan to
          send.
        </Empty>
      )}
      {open && (
        <div
          className="modal-back"
          onClick={(e) => {
            if (e.target === e.currentTarget) setOpen(false);
          }}
        >
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-label="Privacy profile"
          >
            <div className="modal-head">
              <h2>{editing ? "Edit" : "Add"} privacy profile</h2>
              <button
                type="button"
                className="icon"
                aria-label="Close"
                onClick={() => setOpen(false)}
              >
                ×
              </button>
            </div>
            <p className="muted">
              Stored in this server's SQLite database. A draft includes your
              name, email, and optional location. Nothing is sent until you
              approve and deliver it.
            </p>
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                setModalError("");
                const f = new FormData(e.currentTarget);
                const body = Object.fromEntries(f);
                try {
                  const saved = await api<any>(
                    editing ? `/profiles/${editing.id}` : "/profiles",
                    editing ? "PUT" : "POST",
                    {
                      ...body,
                      represented: false,
                      authorized: false,
                      monitoring_cadence_days:
                        Number(f.get("monitoring_cadence_days")) || 30,
                    },
                  );
                  setOpen(false);
                  if (!editing && saved?.id) onProfileCreated?.(saved);
                  await action(async () => {}, "Profile saved");
                } catch (err: any) {
                  setModalError(err?.message || "Could not save profile");
                }
              }}
            >
              <div className="form-grid">
                <label>
                  Full name
                  <input name="name" required defaultValue={editing?.name} />
                </label>
                <label>
                  Primary email
                  <input
                    name="email"
                    type="email"
                    required
                    defaultValue={editing?.email}
                  />
                </label>
                <label>
                  Alternate emails, comma separated
                  <input name="email2" defaultValue={editing?.email2} />
                </label>
                <label>
                  Jurisdiction
                  <select
                    name="place"
                    defaultValue={editing?.place || "california"}
                  >
                    {places?.map((p: any) => (
                      <option key={p.key} value={p.key}>
                        {p.name}
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  City
                  <input name="city" defaultValue={editing?.city} />
                </label>
                <label>
                  Region
                  <input name="region" defaultValue={editing?.region} />
                </label>
                <label>
                  Country
                  <input name="country" defaultValue={editing?.country} />
                </label>
                <label>
                  Household / Group (optional)
                  <input
                    name="household_group"
                    placeholder="e.g. Self, Spouse, Family"
                    defaultValue={editing?.household_group}
                  />
                </label>
                <label>
                  Public Usernames / Handles (optional, encrypted)
                  <input
                    name="usernames"
                    placeholder="e.g. handle1, handle2"
                    defaultValue={editing?.usernames}
                  />
                </label>
                <label>
                  Monitoring Cadence (days)
                  <input
                    name="monitoring_cadence_days"
                    type="number"
                    min={7}
                    max={365}
                    defaultValue={editing?.monitoring_cadence_days ?? 30}
                  />
                </label>
              </div>
              <p className="muted">Request drafting in this alpha is for your own information only. Authorized-agent requests are unavailable.</p>
              {modalError && (
                <p role="alert" className="error">
                  {modalError}
                </p>
              )}
              <div className="actions">
                <Button type="submit">Save profile</Button>
                <Button secondary onClick={() => setOpen(false)}>
                  Cancel
                </Button>
              </div>
            </form>
          </div>
        </div>
      )}
    </>
  );
}
function Requests({ tick, action }: { tick: number; action: any }) {
  const [selected, setSelected] = useState<any>(null),
    [profile, setProfile] = useState(""),
    [broker, setBroker] = useState(""),
    [search, setSearch] = useState(""),
    [subject, setSubject] = useState(""),
    [body, setBody] = useState(""),
    [promptConfig, setPromptConfig] = useState<PromptConfig | null>(null);
  const { data } = useData<any[]>("/requests", tick),
    { data: profiles } = useData<any[]>("/profiles", tick),
    { data: safety } = useData<any>("/mail/safety", tick),
    { data: brokers } = useData<any[]>(
      profile ? "/brokers?profile_id=" + encodeURIComponent(profile) : "/brokers",
      tick,
    );
  const eligibleBrokers = brokers
    ? filterEligibleBrokers(brokers, search).filter(
        (b) => b.jurisdiction_eligible !== false && !b.existing_request_id,
      )
    : [];
  useEffect(() => {
    if (selected) {
      setSubject(selected.subject);
      setBody(selected.body);
    }
  }, [selected]);
  return (
    <>
      <section className="panel">
        <h2>Create a request draft</h2>
        <p className="muted">
          Choose a profile and broker. Email contacts produce letters; form-only
          brokers produce instructions for a reviewed manual submission.
        </p>
        <div className="form-inline">
          <select
            aria-label="Profile"
            value={profile}
            onChange={(e) => setProfile(e.target.value)}
          >
            <option value="">Select profile</option>
            {profiles?.map((x) => (
              <option key={x.id} value={x.id}>
                {x.name}
              </option>
            ))}
          </select>
          <input
            aria-label="Filter brokers"
            placeholder="Filter brokers"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <select
            aria-label="Broker"
            value={broker}
            onChange={(e) => setBroker(e.target.value)}
          >
            <option value="">Select broker</option>
            {eligibleBrokers.slice(0, 100).map((x) => (
              <option key={x.id} value={x.id}>
                {x.name}
              </option>
            ))}
          </select>
          <Button
            disabled={!profile || !broker}
            onClick={() =>
              action(async () => {
                const x = await api("/requests", "POST", {
                  profile_id: Number(profile),
                  broker_id: broker,
                });
                setSelected(x);
              }, "Draft created")
            }
          >
            <Plus size={16} aria-hidden="true" /> Generate
          </Button>
        </div>
        {eligibleBrokers.length > 100 && (
          <p className="footnote">
            Showing first 100 of {eligibleBrokers.length} matching brokers. Type
            in Filter brokers to narrow the list.
          </p>
        )}
      </section>
      <div className="directory request-layout">
        <section className="panel">
          <h2>Request history</h2>
          {data?.length ? (
            <div className="list">
              {data.map((x) => (
                <button
                  className={
                    "request-row " + (selected?.id === x.id ? "chosen" : "")
                  }
                  key={x.id}
                  onClick={async () => {
                    try {
                      setSelected(await api(`/requests/${x.id}`));
                    } catch (e) {
                      console.error(e);
                    }
                  }}
                >
                  <span>
                    <strong>{x.broker_name}</strong>
                    <small>
                      {x.profile_name} · {x.ref}
                    </small>
                  </span>
                  <Pill value={x.status} />
                </button>
              ))}
            </div>
          ) : (
            <Empty>No requests. Generate a draft above to begin.</Empty>
          )}
        </section>
        <section className="panel detail">
          <h2>{selected ? selected.ref : "Select a request"}</h2>
          {selected ? (
            <>
              <div className="request-meta" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10 }}>
                <Pill value={selected.status} />
                <span>
                  {selected.method === "manual_form" ? "Form: " : "To: "}
                  {selected.recipient}
                  {selected.method === "email" && safety?.mailbox_email
                    ? ` — From: ${safety.mailbox_email}`
                    : ""}
                </span>
              </div>
              <ProvenanceRail
                stages={requestToProvenanceStages(selected.status)}
                label={`Verification stage for ${selected.ref}`}
              />
              {selected.contact_quality === "unverified" && (
                <p role="status" className="warning">
                  <strong>Unverified contact:</strong>{" "}
                  {selected.contact_warning}
                </p>
              )}
              <p className="status-guidance">
                {statusInfo(selected.status).guidance}{" "}
                <HelpTip label="About request statuses">
                  Drafts stay local. Approval confirms you reviewed the
                  message. Sent means delivery was recorded—not that the broker
                  deleted your data.
                </HelpTip>
              </p>
              {selected.status === "draft" && (
                <p role="note" className="warning">
                  <strong>Review before approving:</strong> Approving confirms
                  you reviewed the recipient ({selected.recipient}) and personal
                  details to be disclosed externally. Sending remains a separate
                  step and does not guarantee removal.
                </p>
              )}
              <DisclosurePreview
                requestId={selected.id}
                requestStatus={selected.status}
                tick={tick}
                action={action}
                onRegenerated={async () => {
                  setSelected(await api(`/requests/${selected.id}`));
                }}
              />
              {selected.status === "approved" &&
                selected.method === "email" &&
                safety &&
                (!safety.delivery_enabled || safety.suspended) && (
                  <p role="note" className="warning">
                    <strong>
                      {safety.suspended
                        ? "SMTP delivery suspended:"
                        : "SMTP delivery disabled:"}
                    </strong>{" "}
                    {safety.suspended
                      ? safety.suspended_reason ||
                        "Inspect provider logs and resolve delivery_uncertain requests in Settings."
                      : "Enable SMTP in Settings -> Mail Delivery Safety after acknowledging risks, or export .eml to send manually."}
                  </p>
                )}
              <label>
                Subject
                <input
                  value={subject}
                  disabled={!["draft", "approved"].includes(selected.status)}
                  onChange={(e) => setSubject(e.target.value)}
                />
              </label>
              <label>
                Message
                <textarea
                  rows={16}
                  value={body}
                  disabled={!["draft", "approved"].includes(selected.status)}
                  onChange={(e) => setBody(e.target.value)}
                />
              </label>
              <div className="actions wrap">
                {["draft", "approved"].includes(selected.status) && (
                  <Button
                    secondary
                    onClick={() =>
                      action(async () => {
                        await api(`/requests/${selected.id}/draft`, "PUT", {
                          subject,
                          body,
                        });
                        setSelected(await api(`/requests/${selected.id}`));
                      }, "Draft saved")
                    }
                  >
                    Save draft
                  </Button>
                )}
                {selected.status === "draft" && (
                  <Button
                    onClick={() =>
                      action(async () => {
                        await api(`/requests/${selected.id}/approve`, "POST");
                        setSelected(await api(`/requests/${selected.id}`));
                      }, "Request approved")
                    }
                  >
                    Approve request
                  </Button>
                )}
                {selected.status === "approved" &&
                  selected.method === "email" && (
                    <>
                      <a
                        className="button secondary"
                        href={`/api/v1/requests/${selected.id}/export`}
                      >
                        Export .eml
                      </a>
                      <Button
                        disabled={
                          !safety?.delivery_enabled ||
                          Boolean(safety?.suspended)
                        }
                        onClick={() =>
                          action(async () => {
                            await api(`/requests/${selected.id}/send`, "POST");
                            setSelected(await api(`/requests/${selected.id}`));
                          }, "SMTP accepted message")
                        }
                      >
                        Send via SMTP
                      </Button>
                      {safety?.delivery_enabled && !safety?.suspended && (
                        <Button
                          secondary
                          onClick={() =>
                            action(async () => {
                              await api("/settings/mail-safety", "POST", {
                                delivery_enabled: false,
                              });
                            }, "SMTP delivery paused")
                          }
                        >
                          Pause SMTP delivery
                        </Button>
                      )}
                      <Button
                        secondary
                        onClick={() =>
                          setPromptConfig({
                            title: "Mark request manually sent",
                            description:
                              "Record where and when you delivered this request outside the app. Delivery does not verify removal.",
                            fieldLabel: "Delivery evidence",
                            placeholder:
                              "e.g., Sent from personal mailbox on 2026-12-17",
                            submitLabel: "Record delivery",
                            onSubmit: async (evidence) => {
                              await action(async () => {
                                await api(
                                  `/requests/${selected.id}/mark-sent`,
                                  "POST",
                                  { evidence },
                                );
                                setSelected(
                                  await api(`/requests/${selected.id}`),
                                );
                              }, "Delivery recorded");
                            },
                          })
                        }
                      >
                        Mark manually sent
                      </Button>
                    </>
                  )}
                {selected.status === "delivery_uncertain" && (
                  <>
                    <Button
                      onClick={() =>
                        setPromptConfig({
                          title: "Confirm SMTP delivery from provider logs",
                          description:
                            "Use only after checking your mail provider's Sent folder or SMTP logs and confirming the message was actually sent.",
                          fieldLabel: "Provider log evidence",
                          placeholder:
                            "e.g., Confirmed in provider Sent folder at 14:22 UTC",
                          submitLabel: "Mark as sent",
                          onSubmit: async (evidence) => {
                            await action(async () => {
                              await api(
                                `/requests/${selected.id}/resolve-uncertain`,
                                "POST",
                                { outcome: "sent", evidence },
                              );
                              setSelected(
                                await api(`/requests/${selected.id}`),
                              );
                            }, "Uncertain delivery resolved as sent");
                          },
                        })
                      }
                    >
                      Confirmed in mail logs
                    </Button>
                    <Button
                      secondary
                      onClick={() =>
                        setPromptConfig({
                          title: "Return uncertain request to draft",
                          description:
                            "Use only after confirming in your mail provider logs that the message was NOT sent. Re-approval will be required.",
                          fieldLabel: "Provider log evidence",
                          placeholder:
                            "e.g., Auth failed before DATA; nothing in Sent folder",
                          submitLabel: "Return to draft",
                          onSubmit: async (evidence) => {
                            await action(async () => {
                              await api(
                                `/requests/${selected.id}/resolve-uncertain`,
                                "POST",
                                { outcome: "not_sent", evidence },
                              );
                              setSelected(
                                await api(`/requests/${selected.id}`),
                              );
                            }, "Returned to draft for re-approval");
                          },
                        })
                      }
                    >
                      Not sent — return to draft
                    </Button>
                  </>
                )}
                {["sent", "responded"].includes(selected.status) && (
                  <>
                    <Button
                      secondary
                      onClick={() =>
                        setPromptConfig({
                          title: "Confirm removal",
                          description:
                            "Record independent evidence that your personal data was removed (do not rely solely on an automated reply).",
                          fieldLabel: "Confirmation evidence",
                          placeholder:
                            "e.g., Verified broker search returns no profile on 2026-12-17",
                          submitLabel: "Confirm removal",
                          onSubmit: async (evidence) => {
                            await action(async () => {
                              await api(
                                `/requests/${selected.id}/verify`,
                                "POST",
                                { result: "confirmed", evidence },
                              );
                              setSelected(
                                await api(`/requests/${selected.id}`),
                              );
                            }, "Confirmation recorded");
                          },
                        })
                      }
                    >
                      Confirm removal
                    </Button>
                    <Button
                      secondary
                      onClick={() =>
                        setPromptConfig({
                          title: "Record rejection",
                          description:
                            "Record the broker's refusal or blocker reason so it is preserved in your audit history.",
                          fieldLabel: "Rejection evidence",
                          placeholder:
                            "e.g., Broker declined request under statutory exemption",
                          submitLabel: "Record rejection",
                          onSubmit: async (evidence) => {
                            await action(async () => {
                              await api(
                                `/requests/${selected.id}/verify`,
                                "POST",
                                { result: "rejected", evidence },
                              );
                              setSelected(
                                await api(`/requests/${selected.id}`),
                              );
                            }, "Rejection recorded");
                          },
                        })
                      }
                    >
                      Record rejection
                    </Button>
                  </>
                )}
              </div>
              {selected.method === "manual_form" && (
                <ManualActions request={selected} onChanged={setSelected} />
              )}
              {(selected.responses?.length > 0 ||
                selected.followups?.length > 0) && (
                <div style={{ marginTop: 18 }}>
                  <h3>Correspondence timeline</h3>
                  <div className="list">
                    <div className="list-row">
                      <div>
                        <strong>Original request ({selected.ref})</strong>
                        <small>
                          Created {new Date(selected.created_at).toLocaleString()}
                          {selected.sent_at
                            ? ` · Sent ${new Date(selected.sent_at).toLocaleString()}`
                            : ""}
                        </small>
                      </div>
                      <Pill value={selected.status} />
                    </div>
                    {selected.responses?.map((r: any) => (
                      <div className="list-row" key={`resp-${r.id}`}>
                        <div>
                          <strong>Broker reply ({r.classification})</strong>
                          <small>
                            From {r.sender} ·{" "}
                            {new Date(r.received_at).toLocaleString()}
                          </small>
                        </div>
                        <span className="pill">{r.classification}</span>
                      </div>
                    ))}
                    {selected.followups?.map((f: any) => (
                      <div className="list-row" key={`fu-${f.id}`}>
                        <div>
                          <strong>Follow-up ({f.status})</strong>
                          <small>
                            {f.sent_at
                              ? `Sent ${new Date(f.sent_at).toLocaleString()}`
                              : `Drafted ${new Date(f.created_at).toLocaleString()}`}
                          </small>
                        </div>
                        <Pill value={f.status} />
                      </div>
                    ))}
                  </div>
                </div>
              )}
              <p className="footnote">
                Approval, delivery, and confirmed removal are separate states.
                Verify broker claims independently.
              </p>
            </>
          ) : (
            <p className="muted">
              Select a request to inspect the full message and lifecycle.
            </p>
          )}
        </section>
      </div>
      <EvidenceModal
        config={promptConfig}
        onClose={() => setPromptConfig(null)}
      />
    </>
  );
}
function InboxPage({ tick, action }: { tick: number; action: any }) {
  const [suggestion, setSuggestion] = useState<any>(null),
    [syncSummary, setSyncSummary] = useState<any>(null),
    { data } = useData<any[]>("/inbox", tick),
    { data: mailboxInfo } = useData<any>("/mailbox", tick),
    { data: requests } = useData<any[]>("/requests", tick);
  return (
    <div className="two-col">
      <section className="panel">
        <h2>Record a broker response</h2>
        <p className="muted">
          Paste plain text only. Incoming content is classified for review and
          never triggers actions.
        </p>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const f = new FormData(e.currentTarget);
            action(
              () =>
                api("/inbox", "POST", {
                  request_id: Number(f.get("request_id")),
                  sender: f.get("sender"),
                  body: f.get("body"),
                }),
              "Response recorded",
            );
            e.currentTarget.reset();
          }}
        >
          <label>
            Associate with request
            <select name="request_id" required>
              <option value="">Select request</option>
              {requests
                ?.filter((x) =>
                  ["sent", "responded", "confirmed", "rejected"].includes(
                    x.status,
                  ),
                )
                .map((x) => (
                  <option key={x.id} value={x.id}>
                    {x.ref} · {x.broker_name}
                  </option>
                ))}
            </select>
          </label>
          <label>
            Sender
            <input name="sender" required placeholder="privacy@example.test" />
          </label>
          <label>
            Message
            <textarea name="body" required rows={9} />
          </label>
          <Button type="submit">Record response</Button>
        </form>
      </section>
      <section className="panel">
        <div className="response-head">
          <h2>Responses</h2>
          <Button
            secondary
            onClick={() =>
              action(async () => {
                const res = await api<any>("/inbox/import", "POST");
                setSyncSummary(res);
              }, "Mailbox sync complete")
            }
          >
            Sync IMAP inbox
          </Button>
        </div>
        {(mailboxInfo?.last_sync_at || syncSummary) && (
          <p className="status-guidance" style={{ marginTop: 8 }}>
            {syncSummary ? (
              <>
                <strong>Last sync:</strong> {syncSummary.imported} imported ·{" "}
                {syncSummary.skipped_unmatched} unmatched ·{" "}
                {syncSummary.skipped_duplicate} duplicate ·{" "}
                {syncSummary.skipped_untrusted} untrusted skipped
              </>
            ) : (
              <>
                <strong>Last sync ({mailboxInfo.last_sync_status}):</strong>{" "}
                {new Date(mailboxInfo.last_sync_at).toLocaleString()} —{" "}
                {mailboxInfo.last_sync_detail}
              </>
            )}
          </p>
        )}
        {data?.length ? (
          <div className="list">
            {data.map((x) => (
              <div className="response" key={x.id}>
                <div className="response-head">
                  <strong>{x.broker_name}</strong>
                  <Pill value={x.classification} />
                </div>
                <small>
                  {x.ref} · {x.sender}
                </small>
                <p>{x.body}</p>
                {x.intelligence && (
                  <div className="intel-box" aria-label="Response intelligence">
                    <div className="intel-meta">
                      {x.intelligence.case_references?.length > 0 && (
                        <span className="tag-chip">
                          Ref: {x.intelligence.case_references.join(", ")}
                        </span>
                      )}
                      {x.intelligence.mentioned_deadlines?.length > 0 && (
                        <span className="tag-chip">
                          Deadline: {x.intelligence.mentioned_deadlines.join(", ")}
                        </span>
                      )}
                      {x.intelligence.verification_requirements?.map(
                        (req: string, i: number) => (
                          <span key={i} className="tag-chip warning">
                            {req}
                          </span>
                        ),
                      )}
                    </div>
                    {x.intelligence.safety_warning && (
                      <p className="warning-text" style={{ margin: "4px 0" }}>
                        {x.intelligence.safety_warning}
                      </p>
                    )}
                    <p className="muted" style={{ margin: "4px 0 0" }}>
                      <strong>Next step:</strong>{" "}
                      {x.intelligence.recommended_action}
                    </p>
                    {x.intelligence.suggested_draft_kind && (
                      <div className="actions" style={{ marginTop: 6 }}>
                        <Button
                          secondary
                          onClick={() =>
                            action(async () => {
                              const draft = await api<any>(
                                `/inbox/${x.id}/auto-prepare-followup`,
                                "POST",
                              );
                              setSuggestion(draft);
                            }, "Follow-up draft prepared locally for review")
                          }
                        >
                          Prepare Suggested Follow-Up Draft
                        </Button>
                      </div>
                    )}
                  </div>
                )}
                <label>
                  Classification
                  <select
                    value={x.classification}
                    onChange={(e) =>
                      action(
                        () =>
                          api(`/inbox/${x.id}/classification`, "PUT", {
                            classification: e.target.value,
                          }),
                        "Classification corrected",
                      )
                    }
                  >
                    {[
                      "unclear",
                      "received",
                      "done",
                      "no_record",
                      "suppressed",
                      "refused",
                      "wants_id",
                      "wants_details",
                      "use_form",
                      "bounced",
                      "moved",
                      "other",
                    ].map((v) => (
                      <option key={v} value={v}>
                        {CLASSIFICATION_LABELS[v] || v}
                      </option>
                    ))}
                  </select>
                </label>
                <div className="actions wrap" style={{ marginTop: 8 }}>
                  {["wants_id", "wants_details", "use_form", "refused"].includes(
                    x.classification,
                  ) && (
                    <Button
                      secondary
                      onClick={() =>
                        action(
                          async () =>
                            setSuggestion(
                              await api(`/inbox/${x.id}/suggested-reply`, "POST"),
                            ),
                          "Reply draft prepared",
                        )
                      }
                    >
                      Suggest reply
                    </Button>
                  )}
                  <Button
                    secondary
                    onClick={() =>
                      action(
                        () =>
                          api(`/exposures/from-response/${x.id}`, "POST"),
                        "Exposure record updated from correspondence",
                      )
                    }
                  >
                    Record as exposure
                  </Button>
                </div>
                {["done", "no_record", "suppressed"].includes(
                  x.classification,
                ) && (
                  <p className="footnote">
                    Broker claim requires independent verification before
                    confirming removal.
                  </p>
                )}
              </div>
            ))}
          </div>
        ) : (
          <Empty>No responses recorded yet.</Empty>
        )}
      </section>
      {suggestion && (
        <section className="panel">
          <h2>Suggested reply for review</h2>
          <p>To: {suggestion.recipient}</p>
          <p>Subject: {suggestion.subject}</p>
          <pre className="letter">{suggestion.body}</pre>
          <p className="footnote">This draft was not sent.</p>
          <Button
            secondary
            onClick={() =>
              action(async () => {
                await navigator.clipboard.writeText(
                  `To: ${suggestion.recipient}\nSubject: ${suggestion.subject}\n\n${suggestion.body}`,
                );
              }, "Reply copied to clipboard")
            }
          >
            Copy reply
          </Button>
        </section>
      )}
    </div>
  );
}
function FollowUps({ tick, action }: { tick: number; action: any }) {
  const { data } = useData<any[]>("/follow-ups", tick);
  const { data: reminders } = useData<any[]>("/reminders", tick);
  const { data: history } = useData<any[]>("/follow-ups/history", tick);
  const { data: safety } = useData<any>("/mail/safety", tick);
  const [draft, setDraft] = useState<any>(null);
  const [subject, setSubject] = useState("");
  const [body, setBody] = useState("");
  const [promptConfig, setPromptConfig] = useState<PromptConfig | null>(null);
  useEffect(() => {
    if (draft) {
      setSubject(draft.subject);
      setBody(draft.body);
    }
  }, [draft]);
  return (
    <>
      <section className="panel">
        <div className="response-head">
          <div>
            <h2>Local reminders</h2>
            <p className="muted">
              The scheduler records due requests every hour. It never sends
              messages or opens broker sites.
            </p>
          </div>
          <Button
            secondary
            onClick={() =>
              action(
                () => api("/reminders/scan", "POST"),
                "Local scan complete",
              )
            }
          >
            Scan now
          </Button>
        </div>
        {reminders?.filter((item) =>
          ["pending", "drafted"].includes(item.status),
        ).length ? (
          <div className="list">
            {reminders
              .filter((item) => ["pending", "drafted"].includes(item.status))
              .map((item) => (
                <div className="list-row" key={item.id}>
                  <div>
                    <strong>{item.broker_name}</strong>
                    <small>
                      {item.ref} · due{" "}
                      {new Date(item.due_at).toLocaleDateString()} ·{" "}
                      {item.status}
                    </small>
                  </div>
                  {item.status === "pending" && (
                    <Button
                      secondary
                      onClick={() =>
                        action(
                          () => api(`/reminders/${item.id}/dismiss`, "POST"),
                          "Reminder dismissed",
                        )
                      }
                    >
                      Dismiss
                    </Button>
                  )}
                </div>
              ))}
          </div>
        ) : (
          <Empty>No due reminders. Upcoming dates appear below.</Empty>
        )}
      </section>
      <section className="panel">
        <h2>Tracked follow-ups</h2>
        {data?.length ? (
          <div className="list">
            {data.map((item) => (
              <div className="list-row" key={item.id}>
                <div>
                  <strong>{item.broker_name}</strong>
                  <small>
                    {item.profile_name} · {item.ref} · due{" "}
                    {new Date(item.due_at).toLocaleDateString()}
                  </small>
                </div>
                <Button
                  secondary
                  onClick={() =>
                    action(
                      async () =>
                        setDraft(
                          await api(`/requests/${item.id}/follow-up`, "POST"),
                        ),
                      "Draft saved",
                    )
                  }
                >
                  Prepare draft
                </Button>
              </div>
            ))}
          </div>
        ) : (
          <Empty>No sent requests need follow-up tracking.</Empty>
        )}
      </section>
      <section className="panel">
        <h2>Follow-up history</h2>
        {history?.length ? (
          <div className="list">
            {history.map((item) => (
              <button
                className="request-row"
                key={item.id}
                onClick={() => setDraft(item)}
              >
                <span>
                  <strong>{item.broker_name}</strong>
                  <small>
                    {item.ref} · {new Date(item.created_at).toLocaleString()}
                  </small>
                </span>
                <Pill value={item.status} />
              </button>
            ))}
          </div>
        ) : (
          <Empty>No follow-up drafts yet.</Empty>
        )}
      </section>
      {draft && (
        <section className="panel">
          <h2>
            {draft.status === "draft"
              ? "Review saved follow-up draft"
              : "Follow-up sent record"}
          </h2>
          <p className="muted">
            To: {draft.recipient}
            {safety?.mailbox_email ? ` · From: ${safety.mailbox_email}` : ""}
          </p>
          <label>
            Subject
            <input
              value={subject}
              disabled={!["draft", "approved"].includes(draft.status)}
              onChange={(e) => setSubject(e.target.value)}
            />
          </label>
          <label>
            Message
            <textarea
              rows={12}
              value={body}
              disabled={!["draft", "approved"].includes(draft.status)}
              onChange={(e) => setBody(e.target.value)}
            />
          </label>
          <div className="actions wrap">
            {["draft", "approved"].includes(draft.status) && (
              <Button
                secondary
                onClick={() =>
                  action(async () => {
                    await api(`/follow-ups/${draft.id}`, "PUT", {
                      subject,
                      body,
                    });
                    setDraft({
                      ...draft,
                      subject,
                      body,
                      status: "draft",
                      approved_at: null,
                    });
                  }, "Follow-up draft saved")
                }
              >
                Save draft
              </Button>
            )}
            {draft.status === "draft" && (
              <Button
                onClick={() =>
                  action(async () => {
                    await api(`/follow-ups/${draft.id}/approve`, "POST");
                    setDraft({ ...draft, status: "approved" });
                  }, "Follow-up approved")
                }
              >
                Approve follow-up
              </Button>
            )}
            {draft.status === "approved" && (
              <Button
                disabled={
                  !safety?.delivery_enabled || Boolean(safety?.suspended)
                }
                onClick={() =>
                  action(async () => {
                    await api(`/follow-ups/${draft.id}/send`, "POST");
                    setDraft({ ...draft, status: "sent" });
                  }, "SMTP accepted follow-up")
                }
              >
                Send via SMTP
              </Button>
            )}
            {draft.status === "delivery_uncertain" && (
              <>
                <Button
                  onClick={() =>
                    setPromptConfig({
                      title: "Confirm follow-up SMTP delivery",
                      description:
                        "Use only after confirming the follow-up was sent in provider logs.",
                      fieldLabel: "Provider log evidence",
                      submitLabel: "Mark as sent",
                      onSubmit: async (evidence) => {
                        await action(async () => {
                          await api(
                            `/follow-ups/${draft.id}/resolve-uncertain`,
                            "POST",
                            { outcome: "sent", evidence },
                          );
                          setDraft({ ...draft, status: "sent" });
                        }, "Follow-up marked sent");
                      },
                    })
                  }
                >
                  Confirmed in mail logs
                </Button>
                <Button
                  secondary
                  onClick={() =>
                    setPromptConfig({
                      title: "Return uncertain follow-up to draft",
                      description:
                        "Use when provider logs show the follow-up was not sent.",
                      fieldLabel: "Provider log evidence",
                      submitLabel: "Return to draft",
                      onSubmit: async (evidence) => {
                        await action(async () => {
                          await api(
                            `/follow-ups/${draft.id}/resolve-uncertain`,
                            "POST",
                            { outcome: "not_sent", evidence },
                          );
                          setDraft({ ...draft, status: "draft" });
                        }, "Returned to draft");
                      },
                    })
                  }
                >
                  Not sent — return to draft
                </Button>
              </>
            )}
            <Button
              secondary
              onClick={() =>
                action(async () => {
                  await navigator.clipboard.writeText(
                    `To: ${draft.recipient}\nSubject: ${subject}\n\n${body}`,
                  );
                }, "Letter copied to clipboard")
              }
            >
              Copy letter
            </Button>
            {["draft", "approved"].includes(draft.status) && (
              <Button
                secondary
                onClick={() =>
                  setPromptConfig({
                    title: "Mark follow-up manually sent",
                    description:
                      "Record where and when you delivered this follow-up letter yourself.",
                    fieldLabel: "Delivery evidence",
                    placeholder:
                      "e.g., Sent follow-up email from personal mailbox",
                    submitLabel: "Record delivery",
                    onSubmit: async (evidence) => {
                      await action(async () => {
                        await api(`/follow-ups/${draft.id}/mark-sent`, "POST", {
                          evidence,
                        });
                        setDraft(null);
                      }, "Follow-up delivery recorded");
                    },
                  })
                }
              >
                Mark manually sent
              </Button>
            )}
          </div>
          <p className="footnote">
            A saved draft is not a sent message. Record delivery only after
            sending it yourself.
          </p>
        </section>
      )}
      <EvidenceModal
        config={promptConfig}
        onClose={() => setPromptConfig(null)}
      />
    </>
  );
}
function Activity({ tick }: { tick: number }) {
  const { data } = useData<any[]>("/activity", tick);
  return (
    <section className="panel">
      <h2>Activity log</h2>
      {data?.length ? (
        <div className="list">
          {data.map((x) => (
            <div className="list-row" key={x.id}>
              <div>
                <strong>{x.action.replaceAll("_", " ")}</strong>
                <small>{x.detail}</small>
              </div>
              <time>{new Date(x.created_at).toLocaleString()}</time>
            </div>
          ))}
        </div>
      ) : (
        <Empty>No activity yet.</Empty>
      )}
    </section>
  );
}
function SettingsPage({
  tick,
  action,
  theme,
  setTheme,
}: {
  tick: number;
  action: any;
  theme: string;
  setTheme: (x: string) => void;
}) {
  const { data } = useData<any>("/settings", tick),
    [days, setDays] = useState(30),
    [mailAck, setMailAck] = useState(false),
    [promptConfig, setPromptConfig] = useState<PromptConfig | null>(null);
  useEffect(() => {
    if (data) {
      setDays(data.reminder_days);
      setMailAck(Boolean(data.mail_safety?.acknowledged_at));
    }
  }, [data]);
  const safety = data?.mail_safety;
  return (
    <div className="two-col">
      <MailboxSetup
        tick={tick}
        action={action}
        onQualifiedChange={() => action(async () => {}, "")}
      />
      <section className="panel" style={{ gridColumn: "1 / -1" }}>
        <h2>
          Mail delivery safety{" "}
          <HelpTip label="About mail delivery safety">
            SMTP sending and IMAP import remain disabled by default even when
            environment credentials exist. Export .eml files anytime without
            configuring mail servers.
          </HelpTip>
        </h2>
        <p className="muted">
          Consumer and workspace email providers enforce strict anti-abuse and
          rolling 24-hour sending limits. No threshold guarantees account safety.
          Consider using a dedicated privacy correspondence mailbox (keeps
          broker replies separate from primary mail, though new mailboxes may
          have stricter initial sending caps and some brokers require an address
          already on file).
        </p>
        {safety?.suspended && (
          <div role="alert" className="alert error" style={{ marginBottom: 14 }}>
            <div>
              <strong>Application SMTP delivery is suspended:</strong>{" "}
              {safety.suspended_reason ||
                "Provider restriction or uncertain delivery detected."}
              {safety.unresolved_uncertain_count > 0 && (
                <div style={{ marginTop: 4 }}>
                  {safety.unresolved_uncertain_count} request(s) in{" "}
                  <code>delivery_uncertain</code> must be resolved in Removal
                  Requests before resuming.
                </div>
              )}
            </div>
            <Button
              secondary
              disabled={safety.unresolved_uncertain_count > 0}
              onClick={() =>
                action(
                  () =>
                    api("/settings/mail-safety", "POST", {
                      resume_delivery: true,
                    }),
                  "SMTP delivery resumed",
                )
              }
            >
              Resume SMTP delivery
            </Button>
          </div>
        )}
        <label className="check">
          <input
            type="checkbox"
            checked={mailAck}
            disabled={Boolean(safety?.acknowledged_at)}
            onChange={(e) => setMailAck(e.target.checked)}
          />
          I acknowledge email provider sending limits, external PII disclosure,
          and that SMTP acceptance does not confirm data removal.
        </label>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 8 }}>
          <span className="pill">
            SMTP: {safety?.smtp_qualified ? "Qualified" : "Connection test required"}
          </span>
          <span className="pill">
            IMAP: {safety?.imap_qualified ? "Qualified" : "Connection test required"}
          </span>
        </div>
        <div className="actions wrap">
          {safety?.delivery_enabled ? (
            <Button
              onClick={() =>
                action(
                  () =>
                    api("/settings/mail-safety", "POST", {
                      delivery_enabled: false,
                    }),
                  "SMTP delivery disabled",
                )
              }
            >
              Disable SMTP delivery (kill switch)
            </Button>
          ) : (
            <Button
              disabled={!mailAck || !safety?.smtp_qualified}
              onClick={() =>
                action(
                  () =>
                    api("/settings/mail-safety", "POST", {
                      acknowledge: true,
                      delivery_enabled: true,
                    }),
                  "SMTP delivery enabled",
                )
              }
            >
              Enable SMTP delivery
            </Button>
          )}
          {safety?.imap_enabled ? (
            <Button
              secondary
              onClick={() =>
                action(
                  () =>
                    api("/settings/mail-safety", "POST", {
                      imap_enabled: false,
                    }),
                  "IMAP import disabled",
                )
              }
            >
              Disable IMAP import
            </Button>
          ) : (
            <Button
              secondary
              disabled={!mailAck || !safety?.imap_qualified}
              onClick={() =>
                action(
                  () =>
                    api("/settings/mail-safety", "POST", {
                      acknowledge: true,
                      imap_enabled: true,
                    }),
                  "IMAP import enabled",
                )
              }
            >
              Enable IMAP import
            </Button>
          )}
        </div>
        {safety?.recent_deliveries?.length > 0 && (
          <div style={{ marginTop: 18 }}>
            <h3>Recent delivery events</h3>
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Request</th>
                    <th>Outcome</th>
                    <th>Code</th>
                    <th>Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {safety.recent_deliveries.map((ev: any) => (
                    <tr key={ev.id}>
                      <td>{new Date(ev.created_at).toLocaleString()}</td>
                      <td className="mono">{ev.ref || "—"}</td>
                      <td>
                        <span className="pill">{ev.outcome}</span>
                      </td>
                      <td className="mono">{ev.smtp_code ?? "—"}</td>
                      <td>{ev.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>
      <section className="panel">
        <h2>Preferences</h2>
        <label>
          Appearance
          <select
            value={theme}
            onChange={(e) => {
              setTheme(e.target.value);
              action(
                () =>
                  api("/settings", "PUT", {
                    appearance: e.target.value,
                    reminder_days: days,
                  }),
                "Preferences saved",
              );
            }}
          >
            <option value="system">System</option>
            <option value="light">Light</option>
            <option value="dark">Dark</option>
          </select>
        </label>
        <label>
          Follow-up reminder, days
          <input
            type="number"
            min={1}
            max={365}
            value={days}
            onChange={(e) => setDays(Number(e.target.value))}
          />
        </label>
        <Button
          onClick={() =>
            action(
              () =>
                api("/settings", "PUT", {
                  appearance: theme,
                  reminder_days: days,
                }),
              "Preferences saved",
            )
          }
        >
          Save preferences
        </Button>
      </section>
      <section className="panel">
        <h2>Authentication</h2>
        <p className="muted">
          Change the local account password. Other sessions will be signed out.
        </p>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const f = new FormData(e.currentTarget);
            action(
              () =>
                api("/auth/password", "POST", {
                  current_password: f.get("current_password"),
                  new_password: f.get("new_password"),
                }),
              "Password changed",
            );
            e.currentTarget.reset();
          }}
        >
          <label>
            Current password
            <input type="password" name="current_password" required />
          </label>
          <label>
            New password
            <input
              type="password"
              name="new_password"
              minLength={12}
              required
            />
          </label>
          <Button type="submit">Change password</Button>
        </form>
        <h2 style={{ marginTop: 28 }}>Data retention</h2>
        <p className="muted">
          Permanently delete closed request history older than the chosen number
          of days. Back up first.
        </p>
        <Button
          secondary
          onClick={() =>
            setPromptConfig({
              title: "Purge old closed requests",
              description:
                "Permanently delete confirmed or rejected requests older than the chosen number of days. Active drafts and sent requests are not affected.",
              fieldLabel: "Delete closed requests older than (days)",
              placeholder: "90",
              submitLabel: "Delete closed history",
              kind: "number",
              min: 1,
              max: 3650,
              confirmText:
                "I understand this permanently removes matching closed requests and their responses.",
              onSubmit: async (daysInput) => {
                await action(
                  () =>
                    api("/settings/purge", "POST", {
                      older_than_days: Number(daysInput),
                      confirm: true,
                    }),
                  "Old closed history deleted",
                );
              },
            })
          }
        >
          Purge old closed requests
        </Button>
        <EvidenceModal
          config={promptConfig}
          onClose={() => setPromptConfig(null)}
        />
        <HibpKeySettings tick={tick} action={action} />
      </section>
      <section className="panel">
        <h2>System & mail</h2>
        <dl>
          <dt>Application</dt>
          <dd>
            {data?.version} (Schema v{data?.schema_version ?? "?"})
          </dd>
          <dt>Workspace counts</dt>
          <dd>
            {data?.counts
              ? `${data.counts.brokers} brokers · ${data.counts.profiles} profile(s) · ${data.counts.exposures} exposure(s) · ${data.counts.breaches} breach(es) · ${data.counts.accounts} account(s) · ${data.counts.due_reminders} reminder(s) due`
              : "Loading…"}
          </dd>
          <dt>KITPro registry version</dt>
          <dd className="mono">{data?.kitpro_registry_version}</dd>
          <dt>Bundled upstream utilities revision</dt>
          <dd className="mono">{data?.upstream_revision}</dd>
          <dt>Bundled upstream utilities fingerprint</dt>
          <dd className="mono">{data?.registry_fingerprint}</dd>
          <dt>SMTP</dt>
          <dd>
            {data?.smtp_configured
              ? "Configured through server environment"
              : "Not configured"}
          </dd>
          <dt>IMAP</dt>
          <dd>
            {data?.imap_configured
              ? "Configured through server environment"
              : "Not configured"}
          </dd>
          <dt>Database</dt>
          <dd className="mono">{data?.data_path}</dd>
        </dl>
        <div className="actions" style={{ marginTop: 14 }}>
          <Button
            secondary
            onClick={() =>
              action(async () => {
                const res = await fetch("/api/v1/settings/backup", {
                  method: "POST",
                  credentials: "same-origin",
                  headers: csrf ? { "X-CSRF-Token": csrf } : {},
                });
                if (!res.ok) {
                  throw new Error(`Backup download failed (${res.status})`);
                }
                const blob = await res.blob();
                const url = URL.createObjectURL(blob);
                const a = document.createElement("a");
                a.href = url;
                a.download = "kitpro-privacy-backup.kppbackup";
                document.body.appendChild(a);
                a.click();
                a.remove();
                URL.revokeObjectURL(url);
              }, "Encrypted backup downloaded")
            }
          >
            Download encrypted backup (.kppbackup)
          </Button>
        </div>
        <p className="footnote">
          Restoring backups and rotating the external data key remain offline
          CLI-only administrator operations so the server never replaces a live
          database while running. Keep your external key in a separate secret
          store; losing it prevents recovery.
        </p>
      </section>
    </div>
  );
}
function HibpKeySettings({
  tick,
  action,
}: {
  tick: number;
  action: any;
}) {
  const { data } = useData<{ configured: boolean; source: string }>(
    "/integrations/hibp-key",
    tick,
  );
  const [apiKey, setApiKey] = useState("");
  return (
    <div style={{ marginTop: 28 }}>
      <h2>Optional Breach Integration (Have I Been Pwned API v3)</h2>
      <p className="muted">
        Status:{" "}
        <strong>
          {data?.configured
            ? `Configured (${data.source === "env" ? "server environment" : "encrypted database"})`
            : "Not configured (XposedOrNot and manual logging remain available)"}
        </strong>
        . Keys are write-only and never displayed after saving.
      </p>
      <form
        className="row"
        style={{ gap: 8, marginTop: 10 }}
        onSubmit={(e) => {
          e.preventDefault();
          if (!apiKey.trim()) return;
          action(async () => {
            await api("/integrations/hibp-key", "PUT", {
              api_key: apiKey.trim(),
            });
            setApiKey("");
          }, "HIBP API key saved (encrypted)");
        }}
      >
        <input
          type="password"
          aria-label="Have I Been Pwned API key"
          placeholder="Enter HIBP API key (optional)"
          minLength={8}
          value={apiKey}
          onChange={(e) => setApiKey(e.target.value)}
        />
        <Button type="submit" disabled={!apiKey.trim()}>
          Save Key
        </Button>
        {data?.configured && data.source === "db" && (
          <Button
            secondary
            onClick={() =>
              action(
                () => api("/integrations/hibp-key", "DELETE"),
                "HIBP API key removed",
              )
            }
          >
            Remove Key
          </Button>
        )}
      </form>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(<App />);
