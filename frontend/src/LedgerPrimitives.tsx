import React from "react";
import {
  AlertTriangle,
  Building2,
  CheckCircle2,
  Info,
  LayoutDashboard,
  MoreHorizontal,
  PauseCircle,
  SearchCheck,
  Send,
} from "lucide-react";

/* --------------------------------------------------------------------------
 * ProvenanceRail — Direction A signature 4-stage inline verification rail.
 * Truth-preserving: sent / broker_reported NEVER renders as Verified.
 * -------------------------------------------------------------------------- */

export interface ProvenanceStage {
  label: string;
  state: "done" | "active" | "warn" | "idle";
}

export function requestToProvenanceStages(status: string): ProvenanceStage[] {
  switch (status) {
    case "draft":
      return [
        { label: "Observed", state: "done" },
        { label: "Drafted", state: "active" },
        { label: "Claimed", state: "idle" },
        { label: "Verified", state: "idle" },
      ];
    case "approved":
      return [
        { label: "Observed", state: "done" },
        { label: "Approved", state: "done" },
        { label: "Claimed", state: "idle" },
        { label: "Verified", state: "idle" },
      ];
    case "sending":
      return [
        { label: "Observed", state: "done" },
        { label: "Approved", state: "done" },
        { label: "Sending", state: "active" },
        { label: "Verified", state: "idle" },
      ];
    case "sent":
      return [
        { label: "Observed", state: "done" },
        { label: "Approved", state: "done" },
        { label: "Sent", state: "active" },
        { label: "Verified", state: "idle" },
      ];
    case "responded":
      return [
        { label: "Observed", state: "done" },
        { label: "Approved", state: "done" },
        { label: "Claimed", state: "active" },
        { label: "Verified", state: "idle" },
      ];
    case "confirmed":
      return [
        { label: "Observed", state: "done" },
        { label: "Approved", state: "done" },
        { label: "Claimed", state: "done" },
        { label: "Verified", state: "done" },
      ];
    case "delivery_uncertain":
      return [
        { label: "Observed", state: "done" },
        { label: "Approved", state: "done" },
        { label: "Uncertain", state: "warn" },
        { label: "Verified", state: "idle" },
      ];
    case "rejected":
      return [
        { label: "Observed", state: "done" },
        { label: "Approved", state: "done" },
        { label: "Rejected", state: "warn" },
        { label: "Verified", state: "idle" },
      ];
    default:
      return [
        { label: "Observed", state: "done" },
        { label: "Drafted", state: "idle" },
        { label: "Claimed", state: "idle" },
        { label: "Verified", state: "idle" },
      ];
  }
}

export function exposureToProvenanceStages(status: string): ProvenanceStage[] {
  switch (status) {
    case "confirmed_exposure":
      return [
        { label: "Observed", state: "warn" },
        { label: "Drafted", state: "idle" },
        { label: "Claimed", state: "idle" },
        { label: "Verified", state: "idle" },
      ];
    case "possible_match":
    case "investigation_pending":
      return [
        { label: "Observed", state: "active" },
        { label: "Drafted", state: "idle" },
        { label: "Claimed", state: "idle" },
        { label: "Verified", state: "idle" },
      ];
    case "removal_requested":
      return [
        { label: "Observed", state: "done" },
        { label: "Approved", state: "done" },
        { label: "Sent", state: "active" },
        { label: "Verified", state: "idle" },
      ];
    case "broker_reported_removal":
      return [
        { label: "Observed", state: "done" },
        { label: "Approved", state: "done" },
        { label: "Claimed", state: "active" },
        { label: "Verified", state: "idle" },
      ];
    case "verified_removal":
      return [
        { label: "Observed", state: "done" },
        { label: "Approved", state: "done" },
        { label: "Claimed", state: "done" },
        { label: "Verified", state: "done" },
      ];
    case "reappeared":
      return [
        { label: "Observed", state: "done" },
        { label: "Approved", state: "done" },
        { label: "Reappeared", state: "warn" },
        { label: "Verified", state: "idle" },
      ];
    default:
      return [
        { label: "Observed", state: "idle" },
        { label: "Drafted", state: "idle" },
        { label: "Claimed", state: "idle" },
        { label: "Verified", state: "idle" },
      ];
  }
}

export function ProvenanceRail({
  stages,
  label = "Verification provenance stages",
}: {
  stages: ProvenanceStage[];
  label?: string;
}) {
  return (
    <div className="provenance-rail" role="list" aria-label={label}>
      {stages.map((stage) => (
        <span
          key={stage.label}
          role="listitem"
          className={
            "rail-step" +
            (stage.state === "done"
              ? " done"
              : stage.state === "active"
                ? " active"
                : stage.state === "warn"
                  ? " warn"
                  : "")
          }
        >
          {stage.label}
        </span>
      ))}
    </div>
  );
}

/* --------------------------------------------------------------------------
 * StateTag — Restrained semantic status label (always text, never color alone)
 * -------------------------------------------------------------------------- */

export type StateTone = "neutral" | "accent" | "success" | "warning" | "danger";

export function StateTag({
  tone = "neutral",
  children,
  className = "",
}: {
  tone?: StateTone;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <span
      className={`state-tag${tone !== "neutral" ? ` ${tone}` : ""}${className ? ` ${className}` : ""}`}
    >
      {children}
    </span>
  );
}

/* --------------------------------------------------------------------------
 * EditorialFigures — Top/bottom ruled horizontal figure strip (no box grid)
 * -------------------------------------------------------------------------- */

export interface EditorialFigureItem {
  label: string;
  value: number | string;
  note?: string;
  tone?: "default" | "danger" | "success" | "warning" | "accent";
}

export function EditorialFigures({
  items,
  label = "Summary figures",
  compact = false,
}: {
  items: EditorialFigureItem[];
  label?: string;
  compact?: boolean;
}) {
  return (
    <div
      className={`figures-row${compact ? " compact" : ""}`}
      style={
        items.length !== 4
          ? {
              gridTemplateColumns: `repeat(${Math.min(items.length, 4)}, minmax(0, 1fr))`,
            }
          : undefined
      }
      aria-label={label}
    >
      {items.map((item) => (
        <div key={item.label} className="figure-item">
          <span className="figure-label">{item.label}</span>
          <strong
            className={`figure-num${item.tone && item.tone !== "default" ? ` is-${item.tone}` : ""}`}
          >
            {item.value}
          </strong>
          {item.note && <span className="figure-note">{item.note}</span>}
        </div>
      ))}
    </div>
  );
}

/* --------------------------------------------------------------------------
 * StatusNotice — Editorial banner for pause, warning, error, or guidance
 * -------------------------------------------------------------------------- */

export function StatusNotice({
  tone = "warning",
  title,
  children,
  actions,
  role,
}: {
  tone?: "warning" | "danger" | "info" | "success";
  title?: React.ReactNode;
  children: React.ReactNode;
  actions?: React.ReactNode;
  role?: "status" | "alert";
}) {
  const Icon =
    tone === "danger"
      ? AlertTriangle
      : tone === "success"
        ? CheckCircle2
        : tone === "info"
          ? Info
          : PauseCircle;
  return (
    <div
      className={`notice${tone !== "warning" ? ` notice-${tone}` : ""}`}
      role={role || (tone === "danger" ? "alert" : "status")}
    >
      <div className="notice-body">
        <div className="notice-head">
          <Icon size={16} aria-hidden="true" className="notice-icon" />
          {title && <strong>{title}</strong>}
        </div>
        <div className="notice-text">{children}</div>
      </div>
      {actions && <div className="notice-actions">{actions}</div>}
    </div>
  );
}

/* --------------------------------------------------------------------------
 * AutomationStatusChip — Direction B persistent header indicator.
 * Driven strictly by real /api/v1/automation/status response.
 * -------------------------------------------------------------------------- */

export interface AutomationStatusSnapshot {
  paused?: boolean;
  job_counts?: Record<string, number>;
  schedules_enabled?: number;
}

export function AutomationStatusChip({
  status,
  unavailable = false,
  onClick,
}: {
  status: AutomationStatusSnapshot | null;
  unavailable?: boolean;
  onClick: () => void;
}) {
  if (unavailable) {
    return (
      <button
        type="button"
        className="auto-chip is-unavailable"
        onClick={onClick}
        title="Could not read automation status from the local backend. Open Automation to inspect."
        aria-label="Automation status unavailable. Open Automation page"
      >
        <AlertTriangle size={14} aria-hidden="true" />
        <span>Status unavailable</span>
      </button>
    );
  }
  if (!status) {
    return null;
  }
  const running = status.job_counts?.running ?? 0;
  const queued = status.job_counts?.queued ?? 0;
  const pausedJobs = status.job_counts?.paused ?? 0;

  if (status.paused) {
    const suffix =
      queued + pausedJobs > 0 ? ` (${queued + pausedJobs} held)` : "";
    return (
      <button
        type="button"
        className="auto-chip is-paused"
        onClick={onClick}
        title="Global Emergency Pause is active. Background scans and schedules will not run until resumed on the Automation page."
        aria-label={`Automation paused${suffix}. Open Automation page`}
      >
        <PauseCircle size={14} aria-hidden="true" />
        <span>Automation paused{suffix}</span>
      </button>
    );
  }

  if (running > 0) {
    return (
      <button
        type="button"
        className="auto-chip is-running"
        onClick={onClick}
        title="Background automation is active. Click to inspect jobs."
        aria-label={`Automation active, ${running} running. Open Automation page`}
      >
        <CheckCircle2 size={14} aria-hidden="true" />
        <span>Automation active ({running} running)</span>
      </button>
    );
  }

  if (queued > 0) {
    return (
      <button
        type="button"
        className="auto-chip is-running"
        onClick={onClick}
        title="Background automation has queued jobs. Click to inspect."
        aria-label={`Automation active, ${queued} queued. Open Automation page`}
      >
        <Info size={14} aria-hidden="true" />
        <span>Automation active ({queued} queued)</span>
      </button>
    );
  }

  return (
    <button
      type="button"
      className="auto-chip is-active"
      onClick={onClick}
      title="Automation is enabled and idle. Outbound removal emails are never automated."
      aria-label="Automation active. Open Automation page"
    >
      <CheckCircle2 size={14} aria-hidden="true" />
      <span>Automation active</span>
    </button>
  );
}

/* --------------------------------------------------------------------------
 * MobileBottomNav — Direction C bottom tab navigation adapted to
 * The Privacy Ledger palette with >= 44px accessible touch targets.
 * -------------------------------------------------------------------------- */

export interface MobileNavTarget {
  label: string;
  page?: string;
  icon: React.ReactNode;
  isMore?: boolean;
}

const MOBILE_NAV_ITEMS: MobileNavTarget[] = [
  { label: "Overview", page: "Dashboard", icon: <LayoutDashboard size={18} aria-hidden="true" /> },
  { label: "Discover", page: "Privacy Discovery", icon: <SearchCheck size={18} aria-hidden="true" /> },
  { label: "Brokers", page: "Broker Directory", icon: <Building2 size={18} aria-hidden="true" /> },
  { label: "Removals", page: "Removal Requests", icon: <Send size={18} aria-hidden="true" /> },
  { label: "More", icon: <MoreHorizontal size={18} aria-hidden="true" />, isMore: true },
];

export function MobileBottomNav({
  currentPage,
  menuOpen,
  onNavigate,
  onToggleMore,
}: {
  currentPage: string;
  menuOpen: boolean;
  onNavigate: (page: string) => void;
  onToggleMore: () => void;
}) {
  const primaryPages = new Set(
    MOBILE_NAV_ITEMS.filter((i) => i.page).map((i) => i.page!),
  );
  const moreIsActive = menuOpen || !primaryPages.has(currentPage);

  return (
    <nav className="mobile-bottom-nav" aria-label="Mobile navigation">
      {MOBILE_NAV_ITEMS.map((item) => {
        const isCurrent = item.isMore
          ? moreIsActive
          : !menuOpen && currentPage === item.page;
        return (
          <button
            key={item.label}
            type="button"
            className={`mobile-bottom-btn${isCurrent ? " active" : ""}`}
            aria-current={item.isMore ? undefined : isCurrent ? "page" : undefined}
            aria-expanded={item.isMore ? menuOpen : undefined}
            onClick={() => {
              if (item.isMore) onToggleMore();
              else if (item.page) onNavigate(item.page);
            }}
          >
            {item.icon}
            <span>{item.label}</span>
          </button>
        );
      })}
    </nav>
  );
}
