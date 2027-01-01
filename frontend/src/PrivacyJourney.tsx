import { useEffect, useState } from "react";
import { CheckCircle2, ChevronDown, ChevronRight, Circle, Play, SkipForward } from "lucide-react";
import { api } from "./api";
import { StateTag } from "./LedgerPrimitives";

export interface JourneyStep {
  id: string;
  phase: "setup" | "discover_act" | "monitor_protect";
  title: string;
  summary: string;
  destination: string;
  cta: string;
  optional: boolean;
  status: "completed" | "skipped" | "pending";
}

const PHASE_LABELS: Record<JourneyStep["phase"], string> = {
  setup: "Setup & safety",
  discover_act: "Discover & act",
  monitor_protect: "Monitor & protect",
};

export default function PrivacyJourney({
  onboarding,
  profiles = [],
  onNavigate,
  onOpenOnboarding,
  onDismissChecklist,
  onUpdateOnboarding,
  onLaunchWorkflow,
}: {
  onboarding: any;
  profiles?: any[];
  onNavigate: (page: any) => void;
  onOpenOnboarding: () => void;
  onDismissChecklist: () => void;
  onUpdateOnboarding?: (next: any) => void;
  onLaunchWorkflow?: (workflowId: string, profileId?: number) => void;
}) {
  const [expandedPhase, setExpandedPhase] = useState<string>("setup");
  const [busyStep, setBusyStep] = useState<string>("");
  const [selectedProfileId, setSelectedProfileId] = useState<number>(0);
  const [profileWorkflow, setProfileWorkflow] = useState<any | null>(null);

  useEffect(() => {
    if (!selectedProfileId) {
      setProfileWorkflow(null);
      return;
    }
    let alive = true;
    api<any>(`/workflows/privacy_journey?profile_id=${selectedProfileId}`)
      .then((res) => {
        if (alive) setProfileWorkflow(res);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [selectedProfileId, onboarding]);

  if (!onboarding) return null;

  const journey: JourneyStep[] = profileWorkflow?.steps
    ? profileWorkflow.steps
    : Array.isArray(onboarding.journey)
      ? onboarding.journey
      : [];
  const summary = profileWorkflow
    ? {
        completed: profileWorkflow.counts?.completed || 0,
        skipped: profileWorkflow.counts?.skipped || 0,
        total: profileWorkflow.total || journey.length,
        required_completed: journey.filter(
          (s) => !s.optional && s.status === "completed",
        ).length,
        required_total: journey.filter((s) => !s.optional).length,
        next_step_id: profileWorkflow.next_step_id ?? null,
      }
    : onboarding.journey_summary || {
        completed: journey.filter((s) => s.status === "completed").length,
        skipped: journey.filter((s) => s.status === "skipped").length,
        total: journey.length,
        required_completed: journey.filter(
          (s) => !s.optional && s.status === "completed",
        ).length,
        required_total: journey.filter((s) => !s.optional).length,
        next_step_id: journey.find((s) => s.status === "pending")?.id ?? null,
      };

  if (onboarding.dismissed) {
    return (
      <section className="section-rule journey-collapsed" aria-label="Privacy Journey">
        <div className="row-between">
          <div>
            <strong>Privacy Journey</strong>{" "}
            <span className="muted small">
              ({summary.completed} of {summary.total} completed
              {summary.skipped ? `, ${summary.skipped} skipped` : ""})
            </span>
          </div>
          <button
            type="button"
            className="button secondary sm"
            onClick={async () => {
              const res = await api("/onboarding", "PUT", { dismissed: false });
              onUpdateOnboarding?.(res);
            }}
          >
            Resume Privacy Journey
          </button>
        </div>
      </section>
    );
  }

  const nextStep = journey.find((s) => s.id === summary.next_step_id) || null;
  const pct =
    summary.total > 0
      ? Math.round(((summary.completed + summary.skipped) / summary.total) * 100)
      : 0;

  const goStep = (step: JourneyStep) => {
    if (step.destination === "onboarding") {
      onOpenOnboarding();
    } else {
      onNavigate(step.destination);
    }
  };

  const toggleSkip = async (step: JourneyStep) => {
    setBusyStep(step.id);
    try {
      if (selectedProfileId > 0) {
        const res = await api<any>(
          "/workflows/privacy_journey/progress",
          "POST",
          {
            profile_id: selectedProfileId,
            action: step.status === "skipped" ? "unskip" : "skip",
            step_id: step.id,
          },
        );
        setProfileWorkflow(res);
      } else {
        const res = await api(
          "/onboarding",
          "PUT",
          step.status === "skipped"
            ? { unskip_step: step.id }
            : { skip_step: step.id },
        );
        onUpdateOnboarding?.(res);
      }
    } finally {
      setBusyStep("");
    }
  };

  if (journey.length === 0) return null;

  return (
    <section className="section-rule journey-panel" aria-labelledby="privacy-journey-heading">
      <div className="row-between">
        <div>
          <h2 id="privacy-journey-heading">Guided Privacy Journey</h2>
          <p className="muted small" style={{ marginBottom: 0 }}>
            {summary.completed} of {summary.total} milestones completed
            {summary.skipped > 0 ? `, ${summary.skipped} optional skipped` : ""}
            {` (${summary.required_completed}/${summary.required_total} core setup steps)`}
          </p>
        </div>
        <div className="actions wrap" style={{ marginTop: 0 }}>
          {profiles.length > 0 && (
            <select
              aria-label="Privacy Journey profile"
              value={String(selectedProfileId)}
              style={{ width: "auto", minWidth: 180 }}
              onChange={(e) => setSelectedProfileId(Number(e.target.value))}
            >
              <option value="0">All profiles (overview)</option>
              {profiles.map((p) => (
                <option key={p.id} value={String(p.id)}>
                  {p.name}
                </option>
              ))}
            </select>
          )}
          {onLaunchWorkflow && (
            <button
              type="button"
              className="button secondary sm"
              onClick={() =>
                onLaunchWorkflow("privacy_journey", selectedProfileId)
              }
            >
              <Play size={14} aria-hidden="true" /> Walkthrough
            </button>
          )}
          {nextStep && (
            <button
              type="button"
              className="button sm"
              onClick={() => goStep(nextStep)}
            >
              Continue: {nextStep.title}
            </button>
          )}
          <button
            type="button"
            className="button quiet sm"
            onClick={onDismissChecklist}
          >
            Hide checklist
          </button>
        </div>
      </div>

      <div
        className="journey-progress"
        role="progressbar"
        aria-valuenow={pct}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label="Privacy Journey progress"
      >
        <div className="journey-progress-fill" style={{ width: `${pct}%` }} />
      </div>

      <div className="journey-phases">
        {(["setup", "discover_act", "monitor_protect"] as const).map((phase) => {
          const steps = journey.filter((s) => s.phase === phase);
          const doneInPhase = steps.filter((s) => s.status !== "pending").length;
          const isOpen = expandedPhase === phase;
          return (
            <div key={phase} className="journey-phase">
              <button
                type="button"
                className="journey-phase-head"
                aria-expanded={isOpen}
                onClick={() => setExpandedPhase(isOpen ? "" : phase)}
              >
                <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                  {isOpen ? (
                    <ChevronDown size={15} aria-hidden="true" />
                  ) : (
                    <ChevronRight size={15} aria-hidden="true" />
                  )}
                  <strong>{PHASE_LABELS[phase]}</strong>
                </span>
                <span className="mono muted small">
                  {doneInPhase}/{steps.length}
                </span>
              </button>
              {isOpen && (
                <div className="checklist">
                  {steps.map((step) => (
                    <div
                      key={step.id}
                      className={`checklist-item ${step.status === "completed" ? "done" : ""}`}
                    >
                      <div style={{ display: "flex", alignItems: "flex-start", gap: 10 }}>
                        <span className="check-mark" aria-hidden="true" style={{ marginTop: 2 }}>
                          {step.status === "completed" ? (
                            <CheckCircle2 size={16} />
                          ) : step.status === "skipped" ? (
                            <SkipForward size={16} />
                          ) : (
                            <Circle size={16} />
                          )}
                        </span>
                        <div>
                          <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 6 }}>
                            <strong>{step.title}</strong>
                            {step.optional && <StateTag>Optional</StateTag>}
                            {step.status === "skipped" && <StateTag>Skipped</StateTag>}
                          </div>
                          <div className="muted small" style={{ marginTop: 2 }}>
                            {step.summary}
                          </div>
                        </div>
                      </div>
                      <div className="actions" style={{ marginTop: 0 }}>
                        {step.optional && step.status !== "completed" && (
                          <button
                            type="button"
                            className="button quiet sm"
                            disabled={busyStep === step.id}
                            onClick={() => toggleSkip(step)}
                          >
                            {step.status === "skipped" ? "Resume step" : "Skip"}
                          </button>
                        )}
                        <button
                          type="button"
                          className="button secondary sm"
                          onClick={() => goStep(step)}
                        >
                          {step.status === "completed" ? "Revisit" : step.cta}
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}
