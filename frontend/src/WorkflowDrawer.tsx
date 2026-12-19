import { useCallback, useEffect, useState } from "react";
import { Pause, Play, RotateCcw, SkipForward, X } from "lucide-react";
import { api } from "./api";

export interface WorkflowStepState {
  id: string;
  phase: string;
  title: string;
  summary: string;
  guidance: string;
  destination: string;
  cta: string;
  optional: boolean;
  depends_on: string[];
  dependencies_met: boolean;
  status:
    | "completed"
    | "action_required"
    | "skipped"
    | "in_progress"
    | "pending";
}

export interface WorkflowState {
  id: string;
  title: string;
  description: string;
  scope: "profile" | "global";
  page: string;
  profile_id: number;
  progress_status: string;
  current_step_id: string;
  next_step_id: string | null;
  restarted_at: string;
  updated_at: string;
  counts: Record<string, number>;
  total: number;
  steps: WorkflowStepState[];
}

const STATUS_LABELS: Record<WorkflowStepState["status"], string> = {
  completed: "Completed",
  action_required: "Action required",
  skipped: "Skipped",
  in_progress: "In progress",
  pending: "Pending",
};

export default function WorkflowDrawer({
  workflowId,
  profileId,
  profileName,
  tick,
  onNavigate,
  onOpenOnboarding,
  onClose,
}: {
  workflowId: string;
  profileId: number;
  profileName?: string;
  tick: number;
  onNavigate: (page: any) => void;
  onOpenOnboarding: () => void;
  onClose: () => void;
}) {
  const [wf, setWf] = useState<WorkflowState | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const res = await api<WorkflowState>(
        `/workflows/${encodeURIComponent(workflowId)}?profile_id=${profileId}`,
      );
      setWf(res);
    } catch {
      // Ignore transient load error
    }
  }, [workflowId, profileId]);

  useEffect(() => {
    load();
  }, [load, tick]);

  const sendAction = async (action: string, stepId = "") => {
    setBusy(true);
    try {
      const res = await api<WorkflowState>(
        `/workflows/${encodeURIComponent(workflowId)}/progress`,
        "POST",
        { profile_id: profileId, action, step_id: stepId },
      );
      setWf(res);
      if (action === "exit") onClose();
    } finally {
      setBusy(false);
    }
  };

  if (!wf) return null;

  const idx = Math.max(
    0,
    wf.steps.findIndex((s) => s.id === wf.current_step_id),
  );
  const step = wf.steps[idx] || wf.steps[0];
  const isPaused = wf.progress_status === "paused";

  const goStepDestination = (s: WorkflowStepState) => {
    if (s.destination === "onboarding") {
      onOpenOnboarding();
    } else {
      onNavigate(s.destination);
    }
  };

  return (
    <section
      className="panel workflow-drawer"
      aria-label={`${wf.title} walkthrough`}
    >
      <div className="row-between">
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <strong style={{ fontSize: "1.02rem" }}>{wf.title}</strong>
            {wf.scope === "profile" && profileName && (
              <span className="pill">Profile: {profileName}</span>
            )}
            <span className="pill">
              Step {idx + 1} of {wf.total}
            </span>
            <span className="pill">
              {wf.counts.completed || 0}/{wf.total} completed
            </span>
            {isPaused && <span className="pill">Paused</span>}
          </div>
          <p className="muted" style={{ margin: "4px 0 0" }}>
            {wf.description}
          </p>
        </div>
        <div className="actions" style={{ marginTop: 0 }}>
          <button
            type="button"
            className="button secondary"
            disabled={busy}
            onClick={() => sendAction(isPaused ? "resume" : "pause")}
          >
            {isPaused ? (
              <>
                <Play size={14} aria-hidden="true" /> Resume
              </>
            ) : (
              <>
                <Pause size={14} aria-hidden="true" /> Pause
              </>
            )}
          </button>
          <button
            type="button"
            className="button secondary"
            disabled={busy}
            title="Restart walkthrough progress without deleting any application data"
            onClick={() => sendAction("restart")}
          >
            <RotateCcw size={14} aria-hidden="true" /> Restart
          </button>
          <button
            type="button"
            className="button secondary"
            disabled={busy}
            onClick={() => sendAction("exit")}
          >
            <X size={14} aria-hidden="true" /> Exit
          </button>
        </div>
      </div>

      <div className="workflow-step-pills" role="tablist" aria-label="Walkthrough steps">
        {wf.steps.map((s, i) => (
          <button
            key={s.id}
            type="button"
            role="tab"
            aria-selected={s.id === step.id}
            className={`pill workflow-pill ${s.id === step.id ? "active" : ""} wf-status-${s.status}`}
            onClick={() => sendAction("goto", s.id)}
          >
            {i + 1}. {s.title}
          </button>
        ))}
      </div>

      <div className="workflow-active-card">
        <div className="row-between">
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <strong>{step.title}</strong>
              <span className={`pill wf-status-${step.status}`}>
                {STATUS_LABELS[step.status]}
              </span>
              {step.optional && <span className="pill">Optional</span>}
            </div>
            <p style={{ margin: "6px 0 2px" }}>{step.summary}</p>
            {step.guidance && (
              <p className="muted" style={{ margin: 0, fontSize: "0.88rem" }}>
                {step.guidance}
              </p>
            )}
            {!step.dependencies_met && (
              <p className="warning" style={{ marginTop: 6, marginBottom: 0 }}>
                Create a Privacy Profile first so this step has a profile context.
              </p>
            )}
          </div>
          <div className="actions wrap" style={{ marginTop: 0 }}>
            <button
              type="button"
              className="button"
              onClick={() => goStepDestination(step)}
            >
              {step.status === "completed" ? `Revisit ${step.cta}` : step.cta}
            </button>
            {step.optional && step.status !== "completed" && (
              <button
                type="button"
                className="button secondary"
                disabled={busy}
                onClick={() =>
                  sendAction(step.status === "skipped" ? "unskip" : "skip", step.id)
                }
              >
                <SkipForward size={14} aria-hidden="true" />{" "}
                {step.status === "skipped" ? "Revisit skipped" : "Skip optional"}
              </button>
            )}
          </div>
        </div>
        <div className="actions" style={{ justifyContent: "space-between", marginTop: 10 }}>
          <button
            type="button"
            className="button secondary"
            disabled={busy || idx === 0}
            onClick={() => sendAction("prev")}
          >
            Previous
          </button>
          <button
            type="button"
            className="button secondary"
            disabled={busy || idx >= wf.steps.length - 1}
            onClick={() => sendAction("next")}
          >
            Next
          </button>
        </div>
      </div>
    </section>
  );
}
