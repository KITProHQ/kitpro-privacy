import { useCallback, useEffect, useState } from "react";
import { ExternalLink, Pause, Play, RotateCcw, Search, SkipForward, XCircle } from "lucide-react";
import { api } from "./api";

const CAP_LABELS: Record<string, string> = {
  public_lookup: "Public people-search (programmatic or manual)",
  official_lookup: "Official privacy portal (portal review)",
  manual_investigation: "Manual investigation (website check)",
  no_public_lookup: "Email-only (no public lookup)",
};

export default function DiscoverySessionPanel({
  profileId,
  tick,
  action,
  onNavigateCampaigns,
}: {
  profileId: string;
  tick: number;
  action: (fn: () => Promise<any>, message?: string) => Promise<void>;
  onNavigateCampaigns?: () => void;
}) {
  const [capabilities, setCapabilities] = useState<string[]>([
    "public_lookup",
    "official_lookup",
  ]);
  const [preset, setPreset] = useState("public_and_official");
  const [customLimit, setCustomLimit] = useState("10");
  const [includeRevisit, setIncludeRevisit] = useState(false);
  const [plan, setPlan] = useState<any | null>(null);

  const [sessions, setSessions] = useState<any[]>([]);
  const [activeSession, setActiveSession] = useState<any | null>(null);
  const [selectedItemId, setSelectedItemId] = useState<number | null>(null);
  const [itemPreview, setItemPreview] = useState<any | null>(null);
  const [approvedDisclosure, setApprovedDisclosure] = useState(false);
  const [itemNotes, setItemNotes] = useState("");
  const [itemSourceUrl, setItemSourceUrl] = useState("");
  const [showPlanner, setShowPlanner] = useState(true);

  const loadSessions = useCallback(async () => {
    if (!profileId) {
      setSessions([]);
      setActiveSession(null);
      return;
    }
    try {
      const list = await api<any[]>(
        `/discovery/sessions?profile_id=${encodeURIComponent(profileId)}`,
      );
      setSessions(list);
      if (list.length > 0 && !activeSession) {
        const detail = await api<any>(`/discovery/sessions/${list[0].id}`);
        setActiveSession(detail);
        setShowPlanner(false);
      }
    } catch {
      setSessions([]);
    }
  }, [profileId, activeSession]);

  useEffect(() => {
    loadSessions();
  }, [profileId, tick]);

  useEffect(() => {
    if (!profileId || capabilities.length === 0) {
      setPlan(null);
      return;
    }
    api<any>("/discovery/sessions/plan", "POST", {
      profile_id: Number(profileId),
      capabilities,
      preset,
      limit: preset === "custom" ? Math.max(1, Number(customLimit) || 10) : null,
      include_revisit: includeRevisit,
    })
      .then(setPlan)
      .catch(() => setPlan(null));
  }, [profileId, capabilities, preset, customLimit, includeRevisit, tick]);

  const items: any[] = activeSession?.items || [];
  const currentItem =
    items.find((i) => i.id === selectedItemId) ||
    items.find((i) => i.status === "pending") ||
    items[0] ||
    null;

  useEffect(() => {
    setApprovedDisclosure(false);
    setItemNotes("");
    setItemSourceUrl(currentItem?.lookup_url || "");
    if (!activeSession || !currentItem) {
      setItemPreview(null);
      return;
    }
    api<any>(
      `/discovery/sessions/${activeSession.id}/items/${currentItem.id}/preview`,
    )
      .then(setItemPreview)
      .catch(() => setItemPreview(null));
  }, [activeSession?.id, currentItem?.id, itemPreview?.disclosure_digest]);

  const toggleCap = (cap: string) => {
    setCapabilities((prev) =>
      prev.includes(cap) ? prev.filter((c) => c !== cap) : [...prev, cap],
    );
  };

  if (!profileId) {
    return (
      <section className="panel" aria-label="Exposure Discovery Session">
        <h2>Discover my exposure</h2>
        <p className="muted">
          Select or create a Privacy Profile above to plan a structured Exposure
          Discovery Session.
        </p>
      </section>
    );
  }

  const counts = activeSession?.counts || {};
  const pct =
    counts.total > 0
      ? Math.round(((counts.total - counts.pending) / counts.total) * 100)
      : 0;

  return (
    <section
      className="panel session-panel"
      aria-labelledby="discovery-session-heading"
    >
      <div className="row-between">
        <div>
          <h2 id="discovery-session-heading">
            Exposure Discovery Session
          </h2>
          <p className="muted" style={{ marginBottom: 0 }}>
            Plan and run a persistent, user-authorized exposure assessment for
            this profile. Matches are never auto-confirmed.
          </p>
        </div>
        <div className="actions wrap" style={{ marginTop: 0 }}>
          {sessions.length > 0 && (
            <select
              aria-label="Select discovery session"
              value={activeSession ? String(activeSession.id) : ""}
              onChange={async (e) => {
                const sid = Number(e.target.value);
                if (!sid) return;
                const detail = await api<any>(`/discovery/sessions/${sid}`);
                setActiveSession(detail);
                setSelectedItemId(null);
                setShowPlanner(false);
              }}
            >
              {sessions.map((s) => (
                <option key={s.id} value={String(s.id)}>
                  {s.name} ({s.status} · {s.counts.completed_items}/{s.counts.total})
                </option>
              ))}
            </select>
          )}
          <button
            type="button"
            className="button secondary"
            onClick={() => setShowPlanner((v) => !v)}
          >
            {showPlanner ? "Hide planner" : "New discovery session"}
          </button>
          <button
            type="button"
            className="button"
            disabled={!plan || (plan.items || []).length === 0}
            onClick={() =>
              action(async () => {
                const created = await api<any>("/discovery/sessions", "POST", {
                  profile_id: Number(profileId),
                  capabilities,
                  preset,
                  limit:
                    preset === "custom"
                      ? Math.max(1, Number(customLimit) || 10)
                      : null,
                  include_revisit: includeRevisit,
                });
                setActiveSession(created);
                setSelectedItemId(null);
                setShowPlanner(false);
                await loadSessions();
              }, "Discovery session started")
            }
          >
            <Search size={14} aria-hidden="true" /> Discover my exposure
          </button>
        </div>
      </div>

      {showPlanner && (
        <div className="session-planner" style={{ marginTop: 14 }}>
          <div className="form-grid">
            <div>
              <strong>Supported lookup capabilities</strong>
              <div className="checks-col" style={{ marginTop: 6 }}>
                {(
                  [
                    "public_lookup",
                    "official_lookup",
                    "manual_investigation",
                    "no_public_lookup",
                  ] as const
                ).map((cap) => (
                  <label key={cap} className="check">
                    <input
                      type="checkbox"
                      checked={capabilities.includes(cap)}
                      onChange={() => toggleCap(cap)}
                    />
                    {CAP_LABELS[cap]} (
                    {plan?.counts_by_capability?.[cap] ?? 0})
                  </label>
                ))}
              </div>
            </div>
            <div>
              <label>
                Selection preset
                <select
                  aria-label="Discovery selection preset"
                  value={preset}
                  onChange={(e) => setPreset(e.target.value)}
                >
                  <option value="public_and_official">
                    Public + Official portals (first 15)
                  </option>
                  <option value="all_public">All public people-search lookups</option>
                  <option value="first_10">First 10 eligible brokers</option>
                  <option value="first_25">First 25 eligible brokers</option>
                  <option value="custom">Custom broker count</option>
                </select>
              </label>
              {preset === "custom" && (
                <label style={{ marginTop: 8 }}>
                  Custom queue size
                  <input
                    type="number"
                    min={1}
                    max={200}
                    aria-label="Custom discovery queue size"
                    value={customLimit}
                    onChange={(e) => setCustomLimit(e.target.value)}
                  />
                </label>
              )}
              <label className="check" style={{ marginTop: 8 }}>
                <input
                  type="checkbox"
                  checked={includeRevisit}
                  onChange={(e) => setIncludeRevisit(e.target.checked)}
                />
                Include previously investigated brokers (revisit)
              </label>
            </div>
          </div>
          {plan && (
            <p className="status-guidance" style={{ marginTop: 10, marginBottom: 0 }}>
              <strong>Plan ready:</strong> {plan.items?.length ?? 0} broker(s)
              queued from {plan.total_eligible} eligible
              {plan.excluded_already_investigated > 0
                ? ` (${plan.excluded_already_investigated} previously investigated excluded)`
                : ""}
              . Zero personal data is sent until you authorize each lookup.
            </p>
          )}
        </div>
      )}

      {activeSession && (
        <div className="session-runner" style={{ marginTop: 16 }}>
          <div className="row-between">
            <div>
              <strong>{activeSession.name}</strong>{" "}
              <span className="pill">{activeSession.status}</span>{" "}
              <span className="muted">
                {counts.investigated ?? counts.completed_items}/{counts.total} investigated ·{" "}
                {counts.skipped || 0} skipped · {counts.failed || counts.lookup_failed || 0} failed ·{" "}
                {counts.unavailable || counts.lookup_unavailable || 0} unavailable ·{" "}
                {counts.pending || 0} pending
              </span>
            </div>
            <div className="actions" style={{ marginTop: 0 }}>
              {activeSession.status === "active" && (
                <button
                  type="button"
                  className="button secondary"
                  onClick={() =>
                    action(async () => {
                      setActiveSession(
                        await api(
                          `/discovery/sessions/${activeSession.id}/status`,
                          "POST",
                          { action: "pause" },
                        ),
                      );
                    }, "Discovery session paused")
                  }
                >
                  <Pause size={14} aria-hidden="true" /> Pause
                </button>
              )}
              {(activeSession.status === "paused" ||
                activeSession.status === "cancelled") && (
                <button
                  type="button"
                  className="button secondary"
                  onClick={() =>
                    action(async () => {
                      setActiveSession(
                        await api(
                          `/discovery/sessions/${activeSession.id}/status`,
                          "POST",
                          { action: "resume" },
                        ),
                      );
                    }, "Discovery session resumed")
                  }
                >
                  <Play size={14} aria-hidden="true" /> Resume
                </button>
              )}
              {activeSession.status !== "cancelled" && (
                <button
                  type="button"
                  className="button secondary"
                  onClick={() =>
                    action(async () => {
                      setActiveSession(
                        await api(
                          `/discovery/sessions/${activeSession.id}/status`,
                          "POST",
                          { action: "cancel" },
                        ),
                      );
                    }, "Discovery session cancelled")
                  }
                >
                  <XCircle size={14} aria-hidden="true" /> Cancel
                </button>
              )}
              <button
                type="button"
                className="button"
                onClick={() =>
                  action(async () => {
                    await api(
                      `/discovery/sessions/${activeSession.id}/create-campaign`,
                      "POST",
                      {},
                    );
                    onNavigateCampaigns?.();
                  }, "Targeted campaign prepared from confirmed exposures")
                }
              >
                Prepare campaign from confirmed exposures
              </button>
            </div>
          </div>

          <div
            className="journey-progress"
            role="progressbar"
            aria-valuenow={pct}
            aria-valuemin={0}
            aria-valuemax={100}
            aria-label="Discovery session progress"
          >
            <div className="journey-progress-fill" style={{ width: `${pct}%` }} />
          </div>

          <div className="actions wrap" style={{ marginTop: 0, marginBottom: 10 }}>
            <span className="pill">Possible match: {counts.possible_match ?? 0}</span>
            <span className="pill">Confirmed: {counts.confirmed_exposure ?? 0}</span>
            <span className="pill">No public match: {counts.no_public_match ?? 0}</span>
            <span className="pill">Unavailable: {counts.lookup_unavailable ?? 0}</span>
            <span className="pill">Failed: {counts.lookup_failed ?? 0}</span>
            <span className="pill">Skipped: {counts.skipped ?? 0}</span>
          </div>
          {activeSession.coverage_note && (
            <p className="muted" style={{ marginTop: 0, marginBottom: 10, fontSize: "0.86rem" }}>
              {activeSession.coverage_note}
            </p>
          )}

          <div className="session-split">
            <div className="session-queue" role="list" aria-label="Discovery queue">
              {items.map((it) => (
                <button
                  key={it.id}
                  type="button"
                  role="listitem"
                  className={`session-queue-item ${currentItem?.id === it.id ? "active" : ""}`}
                  onClick={() => setSelectedItemId(it.id)}
                >
                  <div>
                    <strong>{it.broker_name}</strong>
                    <div className="muted" style={{ fontSize: "0.8rem" }}>
                      {it.programmatic_lookup
                        ? "Programmatic / public lookup"
                        : it.capability === "official_lookup"
                          ? "Official portal"
                          : "Manual check"}
                    </div>
                  </div>
                  <span className="pill">{it.status.replace(/_/g, " ")}</span>
                </button>
              ))}
            </div>

            {currentItem && (
              <div className="session-detail-card">
                <div className="row-between">
                  <div>
                    <strong>{currentItem.broker_name}</strong>{" "}
                    <span className="pill">
                      {currentItem.programmatic_lookup
                        ? "Programmatic / public lookup"
                        : currentItem.capability.replace(/_/g, " ")}
                    </span>{" "}
                    <span className="pill">{currentItem.status.replace(/_/g, " ")}</span>
                  </div>
                  {currentItem.lookup_url && (
                    <a
                      href={currentItem.lookup_url}
                      target="_blank"
                      rel="noreferrer"
                      className="provider-link"
                    >
                      Open lookup URL <ExternalLink size={12} aria-hidden="true" />
                    </a>
                  )}
                </div>
                <p className="muted" style={{ marginTop: 6 }}>
                  {currentItem.discovery_note}
                </p>

                {itemPreview && (
                  <div className="status-guidance" style={{ marginBottom: 10 }}>
                    <div>
                      <strong>External disclosure preview:</strong>{" "}
                      <code>{itemPreview.target_url || currentItem.lookup_url || "Manual only"}</code>
                    </div>
                    <div style={{ fontSize: "0.86rem", marginTop: 4 }}>
                      Minimum fields included:{" "}
                      <code>
                        {Object.entries(itemPreview.disclosed_values || {})
                          .map(([k, v]) => `${k}=${v}`)
                          .join(", ") || "none"}
                      </code>
                    </div>
                  </div>
                )}

                {currentItem.programmatic_lookup && currentItem.lookup_url && (
                  <div style={{ marginBottom: 12 }}>
                    <label className="check">
                      <input
                        type="checkbox"
                        checked={approvedDisclosure}
                        onChange={(e) => setApprovedDisclosure(e.target.checked)}
                      />
                      I authorize transmitting the previewed minimal fields to{" "}
                      {currentItem.broker_name}.
                    </label>
                    <button
                      type="button"
                      className="button"
                      style={{ marginTop: 6 }}
                      disabled={!approvedDisclosure || !itemPreview?.disclosure_digest}
                      onClick={() =>
                        action(async () => {
                          const updated = await api<any>(
                            `/discovery/sessions/${activeSession.id}/items/${currentItem.id}/act`,
                            "POST",
                            {
                              mode: "execute_lookup",
                              approved_disclosure: approvedDisclosure,
                              disclosure_digest: itemPreview?.disclosure_digest || "",
                              target_url: itemPreview?.target_url || currentItem.lookup_url,
                            },
                          );
                          setActiveSession(updated);
                          setSelectedItemId(null);
                        }, "Authorized lookup finished")
                      }
                    >
                      Run authorized lookup
                    </button>
                  </div>
                )}

                <div className="form-grid" style={{ marginBottom: 8 }}>
                  <label>
                    Evidence URL (optional)
                    <input
                      aria-label="Session item evidence URL"
                      value={itemSourceUrl}
                      onChange={(e) => setItemSourceUrl(e.target.value)}
                      placeholder="https://..."
                    />
                  </label>
                  <label>
                    Redacted notes (optional)
                    <input
                      aria-label="Session item notes"
                      value={itemNotes}
                      onChange={(e) => setItemNotes(e.target.value)}
                      placeholder="Record observation without raw sensitive IDs"
                    />
                  </label>
                </div>

                <div className="actions wrap" style={{ marginTop: 6 }}>
                  {(
                    [
                      ["possible_match", "Record possible match"],
                      ["no_public_match", "No public match"],
                      ["lookup_unavailable", "Lookup unavailable"],
                      ["lookup_failed", "Lookup failed"],
                    ] as const
                  ).map(([outcome, label]) => (
                    <button
                      key={outcome}
                      type="button"
                      className="button secondary"
                      onClick={() =>
                        action(async () => {
                          const updated = await api<any>(
                            `/discovery/sessions/${activeSession.id}/items/${currentItem.id}/act`,
                            "POST",
                            {
                              mode: "record_outcome",
                              outcome,
                              source_url: itemSourceUrl,
                              notes: itemNotes,
                            },
                          );
                          setActiveSession(updated);
                          setSelectedItemId(null);
                        }, `Recorded: ${label}`)
                      }
                    >
                      {label}
                    </button>
                  ))}
                  <button
                    type="button"
                    className="button secondary"
                    onClick={() =>
                      action(async () => {
                        const updated = await api<any>(
                          `/discovery/sessions/${activeSession.id}/items/${currentItem.id}/act`,
                          "POST",
                          { mode: "skip" },
                        );
                        setActiveSession(updated);
                        setSelectedItemId(null);
                      }, "Broker skipped")
                    }
                  >
                    <SkipForward size={14} aria-hidden="true" /> Skip
                  </button>
                  {currentItem.status !== "pending" && (
                    <button
                      type="button"
                      className="button secondary"
                      onClick={() =>
                        action(async () => {
                          const updated = await api<any>(
                            `/discovery/sessions/${activeSession.id}/items/${currentItem.id}/act`,
                            "POST",
                            { mode: "revisit" },
                          );
                          setActiveSession(updated);
                        }, "Marked for revisit")
                      }
                    >
                      <RotateCcw size={14} aria-hidden="true" /> Revisit
                    </button>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
