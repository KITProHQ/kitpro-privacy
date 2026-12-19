import { useEffect, useState } from "react";
import { api } from "./api";
import EvidenceModal, { PromptConfig } from "./EvidenceModal";
import ManualActions from "./ManualActions";
import DisclosurePreview from "./DisclosurePreview";
import { statusInfo } from "./status";

type QueueTab = "drafts" | "ready" | "manual" | "tracking" | "all";

export default function CampaignsPage({
  tick,
  action,
  onGoDirectory,
}: {
  tick: number;
  action: (fn: () => Promise<any>, message?: string) => Promise<void>;
  onGoDirectory: () => void;
}) {
  const [campaigns, setCampaigns] = useState<any[] | null>(null);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [detail, setDetail] = useState<any | null>(null);
  const [selectedReq, setSelectedReq] = useState<any | null>(null);
  const [subject, setSubject] = useState("");
  const [body, setBody] = useState("");
  const [tab, setTab] = useState<QueueTab>("drafts");
  const [promptConfig, setPromptConfig] = useState<PromptConfig | null>(null);
  const [safety, setSafety] = useState<any | null>(null);
  const [error, setError] = useState("");
  const [addOpen, setAddOpen] = useState(false);
  const [addSearch, setAddSearch] = useState("");
  const [addCandidates, setAddCandidates] = useState<any[]>([]);
  const [addSelectedIds, setAddSelectedIds] = useState<string[]>([]);
  const [addAckUnknown, setAddAckUnknown] = useState(false);

  useEffect(() => {
    if (!addOpen || !detail?.profile_id) return;
    const q = new URLSearchParams({ profile_id: String(detail.profile_id) });
    if (addSearch.trim()) q.set("q", addSearch.trim());
    api<any[]>(`/brokers?${q.toString()}`)
      .then((list) =>
        setAddCandidates(
          (list || [])
            .filter(
              (b) => !b.existing_request && b.opt_out_method !== "platform_blocked",
            )
            .slice(0, 25),
        ),
      )
      .catch(() => setAddCandidates([]));
  }, [addOpen, addSearch, detail?.profile_id, detail?.id, tick]);

  useEffect(() => {
    api<any>("/mail/safety")
      .then(setSafety)
      .catch(() => {});
  }, [tick]);

  useEffect(() => {
    api<any[]>("/campaigns")
      .then((list) => {
        setCampaigns(list);
        if (list.length > 0 && !selectedId) {
          setSelectedId(list[0].id);
        }
      })
      .catch((e) => setError(e.message));
  }, [tick]);

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      return;
    }
    api<any>(`/campaigns/${selectedId}`)
      .then((d) => {
        setDetail(d);
        if (d.requests?.length) {
          const match = selectedReq
            ? d.requests.find((r: any) => r.id === selectedReq.id)
            : null;
          const pick =
            match ||
            d.requests.find((r: any) => r.status === "draft") ||
            d.requests[0];
          setSelectedReq(pick);
          setSubject(pick.subject);
          setBody(pick.body);
        } else {
          setSelectedReq(null);
        }
      })
      .catch((e) => setError(e.message));
  }, [selectedId, tick]);

  const queueItems = (detail?.requests || []).filter((r: any) => {
    if (tab === "drafts") return r.status === "draft";
    if (tab === "ready") return r.status === "approved" && r.method === "email";
    if (tab === "manual") return r.method === "manual_form";
    if (tab === "tracking") {
      return [
        "sent",
        "responded",
        "delivery_uncertain",
        "confirmed",
        "rejected",
      ].includes(r.status);
    }
    return true;
  });

  async function refreshReq(reqId: number) {
    const full = await api(`/requests/${reqId}`);
    setSelectedReq(full);
    setSubject(full.subject);
    setBody(full.body);
  }

  return (
    <>
      <div className="toolbar">
        <button className="button" onClick={onGoDirectory}>
          New campaign from Broker Directory
        </button>
      </div>
      {error && (
        <p role="alert" className="alert error">
          {error}
        </p>
      )}
      {!campaigns ? (
        <div className="empty">Loading campaigns…</div>
      ) : campaigns.length === 0 ? (
        <div className="empty">
          No removal campaigns yet. Open Broker Directory, select a privacy
          profile and verified brokers, and prepare a named campaign of
          individualized local drafts.
        </div>
      ) : (
        <>
          <section className="panel">
            <h2>Saved campaigns</h2>
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Campaign</th>
                    <th>Profile</th>
                    <th>Total</th>
                    <th>Drafts</th>
                    <th>Approved</th>
                    <th>Sent / Resp.</th>
                    <th>Manual</th>
                    <th>Confirmed</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {campaigns.map((c) => (
                    <tr
                      key={c.id}
                      className={selectedId === c.id ? "chosen" : undefined}
                      onClick={() => setSelectedId(c.id)}
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          setSelectedId(c.id);
                        }
                      }}
                    >
                      <td>
                        <strong>{c.name}</strong>
                        <small>
                          {new Date(c.created_at).toLocaleDateString()}
                        </small>
                      </td>
                      <td>{c.profile_name}</td>
                      <td>{c.progress.total}</td>
                      <td>{c.progress.draft}</td>
                      <td>{c.progress.approved}</td>
                      <td>{c.progress.sent + c.progress.responded}</td>
                      <td>{c.progress.manual_pending}</td>
                      <td>{c.progress.confirmed}</td>
                      <td>
                        <button
                          type="button"
                          className="button secondary"
                          onClick={(e) => {
                            e.stopPropagation();
                            if (
                              !confirm(
                                `Delete campaign "${c.name}"? Individual request history will be preserved.`,
                              )
                            )
                              return;
                            action(async () => {
                              await api(`/campaigns/${c.id}`, "DELETE");
                              if (selectedId === c.id) setSelectedId(null);
                            }, "Campaign deleted; request history preserved");
                          }}
                        >
                          Remove
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {detail && (
            <section className="panel">
              <div className="response-head">
                <div>
                  <h2>{detail.name}</h2>
                  <p className="muted small">
                    Profile: {detail.profile_name} · {detail.progress.total}{" "}
                    request(s) · {detail.progress.draft} awaiting individual
                    approval · {detail.progress.unverified_count} unverified
                    contact(s)
                  </p>
                </div>
                <button
                  type="button"
                  className="button secondary"
                  onClick={() => {
                    setAddOpen((v) => !v);
                    setAddSelectedIds([]);
                    setAddAckUnknown(false);
                  }}
                >
                  {addOpen ? "Close" : "Add brokers"}
                </button>
              </div>
              {addOpen && (
                <div className="panel" style={{ marginTop: 12 }}>
                  <h3>Add eligible brokers to {detail.name}</h3>
                  <div className="row" style={{ gap: 8, marginTop: 8 }}>
                    <input
                      aria-label="Search brokers to add"
                      placeholder="Search broker name or domain"
                      value={addSearch}
                      onChange={(e) => setAddSearch(e.target.value)}
                    />
                  </div>
                  <div className="category-chips" style={{ marginTop: 10 }}>
                    {addCandidates.map((b) => (
                      <label key={b.id} className="chip-check">
                        <input
                          type="checkbox"
                          checked={addSelectedIds.includes(b.id)}
                          onChange={() =>
                            setAddSelectedIds((prev) =>
                              prev.includes(b.id)
                                ? prev.filter((id) => id !== b.id)
                                : [...prev, b.id],
                            )
                          }
                        />
                        <span>{b.name}</span>
                      </label>
                    ))}
                    {addCandidates.length === 0 && (
                      <span className="muted small">
                        No matching eligible brokers without an existing request.
                      </span>
                    )}
                  </div>
                  <label className="chip-check" style={{ marginTop: 10 }}>
                    <input
                      type="checkbox"
                      checked={addAckUnknown}
                      onChange={(e) => setAddAckUnknown(e.target.checked)}
                    />
                    <span>
                      I understand that preparing drafts for brokers with unknown
                      exposure may disclose my profile details if later sent.
                    </span>
                  </label>
                  <div className="actions">
                    <button
                      type="button"
                      className="button"
                      disabled={addSelectedIds.length === 0 || !addAckUnknown}
                      onClick={() =>
                        action(async () => {
                          await api(`/campaigns/${detail.id}/add-brokers`, "POST", {
                            broker_ids: addSelectedIds,
                            include_unverified: false,
                            acknowledge_unknown_exposure: true,
                          });
                          setAddOpen(false);
                          setAddSelectedIds([]);
                        }, "Brokers added to campaign")
                      }
                    >
                      Add Selected ({addSelectedIds.length})
                    </button>
                  </div>
                </div>
              )}
              {detail.notes && <p className="muted small">{detail.notes}</p>}

              <div className="tabs" role="tablist" aria-label="Campaign queues">
                {(
                  [
                    ["drafts", `Review Drafts (${detail.progress.draft})`],
                    [
                      "ready",
                      `Ready to Deliver (${
                        detail.requests.filter(
                          (r: any) =>
                            r.status === "approved" && r.method === "email",
                        ).length
                      })`,
                    ],
                    [
                      "manual",
                      `Manual Form Queue (${detail.progress.manual_form_count})`,
                    ],
                    [
                      "tracking",
                      `In Progress & Done (${
                        detail.progress.sent +
                        detail.progress.responded +
                        detail.progress.confirmed +
                        detail.progress.rejected +
                        detail.progress.delivery_uncertain
                      })`,
                    ],
                    ["all", `All (${detail.progress.total})`],
                  ] as [QueueTab, string][]
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    role="tab"
                    aria-selected={tab === key}
                    className={"tab" + (tab === key ? " active" : "")}
                    onClick={() => {
                      setTab(key);
                      const next = detail.requests.find((r: any) => {
                        if (key === "drafts") return r.status === "draft";
                        if (key === "ready")
                          return (
                            r.status === "approved" && r.method === "email"
                          );
                        if (key === "manual")
                          return r.method === "manual_form";
                        if (key === "tracking")
                          return [
                            "sent",
                            "responded",
                            "delivery_uncertain",
                            "confirmed",
                            "rejected",
                          ].includes(r.status);
                        return true;
                      });
                      if (next) {
                        setSelectedReq(next);
                        setSubject(next.subject);
                        setBody(next.body);
                      }
                    }}
                  >
                    {label}
                  </button>
                ))}
              </div>

              <div className="directory request-layout">
                <div>
                  {queueItems.length === 0 ? (
                    <div className="empty">No requests in this queue.</div>
                  ) : (
                    <div className="list">
                      {queueItems.map((r: any) => (
                        <button
                          key={r.id}
                          type="button"
                          className={
                            "request-row " +
                            (selectedReq?.id === r.id ? "chosen" : "")
                          }
                          onClick={() => {
                            setSelectedReq(r);
                            setSubject(r.subject);
                            setBody(r.body);
                          }}
                        >
                          <span>
                            <strong>{r.broker_name}</strong>
                            <small>
                              {r.ref} · {r.method.replaceAll("_", " ")}
                              {r.contact_quality === "unverified"
                                ? " · UNVERIFIED"
                                : ""}
                            </small>
                          </span>
                          <span
                            className={
                              "pill " + r.status.replaceAll("_", "-")
                            }
                          >
                            {statusInfo(r.status).label}
                          </span>
                        </button>
                      ))}
                    </div>
                  )}
                </div>

                <div>
                  {selectedReq ? (
                    <>
                      <div className="request-meta">
                        <span
                          className={
                            "pill " + selectedReq.status.replaceAll("_", "-")
                          }
                        >
                          {statusInfo(selectedReq.status).label}
                        </span>
                        <span className="mono">
                          {selectedReq.method === "manual_form"
                            ? "Form: "
                            : "To: "}
                          {selectedReq.recipient}
                          {selectedReq.method === "email" && safety?.mailbox_email
                            ? ` · From: ${safety.mailbox_email}`
                            : ""}
                        </span>
                      </div>
                      {selectedReq.contact_quality === "unverified" && (
                        <p role="status" className="warning">
                          <strong>Unverified contact:</strong>{" "}
                          {selectedReq.contact_warning}
                        </p>
                      )}
                      <p className="status-guidance">
                        {statusInfo(selectedReq.status).guidance}
                      </p>
                      {selectedReq.status === "draft" && (
                        <p role="note" className="warning">
                          <strong>Review before approving:</strong> Approving
                          confirms you reviewed the recipient (
                          {selectedReq.recipient}) and personal details to be
                          disclosed externally. Sending remains a separate step
                          and does not guarantee removal.
                        </p>
                      )}
                      <DisclosurePreview
                        requestId={selectedReq.id}
                        requestStatus={selectedReq.status}
                        tick={tick}
                        action={action}
                        onRegenerated={() => refreshReq(selectedReq.id)}
                      />
                      {selectedReq.status === "approved" &&
                        selectedReq.method === "email" &&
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
                          disabled={
                            !["draft", "approved"].includes(selectedReq.status)
                          }
                          onChange={(e) => setSubject(e.target.value)}
                        />
                      </label>
                      <label>
                        Message
                        <textarea
                          rows={12}
                          value={body}
                          disabled={
                            !["draft", "approved"].includes(selectedReq.status)
                          }
                          onChange={(e) => setBody(e.target.value)}
                        />
                      </label>
                      <div className="actions wrap">
                        {["draft", "approved"].includes(selectedReq.status) && (
                          <button
                            type="button"
                            className="button secondary"
                            onClick={() =>
                              action(async () => {
                                await api(
                                  `/requests/${selectedReq.id}/draft`,
                                  "PUT",
                                  { subject, body },
                                );
                                await refreshReq(selectedReq.id);
                              }, "Draft saved")
                            }
                          >
                            Save draft
                          </button>
                        )}
                        {selectedReq.status === "draft" && (
                          <button
                            type="button"
                            className="button"
                            onClick={() =>
                              action(async () => {
                                await api(
                                  `/requests/${selectedReq.id}/approve`,
                                  "POST",
                                );
                                await refreshReq(selectedReq.id);
                              }, "Request approved")
                            }
                          >
                            Approve request
                          </button>
                        )}
                        {selectedReq.status === "approved" &&
                          selectedReq.method === "email" && (
                            <>
                              <a
                                className="button secondary"
                                href={`/api/v1/requests/${selectedReq.id}/export`}
                              >
                                Export .eml
                              </a>
                              <button
                                type="button"
                                className="button"
                                disabled={
                                  !safety?.delivery_enabled ||
                                  Boolean(safety?.suspended)
                                }
                                onClick={() =>
                                  action(async () => {
                                    await api(
                                      `/requests/${selectedReq.id}/send`,
                                      "POST",
                                    );
                                    await refreshReq(selectedReq.id);
                                  }, "SMTP accepted message")
                                }
                              >
                                Send via SMTP
                              </button>
                              <button
                                type="button"
                                className="button secondary"
                                onClick={() =>
                                  setPromptConfig({
                                    title: "Mark request manually sent",
                                    description:
                                      "Record where and when you delivered this request outside the app.",
                                    fieldLabel: "Delivery evidence",
                                    placeholder:
                                      "e.g., Sent from personal mailbox",
                                    submitLabel: "Record delivery",
                                    onSubmit: async (evidence) => {
                                      await action(async () => {
                                        await api(
                                          `/requests/${selectedReq.id}/mark-sent`,
                                          "POST",
                                          { evidence },
                                        );
                                        await refreshReq(selectedReq.id);
                                      }, "Delivery recorded");
                                    },
                                  })
                                }
                              >
                                Mark manually sent
                              </button>
                            </>
                          )}
                        {["sent", "responded"].includes(selectedReq.status) && (
                          <>
                            <button
                              type="button"
                              className="button secondary"
                              onClick={() =>
                                setPromptConfig({
                                  title: "Confirm removal",
                                  description:
                                    "Record independent evidence that your personal data was removed.",
                                  fieldLabel: "Confirmation evidence",
                                  placeholder:
                                    "e.g., Verified broker search returns no listing",
                                  submitLabel: "Confirm removal",
                                  onSubmit: async (evidence) => {
                                    await action(async () => {
                                      await api(
                                        `/requests/${selectedReq.id}/verify`,
                                        "POST",
                                        { result: "confirmed", evidence },
                                      );
                                      await refreshReq(selectedReq.id);
                                    }, "Confirmation recorded");
                                  },
                                })
                              }
                            >
                              Confirm removal
                            </button>
                            <button
                              type="button"
                              className="button secondary"
                              onClick={() =>
                                setPromptConfig({
                                  title: "Record rejection",
                                  description:
                                    "Record the broker's refusal or blocker reason.",
                                  fieldLabel: "Rejection evidence",
                                  submitLabel: "Record rejection",
                                  onSubmit: async (evidence) => {
                                    await action(async () => {
                                      await api(
                                        `/requests/${selectedReq.id}/verify`,
                                        "POST",
                                        { result: "rejected", evidence },
                                      );
                                      await refreshReq(selectedReq.id);
                                    }, "Rejection recorded");
                                  },
                                })
                              }
                            >
                              Record rejection
                            </button>
                          </>
                        )}
                      </div>
                      {selectedReq.method === "manual_form" && (
                        <ManualActions
                          request={selectedReq}
                          onChanged={(updated) => setSelectedReq(updated)}
                        />
                      )}
                    </>
                  ) : (
                    <div className="empty">
                      Select a request in the queue to review its recipient and
                      message.
                    </div>
                  )}
                </div>
              </div>
            </section>
          )}
        </>
      )}
      <EvidenceModal
        config={promptConfig}
        onClose={() => setPromptConfig(null)}
      />
    </>
  );
}
