import { useEffect, useRef, useState } from "react";
import { Bell, CheckCheck, X } from "lucide-react";
import { api } from "./api";

const DEST_MAP: Record<string, string> = {
  Dashboard: "Dashboard",
  "Privacy Discovery": "Privacy Discovery",
  "Data Breaches": "Data Breaches",
  "Online Accounts": "Online Accounts",
  Inbox: "Inbox",
  Automation: "Automation",
  Settings: "Settings",
};

export default function NotificationBell({
  tick,
  onNavigate,
  action,
}: {
  tick: number;
  onNavigate: (page: any) => void;
  action: (fn: () => Promise<any>, message?: string) => Promise<void>;
}) {
  const [open, setOpen] = useState(false);
  const [data, setData] = useState<{ unread_count: number; items: any[] }>({
    unread_count: 0,
    items: [],
  });
  const wrapRef = useRef<HTMLDivElement | null>(null);

  const load = () => {
    api<{ unread_count: number; items: any[] }>("/notifications?limit=25")
      .then(setData)
      .catch(() => {});
  };

  useEffect(() => {
    load();
  }, [tick, open]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    const onDocClick = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    window.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onDocClick);
    return () => {
      window.removeEventListener("keydown", onKey);
      document.removeEventListener("mousedown", onDocClick);
    };
  }, [open]);

  return (
    <div className="notif-wrap" ref={wrapRef}>
      <button
        type="button"
        className="button secondary icon-btn notif-trigger"
        aria-label={`Notifications (${data.unread_count} unread)`}
        aria-expanded={open}
        onClick={() => setOpen((prev) => !prev)}
      >
        <Bell size={16} />
        <span>Alerts</span>
        {data.unread_count > 0 && (
          <span className="notif-badge" aria-label={`${data.unread_count} unread`}>
            {data.unread_count}
          </span>
        )}
      </button>

      {open && (
        <div
          className="notif-popover"
          role="dialog"
          aria-label="Notification Center"
        >
          <div className="notif-head">
            <strong>Notifications</strong>
            <div className="actions">
              {data.unread_count > 0 && (
                <button
                  type="button"
                  className="button secondary sm"
                  onClick={() =>
                    action(async () => {
                      await api("/notifications/read-all", "POST", {});
                      load();
                    })
                  }
                >
                  <CheckCheck size={14} /> Mark all read
                </button>
              )}
              <button
                type="button"
                className="button secondary sm"
                aria-label="Close notifications"
                onClick={() => setOpen(false)}
              >
                <X size={14} />
              </button>
            </div>
          </div>

          {data.items.length === 0 ? (
            <p className="muted">No notifications yet.</p>
          ) : (
            <ul className="notif-list">
              {data.items.map((item) => (
                <li
                  key={item.id}
                  className={`notif-item severity-${item.severity}${item.read_at ? " read" : ""}`}
                >
                  <div className="notif-item-head">
                    <strong>{item.title}</strong>
                    <button
                      type="button"
                      className="notif-dismiss"
                      aria-label={`Dismiss ${item.title}`}
                      onClick={() =>
                        action(async () => {
                          await api(`/notifications/${item.id}/dismiss`, "POST", {});
                          load();
                        })
                      }
                    >
                      <X size={13} />
                    </button>
                  </div>
                  <p className="muted">{item.body}</p>
                  <div className="notif-item-foot">
                    <span className="muted mono">
                      {String(item.created_at || "").slice(0, 16).replace("T", " ")}
                    </span>
                    <div className="actions">
                      {!item.read_at && (
                        <button
                          type="button"
                          className="button secondary sm"
                          onClick={() =>
                            action(async () => {
                              await api(`/notifications/${item.id}/read`, "POST", {});
                              load();
                            })
                          }
                        >
                          Read
                        </button>
                      )}
                      {DEST_MAP[item.destination] && (
                        <button
                          type="button"
                          className="button sm"
                          onClick={() => {
                            setOpen(false);
                            onNavigate(DEST_MAP[item.destination]);
                          }}
                        >
                          Open
                        </button>
                      )}
                    </div>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
