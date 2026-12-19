import React, { useEffect, useId, useState } from "react";
import { HelpCircle } from "lucide-react";

export default function HelpTip({
  label,
  children,
}: {
  label: string;
  children: React.ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const tipId = useId();

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open]);

  return (
    <span className="help-tip">
      <button
        type="button"
        className="help-tip-btn"
        aria-label={label}
        aria-expanded={open}
        aria-controls={tipId}
        onClick={(e) => {
          e.stopPropagation();
          setOpen((prev) => !prev);
        }}
      >
        <HelpCircle size={14} aria-hidden="true" />
      </button>
      {open && (
        <span id={tipId} role="note" className="help-tip-panel">
          {children}
        </span>
      )}
    </span>
  );
}
