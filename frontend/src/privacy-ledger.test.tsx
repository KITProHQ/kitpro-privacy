// @vitest-environment jsdom
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import {
  AutomationStatusChip,
  EditorialFigures,
  MobileBottomNav,
  ProvenanceRail,
  StatusNotice,
  exposureToProvenanceStages,
  requestToProvenanceStages,
} from "./LedgerPrimitives";

describe("The Privacy Ledger primitives (CEP-DESIGN-001-B)", () => {
  it("keeps request provenance stages strictly distinct (sent != verified)", () => {
    const draft = requestToProvenanceStages("draft");
    expect(draft[1].label).toBe("Drafted");
    expect(draft[3].state).toBe("idle");

    const sent = requestToProvenanceStages("sent");
    expect(sent[1].label).toBe("Approved");
    expect(sent[2].label).toBe("Sent");
    expect(sent[2].state).toBe("active");
    expect(sent[3].state).toBe("idle");

    const responded = requestToProvenanceStages("responded");
    expect(responded[2].label).toBe("Claimed");
    expect(responded[3].state).toBe("idle");

    const uncertain = requestToProvenanceStages("delivery_uncertain");
    expect(uncertain[2].label).toBe("Uncertain");
    expect(uncertain[2].state).toBe("warn");
    expect(uncertain[3].state).toBe("idle");

    const confirmed = requestToProvenanceStages("confirmed");
    expect(confirmed[3].state).toBe("done");
  });

  it("keeps broker-reported removal distinct from verified removal", () => {
    const claimed = exposureToProvenanceStages("broker_reported_removal");
    expect(claimed[2].state).toBe("active");
    expect(claimed[3].state).toBe("idle");

    const reappeared = exposureToProvenanceStages("reappeared");
    expect(reappeared[2].label).toBe("Reappeared");
    expect(reappeared[2].state).toBe("warn");
    expect(reappeared[3].state).toBe("idle");

    const verified = exposureToProvenanceStages("verified_removal");
    expect(verified[3].state).toBe("done");

    render(<ProvenanceRail stages={claimed} />);
    expect(screen.getByRole("list")).toBeTruthy();
    expect(screen.getByText("Claimed")).toBeTruthy();
  });

  it("renders Direction B AutomationStatusChip truthfully across states", () => {
    const onClick = vi.fn();
    const { rerender } = render(
      <AutomationStatusChip
        status={{ paused: true, job_counts: { queued: 2, paused: 1 } }}
        onClick={onClick}
      />,
    );
    expect(screen.getByText(/Automation paused \(3 held\)/i)).toBeTruthy();
    fireEvent.click(screen.getByRole("button"));
    expect(onClick).toHaveBeenCalledTimes(1);

    rerender(
      <AutomationStatusChip
        status={{ paused: false, job_counts: { running: 1 } }}
        onClick={onClick}
      />,
    );
    expect(screen.getByText(/Automation active \(1 running\)/i)).toBeTruthy();

    rerender(
      <AutomationStatusChip
        status={{ paused: false, job_counts: {} }}
        onClick={onClick}
      />,
    );
    expect(screen.getByText("Automation active")).toBeTruthy();

    rerender(
      <AutomationStatusChip status={null} unavailable onClick={onClick} />,
    );
    expect(screen.getByText("Status unavailable")).toBeTruthy();
  });

  it("renders Direction C MobileBottomNav with 5 items and toggles More drawer", () => {
    const onNavigate = vi.fn();
    const onToggleMore = vi.fn();
    render(
      <MobileBottomNav
        currentPage="Dashboard"
        menuOpen={false}
        onNavigate={onNavigate}
        onToggleMore={onToggleMore}
      />,
    );
    const nav = screen.getByRole("navigation", { name: "Mobile navigation" });
    expect(nav.querySelectorAll("button").length).toBe(5);
    expect(
      screen.getByRole("button", { name: "Overview" }).getAttribute("aria-current"),
    ).toBe("page");

    fireEvent.click(screen.getByRole("button", { name: "Discover" }));
    expect(onNavigate).toHaveBeenCalledWith("Privacy Discovery");

    fireEvent.click(screen.getByRole("button", { name: "More" }));
    expect(onToggleMore).toHaveBeenCalledTimes(1);
  });

  it("renders EditorialFigures and StatusNotice accessibly", () => {
    render(
      <>
        <EditorialFigures
          items={[
            { label: "Confirmed exposures", value: 2, tone: "danger" },
            { label: "Verified removals", value: 1, tone: "success" },
          ]}
        />
        <StatusNotice tone="warning" title="Global pause active">
          Background jobs are held.
        </StatusNotice>
      </>,
    );
    expect(screen.getByText("Confirmed exposures")).toBeTruthy();
    expect(screen.getByRole("status").textContent).toContain("Global pause active");
  });
});
