import { describe, it, expect } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import DashboardPage from "./DashboardPage";
import BreachesPage from "./BreachesPage";
import AccountsPage from "./AccountsPage";
import ReportsPage from "./ReportsPage";
import { filterHelpTopics } from "./HelpCenterPage";

describe("Phase 9 privacy intelligence components", () => {
  it("renders DashboardPage loading state without invented scores", () => {
    const html = renderToStaticMarkup(
      <DashboardPage
        tick={0}
        onNavigate={() => {}}
        onboarding={null}
        onOpenOnboarding={() => {}}
        onDismissChecklist={() => {}}
      />,
    );
    expect(html).toContain("Loading dashboard");
    expect(html).not.toContain("Privacy Score");
  });

  it("renders BreachesPage with explicit metadata-only and no-passwords notice", () => {
    const html = renderToStaticMarkup(
      <BreachesPage
        tick={0}
        action={async () => {}}
        onNavigateSettings={() => {}}
      />,
    );
    expect(html).toContain("Breach Intelligence");
    expect(html).toContain("Run Approved Email Breach Check");
    expect(html).toContain("Record Breach Notification Manually");
    expect(html).toContain("never downloads stolen databases");
  });

  it("renders AccountsPage with closure vs data deletion distinction", () => {
    const html = renderToStaticMarkup(
      <AccountsPage tick={0} action={async () => {}} />,
    );
    expect(html).toContain("Account Inventory");
    expect(html).toContain("Never store passwords or passkeys");
    expect(html).toContain("Official Account Closure Guides");
  });

  it("renders ReportsPage loading state", () => {
    const html = renderToStaticMarkup(<ReportsPage tick={0} />);
    expect(html).toContain("Loading exposure report");
  });

  it("filters Phase 9 Help Center topics", () => {
    const breachTopics = filterHelpTopics("breach");
    expect(breachTopics.some((t) => t.id === "data-breach-monitoring")).toBe(
      true,
    );
    const accountTopics = filterHelpTopics("closure");
    expect(accountTopics.some((t) => t.id === "online-account-inventory")).toBe(
      true,
    );
  });
});
