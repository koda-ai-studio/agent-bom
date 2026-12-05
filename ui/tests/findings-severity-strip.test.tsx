import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { SeverityCountStrip } from "@/components/findings/severity-count-strip";
import type { FindingFacets } from "@/lib/api-types";

const facets = {
  finding_class: { vulnerability: 0, misconfiguration: 0, secret: 0, pii: 0, identity: 0, unclassified: 0 },
  severity: { critical: 4, high: 13, medium: 5, low: 1, info: 0, unknown: 2 },
  status: { open: 25, resolved: 0 },
  domain: { cspm: 0, vuln: 25, aspm: 0, dspm: 0, aispm: 0 },
  freshness: { last_24_hours: 25, last_7_days: 0, last_30_days: 0, older: 0, unavailable: 0 },
  reachability: { reachable: 7, unreachable: 10, unassessed: 8 },
  exploit_intelligence: { kev_and_epss: 2, kev_only: 1, epss_only: 9, unavailable: 13 },
} satisfies FindingFacets;

function mount(overrides: Partial<Parameters<typeof SeverityCountStrip>[0]> = {}) {
  const props = {
    facets, approximate: false, totalLabel: "25", severity: "all" as const, onSeverity: vi.fn(),
    kevOnly: false, onKevOnly: vi.fn(), reachableOnly: false, onReachableOnly: vi.fn(), ...overrides,
  };
  render(<SeverityCountStrip {...props} />);
  return props;
}

describe("SeverityCountStrip", () => {
  it("shows whole-query counts from the facets, not from page rows", () => {
    mount();
    const strip = screen.getByRole("group", { name: "Severity and signal counts" });
    expect(strip).toBeInTheDocument();
    for (const [label, count] of [["Critical", "4"], ["High", "13"], ["Medium", "5"], ["Low", "1"], ["Unscored", "2"], ["KEV", "3"], ["Reachable", "7"]]) {
      expect(screen.getByRole("button", { name: `${label} ${count}` })).toBeInTheDocument();
    }
    expect(screen.getByRole("button", { name: "All 25" })).toHaveAttribute("aria-pressed", "true");
  });

  it("keeps an info bucket visible only when it holds findings, so no count is stranded", () => {
    mount();
    expect(screen.queryByRole("button", { name: /^Info/ })).not.toBeInTheDocument();
    mount({ facets: { ...facets, severity: { ...facets.severity, info: 3 } } });
    expect(screen.getByRole("button", { name: "Info 3" })).toBeInTheDocument();
  });

  it("applies a severity filter on click and clears it when the active chip is clicked again", () => {
    const first = mount();
    fireEvent.click(screen.getByRole("button", { name: "Critical 4" }));
    expect(first.onSeverity).toHaveBeenCalledWith("critical");
    document.body.innerHTML = "";
    const active = mount({ severity: "critical" });
    const chip = screen.getByRole("button", { name: "Critical 4" });
    expect(chip).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(chip);
    expect(active.onSeverity).toHaveBeenCalledWith("all");
  });

  it("maps unscored to the unrated filter and toggles the KEV and reachable signals", () => {
    const props = mount({ kevOnly: true });
    fireEvent.click(screen.getByRole("button", { name: "Unscored 2" }));
    expect(props.onSeverity).toHaveBeenCalledWith("unrated");
    const kev = screen.getByRole("button", { name: "KEV 3" });
    expect(kev).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(kev);
    expect(props.onKevOnly).toHaveBeenCalledWith(false);
    fireEvent.click(screen.getByRole("button", { name: "Reachable 7" }));
    expect(props.onReachableOnly).toHaveBeenCalledWith(true);
  });

  it("marks bounded counts approximate and never prints zero when facets are missing", () => {
    mount({ approximate: true });
    expect(screen.getByRole("button", { name: "Critical ~4" })).toBeInTheDocument();
    document.body.innerHTML = "";
    mount({ facets: null });
    const critical = screen.getByRole("button", { name: "Critical —" });
    expect(critical).toHaveAttribute("title", expect.stringMatching(/not returned/i));
    expect(screen.queryByText("0")).not.toBeInTheDocument();
  });
});
