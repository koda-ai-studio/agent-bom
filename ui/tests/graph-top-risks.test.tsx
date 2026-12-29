import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { GraphTopRisks } from "@/components/graph-top-risks";

it("numbers risks by recorded rank, keeping the full denominator and unscored rows", () => {
  const onSelect = vi.fn();
  const risks = [
    { id: "b", label: "First", nodeType: "vulnerability", count: 2, riskScore: 9.8, kev: true },
    { id: "a", label: "Second", nodeType: "policyFinding", count: 1, severity: "high", kev: false },
  ];
  render(<GraphTopRisks risks={risks} loaded={432} onSelect={onSelect} />);
  const rows = screen.getAllByTestId("graph-top-risk");
  expect(screen.getByTestId("graph-top-risks")).toHaveTextContent("432 assets");
  expect(rows.map(row => row.querySelector("[data-rank]")?.textContent)).toEqual(["1", "2"]);
  expect(rows[0]).toHaveTextContent("KEV");
  expect(rows[1]).not.toHaveTextContent("· policy finding");
  expect(rows[1]!.querySelector("[data-risk-score]")).toBeNull();
  fireEvent.click(screen.getByText("Second"));
  expect(onSelect).toHaveBeenCalledWith("a");
});
