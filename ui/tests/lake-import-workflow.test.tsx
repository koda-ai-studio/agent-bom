import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { LakeImportWorkflow } from "@/components/connections/lake-import";

const SAMPLE_COMMANDS = [
  "agent-bom ingest lake-sample --directory lake-pilot",
  "agent-bom ingest lake lake-pilot/findings.json --mapping lake-pilot/mapping.json -o lake-pilot/preview-report.json",
  'agent-bom ingest lake lake-pilot/findings.json --mapping lake-pilot/mapping.json -o lake-pilot/pushed-report.json --push "$AGENT_BOM_CONTROL_PLANE_URL"',
];
const EXPORT_COMMANDS = [
  "agent-bom ingest lake findings.json --mapping mapping.json -o preview-report.json",
  'agent-bom ingest lake findings.json --mapping mapping.json -o pushed-report.json --push "$AGENT_BOM_CONTROL_PLANE_URL"',
];

function closedDetailsContaining(text: RegExp) {
  const node = screen.getByText(text);
  const details = node.closest("details");
  expect(details, `${text} should sit inside a disclosure`).not.toBeNull();
  expect(details).not.toHaveAttribute("open");
  return details!;
}

describe("Lake import activation", () => {
  it("lays out three titled steps with the sample commands", () => {
    render(<LakeImportWorkflow />);
    const steps = within(screen.getByRole("list", { name: "Lake activation steps" })).getAllByRole("listitem");
    expect(steps).toHaveLength(3);
    expect(steps.map(step => within(step).getByRole("heading").textContent)).toEqual([
      "Prepare a snapshot", "Inspect the local report", "Import and investigate",
    ]);
    for (const command of SAMPLE_COMMANDS) expect(screen.getByText(command, { exact: true })).toBeInTheDocument();
    expect(screen.getByText(/Synthetic sample for an isolated pilot/)).toBeInTheDocument();
  });

  it("keeps long notes reachable but collapsed by default", () => {
    render(<LakeImportWorkflow />);
    closedDetailsContaining(/No repository checkout or cloud credentials are needed/);
    closedDetailsContaining(/Inspect findings, lake_receipt and coverage_warnings/);
    closedDetailsContaining(/AGENT_BOM_PUSH_API_KEY through your secret manager/);
    closedDetailsContaining(/An identical snapshot keeps the same replay key/);
    const activation = closedDetailsContaining(/A missing graph receipt stays unconfirmed/);
    expect(within(activation).getByText("What successful activation looks like")).toBeInTheDocument();
    expect(within(activation).getByText(/do not establish collection completeness/)).toBeInTheDocument();
    expect(document.querySelectorAll("details[open]")).toHaveLength(0);
  });

  it("switches to customer-selected exports without claiming a native warehouse connection", () => {
    render(<LakeImportWorkflow />);
    fireEvent.click(screen.getByRole("button", { name: "Use your export" }));
    expect(screen.getByRole("button", { name: "Use your export" })).toHaveAttribute("aria-pressed", "true");
    expect(screen.queryByText(/Synthetic sample for an isolated pilot/)).not.toBeInTheDocument();
    expect(screen.queryByText(/lake-sample --directory/)).not.toBeInTheDocument();
    for (const command of SAMPLE_COMMANDS) expect(screen.queryByText(command, { exact: true })).not.toBeInTheDocument();
    for (const command of EXPORT_COMMANDS) expect(screen.getByText(command, { exact: true })).toBeInTheDocument();
    expect(screen.getByText(/Export 1–1,000 selected finding records as JSON or NDJSON/)).toBeInTheDocument();
    closedDetailsContaining(/Provider labels record provenance; they do not run warehouse queries/);
    closedDetailsContaining(/numeric severity values need an explicit mapping/);
    expect(screen.getByRole("link", { name: "Review required fields and mapping example" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Set up a self-hosted control plane" })).toHaveAttribute("href", "https://koda-ai-studio.github.io/agent-bom/deployment/docker/");
  });
});
