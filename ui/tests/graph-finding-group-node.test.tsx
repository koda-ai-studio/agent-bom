import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ReactFlowProvider } from "@xyflow/react";
import { GraphFindingGroupNode } from "@/components/graph-finding-group-node";
import type { LineageNodeData } from "@/components/lineage-nodes";

const data = (toggle = vi.fn(), count = 2, severity?: string): LineageNodeData => ({
  label: "Findings", nodeType: "misconfiguration", displayOnly: true, description: "pod: prod/web",
  readingFindings: { count, expanded: false, ...(severity ? { severity } : {}), toggle },
}) as unknown as LineageNodeData;
const view = (nodeData: LineageNodeData) => render(<ReactFlowProvider><GraphFindingGroupNode data={nodeData} /></ReactFlowProvider>);

describe("GraphFindingGroupNode", () => {
  it("names the group by its owner and displays the supplied finding count", () => {
    view(data());
    expect(screen.getByRole("button", { name: "Expand 2 findings for pod: prod/web" })).toBeTruthy();
    expect(screen.getByText("Findings (2)")).toBeTruthy();
    expect(screen.getByText("Click to explore")).toBeTruthy();
  });

  it("uses the singular for one finding", () => {
    view(data(vi.fn(), 1));
    expect(screen.getByText("· 1 finding")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Expand 1 finding for pod: prod/web" })).toBeTruthy();
  });

  it("toggles once without bubbling to the canvas click handler", () => {
    const toggle = vi.fn(), outer = vi.fn();
    render(<div onClick={outer}><ReactFlowProvider><GraphFindingGroupNode data={data(toggle)} /></ReactFlowProvider></div>);
    fireEvent.click(screen.getByRole("button"));
    expect(toggle).toHaveBeenCalledTimes(1);
    expect(outer).not.toHaveBeenCalled();
  });

  it("keeps connection handles outside the button, one for each side an edge can arrive from", () => {
    const { container } = view(data());
    expect(screen.getByRole("button").querySelector(".react-flow__handle")).toBeNull();
    const handles = [...container.querySelectorAll(".react-flow__handle")];
    expect(handles).toHaveLength(4);
    expect(handles.map(handle => handle.getAttribute("data-handlepos")).sort()).toEqual(["bottom", "left", "right", "top"]);
  });

  it("marks the group as a finding group with the card width the flow sets", () => {
    const { container } = view(data());
    const card = container.querySelector<HTMLElement>('[data-graph-entity="finding-group"]');
    expect(card?.style.width).toBe("var(--graph-node-card-width, 240px)");
  });

  it("keeps a long path-presentation title inside the card and shows it whole on hover", () => {
    const title = "AI agent can reach a credential or privileged tool: Cursor First-Run Workspace -> browser-helper -> BROWSER_SESSION_TOKEN (+2 more)";
    view({ ...data(vi.fn(), 1, "critical"), label: title, pathPresentation: true } as unknown as LineageNodeData);
    const caption = screen.getByText(title);
    expect(caption.className).toContain("line-clamp-2");
    expect(caption.className).not.toContain("whitespace-nowrap");
    expect(caption.style.maxWidth).toBe("var(--graph-node-card-width, 240px)");
    expect(caption.getAttribute("title")).toBe(title);
  });

  it("takes a link from below under its caption, so the link never runs through the caption", () => {
    const { container } = view(data());
    const below = container.querySelector('[data-handleid="from-below"]')!;
    expect(below.parentElement?.getAttribute("data-graph-entity")).toBe("finding-group");
    expect(below.compareDocumentPosition(container.querySelector("[data-graph-caption]")!) & Node.DOCUMENT_POSITION_PRECEDING).toBeTruthy();
  });
});
