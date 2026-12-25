import { render, screen } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import { AIAdviceStatusLine } from "@/components/ai-advice-status";
import SettingsPage from "@/app/settings/page";

const { read, deployment } = vi.hoisted(() => ({
  read: vi.fn(async () => ({ state: "off", reason: "AI advice is off: AGENT_BOM_AI_CONTROL_PLANE_ENABLED" })),
  deployment: vi.fn(),
}));
vi.mock("@/components/auth-provider", () => ({ useAuthState: () => ({ session: null, hasCapability: () => true }) }));
vi.mock("@/hooks/use-deployment-context", () => ({ useDeploymentContext: deployment }));
vi.mock("@/lib/api-ai-advice", () => ({ getAIStatus: read }));

const view = () => <><SettingsPage/><AIAdviceStatusLine/></>;
const link = () => screen.queryByRole("link", { name: /Control plane security/i });
beforeEach(() => {
  read.mockClear();
  deployment.mockReturnValue({ counts: null, loading: true, error: null });
});

it("keeps operator hints out of the first frame and never requests them for demo data", () => {
  const { rerender } = render(view());
  expect(read).not.toHaveBeenCalled();
  expect(link()).toBeNull();
  deployment.mockReturnValue({ counts: { scan_sources: ["seed-demo"] }, loading: false });
  rerender(view());
  expect(read).not.toHaveBeenCalled();
  expect(link()).toBeNull();
  expect(screen.queryByText(/AGENT_BOM_/)).toBeNull();
});

it("waits for confirmed deployment context after a failed counts read", async () => {
  deployment.mockReturnValue({ counts: null, loading: false, error: "unavailable" });
  const { rerender } = render(view());
  expect(read).not.toHaveBeenCalled();
  expect(link()).toBeNull();
  deployment.mockReturnValue({ counts: { scan_sources: ["project"] }, loading: false });
  rerender(view());
  expect(await screen.findByText(/AGENT_BOM_/)).toBeVisible();
  expect(link()).toBeVisible();
});
