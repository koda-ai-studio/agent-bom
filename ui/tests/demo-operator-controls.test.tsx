import { render, screen, waitFor } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { AIAdviceStatusLine } from "@/components/ai-advice-status";
import SettingsPage from "@/app/settings/page";

vi.mock("@/components/auth-provider", () => ({ useAuthState: () => ({session: null, hasCapability: () => true}) }));
vi.mock("@/components/shell-deployment-context", () => ({useDemoDataView: () => true}));
vi.mock("@/lib/api-ai-advice", () => ({getAIStatus: async () => ({state:"off",reason:"AGENT_BOM_AI_CONTROL_PLANE_ENABLED"})}));

it("keeps deployment settings and environment hints out of demo workflows", async () => {
  render(<><SettingsPage/><AIAdviceStatusLine/></>);
  await waitFor(() => expect(screen.queryByRole("link", {name:/Control plane security/i})).toBeNull());
  expect(screen.queryByText(/AGENT_BOM_/)).toBeNull();
});
