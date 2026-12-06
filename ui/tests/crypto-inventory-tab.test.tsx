import { fireEvent, render, screen, within } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";

import { CryptoInventoryTab } from "@/components/inventory/crypto/crypto-inventory-tab";
import { FINDING_LANES } from "@/lib/finding-lanes";

const { get, nav, replace } = vi.hoisted(() => ({ get: vi.fn(), nav: { search: "tab=cryptography" }, replace: vi.fn() }));
vi.mock("@/lib/api-transport", () => ({ get }));
vi.mock("next/navigation", () => ({
  usePathname: () => "/inventory",
  useRouter: () => ({ replace }),
  useSearchParams: () => new URLSearchParams(nav.search),
}));

const row = (overrides: Record<string, unknown>) => ({
  key: "s1:a", finding_id: "f1", occurrence_id: "occ-1", asset_type: "algorithm", material_type: null, algorithm: "RSA",
  variant: "RSA-1024", family: "rsa", primitive: "pke", classification: "weak-now", file: "svc/keys.py", line: 3,
  api: "rsa.generate_private_key", language: "python", agents: ["desk"], servers: ["keysvc"],
  last_seen: "2026-12-01T00:00:00Z", scan_id: "s1", ...overrides,
});

const page = (overrides: Record<string, unknown> = {}) => ({
  schema_version: "1", basis: "", window: {}, approximate: false, warnings: [], limit: 50, offset: 0, has_more: false,
  facets: {
    by_class: { "weak-now": 2, "vulnerable-to-quantum": 1, hybrid: 0, "pq-ready": 1, "not-affected": 1, "non-security-use": 0 },
    by_family: [{ family: "rsa", count: 2 }, { family: "pq", count: 1 }, { family: "hash", count: 1 }, { family: "ecc", count: 1 }],
    agents: [{ name: "desk", count: 2 }], servers: [{ name: "keysvc", count: 2 }], unlinked_findings: 1,
  },
  assets: [row({}), row({ key: "s1:b", finding_id: null, occurrence_id: null, algorithm: "ML-KEM", variant: "ML-KEM-768",
    family: "pq", primitive: "kem", classification: "pq-ready", line: 7, agents: [], servers: [] })],
  total: 5, ...overrides,
});

beforeEach(() => {
  get.mockReset();
  replace.mockReset();
  nav.search = "tab=cryptography";
});

it("adds a Crypto lane to the findings tabs before Other", () => {
  const keys = FINDING_LANES.map((lane) => lane.key);
  expect(keys.indexOf("crypto")).toBe(keys.indexOf("other") - 1);
});

it("renders breakdown cards, one filter bar and the asset table from one response", async () => {
  get.mockResolvedValue(page());
  render(<CryptoInventoryTab />);
  expect(await screen.findByText("5 crypto assets")).toBeVisible();
  expect(get.mock.calls[0]?.[0]).toBe("/v1/findings/crypto-assets?limit=50&offset=0");
  const families = screen.getByRole("region", { name: "By algorithm family" });
  expect(within(families).getByRole("button", { name: /RSA\s*2/ })).toBeVisible();
  const classes = screen.getByRole("region", { name: "By class" });
  expect(within(classes).getByRole("button", { name: /Post-quantum ready\s*1/ })).toBeVisible();
  const reach = screen.getByRole("region", { name: "Top agents and MCP servers" });
  expect(within(reach).getByRole("button", { name: /keysvc.*2/ })).toBeVisible();
  const table = screen.getByRole("table");
  expect(within(table).getByText("RSA-1024")).toBeVisible();
  expect(within(table).getByText("svc/keys.py:3")).toBeVisible();
  expect(within(table).getByText("ML-KEM-768")).toBeVisible();
  expect(within(table).getAllByText("Not linked").length).toBe(1);
});

it("applies a card row as a URL filter and resets every crypto filter", async () => {
  get.mockResolvedValue(page());
  render(<CryptoInventoryTab />);
  fireEvent.click(await screen.findByRole("button", { name: /Weak now\s*2/ }));
  expect(replace).toHaveBeenLastCalledWith("/inventory?tab=cryptography&crypto_class=weak-now", { scroll: false });
  const reach = screen.getByRole("region", { name: "Top agents and MCP servers" });
  fireEvent.click(within(reach).getByRole("button", { name: /keysvc.*2/ }));
  expect(replace).toHaveBeenLastCalledWith("/inventory?tab=cryptography&crypto_server=keysvc", { scroll: false });
});

it("sends URL filters to the API and offers a reset", async () => {
  nav.search = "tab=cryptography&crypto_class=weak-now&crypto_family=rsa&crypto_q=keys&crypto_page=2";
  get.mockResolvedValue(page({ offset: 50 }));
  render(<CryptoInventoryTab />);
  await screen.findByText("5 crypto assets");
  expect(get.mock.calls[0]?.[0]).toBe("/v1/findings/crypto-assets?limit=50&offset=50&q=keys&crypto_class=weak-now&crypto_family=rsa");
  fireEvent.click(screen.getByRole("button", { name: "Reset" }));
  expect(replace).toHaveBeenLastCalledWith("/inventory?tab=cryptography", { scroll: false });
});

it("opens the detail drawer and links a finding-backed asset to its finding", async () => {
  get.mockResolvedValue(page());
  render(<CryptoInventoryTab />);
  fireEvent.click(await screen.findByText("RSA-1024"));
  const drawer = await screen.findByRole("dialog");
  expect(within(drawer).getByText("rsa.generate_private_key")).toBeVisible();
  const link = within(drawer).getByRole("link", { name: /Open finding/ });
  expect(link.getAttribute("href")).toBe("/findings?lane=crypto&q=svc%2Fkeys.py&finding=occ-1");
});

it("labels inventory-only assets and bounded results honestly", async () => {
  get.mockResolvedValue(page({ approximate: true, warnings: ["Crypto inventory is bounded to the newest 50000 assets."] }));
  render(<CryptoInventoryTab />);
  fireEvent.click(await screen.findByText("ML-KEM-768"));
  expect(screen.getByText(/Partial counts/)).toHaveTextContent("bounded");
  expect(screen.getByText("5 crypto assets (at least)")).toBeVisible();
  const drawer = await screen.findByRole("dialog");
  expect(within(drawer).getByText(/Inventory only/)).toBeVisible();
  expect(within(drawer).queryByRole("link", { name: /Open finding/ })).toBeNull();
});

it("shows an empty state and an error state instead of a blank table", async () => {
  get.mockResolvedValueOnce(page({ assets: [], total: 0, facets: { ...page().facets, by_family: [], agents: [], servers: [] } }));
  const { unmount } = render(<CryptoInventoryTab />);
  expect(await screen.findByText("No crypto assets recorded")).toBeVisible();
  unmount();
  get.mockRejectedValueOnce(new Error("boom"));
  render(<CryptoInventoryTab />);
  expect(await screen.findByText("Crypto inventory is unavailable")).toBeVisible();
});
