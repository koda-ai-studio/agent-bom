import { describe, expect, it, vi } from "vitest";
import { ApiValidationError } from "@/lib/api-errors";
import { getCompactPathPage } from "@/lib/attack-path-page-compact";

const ctx = { status: 422, statusText: "Unprocessable Entity", url: "/v1/graph/attack-paths", method: "GET" };
const page = { attack_paths: [{ source: "a", target: "b", hops: ["a", "b"] }] };

describe("getCompactPathPage", () => {
  it("asks for the compact page first", async () => {
    const load = vi.fn().mockResolvedValue(page);
    await getCompactPathPage("/v1/graph/attack-paths", new URLSearchParams({ limit: "10" }), load);
    expect(load).toHaveBeenCalledTimes(1);
    expect(load.mock.calls[0]![0]).toBe("/v1/graph/attack-paths?limit=10&view=compact");
  });

  it("retries without view when an older API rejects it, and keeps the other filters", async () => {
    const load = vi.fn()
      .mockRejectedValueOnce(new ApiValidationError("Unknown query parameter(s): ['view']. Accepted: ['limit']", ctx))
      .mockResolvedValueOnce(page);
    const result = await getCompactPathPage("/v1/graph/attack-paths", new URLSearchParams({ limit: "10", kev: "true" }), load);
    expect(result).toEqual(page);
    expect(load.mock.calls[1]![0]).toBe("/v1/graph/attack-paths?limit=10&kev=true");
  });

  it("does not hide other validation errors", async () => {
    const load = vi.fn().mockRejectedValue(new ApiValidationError("Unknown query parameter(s): ['kevv']", ctx));
    await expect(getCompactPathPage("/v1/graph/attack-paths", new URLSearchParams(), load)).rejects.toThrow("kevv");
    expect(load).toHaveBeenCalledTimes(1);
  });
});
