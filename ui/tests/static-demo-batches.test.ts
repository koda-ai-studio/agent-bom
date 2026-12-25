import { expect, it } from "vitest";
import { runBatches, sharePending } from "../scripts/static-demo-batches.mjs";

it("visits every occurrence in order within at most four isolated batches", async () => {
  const seen: string[][] = [];
  const routes = Array.from({length: 59}, (_, i) => "/page-" + (i % 43));
  await runBatches(routes, async (group: string[]) => { seen.push(group); });
  expect(seen).toHaveLength(4);
  expect(seen.flat()).toEqual(routes);
  expect(Math.max(...seen.map(group => group.length))).toBe(15);
});

it("waits for outstanding contexts before surfacing a browser error", async () => {
  const closed: number[] = [];
  await expect(runBatches([1, 2, 3], async ([id]: number[]) => {
    if (id === 2) throw new Error("route failed");
    await new Promise(resolve => setTimeout(resolve, 5));
    closed.push(id!);
  })).rejects.toThrow("route failed");
  expect(closed.sort()).toEqual([1, 3]);
});

it("shares simultaneous reads by exact key and clears failed work", async () => {
  const read = sharePending();
  let requests = 0;
  const answer = async () => ++requests;
  expect(await Promise.all([read("a", answer), read("a", answer), read("b", answer)])).toEqual([1, 1, 2]);
  await expect(read("a", async () => { throw new Error("write failed"); })).rejects.toThrow("write failed");
  expect(await read("a", answer)).toBe(3);
});

it("records the overview before concurrent root pages and preserves deep-link order", async () => {
  const { recordPages } = await import("../scripts/static-demo-batches.mjs");
  const seen: string[][] = [];
  const routes = ["/", "/agents", "/inventory", "/scan", "/findings", "/audit"];
  await recordPages(routes, ["/findings?lens=trust"], async (group: string[]) => {
    seen.push(group);
  });
  expect(seen[0]).toEqual(["/"]);
  expect(seen.slice(1,-1).flat()).toEqual(routes.slice(1));
  expect(seen.length).toBeGreaterThan(3);
  expect(seen.at(-1)).toEqual(["/findings?lens=trust"]);
});
