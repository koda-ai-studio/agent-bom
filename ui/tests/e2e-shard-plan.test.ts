import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { plan, reportTests, units } from "../scripts/e2e-shard-plan.mjs";

type Unit = { location: string; seconds: number };
type Bin = { seconds: number; locations: string[] };

describe("duration-balanced E2E shards", () => {
  it("assigns every location exactly once and keeps the longest shard near the mean", () => {
    const timings = JSON.parse(readFileSync(join(process.cwd(), "e2e", "shard-timings.json"), "utf8")) as Record<string, number>;
    const listed = Object.keys(timings).map(location => [location, null] as [string, null]);
    const bins: Bin[] = plan(units(listed, timings), 8);
    const assigned = bins.flatMap(bin => bin.locations);
    expect(new Set(assigned).size).toBe(assigned.length);
    expect(new Set(assigned)).toEqual(new Set(Object.keys(timings)));
    const total = Object.values(timings).reduce((sum, seconds) => sum + seconds, 0);
    const longestUnit = Math.max(...Object.values(timings));
    expect(Math.max(...bins.map(bin => bin.seconds))).toBeLessThanOrEqual(total / 8 + longestUnit);
  });

  it("weights a test with no recorded duration as the median, so new specs still land in a shard", () => {
    const result: Unit[] = units([["e2e/a.spec.ts:1", null], ["e2e/b.spec.ts:2", null], ["e2e/new.spec.ts:9", null]], {
      "e2e/a.spec.ts:1": 2,
      "e2e/b.spec.ts:2": 10,
    });
    expect(result.find(unit => unit.location === "e2e/new.spec.ts:9")?.seconds).toBe(10);
  });

  it("is deterministic for equal weights", () => {
    const list: Unit[] = ["e2e/c.spec.ts:1", "e2e/a.spec.ts:1", "e2e/b.spec.ts:1"].map(location => ({ location, seconds: 1 }));
    expect(plan(list, 2)).toEqual(plan([...list].reverse(), 2));
  });

  it("reads locations from a Playwright JSON report, including nested describe blocks", () => {
    const report = {
      suites: [
        {
          file: "graph.spec.ts",
          specs: [{ file: "graph.spec.ts", line: 4, tests: [{ results: [{ duration: 1500 }] }] }],
          suites: [{ specs: [{ file: "graph.spec.ts", line: 20, tests: [{ results: [] }] }] }],
        },
      ],
    };
    expect(reportTests(report)).toEqual([
      ["e2e/graph.spec.ts:4", 1.5],
      ["e2e/graph.spec.ts:20", null],
    ]);
  });
});

it("counts each unmeasured case while scheduling the location just once",()=>{
  const key="e2e/example.spec.ts:4";
  const listed=Array.from({length:4},()=>[key,null]);
  expect(units(listed,{"previous":5})).toEqual([{location:key,seconds:20}]);
  expect(units(listed,{[key]:7})).toEqual([{location:key,seconds:7}]);
});

it("spreads the full route audit even with expensive neighboring specs",()=>{
  const audit=Array.from({length:8},(_,i)=>({location:`e2e/route-catalog-accessibility.spec.ts:${20+i}`,seconds:20}));
  const neighbors=Array.from({length:5},(_,i)=>({location:`e2e/heavy.spec.ts:${i+1}`,seconds:50}));
  const bins:Bin[]=plan([...audit,...neighbors],8);
  for (const bin of bins) expect(bin.locations.filter(name=>name.includes("route-catalog-accessibility"))).toHaveLength(1);
  expect(bins.flatMap(bin=>bin.locations).sort()).toEqual([...audit,...neighbors].map(x=>x.location).sort());
});

it("covers every catalog page in eight non-empty, disjoint batches", async () => {
  const { PRODUCT_ROUTES, routeBatches } = await import("../e2e/fixtures/route-catalog");
  const batches = routeBatches();
  expect(batches).toHaveLength(8);
  expect(batches.every(batch => batch.length > 0)).toBe(true);
  expect(batches.flat().sort()).toEqual([...PRODUCT_ROUTES].sort());
  expect(new Set(batches.flat()).size).toBe(PRODUCT_ROUTES.length);
});

it("reuses moved timing samples only for estimates and budgets isolated paint across four worker slots",()=>{
  const timing = {"e2e/moved.spec.ts:5":20, "e2e/moved.spec.ts:10":3, "e2e/graph-paint-budget.spec.ts:20":12};
  const current = ["e2e/moved.spec.ts:7","e2e/moved.spec.ts:12","e2e/graph-paint-budget.spec.ts:22"];
  const scheduled:Unit[]=units(current.map(key=>[key,null]),timing);
  expect(scheduled.map(row=>row.location)).toEqual(current);
  expect(scheduled.map(row=>row.seconds)).toEqual([20,3,48]);
});

it("does not shift a file with inserted declarations",()=>{
  const timing={"a:3":2, "a:7":11, "other:2":4};
  expect(units([["a:5",null],["a:8",null]],timing).map((u:Unit)=>u.seconds)).toEqual([4,4]);
});

it("keeps full-route smoke away from accessibility sweeps when a runner is free", () => {
  const jobs = Array.from({length:8}, (_,i)=>({location:`e2e/route-catalog-accessibility.spec.ts:${30+i}`, seconds:20}));
  const heavy = Array.from({length:4}, (_,i)=>({location:`e2e/page.spec.ts:${80+i}`, seconds:35}));
  const smoke = {location:"e2e/route-catalog-smoke.spec.ts:5", seconds:14};
  const bins: Bin[] = plan([...jobs,...heavy,smoke],12);
  expect(bins.filter(bin=>bin.locations.some(name=>name.includes("route-catalog-")))).toHaveLength(9);
});

it("shares one isolated paint invocation when it fits alongside regular tests", () => {
  const paint = [20, 2, 2, 2].map((seconds, i) => ({ location: `e2e/graph-paint-budget.spec.ts:${10+i}`, seconds }));
  const regular = Array.from({length: 20}, (_, i) => ({ location: `e2e/a.spec.ts:${i+1}`, seconds: 4 }));
  const bins: Bin[] = plan([...paint, ...regular], 3);
  expect(bins.filter(b => b.locations.some(l => l.includes("graph-paint")))).toHaveLength(1);
  expect(bins.every(b => b.locations.some(l => l.includes("a.spec.ts")))).toBe(true);
  expect(bins.flatMap(b => b.locations).sort()).toEqual([...regular, ...paint].map(u => u.location).sort());
  const expensive = paint.map(u => ({...u, seconds: 50}));
  expect(plan([...expensive, ...regular], 3).filter((b: Bin) => b.locations.some(l => l.includes("graph-paint"))).length).toBeGreaterThan(1);
});
