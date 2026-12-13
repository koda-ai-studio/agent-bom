import { expect, it } from "vitest";
import { recordedBoundaries, scopeBreadcrumb } from "@/lib/graph-recorded-boundaries";
import { buildGraph } from "../scripts/product-proof-graph.mjs";
import type { UnifiedGraphData } from "@/lib/graph-schema";
const visible = (ids: string[]) => ids.map((id, i) => ({id, x: i * 220, y: 200, width: 152, height: 136}));
it("collapses equivalent scope ancestry and derives packages and local capabilities without mutating evidence", () => {
  const graph = buildGraph() as unknown as UnifiedGraphData;
  const original = JSON.stringify(graph);
  const frames = recordedBoundaries(graph, visible(["display:internet", "container:copilot-portal", "agent:developer-copilot", "pkg:next", "server:filesystem", "tool:exec", "cred:aws", "server:github"]));
  expect(frames).toHaveLength(1);
  expect(frames[0]!.label).toBe("AWS prod account › prod-ai-control-plane › eks-ai-runtime");
  expect(frames[0]!.members).toEqual(["container:copilot-portal", "agent:developer-copilot", "pkg:next", "server:filesystem", "tool:exec", "cred:aws"]);
  expect(frames[0]!.contextMembers).toEqual(["server:filesystem", "tool:exec", "cred:aws"]);
  expect(JSON.stringify(graph)).toBe(original);
});
it("does not infer hosting from use without stdio or from access", () => {
  const graph = buildGraph() as unknown as UnifiedGraphData;
  graph.nodes.find(node => node.id === "server:filesystem")!.attributes.transport = "sse";
  expect(recordedBoundaries(graph, visible(["server:filesystem", "tool:exec", "cred:aws", "role:prod-admin"]))).toEqual([]);
});
it("does not assign a shared package exclusively to one scope", () => {
  const graph = buildGraph() as unknown as UnifiedGraphData;
  graph.edges.push({...graph.edges.find(edge => edge.target === "pkg:next")!, id: "shared-package", source: "server:github"});
  const frames = recordedBoundaries(graph, visible(["container:copilot-portal", "pkg:next"]));
  expect(frames[0]!.contextMembers).toContain("pkg:next");
});

it("names the outermost recorded scope as one breadcrumb and none for unscoped entities", () => {
  const graph = buildGraph() as unknown as UnifiedGraphData;
  expect(scopeBreadcrumb(graph, ["display:internet", "container:copilot-portal", "agent:developer-copilot", "server:github"])).toBe("AWS prod account › prod-ai-control-plane › eks-ai-runtime");
  expect(scopeBreadcrumb(graph, ["display:internet", "server:github"])).toBeNull();
});

function scenario(nodes: Record<string, string>, links: string[]) {
  const graph = buildGraph() as unknown as UnifiedGraphData;
  return {
    nodes: Object.entries(nodes).map(([id, label]) => ({
      ...graph.nodes[0]!, id, label, entity_type: id.split(":")[0]!, attributes: {},
    })),
    edges: links.map((link, i) => {
      const [source, relationship, target] = link.split(" ");
      return { ...graph.edges[0]!, id: String(i), source: source!, target: target!, relationship: relationship! };
    }),
  };
}

it("follows normalized cloud lineage through nested organizations, accounts and environments", () => {
  const graph = scenario({
    provider: "Cloud", org: "Studio", "org:unit": "Engineering", account: "Core", environment: "prod",
    cluster: "East", container: "API", agent: "Assistant",
  }, [
    "provider hosts org", "provider hosts account", "org contains org:unit", "account part_of org:unit",
    "account contains environment", "environment hosts cluster", "container hosted_on cluster", "container hosts agent",
  ]);
  expect(scopeBreadcrumb(graph, ["agent"])).toBe("Cloud › Studio › Engineering › Core › prod › East");
  graph.edges.reverse();
  graph.nodes.reverse();
  expect(scopeBreadcrumb(graph, ["container", "agent"])).toBe("Cloud › Studio › Engineering › Core › prod › East");
});

it("counts sibling accounts once by ID even with identical labels or a shared dependency", () => {
  const graph = scenario({
    org: "Studio", "account:a": "Apps", "account:b": "Apps", container: "Web", server: "Build", package: "lib",
  }, ["org contains account:a", "org contains account:b", "account:a hosts container", "account:b hosts server",
      "container depends_on package", "server depends_on package"]);
  expect(scopeBreadcrumb(graph, ["container", "server"])).toBe("Studio › 2 accounts");
  expect(scopeBreadcrumb(graph, ["package"])).toBe("Studio › 2 accounts");
  expect(scopeBreadcrumb(graph, ["container"])).toBe("Studio › Apps");
});

it("reports separate providers and environments without guessing an exclusive owner", () => {
  const graph = scenario({
    "provider:a": "A", "provider:b": "B", "environment:a": "prod", "environment:b": "stage",
    data_store: "Archive", model: "Model", ci_job: "CI",
  }, ["provider:a contains environment:a", "provider:a contains environment:b", "environment:a hosts data_store",
      "environment:b hosts model", "provider:b hosts ci_job", "ci_job can_access data_store"]);
  expect(scopeBreadcrumb(graph, ["model", "data_store"])).toBe("A › 2 environments");
  expect(scopeBreadcrumb(graph, ["ci_job", "data_store"])).toBe("2 providers");
  expect(scopeBreadcrumb(graph, ["data_store"])).toBe("A › prod");
});

it("includes endpoint fleet membership and ignores unrecorded intermediate nodes", () => {
  const graph = scenario({ fleet: "Laptops", agent: "Local", org: "Studio", role: "Reader" },
    ["fleet hosts agent", "org contains missing", "missing hosts role"]);
  expect(scopeBreadcrumb(graph, ["agent"])).toBe("Laptops");
  expect(scopeBreadcrumb(graph, ["role"])).toBeNull();
});

it("does not manufacture a breadcrumb from cyclic scope evidence", () => {
  const graph = scenario({ account: "Core", environment: "prod", agent: "Assistant" },
    ["account contains environment", "environment contains account", "environment hosts agent"]);
  expect(scopeBreadcrumb(graph, ["agent"])).toBe("Conflicting scope hierarchy");
});

it("uses provider hosting only as a fallback for accounts with no organization", () => {
  const graph = scenario({ provider: "AWS", org: "Studio", account: "Apps", "account:b": "Lab",
    cloud_resource: "Storage", data_store: "Invoices", role: "Reader", identity: "User", model: "LLM" },
    ["provider hosts account", "org contains account", "provider hosts account:b", "account owns cloud_resource",
      "cloud_resource stores data_store", "account owns role", "account contains identity", "identity owns model"]);
  expect(scopeBreadcrumb(graph, ["account"])).toBe("Studio");
  expect(scopeBreadcrumb(graph, ["data_store", "role"])).toBe("Studio › Apps");
  expect(scopeBreadcrumb(graph, ["account:b"])).toBe("AWS");
  expect(scopeBreadcrumb(graph, ["model"])).toBeNull();
});

it("keeps the workload scope through an image and a dependency cycle", () => {
  const graph = scenario({ namespace: "prod", container: "App", "container:i": "Image", package: "A", "package:b": "B" },
    ["namespace hosts container", "container runs container:i", "container:i depends_on package",
      "package depends_on package:b", "package:b depends_on package"]);
  expect(scopeBreadcrumb(graph, ["package:b"])).toBe("prod");
});
