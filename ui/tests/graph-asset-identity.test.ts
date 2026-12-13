import { expect, it } from "vitest";
import { buildAttackPathGraphModel } from "@/lib/attack-path-graph-model";
import { branchingFixture } from "./fixtures/attack-path-graph-fixture";

function project(entity_type: string, attributes: Record<string, unknown>) {
  const {graph, selected} = branchingFixture();
  const root = graph.nodes.find(item => item.id === selected.source)!;
  Object.assign(root, {entity_type, attributes, label: "AWS GitHub tenant prod"});
  return buildAttackPathGraphModel(graph, selected).nodes.find(item => item.id === root.id)!;
}

it.each([
  ["cloud_resource", {cloud_provider: "aws", resource_type: "load_balancer", lb_type: "application"}, "network", "AWS ALB", "aws"],
  ["cloud_resource", {cloud_provider: "aws", resource_type: "load_balancer"}, "network", "AWS ELB", "aws"],
  ["cloud_resource", {cloud_provider: "aws", resource_type: "load_balancer", lb_type: "network"}, "network", "AWS NLB", "aws"],
  ["cloud_resource", {cloud_provider: "aws", resource_type: "eks_cluster"}, "cluster", "Amazon EKS", "aws"],
  ["cloud_resource", {cloud_provider: "aws", resource_type: "s3_bucket"}, "bucket", "Amazon S3 bucket", "aws"],
  ["cloud_resource", {cloud_provider: "azure", resource_type: "api_management"}, "api_gateway", "Azure API Management", "azure"],
  ["container", {kubernetes_kind: "Pod", cloud_provider: "kubernetes"}, "workload", "Kubernetes pod", "kubernetes"],
  ["container", {container_kind: "image"}, "image", "Image", undefined],
  ["application", {}, "application", "Application", undefined],
  ["ci_job", {source: "github-actions"}, "ci_job", "Workflow", "github"],
  ["ci_job", {subtype: "gitlab_job"}, "ci_job", "GitLab job", "gitlab"],
  ["ci_job", {subtype: "airflow_dag", cloud_provider: "aws"}, "ci_job", "Airflow DAG", "apacheairflow"],
  ["ci_job", {subtype: "airflow_task"}, "ci_job", "Airflow task", "apacheairflow"],
  ["model", {vendor: "openai"}, "model", "Model", "openai"],
  ["org", {}, "org", "Org", undefined],
  ["account", {cloud_provider: "gcp"}, "account", "Account", "gcp"],
  ["environment", {}, "environment", "Env", undefined],
] as const)("identifies %s from recorded fields %j", (type, attributes, kind, label, provider) => {
  const result = project(type, attributes);
  expect(result.typeLabel).toBe(label);
  expect(result.identity?.kind).toBe(kind);
  expect(result.identity?.source?.id).toBe(provider);
});

it("withholds vendor claims on conflicting metadata and ignores vendor-looking names", () => {
  const result = project("cloud_resource", {resource_type: "load_balancer", cloud_provider: "azure", vendor: "aws"});
  expect(result.identity?.source).toBeNull();
  expect(result.typeLabel).not.toContain("AWS");
  expect(project("application", {}).identity?.source).toBeNull();
});

it("withholds conflicting platform claims and ignores workflow metadata on other assets", () => {
  const conflict = project("ci_job", {source: "github-actions", subtype: "gitlab_job"});
  expect(conflict.identity?.source).toBeNull();
  expect(conflict.typeLabel).toBe("CI job");
  expect(project("application", {subtype: "airflow_task"}).identity?.source).toBeNull();
});
