import type { Agent, MCPServer } from "@/lib/api";
import { credentialEnvKeys } from "@/lib/credential-key";

export type AgentDrawerTab = "overview" | "servers" | "packages" | "tools" | "credentials" | "provenance";

export type PackageRow = { key: string; name: string; version: string; ecosystem: string; server: string; vulnerabilities: number };
export type ToolRow = { key: string; name: string; description: string; server: string };
export type CredentialRow = { key: string; name: string; server: string };

/** Credential names only; the same rule as `serverCredentialCount`, so the rows reconcile with the strip. */
export function serverCredentialNames(srv: MCPServer): string[] {
  return srv.credential_env_vars?.length ? srv.credential_env_vars : credentialEnvKeys(srv.env);
}

export function packageRows(agent: Agent): PackageRow[] {
  return agent.mcp_servers.flatMap((srv, s) =>
    srv.packages.map((pkg, p) => ({
      key: `${s}-${p}`,
      name: pkg.name,
      version: pkg.version,
      ecosystem: pkg.ecosystem,
      server: srv.name,
      vulnerabilities: pkg.vulnerabilities?.length ?? 0,
    })),
  );
}

export function toolRows(agent: Agent): ToolRow[] {
  return agent.mcp_servers.flatMap((srv, s) =>
    (srv.tools ?? []).map((tool, t) => ({ key: `${s}-${t}`, name: tool.name, description: tool.description ?? "", server: srv.name })),
  );
}

export function credentialRows(agent: Agent): CredentialRow[] {
  return agent.mcp_servers.flatMap((srv, s) =>
    serverCredentialNames(srv).map((name, c) => ({ key: `${s}-${c}`, name, server: srv.name })),
  );
}

export function hasProvenance(agent: Agent): boolean {
  return Boolean(agent.discovery_provenance || agent.discovery_envelope);
}
