import { api } from "@/lib/api";
import { formatInventoryAgentLabel } from "@/lib/agent-topology-graph";

const norm = (value: string) => value.trim().toLowerCase();

/**
 * The agent node an `agent=` focus names, so the queue is focused server-side over every ranked path instead of
 * filtering whichever pages were loaded. Only an unambiguous match (one id, or one label) resolves.
 */
export async function resolveAgentFocusNode(agentName: string, scanId: string): Promise<string | undefined> {
  const wanted = norm(agentName);
  if (!wanted) return undefined;
  const { agents } = await api.listGraphAgents({ query: agentName, ...(scanId ? { scanId } : {}), limit: 25 });
  const byId = agents.filter(agent => norm(agent.id) === wanted || norm(agent.id) === `agent:${wanted}`);
  if (byId.length === 1) return byId[0]!.id;
  const byLabel = agents.filter(agent => [agent.label, formatInventoryAgentLabel(agent.label)].some(label => norm(label) === wanted));
  return byLabel.length === 1 ? byLabel[0]!.id : undefined;
}
