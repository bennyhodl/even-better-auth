export * from "../../../upstream/better-auth/packages/mcp/src/plugin.ts?upstream";
import { mcp as upstreamMcp } from "../../../upstream/better-auth/packages/mcp/src/plugin.ts?upstream";

/**
 * `mcp(...)`: the provider plugin object with the MCP resource. Rust runs it
 * natively, so the object is marked with the resource for it to be adopted.
 */
export function mcp(...args: Parameters<typeof upstreamMcp>): ReturnType<typeof upstreamMcp> {
	return Object.assign(upstreamMcp(...args), { mcpResource: args[0].resource });
}
