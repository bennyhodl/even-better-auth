export * from "../../../upstream/better-auth/packages/api-key/src/index.ts?upstream";
import { apiKey as upstreamApiKey } from "../../../upstream/better-auth/packages/api-key/src/index.ts?upstream";

/**
 * `apiKey(...)` returns a plugin that does not expose its configuration, and
 * the native port needs it. The plugin also carries the configurations it was
 * given, as an array; functions stay functions (the bridge hands them to Rust
 * as handles).
 */
export function apiKey(configurations?: any, options?: any) {
	const plugin = (upstreamApiKey as any)(configurations, options);
	const list = Array.isArray(configurations) ? configurations : [configurations ?? {}];
	return Object.assign(plugin, { options: { configurations: list } });
}
