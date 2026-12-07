export * from "../../../upstream/better-auth/packages/better-auth/src/api/to-auth-endpoints.ts?upstream";
import { createBetterAuth, serverOf } from "../bridge";

/**
 * `toAuthEndpoints`: `endpoints` served by the Rust server of `ctx`, with its
 * options' hooks and plugins: a server with the endpoints added as a plugin.
 */
export function toAuthEndpoints(endpoints: Record<string, any>, ctx: unknown) {
	const server = (async () => {
		const { options, variant } = await serverOf(ctx);
		const plugin = { id: "to-auth-endpoints", endpoints };
		return createBetterAuth({ ...options, plugins: [...(options.plugins ?? []), plugin] }, variant);
	})();
	const api: Record<string, any> = {};
	for (const [key, endpoint] of Object.entries(endpoints)) {
		api[key] = async (input?: unknown) => (await server).api[key](input);
		api[key].path = endpoint.path;
		api[key].options = endpoint.options;
	}
	return api;
}
