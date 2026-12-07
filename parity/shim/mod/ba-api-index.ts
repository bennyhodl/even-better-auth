export * from "../../../upstream/better-auth/packages/better-auth/src/api/index.ts?upstream";
import { getEndpoints as upstreamGetEndpoints } from "../../../upstream/better-auth/packages/better-auth/src/api/index.ts?upstream";
import { serverOf } from "../bridge";
import { rust } from "../helpers";

/** `auth.api` of the Rust server behind `ctx`. */
function apiOf(ctx: unknown) {
	return new Proxy({} as Record<string, unknown>, {
		get(target, key) {
			if (typeof key !== "string" || key === "then") return undefined;
			target[key] ??= async (input?: unknown) => (await serverOf(ctx)).instance.api[key](input);
			return target[key];
		},
	});
}

/**
 * `getEndpoints`: the endpoints of the Rust server behind `ctx`. Plugin
 * `middlewares` stay JS (the host wraps them), as upstream builds them.
 */
export function getEndpoints(ctx: unknown, options: any) {
	const { middlewares } = upstreamGetEndpoints(ctx as any, options);
	return { api: apiOf(ctx), middlewares };
}

/** `router`: the Rust server's handler for `ctx`. */
export function router(ctx: unknown, _options: any) {
	return {
		handler: async (request: Request) => (await serverOf(ctx)).instance.handler(request),
		endpoints: apiOf(ctx),
	};
}

/** `checkEndpointConflicts`: Rust finds the conflicts among the plugins' routes. */
export function checkEndpointConflicts(options: any, logger: { error: (message: string) => void }) {
	const routes = (options.plugins ?? []).flatMap((plugin: any) =>
		Object.entries(plugin.endpoints ?? {})
			.filter(([, endpoint]: [string, any]) => endpoint && typeof endpoint.path === "string")
			.map(([, endpoint]: [string, any]) => {
				const method = endpoint.options?.method;
				return {
					pluginId: plugin.id,
					path: endpoint.path,
					methods: Array.isArray(method) ? method : typeof method === "string" ? [method] : [],
				};
			}),
	);
	const message = rust("checkEndpointConflicts", routes);
	if (message) logger.error(message);
}
