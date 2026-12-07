// Rust code used outside a server: upstream's provider factories
// (`google(options)`, ...) and OAuth 2 helpers, served by Rust through one
// `Standalone` instance with the bridge's HTTP client and callbacks.
import { errors as joseErrors } from "upstream:jose";
import { logger } from "upstream:@better-auth/core/env";
import { APIError, BetterAuthError } from "upstream:@better-auth/core/error";
import { isAPIError } from "upstream:@better-auth/core/utils/is-api-error";
import { customizeTokenRequest, fromRust, reviveDates, rustFetch, stash, toRust, unstash } from "./bridge";
import { jsError, Standalone, touch } from "./wasm";

const registry = new Map<number, (...args: any[]) => any>();
let next = 1;

/** Options as JSON for Rust, functions replaced by `{ $fn }` handles. */
function encode(value: unknown): unknown {
	if (typeof value === "function") {
		const id = next++;
		registry.set(id, value as (...args: any[]) => any);
		return { $fn: id };
	}
	if (value instanceof Date) return value.toISOString();
	if (Array.isArray(value)) return value.map(encode);
	if (value && typeof value === "object") {
		const proto = Object.getPrototypeOf(value);
		if (proto !== Object.prototype && proto !== null) return undefined;
		return Object.fromEntries(
			Object.entries(value)
				.map(([k, v]) => [k, encode(v)] as const)
				.filter(([, v]) => v !== undefined),
		);
	}
	return value;
}

const standalone = new Standalone({
	fetch: rustFetch,
	// Upstream's providers log through core's shared logger.
	log: (argsJson: string) => {
		const [level, message, ...args] = fromRust(JSON.parse(argsJson));
		// An error user code threw is logged as the object it threw.
		const original = (a: any) => (a?.$thrown !== undefined ? unstash({ __thrown: a.$thrown }) : a);
		(logger as any)[level](message, ...args.map(original));
	},
	invoke: async (id: number, argsJson: string) => {
		const fn = registry.get(id);
		if (!fn) throw new Error(`unknown function handle ${id}`);
		try {
			const raw = JSON.parse(argsJson);
			if (raw?.[0]?.$tokenRequest) return await customizeTokenRequest(fn, raw[0].$tokenRequest);
			const result = await fn(...fromRust(raw));
			return result === undefined ? "" : toRust(result);
		} catch (e: any) {
			if (isAPIError(e)) {
				const err = new Error(e.message);
				err.name = "APIError";
				(err as any).__json = JSON.stringify({ status: e.status, body: e.body, headers: [] });
				throw err;
			}
			throw stash(e);
		}
	},
});

function rethrow(e: any): never {
	if (e?.__json) {
		const v = JSON.parse(e.__json);
		throw new APIError(v.status, v.body ?? undefined);
	}
	if (e?.__thrown !== undefined) throw unstash(e);
	// A plain value upstream throws as is (`throw data`).
	if (e?.__value !== undefined) throw JSON.parse(e.__value);
	// Rust names an error after the `jose` class upstream would throw.
	const Jose = (joseErrors as Record<string, any>)[e?.name];
	if (Jose) {
		const { claim, reason } = e.__cause ? JSON.parse(e.__cause) : ({} as any);
		throw claim ? new Jose(e.message, undefined, claim, reason) : new Jose(e.message);
	}
	throw jsError(e);
}

/** The provider `id` built by Rust from `options`, as upstream's object. */
export function rustProvider(id: string, options: any): any {
	touch();
	let built: string;
	try {
		built = standalone.build(id, JSON.stringify(encode(options ?? {})));
	} catch (e) {
		throw jsError(e, BetterAuthError as any);
	}
	const info = JSON.parse(built);
	if (!info) throw new Error(`Rust has no provider "${id}"`);
	const call = async (method: string, ...args: unknown[]) => {
		touch();
		try {
			return reviveDates(JSON.parse(await standalone.call(info.handle, method, toRust(args))));
		} catch (e) {
			rethrow(e);
		}
	};
	return {
		// Read through getters: a provider built outside a test still counts
		// for the test that inspects it.
		get id() {
			touch();
			return info.id;
		},
		get name() {
			touch();
			return info.name;
		},
		get options() {
			touch();
			return options;
		},
		...(info.requiresIdTokenNonce ? { requiresIdTokenNonce: true } : {}),
		createAuthorizationURL: async (data: unknown) => new URL(await call("createAuthorizationURL", data)),
		validateAuthorizationCode: (data: unknown) => call("validateAuthorizationCode", data),
		getUserInfo: (tokens: unknown) => call("getUserInfo", tokens),
		accountSubject: (data: unknown) => call("accountSubject", data),
		...(info.hasUserInfoFromIdToken
			? { getUserInfoFromIdToken: (idToken: string) => call("getUserInfoFromIdToken", idToken) }
			: {}),
		...(info.canRefresh ? { refreshAccessToken: (token: string) => call("refreshAccessToken", token) } : {}),
		...(info.canRevoke ? { revokeToken: (token: string) => call("revokeToken", token) } : {}),
		...(info.canEndSession
			? {
					createEndSessionURL: async (data: unknown) => {
						const url = await call("createEndSessionURL", data);
						return url ? new URL(url) : null;
					},
				}
			: {}),
		...(info.idToken
			? {
					idToken: {
						...Object.fromEntries(
							Object.entries(info.idToken).filter(([k, v]) => v !== null && k !== "hasVerifyClaims"),
						),
						// Rust's verification: signature, claims, nonce.
						verify: (token: string, nonce?: string) => call("verifyIdToken", token, nonce),
						...(info.idToken.hasVerifyClaims
							? {
									verifyClaims: (claims: Record<string, unknown>) => {
										touch();
										return standalone.verifyClaims(info.handle, JSON.stringify(claims));
									},
								}
							: {}),
					},
				}
			: {}),
	};
}

/** Calls an upstream OAuth 2 helper's Rust implementation. */
export async function rustOAuth2(name: string, input: any): Promise<any> {
	touch();
	const options = typeof input?.options === "function" ? await input.options() : input?.options;
	try {
		return reviveDates(JSON.parse(await standalone.oauth2(name, JSON.stringify(encode({ ...input, options })))));
	} catch (e) {
		rethrow(e);
	}
}

/** A DPoP helper's Rust implementation: `{ ok }` or `{ error: { code, message } }`. */
export async function rustDpop(name: string, input: any): Promise<{ ok?: any; error?: { code: string; message: string } }> {
	touch();
	try {
		return JSON.parse(await standalone.dpop(name, JSON.stringify(encode(input))));
	} catch (e) {
		rethrow(e);
	}
}

/** JS `jwksCacheKey` objects by the id Rust knows each as. */
const cacheKeyIds = new WeakMap<object, number>();
let nextCacheKey = 1;
const collectedCacheKeys = new FinalizationRegistry<number>((id) => standalone.dropJwksCacheKey(id));
export function jwksCacheKeyId(key: object): number {
	let id = cacheKeyIds.get(key);
	if (id === undefined) {
		id = nextCacheKey++;
		cacheKeyIds.set(key, id);
		collectedCacheKeys.register(key, id);
	}
	return id;
}

/** Upstream's `jwksCache` map, as far as its tests use it. */
export const rustJwksCache = {
	get size() {
		touch();
		return standalone.jwksCacheSize();
	},
	clear() {
		standalone.jwksCacheClear();
	},
};

/**
 * A helper of `core/oauth2/verify` in Rust. `apiError` builds the APIError
 * for a failure, told whether Rust built it as an insufficient-scope error.
 */
export async function rustVerify(
	name: string,
	input: Record<string, unknown>,
	apiError: (e: { status: any; body: any; insufficientScope?: boolean }) => Error,
): Promise<any> {
	touch();
	try {
		return JSON.parse(await standalone.verify(name, JSON.stringify(encode(input))));
	} catch (e: any) {
		if (e?.__json) throw apiError(JSON.parse(e.__json));
		rethrow(e);
	}
}

/** A `{ body, headers }` token request from Rust, with a live body. */
export const tokenRequest = (r: { body: [string, string][]; headers: Record<string, string> }) => ({
	body: new URLSearchParams(r.body),
	headers: r.headers,
});

/** `{ $request }` for Rust, from a Request. */
const requestView = (request?: Request) =>
	request ? { $request: { url: request.url, method: request.method, headers: [...request.headers.entries()] } } : null;

/** `getTrustedOrigins` / `getTrustedProviders`, computed by Rust. */
export async function rustTrustedList(which: "origins" | "providers", options: any, request?: Request): Promise<string[]> {
	touch();
	try {
		// Only the options these lists read.
		const relevant = {
			baseURL: options?.baseURL,
			basePath: options?.basePath,
			trustedOrigins: options?.trustedOrigins,
			account: { accountLinking: { trustedProviders: options?.account?.accountLinking?.trustedProviders } },
		};
		return JSON.parse(await standalone.trustedList(which, JSON.stringify(encode(relevant)), JSON.stringify(requestView(request))));
	} catch (e) {
		rethrow(e);
	}
}
