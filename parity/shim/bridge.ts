// The JS face of the Rust server: `betterAuth(options)` returning an object
// shaped like upstream's `Auth` (`handler`, `api`, `options`, `$context`),
// backed by the WASM build.
//
// The bridge only implements the Rust crate's public seams with JS:
// user callbacks (`{"$fn": id}` handles), the database adapter, the log
// sink. Values cross as JSON; dates as ISO strings, revived the way
// upstream's own `safeJSONParse` does.
import { betterFetch } from "upstream:@better-fetch/fetch";
import { defu } from "upstream:defu";
import { createLogger } from "upstream:@better-auth/core/env";
import { getAuthTables } from "upstream:@better-auth/core/db";
import { runtimeSchemaCheckFor, schemaCheckFor } from "upstream:@better-auth/core/db/internal";
import { isAPIError } from "upstream:@better-auth/core/utils/is-api-error";
import {
	getCurrentDBAdapterAsyncLocalStorage,
	runWithRequestState,
	tryGetCurrentAuthEndpointContext,
} from "upstream:@better-auth/core/context";
import { getOAuthServerContext, setOAuthState } from "../../upstream/better-auth/packages/better-auth/src/api/state/oauth";
import {
	getShouldSkipSessionRefresh,
	setShouldSkipSessionRefresh,
} from "../../upstream/better-auth/packages/better-auth/src/api/state/should-session-refresh";
import { APIError, BASE_ERROR_CODES } from "upstream:@better-auth/core/error";
import {
	freshSessionMiddleware,
	requestOnlySessionMiddleware,
	sensitiveSessionMiddleware,
	sessionMiddleware,
} from "../../upstream/better-auth/packages/better-auth/src/api/routes/session";
import { rust } from "./helpers";
import { schemaDoc } from "./schema-doc";
import { Auth, callLent, coreEndpoints, jsError, touch } from "./wasm";

/** better-call's `kAPIErrorHeaderSymbol`: an APIError's accumulated headers. */
const kAPIErrorHeaderSymbol = Symbol.for("better-call:api-error-headers");

// ---- errors across the boundary -------------------------------------------

/**
 * Errors JS code throws inside a call from Rust, by id. Rust carries the id
 * (`__thrown`) out, and the boundary rethrows the original object, so callers
 * see the very error the callback, adapter or schema check threw.
 */
const thrown = new Map<number, unknown>();
let nextThrown = 0;
export function stash(e: unknown, deadlineExceeded = false): unknown {
	if (!(e instanceof Error) || e.name === "APIError") return e;
	const id = ++nextThrown;
	thrown.set(id, e);
	const err = new Error(e.message);
	err.name = e.name;
	(err as any).__thrown = id;
	// What identifies a database error to Rust (`db::ERROR_IDENTIFIERS`).
	for (const key of ["code", "errcode", "errno", "number"]) {
		if ((e as any)[key] !== undefined) (err as any)[key] = (e as any)[key];
	}
	// The codes down the cause chain, which classify a failed fetch (Node's
	// `fetch failed` carries `ECONNRESET` in its cause). A transport that
	// failed after its deadline aborted it says so at the chain's end.
	const chain = (value: unknown, depth: number): object | undefined => {
		if (depth > 8 || !value || typeof value !== "object") {
			return deadlineExceeded ? { code: "ERR_CIMD_DEADLINE_EXCEEDED" } : undefined;
		}
		const code = (value as any).code;
		return { ...(typeof code === "string" ? { code } : {}), cause: chain((value as any).cause, depth + 1) };
	};
	const causes = chain((e as any).cause, 0);
	if (causes) (err as any).__causeChain = JSON.stringify(causes);
	return err;
}

/**
 * Deadlines Rust gives a transport (`{$signal: {timeoutMs}}`): a signal its
 * own timer aborts, so fake timers move it. A call aborts its signals when it
 * settles, which releases a transport still streaming a refused response.
 */
let callSignals: { controller: AbortController; timer: ReturnType<typeof setTimeout> }[] = [];
function deadlineSignal(timeoutMs: number): AbortSignal {
	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(new DOMException("The operation timed out.", "TimeoutError")), timeoutMs);
	callSignals.push({ controller, timer });
	return controller.signal;
}
/** The original of a stashed error, or `e`. */
export function unstash(e: any): unknown {
	const id = e?.__thrown;
	if (id === undefined || !thrown.has(id)) return e;
	const original = thrown.get(id);
	thrown.delete(id);
	return original;
}

// ---- values across the boundary -------------------------------------------

const ISO_DATE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;

/** Upstream's date revival: ISO strings become `Date`s. */
export function reviveDates(value: unknown): any {
	if (typeof value === "string") {
		if (ISO_DATE.test(value)) {
			const d = new Date(value);
			if (!Number.isNaN(d.getTime())) return d;
		}
		return value;
	}
	if (Array.isArray(value)) return value.map(reviveDates);
	if (value && typeof value === "object" && !(value instanceof Date)) {
		const out: Record<string, unknown> = {};
		for (const [k, v] of Object.entries(value)) out[k] = reviveDates(v);
		return out;
	}
	return value;
}

function headerPairs(h: unknown): [string, string][] | undefined {
	if (!h) return undefined;
	if (h instanceof Headers) return [...h.entries()];
	if (Array.isArray(h)) return h as [string, string][];
	if (typeof h === "object") {
		return Object.entries(h as Record<string, unknown>)
			.filter(([, v]) => v !== undefined)
			.map(([k, v]) => [k.toLowerCase(), String(v)]);
	}
	return undefined;
}

function toHeaders(pairs: [string, string][] | undefined): Headers {
	const h = new Headers();
	for (const [k, v] of pairs ?? []) h.append(k, v);
	return h;
}

/**
 * Rust passes tagged values to callbacks: `{$request}` becomes a Request,
 * `{$ctx}` an endpoint-context-like object, `{$headers}` a Headers,
 * `{$url}` a URL and `{$lent}` a function of Rust's; dates are revived.
 */
/**
 * Runs `tokenEndpointAuth.customizeRequest` on Rust's `$tokenRequest`: a live
 * body and upstream's case-insensitive headers object, which Rust gets back.
 */
export async function customizeTokenRequest(fn: (...args: any[]) => any, request: any): Promise<string> {
	const headers: Record<string, string> = Object.fromEntries(request.headers);
	const lower = (key: string | symbol) => (typeof key === "string" ? key.toLowerCase() : key);
	const existing = (key: string | symbol) =>
		Object.prototype.hasOwnProperty.call(headers, lower(key)) ? lower(key) : key;
	const live = {
		...request,
		body: new URLSearchParams(request.body),
		headers: new Proxy(headers, {
			get: (target, key) => Reflect.get(target, existing(key)),
			set: (target, key, value) => Reflect.set(target, lower(key), value),
			has: (target, key) => Reflect.has(target, existing(key)),
			deleteProperty: (target, key) => Reflect.deleteProperty(target, lower(key)),
			getOwnPropertyDescriptor: (target, key) => Reflect.getOwnPropertyDescriptor(target, existing(key)),
		}),
	};
	await fn(live);
	return toRust({ body: [...live.body.entries()], headers: Object.entries(headers) });
}

/** The transaction an endpoint view among `args` runs in (`$ctx.$tx`). */
function transactionOf(args: unknown): number | undefined {
	if (!Array.isArray(args)) return undefined;
	for (const a of args) {
		const tx = (a as any)?.$ctx?.$tx;
		if (typeof tx === "number") return tx;
	}
	return undefined;
}

/** JS objects Rust holds by reference for the length of a call. */
const refs = new Map<number, unknown>();
let nextRef = 0;

/**
 * JSON from Rust as JS values. With `makeContext`, an endpoint view becomes a
 * full endpoint context (with `.context`), as callbacks receive upstream.
 */
export function fromRust(value: unknown, makeContext?: ContextFactory): any {
	if (Array.isArray(value)) return value.map((v) => fromRust(v, makeContext));
	if (value && typeof value === "object") {
		const o = value as Record<string, any>;
		if ("$undefined" in o) return undefined;
		if ("$headers" in o) return toHeaders(o.$headers);
		if ("$url" in o) return new URL(o.$url);
		if ("$signal" in o) return deadlineSignal(o.$signal.timeoutMs);
		if ("$ref" in o && refs.has(o.$ref)) return refs.get(o.$ref);
		if ("$lent" in o) return lentFunction(o.$lent);
		if ("$request" in o) {
			const r = o.$request;
			return new Request(r.url, { method: r.method, headers: toHeaders(r.headers) });
		}
		if ("$ctx" in o) {
			const c = o.$ctx;
			return {
				...c,
				...(makeContext ? { context: makeContext(c) } : {}),
				body: reviveDates(c.body),
				headers: c.headers ? toHeaders(c.headers) : undefined,
				request: c.request
					? new Request(c.request.url, {
							method: c.request.method,
							headers: toHeaders(c.request.headers),
						})
					: undefined,
			};
		}
		const out: Record<string, unknown> = {};
		for (const [k, v] of Object.entries(o)) out[k] = fromRust(v, makeContext);
		return out;
	}
	return reviveDates(value);
}

/**
 * A Rust function lent to a callback while it runs (the OAuth provider's
 * issuance for a grant handler): its errors are thrown as the APIErrors
 * they are.
 */
function lentFunction(id: number) {
	return async (...args: unknown[]) => {
		let raw: string;
		try {
			raw = await callLent(id, toRust(args));
		} catch (e: any) {
			if (e?.__json) throw apiErrorFrom(JSON.parse(e.__json));
			if (e?.__thrown !== undefined) throw unstash(e);
			throw jsError(e);
		}
		return fromRust(JSON.parse(raw));
	};
}

/** JSON for Rust: dates to ISO strings, Headers to pairs, `undefined` dropped. */
export function toRust(value: unknown): string {
	return JSON.stringify(value, function (key, v) {
		const raw = (this as Record<string, unknown>)[key];
		if (raw instanceof Date) return raw.toISOString();
		if (raw instanceof Headers) return [...raw.entries()];
		if (raw instanceof Request) return { url: raw.url, method: raw.method, headers: [...raw.headers.entries()] };
		if (typeof v === "bigint") return Number(v);
		return v;
	}) ?? "";
}

// ---- options ----------------------------------------------------------------

type Registry = Map<number, (...args: any[]) => any>;

function isStandardSchema(v: unknown): v is { "~standard": { validate: (v: unknown) => any } } {
	return !!v && typeof v === "object" && "~standard" in (v as object);
}

/** Built-in middleware an external endpoint may `use`, by Rust name. */
const BUILTIN_MIDDLEWARE = new Map<unknown, string>([
	[sessionMiddleware, "session"],
	[sensitiveSessionMiddleware, "sensitiveSession"],
	[freshSessionMiddleware, "freshSession"],
	[requestOnlySessionMiddleware, "requestOnlySession"],
]);

/** The per-call context JS plugin code sees as `ctx.context`. */
type ContextFactory = (view: any) => any;

/** better-call input for a JS endpoint or middleware, from Rust's view. */
function callInput(view: any, makeContext: ContextFactory) {
	const ctx = fromRust({ $ctx: view });
	return {
		path: ctx.path,
		method: ctx.method,
		body: ctx.body ?? undefined,
		query: ctx.query ?? undefined,
		params: ctx.params,
		headers: ctx.headers,
		request: ctx.request,
		context: makeContext(view),
		asResponse: false,
		returnHeaders: true,
		returnStatus: true,
	};
}

async function responseEnvelope(value: unknown) {
	const r = value as Response;
	return {
		status: r.status,
		statusText: r.statusText,
		headers: [...r.headers.entries()],
		body: await r.clone().text(),
	};
}

/** Runs `fn` inside a request state carrying Rust's OAuth state. */
/**
 * Runs `fn` in a request state seeded from Rust's (`oauthState`,
 * `skipSessionRefresh`); returns its result and the refresh flag it left.
 */
async function inRequestState<T>(
	view: any,
	fn: () => Promise<T>,
): Promise<{ out: T; skipSessionRefresh: boolean; oauthServerContext?: Record<string, unknown> }> {
	return runWithRequestState(new WeakMap(), async () => {
		if (view.oauthState) await setOAuthState(reviveDates(view.oauthState));
		if (view.skipSessionRefresh) await setShouldSkipSessionRefresh(true);
		const out = await fn();
		// What `addOAuthServerContext` added, for Rust's state generation.
		const oauthServerContext = (await getOAuthServerContext()) ?? undefined;
		return { out, skipSessionRefresh: !!(await getShouldSkipSessionRefresh()), oauthServerContext };
	});
}

/** Runs a JS endpoint, answering with Rust's reply envelope. */
function endpointInvoker(endpoint: any, makeContext: ContextFactory) {
	return async (view: any) => {
		const { out, skipSessionRefresh, oauthServerContext } = await inRequestState(view, () => endpoint(callInput(view, makeContext)));
		const headers = out?.headers ? [...new Headers(out.headers).entries()] : [];
		if (out?.response instanceof Response) {
			return { kind: "raw", response: await responseEnvelope(out.response), headers, skipSessionRefresh, oauthServerContext };
		}
		return { kind: "json", value: out?.response ?? null, headers, status: out?.status, skipSessionRefresh, oauthServerContext };
	};
}

/** Runs a JS middleware (hook), answering with Rust's hook envelope. */
function hookInvoker(middleware: any, makeContext: ContextFactory) {
	return async (view: any) => {
		const state = await inRequestState(view, () => middleware(callInput(view, makeContext)));
		const out = state.out;
		const { skipSessionRefresh, oauthServerContext } = state;
		const headers = out?.headers ? [...new Headers(out.headers).entries()] : [];
		const response = out?.response;
		if (response instanceof Response) {
			return { kind: "raw", response: await responseEnvelope(response), headers, skipSessionRefresh, oauthServerContext };
		}
		if (response && typeof response === "object" && "context" in response && typeof response.context === "object") {
			const context = { ...response.context };
			if (context.headers instanceof Headers) context.headers = [...context.headers.entries()];
			return { kind: "context", context, headers, skipSessionRefresh, oauthServerContext };
		}
		if (response !== undefined && response !== null && typeof response === "object") {
			return { kind: "json", value: response, headers, skipSessionRefresh, oauthServerContext };
		}
		if (response !== undefined) return { kind: "json", value: response, headers, skipSessionRefresh, oauthServerContext };
		return { kind: "continue", headers, skipSessionRefresh, oauthServerContext };
	};
}

/**
 * Copies the options as JSON, replacing every function with a handle in
 * `registry`. Standard-schema validators become validate functions; plugin
 * endpoints and hooks become handles that run them against a better-call
 * context.
 */
function encodeOptions(options: Record<string, unknown>, registry: Registry, makeContext: ContextFactory): unknown {
	let next = 1;
	const ancestors = new WeakSet<object>();
	const register = (fn: (...args: any[]) => any) => {
		const id = next++;
		registry.set(id, fn);
		return { $fn: id };
	};
	const validator = (schema: unknown) =>
		isStandardSchema(schema) ? register((input: unknown) => schema["~standard"].validate(input)) : undefined;
	const endpoint = (fn: any) => {
		const o = fn.options ?? {};
		const meta = o.metadata ?? {};
		return {
			$endpoint: {
				handler: register(endpointInvoker(fn, makeContext)),
				path: fn.path,
				options: {
					method: o.method,
					use: (o.use ?? []).map((m: unknown) => BUILTIN_MIDDLEWARE.get(m)).filter(Boolean),
					// better-call validates inside the endpoint call itself.
					requireHeaders: o.requireHeaders,
					requireRequest: o.requireRequest,
					disableBody: o.disableBody,
					cloneRequest: o.cloneRequest,
					// For the open-api plugin, which documents the endpoint in Rust.
					bodySchema: schemaDoc(o.body),
					querySchema: schemaDoc(o.query),
					metadata: {
						SERVER_ONLY: meta.SERVER_ONLY,
						allowedMediaTypes: meta.allowedMediaTypes,
						noStore: meta.noStore,
						openapi: meta.openapi,
					},
				},
			},
		};
	};
	const hooks = (list: unknown) =>
		Array.isArray(list)
			? list.map((h: any) => ({
					matcher: register((view: any) => h.matcher({ ...fromRust({ $ctx: view }), context: makeContext(view) })),
					handler: register(hookInvoker(h.handler, makeContext)),
				}))
			: undefined;
	const walk = (v: unknown, key: string): unknown => {
		if (typeof v === "function") return register(v as (...a: any[]) => any);
		// A Set stays live on the host: Rust asks it through its `has`.
		if (v instanceof Set) return register((x: unknown) => v.has(x));
		if (isStandardSchema(v)) return validator(v);
		if (v instanceof Date) return v.toISOString();
		if (Array.isArray(v)) return v.map((x) => walk(x, key));
		if (v && typeof v === "object") {
			// A cycle ends here; an object shared by two places is copied twice.
			if (ancestors.has(v)) return undefined;
			const proto = Object.getPrototypeOf(v);
			if (proto !== Object.prototype && proto !== null) return undefined;
			ancestors.add(v);
			const out: Record<string, unknown> = {};
			for (const [k, x] of Object.entries(v)) {
				if (key === "" && k === "database") continue;
				const w = walk(x, k);
				if (w !== undefined) out[k] = w;
			}
			ancestors.delete(v);
			return out;
		}
		return v;
	};
	const { hooks: userHooks, plugins, ...rest } = options as any;
	const out = walk(rest, "") as Record<string, unknown>;
	if (userHooks) {
		out.hooks = {
			before: userHooks.before ? register(hookInvoker(userHooks.before, makeContext)) : undefined,
			after: userHooks.after ? register(hookInvoker(userHooks.after, makeContext)) : undefined,
		};
	}
	if (Array.isArray(plugins)) {
		out.plugins = plugins.map((p: any) => {
			const { endpoints, hooks: pluginHooks, onRequest, onResponse, ...pluginRest } = p ?? {};
			const encoded = walk(pluginRest, "plugin") as Record<string, unknown>;
			if (onRequest) {
				encoded.onRequest = register(async (view: any) => {
					const request = new Request(view.url, {
						method: view.method,
						headers: toHeaders(view.headers),
						...(view.body && view.method !== "GET" && view.method !== "HEAD" ? { body: view.body } : {}),
					});
					const out = await onRequest(request, makeContext({}));
					if (out?.response instanceof Response) return { response: await responseEnvelope(out.response) };
					if (out?.request) {
						const r: Request = out.request;
						return { request: { url: r.url, method: r.method, headers: [...r.headers.entries()], body: r.body ? await r.text() : "" } };
					}
					return null;
				});
			}
			if (onResponse) {
				encoded.onResponse = register(async (view: any) => {
					const response = new Response([101, 204, 205, 304].includes(view.status) ? null : view.body, {
						status: view.status,
						...(view.statusText ? { statusText: view.statusText } : {}),
						headers: toHeaders(view.headers),
					});
					const out = await onResponse(response, makeContext({}));
					return out?.response instanceof Response ? { response: await responseEnvelope(out.response) } : null;
				});
			}
			if (endpoints) {
				encoded.endpoints = Object.fromEntries(
					Object.entries(endpoints).map(([k, fn]) => [k, endpoint(fn)]),
				);
			}
			if (pluginHooks) {
				encoded.hooks = { before: hooks(pluginHooks.before), after: hooks(pluginHooks.after) };
			}
			return encoded;
		});
	}
	return out;
}

// ---- the database -----------------------------------------------------------

type DateFields = Record<string, Set<string>>;

function dateFields(options: any): DateFields {
	const out: DateFields = {};
	const tables = getAuthTables(options) as Record<string, { fields: Record<string, { type: unknown }> }>;
	for (const [model, table] of Object.entries(tables)) {
		out[model] = new Set(
			Object.entries(table.fields)
				.filter(([, f]) => f.type === "date")
				.map(([name]) => name),
		);
		out[model].add("createdAt");
		out[model].add("updatedAt");
	}
	return out;
}

function toDates(model: string, data: any, fields: DateFields): any {
	if (!data || typeof data !== "object") return data;
	const set = fields[model];
	const out: Record<string, unknown> = {};
	for (const [k, v] of Object.entries(data)) {
		out[k] = set?.has(k) && typeof v === "string" ? new Date(v) : v;
	}
	return out;
}

function whereDates(model: string, where: any[] | undefined, fields: DateFields) {
	return where?.map((w) => {
		const set = fields[model];
		if (set?.has(w.field) && typeof w.value === "string") {
			return { ...w, value: new Date(w.value) };
		}
		return w;
	});
}

function adapterBridge(adapter: any, options: any) {
	const fields = dateFields(options);
	const transactions = new Map<number, any>();
	let nextTransaction = 1;
	const call = async (method: string, argsJson: string, handle?: number) => {
		const target = handle === undefined ? adapter : transactions.get(handle);
		if (!target) throw new Error(`unknown transaction ${handle}`);
		const args = JSON.parse(argsJson);
		const model = args.model as string;
		const input = { ...args };
		if (input.where) input.where = whereDates(model, input.where, fields);
		if (input.data) input.data = toDates(model, input.data, fields);
		if (input.update) input.update = toDates(model, input.update, fields);
		if (input.set) input.set = toDates(model, input.set, fields);
		let result: unknown;
		try {
			result = await target[method](input);
		} catch (e) {
			throw stash(e);
		}
		return toRust(result ?? null);
	};
	/** Runs Rust's transaction body against the adapter's transaction. */
	/**
	 * Upstream's transaction store (`runWithTransaction`) per open transaction,
	 * so JS code Rust calls mid-transaction reaches it through
	 * `getCurrentAdapter` and queues its after-commit hooks there.
	 */
	const stores = new Map<number, { adapter: any; pendingHooks: Array<() => Promise<void>>; isTransactionActive: true }>();
	const transaction = async (run: (handle: number) => Promise<void>) => {
		let pendingHooks: Array<() => Promise<void>> = [];
		try {
			await adapter.transaction(async (trx: any) => {
				const handle = nextTransaction++;
				transactions.set(handle, trx);
				// A retried attempt starts over; only the committing one's hooks run.
				pendingHooks = [];
				stores.set(handle, { adapter: trx, pendingHooks, isTransactionActive: true });
				try {
					await run(handle);
				} catch (e: any) {
					throw e?.name === "APIError" && e.__json ? e : e instanceof Error ? e : Object.assign(new Error(e?.message), e);
				} finally {
					transactions.delete(handle);
					stores.delete(handle);
				}
			});
		} catch (e) {
			// Without real transactions the writes stayed, so their hooks run.
			if (adapter.options?.adapterConfig?.transaction === false) {
				for (const hook of pendingHooks) await hook().catch(() => {});
			}
			throw e;
		}
		for (const hook of pendingHooks) await hook();
	};
	/**
	 * Lends Rust a transaction the caller opened with `runWithTransaction`:
	 * its store (and after-commit queue) stays the caller's.
	 */
	const adopt = (store: { adapter: any; pendingHooks: Array<() => Promise<void>> }) => {
		const handle = nextTransaction++;
		transactions.set(handle, store.adapter);
		stores.set(handle, { adapter: store.adapter, pendingHooks: store.pendingHooks, isTransactionActive: true });
		return {
			handle,
			release() {
				transactions.delete(handle);
				stores.delete(handle);
			},
		};
	};
	return { call, transaction, adopt, store: (handle: number) => stores.get(handle) };
}

// ---- outbound HTTP ------------------------------------------------------------

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

/**
 * Rust's `HttpClient`: better-fetch, with redirects refused the way
 * upstream's `fetchRefusingRedirects` does.
 */
export async function rustFetch(requestJson: string) {
	const r = JSON.parse(requestJson);
	const body = r.body?.form
		? new URLSearchParams(r.body.form)
		: r.body?.json !== undefined && r.body
			? r.body.json
			: r.body?.text;
	// What upstream fetches with the platform `fetch` (jose's
	// `createRemoteJWKSet`), not better-fetch.
	if (r.plainFetch) {
		const response = await fetch(r.url, {
			method: r.method,
			headers: Object.fromEntries(r.headers),
			...(body !== undefined ? { body: typeof body === "string" || body instanceof URLSearchParams ? body : JSON.stringify(body) } : {}),
			...(r.manualRedirects ? { redirect: "manual" } : {}),
			...(r.timeoutMs ? { signal: AbortSignal.timeout(r.timeoutMs) } : {}),
		});
		if (!response.ok) return toRust({ error: { status: response.status, statusText: response.statusText } });
		// An empty body (a back-channel logout's 204) is no data.
		const text = await response.text();
		return toRust({ data: text ? JSON.parse(text) : null });
	}
	// A redirect not followed: refused, or (`manualRedirects`) handed back
	// with its `Location` for Rust to follow.
	let redirect: { status: number; location: string | null } | undefined;
	const stopped = () => JSON.stringify(r.manualRedirects ? { redirect } : { refused: true });
	try {
		const { data, error } = await betterFetch<any>(r.url, {
			method: r.method,
			...(r.query?.length ? { query: Object.fromEntries(r.query) } : {}),
			headers: Object.fromEntries(r.headers),
			...(body !== undefined ? { body } : {}),
			...(r.timeoutMs ? { signal: AbortSignal.timeout(r.timeoutMs) } : {}),
			...(r.refuseRedirects || r.manualRedirects
				? {
						redirect: "manual",
						onError({ response }: { response: Response }) {
							const { status } = response;
							const redirects = r.manualRedirects ? status >= 300 && status < 400 : REDIRECT_STATUSES.has(status);
							if (response.type === "opaqueredirect" || redirects) {
								redirect = { status, location: response.headers.get("location") };
							}
						},
					}
				: {}),
		} as any);
		if (redirect) return stopped();
		return toRust(error ? { error } : { data: data ?? null });
	} catch (e) {
		if (redirect) return stopped();
		throw e;
	}
}

// ---- auth -------------------------------------------------------------------

/** Upstream's `InternalAdapter` methods, served by the Rust one. */
const INTERNAL_ADAPTER_METHODS = [
	"createOAuthUser",
	"createUser",
	"createAccount",
	"listSessions",
	"listUsers",
	"countTotalUsers",
	"deleteUser",
	"createSession",
	"findSession",
	"findSessions",
	"updateSession",
	"deleteSession",
	"deleteAccounts",
	"deleteAccount",
	"deleteUserSessions",
	"deleteSessions",
	"findAccountOwnerByKey",
	"findUserByEmail",
	"findUserById",
	"linkAccount",
	"updateUser",
	"updateUserByEmail",
	"updatePassword",
	"findAccounts",
	"findCredentialAccount",
	"findAccountByKey",
	"findAccountByUserId",
	"updateAccount",
	"createVerificationValue",
	"findVerificationValue",
	"deleteVerificationByIdentifier",
	"consumeVerificationValue",
	"reserveVerificationValue",
	"updateVerificationByIdentifier",
	"refreshUserSessions",
];

function apiErrorFrom(
	e: { status: unknown; body: any; headers: [string, string][]; cause?: unknown },
	merged?: [string, string][],
	debug?: boolean,
) {
	const headers = e.headers?.length ? toHeaders(e.headers) : {};
	const body = e.cause != null && e.body ? { ...e.body, cause: e.cause } : (e.body ?? undefined);
	const error = new APIError(e.status as any, body as any, headers as any);
	// Thrown to an `auth.api` caller: every header the call produced.
	if (merged?.length) {
		Object.defineProperty(error, kAPIErrorHeaderSymbol, {
			enumerable: false,
			configurable: true,
			writable: false,
			value: toHeaders(merged),
		});
	}
	// In debug, the full stack (better-call keeps it as `errorStack`).
	if (debug && (error as any).errorStack) error.stack = (error as any).errorStack;
	return error;
}

function outputResponse(out: any): Response {
	const headers = toHeaders(out.headers);
	if (!out.ok) {
		const e = out.error;
		// The dispatch merged the error's headers into the response headers;
		// without any, the error's own apply (Rust's `into_response`).
		if (!out.headers.length) for (const [k, v] of e.headers ?? []) headers.append(k, v);
		headers.set("content-type", "application/json");
		return new Response(e.body == null ? null : JSON.stringify(e.body), {
			status: out.status ?? e.statusCode,
			statusText: String(e.status),
			headers,
		});
	}
	if (out.kind === "raw") {
		const r = out.response;
		for (const [k, v] of r.headers) headers.append(k, v);
		return new Response(r.body, { status: r.status, headers });
	}
	headers.set("content-type", "application/json");
	return new Response(JSON.stringify(out.response), { status: out.status ?? 200, headers });
}

function isRequestLike(v: unknown): v is Request {
	return v instanceof Request || Object.prototype.toString.call(v) === "[object Request]";
}

/**
 * `context.options` as `createAuthContext` normalizes it (the server applies
 * the same defaults internally): cookie-cache defaults without a server-side
 * store, the account cookie without a database.
 */
function contextOptions(options: any) {
	let out = options;
	if (!options.database && !options.secondaryStorage) {
		out = defu(out, {
			session: {
				cookieCache: {
					enabled: true,
					strategy: "jwe",
					refreshCache: true,
					maxAge: options.session?.expiresIn || 60 * 60 * 24 * 7,
				},
			},
		});
	}
	if (!options.database) out = defu(out, { account: { storeAccountCookie: true } });
	return out;
}

/** Facades of Rust providers, to tell them from providers JS supplies. */
const rustFacades = new WeakSet<object>();

/** A provider JS supplied, as Rust's `HostProviderSpec`. */
function describeProvider(p: any) {
	const flags = Object.fromEntries(
		(["disableImplicitSignUp", "disableSignUp"] as const).filter((k) => p[k] !== undefined).map((k) => [k, p[k]]),
	);
	return {
		id: p.id,
		name: p.name ?? p.id,
		options: { ...(p.options ?? {}), ...flags },
		methods: Object.keys(p).filter((k) => typeof p[k] === "function"),
		requiresIdTokenNonce: !!p.requiresIdTokenNonce,
		issuer: p.issuer,
		allowIdpInitiated: !!p.allowIdpInitiated,
	};
}

/**
 * What differs between `better-auth` and `better-auth/minimal`: how the
 * database option becomes an adapter, and `context.runMigrations`.
 */
export type Variant = {
	getAdapter: (options: any) => Promise<any>;
	runMigrations: (options: any) => Promise<void>;
};

export function createBetterAuth(options: any, variant: Variant) {
	const registry: Registry = new Map();
	let contextBase: any = null;
	const makeContext: ContextFactory = (view: any) => {
		syncProviders();
		const ctx = fromRust({ $ctx: view });
		const returned = view.returned?.json !== undefined
			? reviveDates(view.returned.json)
			: view.returned?.error
				? apiErrorFrom(view.returned.error)
				: view.returned?.response
					? new Response(view.returned.response.body, {
							status: view.returned.response.status,
							headers: toHeaders(view.returned.response.headers),
						})
					: undefined;
		const { optionsBaseURL, cookieDomain, ...perRequest } = view.authContext ?? {};
		const base = contextBase ?? {};
		const authCookies = cookieDomain && base.authCookies
			? Object.fromEntries(
					Object.entries(base.authCookies).map(([k, c]: [string, any]) => [
						k,
						{ ...c, attributes: { ...c.attributes, domain: cookieDomain } },
					]),
				)
			: base.authCookies;
		return {
			...base,
			...perRequest,
			authCookies,
			options: optionsBaseURL ? { ...base.options, baseURL: optionsBaseURL } : base.options,
			...(view.$tx !== undefined && base.internalAdapterFor ? { internalAdapter: base.internalAdapterFor(view.$tx) } : {}),
			session: reviveDates(ctx.session) ?? null,
			newSession: reviveDates(ctx.newSession) ?? null,
			returned,
			responseHeaders: toHeaders(view.responseHeaders),
			setNewSession(session: unknown) {
				this.newSession = session;
			},
			isTrustedOrigin(url: string, settings?: { allowRelativePaths: boolean }) {
				return (this.trustedOrigins ?? []).some((o: string) => rust("matchesOriginPattern", url, o, settings ?? null));
			},
		};
	};
	// `$context.socialProviders`: JS objects whose methods call the Rust
	// providers; the Rust server calls through them, so replacing a method
	// (as tests do) takes effect.
	let socialProviders: any[] = [];
	/**
	 * Gives the Rust providers that have no facade yet one: all of them when
	 * a server is built, after the providers JS supplied; later the ones the
	 * server gained while running, which it lists first.
	 */
	let syncProviders = () => {};
	/** Builds the Rust server for `opts` over `adapter`. */
	const build = async (opts: any, adapter: any, overrides: Record<string, unknown> = {}, hosts: any[] = []) => {
		// Building the Rust server (options, providers, context) is Rust work.
		touch();
		const db = adapterBridge(adapter, opts);
		const schemaCheck = runtimeSchemaCheckFor(adapter);
		const bridge = {
			adapterId: adapter.id,
			schemaCheck: schemaCheck
				? async () => {
						try {
							const pending = schemaCheck();
							if (pending) await pending;
						} catch (e) {
							throw stash(e);
						}
					}
				: undefined,
			adapter: db.call,
			transaction: db.transaction,
			fetch: rustFetch,
			providerProp: (id: string, path: string) =>
				path.split(".").reduce((o: any, k) => o?.[k], socialProviders.find((x) => x.id === id)),
			provider: async (id: string, method: string, argsJson: string) => {
				const p = socialProviders.find((x) => x.id === id);
				if (typeof p?.[method] !== "function") throw new Error(`provider.${method} is not a function`);
				const result = await p[method](...fromRust(JSON.parse(argsJson)));
				return toRust(result ?? null);
			},
			invoke: async (id: number, argsJson: string) => {
				const fn = registry.get(id);
				if (!fn) throw new Error(`unknown function handle ${id}`);
				let signals: typeof callSignals = [];
				try {
					const raw = JSON.parse(argsJson);
					// `tokenEndpointAuth.customizeRequest` edits a live body and
					// headers; Rust gets them back.
					const tokenRequest = raw?.[0]?.$tokenRequest;
					if (tokenRequest) return await customizeTokenRequest(fn, tokenRequest);
					const store = transactionOf(raw);
					callSignals = [];
					const args = fromRust(raw, makeContext);
					signals = callSignals;
					const result = store !== undefined && db.store(store)
						? await (await getCurrentDBAdapterAsyncLocalStorage()).run(db.store(store), () => fn(...args))
						: await fn(...args);
					// A transport's `Response` (an OAuth client discovery's
					// `fetchClientMetadataResource`), read for Rust.
					if (result instanceof Response) {
						return toRust({
							$response: {
								status: result.status,
								headers: [...result.headers.entries()],
								body: await result.text(),
								redirected: result.redirected,
							},
						});
					}
					return result === undefined ? "" : toRust(result);
				} catch (e: any) {
					if (isAPIError(e)) {
						// The headers the endpoint set before throwing travel apart
						// from the error's own; `c.redirect` reuses one object for both.
						const accumulated: Headers | undefined = (e as any)[kAPIErrorHeaderSymbol];
						const own = e.headers && e.headers !== (accumulated as unknown) ? e.headers : undefined;
						const err = new Error(e.message);
						err.name = "APIError";
						(err as any).__json = JSON.stringify({
							status: e.status,
							body: e.body,
							headers: own ? [...new Headers(own as any).entries()] : [],
							accumulatedHeaders: accumulated ? [...accumulated.entries()] : [],
						});
						throw err;
					}
					throw stash(e, signals.some(({ controller }) => controller.signal.aborted));
				} finally {
					for (const { controller, timer } of signals) {
						clearTimeout(timer);
						controller.abort();
					}
				}
			},
			log: (level: string, line: string, argsJson: string) => {
				const args = JSON.parse(argsJson);
				if (level === "error") console.error(line, ...args);
				else if (level === "warn") console.warn(line, ...args);
				else console.log(line, ...args);
			},
		};
		const encoded = encodeOptions(
			{ ...opts, $hostProviders: hosts.map(describeProvider), $contextOverrides: overrides },
			registry,
			makeContext,
		);
		const auth = await Auth.create(toRust(encoded), bridge, !!opts.database);
		const direct = async (id: string, method: string, args: unknown[]) => {
			try {
				return reviveDates(JSON.parse(await auth.providerCall(id, method, toRust(args))));
			} catch (e: any) {
				if (e?.__json) throw apiErrorFrom(JSON.parse(e.__json));
				if (e?.__thrown !== undefined) throw unstash(e);
				const err = new Error(e?.message ?? String(e));
				err.name = e?.name ?? "Error";
				throw err;
			}
		};
		const makeFacade = (p: any) => ({
			id: p.id,
			name: p.name,
			issuer: p.issuer ?? undefined,
			options: opts.socialProviders?.[p.id],
			callbackPath: p.callbackPath,
			requiresIdTokenNonce: p.requiresIdTokenNonce || undefined,
			idToken: p.hasIdToken ? {} : undefined,
			createAuthorizationURL: async (data: unknown) => new URL(await direct(p.id, "createAuthorizationURL", [data])),
			validateAuthorizationCode: (data: unknown) => direct(p.id, "validateAuthorizationCode", [data]),
			getUserInfo: (tokens: unknown) => direct(p.id, "getUserInfo", [tokens]),
			...(p.hasUserInfoFromIdToken
				? { getUserInfoFromIdToken: (idToken: string) => direct(p.id, "getUserInfoFromIdToken", [idToken]) }
				: {}),
			accountSubject: (data: unknown) => direct(p.id, "accountSubject", [data]),
			...(p.canRefresh
				? { refreshAccessToken: (token: string, ctx?: unknown) => direct(p.id, "refreshAccessToken", [token, ctx]) }
				: {}),
			...(p.canRevoke ? { revokeToken: (token: string) => direct(p.id, "revokeToken", [token]) } : {}),
			...(p.canEndSession
				? {
						createEndSessionURL: async (data: unknown) => {
							const url = await direct(p.id, "createEndSessionURL", [data]);
							return url ? new URL(url) : null;
						},
					}
				: {}),
		});
		const list: any[] = [...hosts];
		let described = 0;
		syncProviders = () => {
			const all = JSON.parse(auth.providers());
			const fresh = all.slice(0, all.length - described).map(makeFacade);
			for (const f of fresh) rustFacades.add(f);
			if (described === 0) list.push(...fresh);
			else list.unshift(...fresh);
			described = all.length;
		};
		syncProviders();
		socialProviders = list;
		return { auth, adapter, options: opts, overrides, db };
	};
	/** `$context`: Rust's context values plus JS facades over the server. */
	const facade = (built: Built): any => {
		const context = facadeFields(built);
		Object.defineProperty(context, SERVER, { value: { instance, options, variant } satisfies Server, enumerable: false });
		return context;
	};
	const facadeFields = ({ auth, adapter, options: opts, overrides, db }: Built) => {
		const values = JSON.parse(auth.context());
		const rustCall = async (fn: () => Promise<string>) => {
			touch();
			try {
				return reviveDates(JSON.parse(await fn()));
			} catch (e: any) {
				if (e?.__json) throw apiErrorFrom(JSON.parse(e.__json));
				throw unstash(e);
			}
		};
		/** The internal adapter, bound to transaction `tx` when a hook running in one calls it. */
		const internalAdapterFor = (tx?: number) => {
			const methods: Record<string, (...args: unknown[]) => Promise<unknown>> = {};
			for (const key of INTERNAL_ADAPTER_METHODS) {
				methods[key] = async (...args: unknown[]) => {
					// Inside `runWithEndpointContext`, hooks and validators get that context.
					const endpoint: any = tryGetCurrentAuthEndpointContext();
					// Inside the caller's `runWithTransaction`: lend Rust that transaction.
					const ambient: any = tx === undefined ? (await getCurrentDBAdapterAsyncLocalStorage()).getStore() : undefined;
					const lent = ambient?.isTransactionActive ? db.adopt(ambient) : undefined;
					const handle = tx ?? lent?.handle;
					if (!endpoint && handle === undefined) return rustCall(() => auth.internal(key, toRust(args)));
					const id = ++nextRef;
					if (endpoint) refs.set(id, endpoint);
					const headers = endpoint?.headers ?? endpoint?.request?.headers;
					const call = {
						view: endpoint ? { $ref: id } : null,
						headers: headers ? [...new Headers(headers).entries()] : null,
						tx: handle,
					};
					try {
						const out: any = await rustCall(() => auth.internal(key, toRust(args), JSON.stringify(call)));
						// Work Rust left for the commit joins that transaction's hooks.
						if (out && typeof out === "object" && "$afterCommit" in out) {
							const pending = handle !== undefined ? db.store(handle)?.pendingHooks : undefined;
							pending?.push(() => auth.afterCommit(out.$afterCommit));
							return out.value;
						}
						return out;
					} finally {
						refs.delete(id);
						lent?.release();
					}
				};
			}
			return methods;
		};
		const internalAdapter = internalAdapterFor();
		const password = {
			hash: (password: string) => rustCall(() => auth.password("hash", toRust([password]))),
			verify: (data: { hash: string; password: string }) =>
				rustCall(() => auth.password("verify", toRust([data]))),
			config: {
				minPasswordLength: opts.emailAndPassword?.minPasswordLength || 8,
				maxPasswordLength: opts.emailAndPassword?.maxPasswordLength || 128,
			},
		};
		const logger = createLogger(opts.logger);
		const handler = opts.advanced?.backgroundTasks?.handler;
		// `ctx.checkSchema` / `ctx.explicitSchemaCheck`: the adapter's registered check.
		const schemaChecks = { checkSchema: runtimeSchemaCheckFor(adapter), explicitSchemaCheck: schemaCheckFor(adapter) };
		const secretConfig =
			typeof values.secretConfig === "string"
				? values.secretConfig
				: { ...values.secretConfig, keys: new Map(values.secretConfig.keys), legacySecret: values.secretConfig.legacySecret ?? undefined };
		return {
			...values,
			...schemaChecks,
			runMigrations: () => variant.runMigrations(opts),
			secretConfig,
			options: contextOptions(opts),
			logger,
			getPlugin: (id: string) => opts.plugins?.find((p: any) => p.id === id) ?? null,
			hasPlugin: (id: string) => !!opts.plugins?.some((p: any) => p.id === id),
			runInBackground: handler ?? ((p: Promise<unknown>) => void p.catch(() => {})),
			async runInBackgroundOrAwait(promise: unknown) {
				try {
					if (handler) {
						if (promise instanceof Promise) {
							handler(promise.catch((e) => logger.error("Failed to run background task:", e)));
						}
					} else {
						await promise;
					}
				} catch (e) {
					logger.error("Failed to run background task:", e);
				}
			},
			adapter,
			internalAdapter,
			internalAdapterFor,
			password,
			socialProviders,
			createAuthCookie: (name: string, attributes?: Record<string, unknown>) =>
				JSON.parse(auth.createAuthCookie(name, JSON.stringify(attributes ?? {}))),
			...overrides,
		};
	};
	type Built = Awaited<ReturnType<typeof build>>;
	const ready = (async () => {
		const built = await build(options, await variant.getAdapter(options));
		// A plugin the Rust server runs whole did its `init` there.
		const complete = new Set<string>(JSON.parse(built.auth.completePlugins()));
		const inits = (options.plugins ?? []).filter((p: any) => typeof p.init === "function" && !complete.has(p.id));
		if (inits.length === 0) return built;
		// `runPluginInit`: each init sees the context and may return options to
		// merge and context fields to replace; the server is then rebuilt with
		// them.
		const context = facade(built);
		let opts = options;
		let adapter = built.adapter;
		// A JS init may extend a plugin Rust runs by changing its options
		// (`extendOAuthProvider` adds to the provider's `extensions`): the
		// server is then rebuilt to read them.
		const optionEntries = (p: any) => Object.entries(p?.options && typeof p.options === "object" ? p.options : {});
		const before = new Map((options.plugins ?? []).filter((p: any) => complete.has(p?.id)).map((p: any) => [p, optionEntries(p)]));
		const optionsChanged = () =>
			[...before].some(([p, entries]) => {
				const now = optionEntries(p);
				return now.length !== entries.length || now.some(([k, v], i) => entries[i]?.[0] !== k || entries[i]?.[1] !== v);
			});
		let changed = false;
		let hosts: any[] = [];
		const overrides: Record<string, unknown> = {};
		const pluginOrigins: unknown[] = [];
		const pluginHooks = new Map<string, unknown>();
		for (const plugin of inits) {
			const result = await plugin.init(context);
			if (!result || typeof result !== "object") continue;
			if (result.options) {
				const { databaseHooks, trustedOrigins, ...rest } = result.options;
				if (databaseHooks) pluginHooks.set(plugin.id, databaseHooks);
				if (trustedOrigins) pluginOrigins.push(trustedOrigins);
				opts = defu(opts, rest);
				changed = true;
			}
			if (result.context) {
				Object.assign(context, result.context);
				const { adapter: replaced, socialProviders: providers, ...fields } = result.context;
				if (replaced) adapter = replaced;
				// Providers JS supplied; the Rust ones are rebuilt with the server.
				if (providers) hosts = providers.filter((p: any) => !rustFacades.has(p));
				Object.assign(overrides, fields);
				changed = true;
			}
		}
		if (optionsChanged()) changed = true;
		if (!changed) return built;
		if (pluginOrigins.length) {
			const sources = [...(opts.trustedOrigins ? [opts.trustedOrigins] : []), ...pluginOrigins];
			const fixed = sources.filter(Array.isArray).flat();
			const dynamic = sources.filter((x): x is (r: unknown) => unknown => typeof x === "function");
			opts = {
				...opts,
				trustedOrigins: dynamic.length
					? async (request: unknown) =>
							[...fixed, ...(await Promise.all(dynamic.map((fn) => fn(request)))).flat()].filter(
								(v) => typeof v === "string" && v !== "",
							)
					: fixed,
			};
		}
		if (pluginHooks.size) {
			opts = {
				...opts,
				plugins: opts.plugins.map((p: any) => (pluginHooks.has(p.id) ? { ...p, databaseHooks: pluginHooks.get(p.id) } : p)),
			};
		}
		return build(opts, adapter, overrides, hosts);
	})();

	const handler = async (request: Request) => {
		touch();
		const { auth } = await ready;
		const body = request.body ? await request.text() : "";
		let raw: string;
		try {
			raw = await auth.handle(
				toRust({ method: request.method, url: request.url, headers: [...request.headers.entries()], body }),
			);
		} catch (e) {
			throw unstash(e);
		}
		const res = JSON.parse(raw);
		const nullBody = [101, 204, 205, 304].includes(res.status) || (res.body === "" && res.status >= 300 && res.status < 400);
		return new Response(nullBody ? null : res.body, {
			status: res.status,
			...(res.statusText ? { statusText: res.statusText } : {}),
			headers: toHeaders(res.headers),
		});
	};

	const endpoint = (key: string) => {
		const fn = async (input: any = {}) => {
			touch();
			const { auth, db } = await ready;
			const asResponse = input?.asResponse ?? isRequestLike(input?.request);
			// Called inside the caller's `runWithTransaction`: run in it.
			const ambient = (await getCurrentDBAdapterAsyncLocalStorage()).getStore() as any;
			const lent = ambient?.isTransactionActive ? db.adopt(ambient) : undefined;
			const payload = {
				body: input?.body,
				query: input?.query,
				params: input?.params,
				method: input?.method,
				headers: headerPairs(input?.headers),
				request: isRequestLike(input?.request)
					? { url: input.request.url, method: input.request.method, headers: [...input.request.headers.entries()] }
					: undefined,
				asResponse,
				transaction: lent?.handle,
			};
			let raw: string;
			try {
				raw = await auth.call(key, toRust(payload));
			} catch (e: any) {
				if (e?.__json) throw apiErrorFrom(JSON.parse(e.__json), undefined, options.logger?.level === "debug");
				if (e?.__thrown !== undefined) throw unstash(e);
				const err = new Error(e?.message ?? String(e));
				err.name = e?.name ?? "Error";
				throw err;
			} finally {
				lent?.release();
			}
			const out = JSON.parse(raw);
			if (out.afterCommit !== undefined) ambient.pendingHooks.push(() => auth.afterCommit(out.afterCommit));
			if (asResponse) return outputResponse(out);
			if (!out.ok) {
				const merged = [...out.headers, ...out.error.headers.filter(([k, v]: [string, string]) => !out.headers.some(([k2, v2]: [string, string]) => k2 === k && v2 === v))];
				throw apiErrorFrom(
					{ ...out.error, headers: out.headers.length ? out.headers : out.error.headers },
					merged,
					options.logger?.level === "debug",
				);
			}
			const response = out.kind === "raw" ? outputResponse(out) : reviveDates(out.response);
			if (input?.returnHeaders) {
				return input?.returnStatus
					? { headers: toHeaders(out.headers), response, status: out.status }
					: { headers: toHeaders(out.headers), response };
			}
			if (input?.returnStatus) return { response, status: out.status };
			return response;
		};
		return fn;
	};

	// `auth.api`: the core endpoints and the plugins' own, each with its
	// `path` and `options`, as `getEndpoints` builds it.
	const api: Record<string, any> = {};
	const register = (key: string, path: string | undefined, endpointOptions: unknown) => {
		const fn: any = endpoint(key);
		fn.path = path || undefined;
		fn.options = endpointOptions;
		api[key] = fn;
	};
	for (const e of JSON.parse(coreEndpoints())) {
		const method = e.methods.length === 1 ? e.methods[0] : e.methods;
		register(e.key, e.path, { method, ...(e.serverOnly ? { metadata: { SERVER_ONLY: true } } : {}) });
		// A core endpoint's path is Rust's routing table.
		Object.defineProperty(api[e.key], "path", {
			get() {
				touch();
				return e.path || undefined;
			},
		});
	}
	for (const plugin of options.plugins ?? []) {
		for (const [key, e] of Object.entries<any>(plugin?.endpoints ?? {})) register(key, e?.path, e?.options);
	}

	const context = ready.then((built) => {
		contextBase = facade(built);
		return contextBase;
	});
	context.catch(() => {});

	const instance = {
		handler,
		fetch: handler,
		api,
		options,
		/** The context, its `socialProviders` as the server has them now. */
		get $context() {
			const current = context.then((value) => {
				syncProviders();
				return value;
			});
			current.catch(() => {});
			return current;
		},
		$ERROR_CODES: BASE_ERROR_CODES,
	};
	return instance;
}

/** The server behind a context `createBetterAuth` made (`init()`'s result). */
export const SERVER = Symbol("even-better-auth server");
export type Server = { instance: any; options: any; variant: Variant };

/** The server a context (or a promise of one) belongs to. */
export async function serverOf(context: unknown): Promise<Server> {
	const server = (await context as any)?.[SERVER];
	if (!server) throw new Error("context was not created by the Rust server");
	return server;
}
