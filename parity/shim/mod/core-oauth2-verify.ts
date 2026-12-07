// Access-token verification and the key set cache, served by Rust. The
// module's state upstream (the cache, the default DPoP replay store) lives in
// the Rust verifier of this module instance's `Standalone`.
import { APIError } from "upstream:@better-auth/core/error";
import type { JSONWebKeySet, JWTPayload, JWTVerifyOptions, JWTVerifyResult } from "jose";
import type { DpopReplayStore } from "../../../upstream/better-auth/packages/core/src/oauth2/dpop.ts?upstream";
import type {
	ResourceRequestInput,
	VerifyAccessTokenOptions,
	VerifyAccessTokenRequestOptions,
} from "../../../upstream/better-auth/packages/core/src/oauth2/verify.ts?upstream";
import { isAPIError } from "upstream:@better-auth/core/utils/is-api-error";
import { rust } from "../helpers";
import { jwksCacheKeyId, rustJwksCache, rustVerify } from "../standalone";

type JwksFetchOptions = {
	jwksFetch: string | (() => Promise<JSONWebKeySet | undefined>);
	jwksCacheKey?: object;
};

/** The errors Rust built with `insufficient_scope_error`, as JS objects. */
const insufficientScopeErrors = new WeakSet<APIError>();

const apiError = (e: { status: any; body: any; insufficientScope?: boolean }) => {
	const error = new APIError(e.status, e.body ?? undefined);
	if (e.insufficientScope) insufficientScopeErrors.add(error);
	return error;
};

/** A replay store Rust calls with milliseconds, as upstream's sees Dates. */
const replayStore = (store: DpopReplayStore | undefined) =>
	store && {
		reserve: ({ key, expiresAt, now }: { key: string; expiresAt: number; now: number }) =>
			store.reserve({ key, expiresAt: new Date(expiresAt), now: new Date(now) }),
	};

/** Upstream's options as Rust takes them: cache keys by id, sets as arrays. */
function options(opts: Partial<JwksFetchOptions & VerifyAccessTokenRequestOptions>) {
	const { jwksCacheKey, isScopeSatisfied, dpop, ...rest } = opts;
	return {
		...rest,
		...(jwksCacheKey ? { jwksCacheKey: jwksCacheKeyId(jwksCacheKey) } : {}),
		...(isScopeSatisfied
			? { isScopeSatisfied: (scope: string, granted: string[]) => isScopeSatisfied(scope, new Set(granted)) }
			: {}),
		...(dpop ? { dpop: { ...dpop, replayStore: replayStore(dpop.replayStore) } } : {}),
	};
}

const verify = (name: string, input: Record<string, unknown>) => rustVerify(name, input, apiError);

/** @internal */
export const jwksCache = rustJwksCache;

/** @internal */
export const verifyJwsToken = <PayloadType = JWTPayload>(
	token: string,
	opts: JwksFetchOptions & { verifyOptions: JWTVerifyOptions; allowStaleJwks?: boolean },
): Promise<JWTVerifyResult<PayloadType>> => verify("verifyJwsToken", { token, ...options(opts) });

export const verifyJwsAccessToken = (
	token: string,
	opts: JwksFetchOptions & { verifyOptions: VerifyAccessTokenOptions["verifyOptions"] },
): Promise<JWTPayload> => verify("verifyJwsAccessToken", { token, ...options(opts) });

export const getJwks = (token: string, opts: JwksFetchOptions): Promise<JSONWebKeySet> =>
	verify("getJwks", { token, ...options(opts) });

export const verifyBearerToken = (token: string, opts: VerifyAccessTokenOptions): Promise<JWTPayload> =>
	verify("verifyBearerToken", { token, ...options(opts) });

export const verifyAccessTokenRequest = (
	request: ResourceRequestInput,
	opts: VerifyAccessTokenRequestOptions,
): Promise<JWTPayload> => verify("verifyAccessTokenRequest", { request, ...options(opts) });

export const requestToResourceInput = (request: Request): ResourceRequestInput =>
	rust("requestToResourceInput", { method: request.method, url: request.url, headers: [...request.headers.entries()] });

export function createInsufficientScopeError(requiredScopes: readonly string[], description?: string): APIError {
	return apiError({
		...rust("createInsufficientScopeError", ...(description === undefined ? [requiredScopes] : [requiredScopes, description])),
		insufficientScope: true,
	});
}

export function isInsufficientScopeError(error: unknown): error is APIError {
	if (!isAPIError(error) || !insufficientScopeErrors.has(error)) return false;
	return rust("isInsufficientScopeError", error.status, error.body ?? null);
}
