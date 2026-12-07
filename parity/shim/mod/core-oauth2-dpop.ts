// DPoP proof verification and token binding, served by Rust. The replay
// stores stay upstream's: they are what an application passes in.
export * from "../../../upstream/better-auth/packages/core/src/oauth2/dpop.ts?upstream";
import type { JWK } from "jose";
import {
	createDpopBindingError,
	createDpopProofError,
	type AccessTokenAuthorization,
	type DpopReplayStore,
	type EnforceDpopBindingParams,
	type VerifiedDpopProof,
	type VerifyDpopProofOptions,
} from "../../../upstream/better-auth/packages/core/src/oauth2/dpop.ts?upstream";
import { rust } from "../helpers";
import { rustDpop } from "../standalone";

const value = (v: any) => (v && typeof v === "object" && "$undefined" in v ? undefined : v);

/** A replay store Rust calls with milliseconds, as upstream's sees Dates. */
const replayStore = (store: DpopReplayStore | undefined) =>
	store && {
		reserve: ({ key, expiresAt, now }: { key: string; expiresAt: number; now: number }) =>
			store.reserve({ key, expiresAt: new Date(expiresAt), now: new Date(now) }),
	};

export async function verifyDpopProof(options: VerifyDpopProofOptions): Promise<VerifiedDpopProof> {
	const r = await rustDpop("verifyDpopProof", { ...options, replayStore: replayStore(options.replayStore) });
	if (r.error) throw createDpopProofError(r.error.code as "invalid_dpop_proof", r.error.message);
	return { ...r.ok, ath: value(r.ok.ath ?? { $undefined: true }), expiresAt: new Date(r.ok.expiresAt) };
}

export async function enforceDpopBinding(params: EnforceDpopBindingParams): Promise<void> {
	const r = await rustDpop("enforceDpopBinding", { ...params, replayStore: replayStore(params.replayStore) });
	if (r.error) throw createDpopBindingError(r.error.code as "invalid_token" | "invalid_dpop_proof", r.error.message);
}

export const parseAccessTokenAuthorization = (authorization: string | null | undefined): AccessTokenAuthorization | undefined =>
	value(rust("parseAccessTokenAuthorization", authorization ?? null));
export const stripAccessTokenAuthorizationScheme = (token: string): string => parseAccessTokenAuthorization(token)?.token ?? token;
export const normalizeDpopHtu = (url: string): string => rust("normalizeDpopHtu", url);
export const deriveDpopAth = async (accessToken: string): Promise<string> => rust("deriveDpopAth", accessToken);
export const deriveDpopJkt = async (jwk: JWK): Promise<string> => rust("deriveDpopJkt", jwk);
export const getConfirmationJkt = (confirmation: unknown): string | undefined => value(rust("getConfirmationJkt", confirmation ?? null));
export const getDpopJktFromPayload = (payload: { cnf?: unknown }): string | undefined => getConfirmationJkt(payload.cnf);
