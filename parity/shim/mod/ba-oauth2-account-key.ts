export * from "../../../upstream/better-auth/packages/better-auth/src/oauth2/account-key.ts?upstream";
import { APIError, BASE_ERROR_CODES } from "upstream:@better-auth/core/error";
import { rust } from "../helpers";

/** `resolveOAuthAccountKey`: Rust normalizes and validates the provider's subject. */
export async function resolveOAuthAccountKey(provider: any, tokens: any, profile: any) {
	const subject = await provider.accountSubject({ tokens, profile });
	// `undefined` has no JSON form; it is as invalid as `null`.
	return { providerId: provider.id, accountId: rust("oauthAccountId", subject === undefined ? "undefined" : subject) as string };
}

export async function resolveOAuthAccountKeyForAPI(provider: any, tokens: any, profile: any) {
	try {
		return await resolveOAuthAccountKey(provider, tokens, profile);
	} catch {
		throw APIError.from("UNAUTHORIZED", BASE_ERROR_CODES.FAILED_TO_GET_USER_INFO);
	}
}
