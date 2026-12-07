// `private_key_jwt` client assertions, validated and signed by Rust.
export * from "../../../upstream/better-auth/packages/core/src/oauth2/client-assertion.ts?upstream";
import type {
	ClientAssertionGetter,
	PrivateKeyJwtClientAssertionGetterOptions,
} from "../../../upstream/better-auth/packages/core/src/oauth2/client-assertion.ts?upstream";
import { rust } from "../helpers";

export async function signPrivateKeyJwtClientAssertion(
	input: PrivateKeyJwtClientAssertionGetterOptions & { clientId: string; tokenEndpoint: string },
): Promise<string> {
	return rust("signPrivateKeyJwtClientAssertion", input);
}

export function createPrivateKeyJwtClientAssertionGetter(options: PrivateKeyJwtClientAssertionGetterOptions): ClientAssertionGetter {
	rust("validatePrivateKeyJwt", options);
	return ({ clientId, tokenEndpoint }) => signPrivateKeyJwtClientAssertion({ ...options, clientId, tokenEndpoint });
}
