export * from "../../../upstream/better-auth/packages/oauth-provider/src/device-code.ts?upstream";
import { oauthDeviceAuthorization as upstreamOAuthDeviceAuthorization } from "../../../upstream/better-auth/packages/oauth-provider/src/device-code.ts?upstream";

/**
 * The device-authorization plugin with the provider's grant. Rust runs the
 * grant natively, so the plugin object is marked for it to be adopted.
 */
export function oauthDeviceAuthorization(...args: Parameters<typeof upstreamOAuthDeviceAuthorization>) {
	return Object.assign(upstreamOAuthDeviceAuthorization(...args), { oauthProviderDeviceGrant: true });
}
