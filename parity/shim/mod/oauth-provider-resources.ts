export * from "../../../upstream/better-auth/packages/oauth-provider/src/resources.ts?upstream";
import { resetSeedStateForTests as resetUpstream } from "../../../upstream/better-auth/packages/oauth-provider/src/resources.ts?upstream";
import { rust } from "../helpers";

/** The server seeds in Rust, which keeps its own process-wide marks. */
export function resetSeedStateForTests(): void {
	resetUpstream();
	rust("oauthProvider.resetSeedStateForTests");
}
