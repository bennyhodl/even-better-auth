// Writes crates/better-auth/src/api/openapi.json: upstream's `metadata.openapi`
// of every endpoint of the core and of the plugins ported to Rust, by owner
// (`core` or the plugin id) and endpoint key.
//
// It reads the metadata off upstream's endpoint objects, so it runs under
// vitest against upstream. From the repository root, after a bump of the
// upstream submodule or after adding a plugin to the list below:
//
//   mkdir -p parity/probe && cp parity/gen/openapi_metadata.test.ts parity/probe/
//   PARITY_MODE=upstream upstream/better-auth/node_modules/.bin/vitest run \
//     --config parity/vitest.config.mjs --project=probe openapi_metadata
import { writeFileSync } from "node:fs";
import path from "node:path";
import { it } from "vitest";
import { apiKey } from "../../upstream/better-auth/packages/api-key/src/index";
import { getEndpoints } from "../../upstream/better-auth/packages/better-auth/src/api/index";
import { emailOTP } from "../../upstream/better-auth/packages/better-auth/src/plugins/email-otp";
import { jwt } from "../../upstream/better-auth/packages/better-auth/src/plugins/jwt";
import { multiSession } from "../../upstream/better-auth/packages/better-auth/src/plugins/multi-session";
import { oauthProvider } from "../../upstream/better-auth/packages/oauth-provider/src/oauth";

const target = path.resolve(import.meta.dirname, "../../crates/better-auth/src/api/openapi.json");

function metadata(endpoints: Record<string, any>) {
	const documented = Object.entries(endpoints).filter(([, e]) => e?.options?.metadata?.openapi);
	return Object.fromEntries(documented.map(([key, e]) => [key, e.options.metadata.openapi]));
}

it("writes the metadata", () => {
	const plugins = [
		emailOTP({ sendVerificationOTP: async () => {} }),
		jwt(),
		multiSession(),
		apiKey(),
		oauthProvider({ loginPage: "/login", consentPage: "/consent" }),
	];
	const table = {
		core: metadata(getEndpoints({} as any, { plugins: [] } as any).api),
		...Object.fromEntries(plugins.map((plugin: any) => [plugin.id, metadata(plugin.endpoints)])),
	};
	writeFileSync(target, `${JSON.stringify(table, null, "\t")}\n`);
});
