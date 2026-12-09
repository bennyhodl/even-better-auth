// Runs upstream better-auth's own test files against our server.
//
// The redirect plugin swaps the upstream modules that construct the server
// (`betterAuth`, `getTestInstance`, ...) for the shims in ./shim. Everything
// else the tests import stays upstream code: the client, test helpers, the
// database drivers. A shim reaches an original by importing it with the
// `?upstream` suffix, which the plugin never redirects.
import path from "node:path";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const upstream = path.resolve(here, "../upstream/better-auth");
const shimDir = path.join(here, "shim");
const probeDir = path.join(here, "probe");
const upstreamImporter = path.join(upstream, "packages/better-auth/src/index.ts");

/** upstream source file -> shim file */
const redirects = new Map(
	Object.entries({
		"packages/better-auth/src/auth/full.ts": "auth-full.ts",
		"packages/better-auth/src/auth/minimal.ts": "auth-minimal.ts",
		// Pure helpers, served by the Rust implementations.
		"packages/core/src/utils/host.ts": "mod/core-utils-host.ts",
		"packages/core/src/utils/ip.ts": "mod/core-utils-ip.ts",
		"packages/core/src/utils/url.ts": "mod/core-utils-url.ts",
		"packages/core/src/utils/email.ts": "mod/core-utils-email.ts",
		"packages/better-auth/src/utils/url.ts": "mod/ba-utils-url.ts",
		"packages/better-auth/src/utils/wildcard.ts": "mod/ba-wildcard.ts",
		"packages/better-auth/src/plugins/access/access.ts": "mod/ba-plugins-access.ts",
		"packages/better-auth/src/auth/trusted-origins.ts": "mod/ba-trusted-origins.ts",
		"packages/better-auth/src/crypto/password.ts": "mod/ba-crypto-password.ts",
		"packages/better-auth/src/crypto/index.ts": "mod/ba-crypto-index.ts",
		"packages/better-auth/src/crypto/jwt.ts": "mod/ba-crypto-jwt.ts",
		"packages/core/src/oauth2/create-authorization-url.ts": "mod/core-oauth2-create-authorization-url.ts",
		"packages/core/src/oauth2/validate-authorization-code.ts": "mod/core-oauth2-validate-authorization-code.ts",
		"packages/core/src/oauth2/refresh-access-token.ts": "mod/core-oauth2-refresh-access-token.ts",
		"packages/core/src/oauth2/basic-credentials.ts": "mod/core-oauth2-basic-credentials.ts",
		"packages/core/src/oauth2/utils.ts": "mod/core-oauth2-utils.ts",
		"packages/core/src/oauth2/dpop.ts": "mod/core-oauth2-dpop.ts",
		"packages/core/src/oauth2/verify.ts": "mod/core-oauth2-verify.ts",
		"packages/core/src/oauth2/client-assertion.ts": "mod/core-oauth2-client-assertion.ts",
		"packages/core/src/oauth2/client-credentials-token.ts": "mod/core-oauth2-client-credentials-token.ts",
		"packages/core/src/db/database-index.ts": "mod/core-db-database-index.ts",
		"packages/core/src/db/schema-diff.ts": "mod/core-db-schema-diff.ts",
		"packages/core/src/env/logger.ts": "mod/core-env-logger.ts",
		"packages/better-auth/src/oauth2/account-key.ts": "mod/ba-oauth2-account-key.ts",
		"packages/better-auth/src/oauth2/utils.ts": "mod/ba-oauth2-utils.ts",
		"packages/better-auth/src/cookies/cookie-utils.ts": "mod/ba-cookies-cookie-utils.ts",
		"packages/better-auth/src/cookies/index.ts": "mod/ba-cookies-index.ts",
		"packages/better-auth/src/context/secret-utils.ts": "mod/ba-context-secret-utils.ts",
		"packages/better-auth/src/context/helpers.ts": "mod/ba-context-helpers.ts",
		"packages/better-auth/src/context/init.ts": "mod/ba-context-init.ts",
		"packages/better-auth/src/context/init-minimal.ts": "mod/ba-context-init-minimal.ts",
		"packages/better-auth/src/api/to-auth-endpoints.ts": "mod/ba-api-to-auth-endpoints.ts",
		"packages/better-auth/src/api/index.ts": "mod/ba-api-index.ts",
		// The api-key plugin object hides its options; the native port needs them.
		"packages/api-key/src/index.ts": "mod/api-key-index.ts",
		// Resetting the seed marks resets the ones Rust keeps too.
		"packages/oauth-provider/src/resources.ts": "mod/oauth-provider-resources.ts",
		// The provider's device grant runs natively with the plugin.
		"packages/oauth-provider/src/device-code.ts": "mod/oauth-provider-device-code.ts",
		// `cimd(...)` runs natively, given its options.
		"packages/cimd/src/index.ts": "mod/cimd-index.ts",
		// `mcp(...)` runs natively, marked with its resource.
		"packages/mcp/src/plugin.ts": "mod/mcp-plugin.ts",
	}).map(([from, to]) => [
		path.join(upstream, from),
		path.join(shimDir, to),
	]),
);

const providersDir = path.join(upstream, "packages/core/src/social-providers");
const PROVIDER_PREFIX = "\0eba-provider:";

/**
 * A provider module (`social-providers/google.ts`): upstream's exports, with
 * its factory (named after the provider id) building the Rust provider.
 */
function providerModule(file) {
	const source = readFileSync(file, "utf8");
	const factories = [...source.matchAll(/^export const (\w+) = \(/gm)].map((m) => m[1]);
	const ids = [...source.matchAll(/^\s*id: "([\w-]+)"/gm)].map((m) => m[1]);
	const factory = factories.find((f) => ids.includes(f)) ?? factories.at(-1);
	return [
		`export * from ${JSON.stringify(`${file}?upstream`)};`,
		`import { rustProvider } from ${JSON.stringify(path.join(shimDir, "standalone.ts"))};`,
		`export const ${factory} = (options) => rustProvider(${JSON.stringify(factory)}, options);`,
	].join("\n");
}

function isProviderFile(file) {
	return (
		path.dirname(file) === providersDir &&
		file.endsWith(".ts") &&
		!file.endsWith(".test.ts") &&
		path.basename(file) !== "index.ts"
	);
}

function redirectPlugin() {
	return {
		name: "even-better-auth:redirect",
		enforce: "pre",
		async resolveId(source, importer, options) {
			// `upstream:<specifier>` resolves a bare import the way upstream's
			// own source does, so shims share module instances with tests.
			if (source.startsWith("upstream:")) {
				return this.resolve(source.slice("upstream:".length), upstreamImporter, {
					...options,
					skipSelf: true,
				});
			}
			if (source.endsWith("?upstream")) return null;
			const resolved = await this.resolve(source, importer, {
				...options,
				skipSelf: true,
			});
			if (!resolved) return null;
			const file = resolved.id.split("?")[0];
			if (isProviderFile(file)) return PROVIDER_PREFIX + file;
			const target = redirects.get(file);
			return target ? { id: target } : null;
		},
		load(id) {
			if (id.startsWith(PROVIDER_PREFIX)) return providerModule(id.slice(PROVIDER_PREFIX.length));
			return null;
		},
	};
}

/** workspace package name -> its directory and `exports` map */
const workspace = new Map(
	readdirSync(path.join(upstream, "packages")).flatMap((name) => {
		const dir = path.join(upstream, "packages", name);
		const manifest = path.join(dir, "package.json");
		if (!existsSync(manifest)) return [];
		const pkg = JSON.parse(readFileSync(manifest, "utf8"));
		return [[pkg.name, { dir, exports: pkg.exports ?? {} }]];
	}),
);

/**
 * Resolves imports of upstream's workspace packages to their source, through
 * the `dev-source` entry of `exports`. `ssr.resolve.conditions` does this for
 * tests in the node environment only. Tests in a browser environment
 * (`client/*.test.ts`) would load each package's `dist/`: a build the runner
 * would need first, and one the redirects above never see.
 */
function workspaceSourcePlugin() {
	return {
		name: "even-better-auth:workspace-source",
		enforce: "pre",
		resolveId(source) {
			const [name, subpath] = source.match(/^((?:@[^/]+\/)?[^/]+)(?:\/(.*))?$/)?.slice(1) ?? [];
			const pkg = workspace.get(name);
			if (!pkg) return null;
			const key = subpath ? `./${subpath}` : ".";
			for (const [pattern, target] of Object.entries(pkg.exports)) {
				const file = target?.["dev-source"];
				if (!file) continue;
				if (pattern === key) return path.join(pkg.dir, file);
				const [before, after] = pattern.split("*");
				if (after !== undefined && key.startsWith(before) && key.endsWith(after)) {
					const star = key.slice(before.length, key.length - after.length);
					return path.join(pkg.dir, file.replace("*", star));
				}
			}
			return null;
		},
	};
}

/** Settings shared by both projects, on top of each upstream package config. */
const shared = {
	// PARITY_MODE=upstream runs the same files against upstream's own server.
	// The redirects come first: they resolve through the plugins after them,
	// then look the resolved file up.
	plugins: [
		...(process.env.PARITY_MODE === "upstream" ? [] : [redirectPlugin()]),
		workspaceSourcePlugin(),
	],
	ssr: { resolve: { conditions: ["dev-source"] } },
};

export default {
	test: {
		root: upstream,
		projects: [
			{
				...shared,
				extends: path.join(upstream, "packages/better-auth/vitest.config.ts"),
				test: {
					name: "better-auth",
					root: path.join(upstream, "packages/better-auth"),
					exclude: [
						"**/node_modules/**",
						"**/dist/**",
						"**/src/adapters/**/*.test.ts",
						"**/src/plugins/**",
					],
				},
			},
			{
				// Upstream's tests of the plugins ported to Rust. Not part of the
				// gate yet: organization is only partly ported.
				...shared,
				extends: path.join(upstream, "packages/better-auth/vitest.config.ts"),
				test: {
					name: "plugins",
					root: path.join(upstream, "packages/better-auth"),
					include: ["src/plugins/{multi-session,email-otp,organization,jwt,open-api,access,generic-oauth,device-authorization}/**/*.test.ts"],
				},
			},
			{
				...shared,
				extends: path.join(upstream, "packages/api-key/vitest.config.ts"),
				test: {
					name: "api-key",
					root: path.join(upstream, "packages/api-key"),
				},
			},
			{
				// The native port of `@better-auth/oauth-provider`. Not part of the
				// gate yet: its remaining failures spy on JavaScript internals the
				// Rust server does not call (the logger, the internal adapter).
				...shared,
				extends: path.join(upstream, "packages/oauth-provider/vitest.config.ts"),
				test: {
					name: "oauth-provider",
					root: path.join(upstream, "packages/oauth-provider"),
				},
			},
			{
				// The native port of `@better-auth/cimd`. Not part of the gate.
				...shared,
				extends: path.join(upstream, "packages/cimd/vitest.config.ts"),
				test: {
					name: "cimd",
					root: path.join(upstream, "packages/cimd"),
				},
			},
			{
				// The native port of `@better-auth/mcp`. Not part of the gate.
				...shared,
				extends: path.join(upstream, "packages/mcp/vitest.config.ts"),
				test: {
					name: "mcp",
					root: path.join(upstream, "packages/mcp"),
				},
			},
			// Scratch tests for debugging the bridge; not part of the gate. The
			// directory is gitignored, and vitest refuses a root that is missing.
			...(existsSync(probeDir)
				? [
						{
							...shared,
							extends: path.join(upstream, "packages/better-auth/vitest.config.ts"),
							test: {
								name: "probe",
								root: probeDir,
								include: ["**/*.test.ts"],
							},
						},
					]
				: []),
			{
				...shared,
				extends: path.join(upstream, "packages/core/vitest.config.ts"),
				test: {
					name: "core",
					root: path.join(upstream, "packages/core"),
				},
			},
		],
	},
};
