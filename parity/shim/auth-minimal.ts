// `betterAuth` from upstream's `auth/minimal`, served by the Rust server:
// adapters only, no migrations.
import { BetterAuthError } from "upstream:@better-auth/core/error";
import { getBaseAdapter } from "../../upstream/better-auth/packages/better-auth/src/db/adapter-base";
import { createBetterAuth, type Variant } from "./bridge";

export const minimalVariant: Variant = {
		getAdapter: (opts) =>
			getBaseAdapter(opts, async () => {
				throw new BetterAuthError(
					"Direct database connection requires Kysely. Please use `better-auth` instead of `better-auth/minimal`, or provide an adapter (drizzleAdapter, prismaAdapter, etc.)",
				);
			}),
		async runMigrations() {
			throw new BetterAuthError(
				"Migrations are not supported in 'better-auth/minimal'. Please use 'better-auth' for migration support.",
			);
		},
};

export const betterAuth = (options: any) => createBetterAuth(options, minimalVariant);
