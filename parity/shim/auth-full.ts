// `betterAuth` from upstream's `auth/full`, served by the Rust server: any
// database Kysely accepts, and migrations through upstream's `getMigrations`.
import { BetterAuthError } from "upstream:@better-auth/core/error";
import { getAdapter } from "../../upstream/better-auth/packages/better-auth/src/db/adapter-kysely";
import { getMigrations } from "../../upstream/better-auth/packages/better-auth/src/db/get-migration";
import { createBetterAuth, type Variant } from "./bridge";

export const fullVariant: Variant = {
		getAdapter,
		async runMigrations(opts) {
			if (!opts.database || "updateMany" in opts.database) {
				throw new BetterAuthError(
					"Database is not provided or it's an adapter. Migrations are only supported with a database instance.",
				);
			}
			const { runMigrations } = await getMigrations(opts);
			await runMigrations();
		},
};

export const betterAuth = (options: any) => createBetterAuth(options, fullVariant);
