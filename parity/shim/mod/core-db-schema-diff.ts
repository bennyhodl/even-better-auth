export * from "../../../upstream/better-auth/packages/core/src/db/schema-diff.ts?upstream";
import { BetterAuthError } from "upstream:@better-auth/core/error";
import { rust } from "../helpers";

type Finding = { kind: string; table: string; column?: string };
type Source = "database" | "drizzle" | "prisma";

export const diffSchema = (expected: unknown, actual: unknown): Finding[] => rust("diffSchema", expected, actual);
export const formatSchemaFinding = (finding: Finding, source: Source): string => rust("formatSchemaFinding", finding, source);
export const getExpectedSchema = (options: unknown, config: { usePlural?: boolean } = {}) =>
	rust("getExpectedSchema", options, config);

/** `SchemaMismatchError`, its message written by Rust. */
export class SchemaMismatchError extends BetterAuthError {
	readonly code = "SCHEMA_MISMATCH";
	readonly findings: readonly Finding[];
	readonly source: Source;
	constructor(findings: readonly Finding[], source: Source) {
		super(rust("formatSchemaMismatch", findings, source));
		this.findings = findings;
		this.source = source;
	}
}
