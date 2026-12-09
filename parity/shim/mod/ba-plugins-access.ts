export * from "../../../upstream/better-auth/packages/better-auth/src/plugins/access/access.ts?upstream";
import { rust } from "../helpers";
/** A role is its statements; Rust decides what they authorize. */
export function role(statements: Record<string, readonly string[]>) {
	return {
		authorize: (request: unknown, connector: "OR" | "AND" = "AND") => rust("authorize", statements, request, connector),
		statements,
	};
}
export function createAccessControl(statements: Record<string, readonly string[]>) {
	return { newRole: role, statements };
}
