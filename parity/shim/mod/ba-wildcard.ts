export * from "../../../upstream/better-auth/packages/better-auth/src/utils/wildcard.ts?upstream";
import { wildcardMatch as upstreamWildcard } from "../../../upstream/better-auth/packages/better-auth/src/utils/wildcard.ts?upstream";
import { rust } from "../helpers";
/** Rust's matcher for the default (`/` separator) form; options fall back. */
export function wildcardMatch(pattern: string | string[], options?: unknown) {
	if (typeof pattern !== "string" || options !== undefined) return (upstreamWildcard as any)(pattern, options);
	const fn = (sample: string) => rust("wildcardMatch", pattern, sample) as boolean;
	return Object.assign(fn, { pattern, options: {} });
}
