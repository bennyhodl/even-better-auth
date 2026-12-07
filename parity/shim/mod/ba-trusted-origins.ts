export * from "../../../upstream/better-auth/packages/better-auth/src/auth/trusted-origins.ts?upstream";
import { rust } from "../helpers";
export const matchesOriginPattern = (url: string, pattern: string, settings?: { allowRelativePaths: boolean }): boolean =>
	rust("matchesOriginPattern", url, pattern, settings ?? null);
