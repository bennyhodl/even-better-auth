export * from "../../../upstream/better-auth/packages/core/src/oauth2/utils.ts?upstream";
import { reviveDates } from "../bridge";
import { rust } from "../helpers";
const value = (v: any) => (v && typeof v === "object" && "$undefined" in v ? undefined : v);
export const parseScopeField = (scope: unknown): string[] => rust("parseScopeField", scope);
export const mergeScopes = (stored: string | null | undefined, incoming: string[] | undefined): string => rust("mergeScopes", stored ?? null, incoming ?? null);
export const parseStringBoolean = (v: unknown): boolean | undefined => value(rust("parseStringBoolean", v));
export const getPrimaryClientId = (clientId: unknown): string | undefined => value(rust("getPrimaryClientId", clientId));
export const getOAuth2Tokens = (data: Record<string, any>) => reviveDates(rust("getOAuth2Tokens", data));
