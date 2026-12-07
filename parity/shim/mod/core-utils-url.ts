export * from "../../../upstream/better-auth/packages/core/src/utils/url.ts?upstream";
import { rust } from "../helpers";
export const normalizePathname = (requestUrl: string, basePath: string): string => rust("normalizePathname", requestUrl, basePath);
export const appendQueryParams = (input: string, params: URLSearchParams): string => rust("appendQueryParams", input, params);
export const isSafeUrlScheme = (value: string): boolean => rust("isSafeUrlScheme", value);
