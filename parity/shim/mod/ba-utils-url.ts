export * from "../../../upstream/better-auth/packages/better-auth/src/utils/url.ts?upstream";
import { rust, source } from "../helpers";
export const trimTrailingSlashes = (value: string): string => rust("trimTrailingSlashes", value);
export const getBaseURL = (url?: string, path?: string, request?: Request, loadEnv?: boolean, trustedProxyHeaders?: boolean) =>
	rust("getBaseURL", url ?? null, path ?? null, source(request) ?? null, loadEnv ?? null, trustedProxyHeaders ?? null) ?? undefined;
export const getHostFromSource = (src: Request | Headers, trustedProxyHeaders?: boolean): string | null =>
	rust("getHostFromSource", source(src), trustedProxyHeaders ?? false);
export const getProtocolFromSource = (src: Request | Headers, configProtocol?: string, trustedProxyHeaders?: boolean) =>
	rust("getProtocolFromSource", source(src), configProtocol ?? null, trustedProxyHeaders ?? false);
export const matchesHostPattern = (host: string, pattern: string): boolean => rust("matchesHostPattern", host, pattern);
export const resolveDynamicBaseURL = (config: object, src: Request | Headers, basePath: string, trustedProxyHeaders?: boolean): string =>
	rust("resolveDynamicBaseURL", config, basePath, source(src), trustedProxyHeaders ?? false);
export const resolveBaseURL = (config: unknown, basePath: string, src?: Request | Headers, loadEnv?: boolean, trustedProxyHeaders?: boolean) =>
	rust("resolveBaseURL", config ?? null, basePath, source(src) ?? null, loadEnv ?? null, trustedProxyHeaders ?? false) ?? undefined;
