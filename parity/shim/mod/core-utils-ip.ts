export * from "../../../upstream/better-auth/packages/core/src/utils/ip.ts?upstream";
import { rust } from "../helpers";
export const isValidIP = (ip: string): boolean => rust("isValidIP", ip);
export const normalizeIP = (ip: string, options: { ipv6Subnet?: number } = {}): string => rust("normalizeIP", ip, options);
export const findInvalidTrustedProxies = (entries: string[]): string[] => rust("findInvalidTrustedProxies", entries);
export const getIPFromHeader = (value: string, options: object = {}): string | null => rust("getIPFromHeader", value, options);
export const createRateLimitKey = (ip: string, path: string): string => rust("createRateLimitKey", ip, path);
