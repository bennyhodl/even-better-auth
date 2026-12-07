export * from "../../../upstream/better-auth/packages/core/src/utils/host.ts?upstream";
import { rust } from "../helpers";
export const classifyHost = (host: string) => rust("classifyHost", host);
export const isLoopbackIP = (host: string): boolean => rust("isLoopbackIP", host);
export const isLoopbackHost = (host: string): boolean => rust("isLoopbackHost", host);
export const isPublicRoutableHost = (host: string): boolean => rust("isPublicRoutableHost", host);
