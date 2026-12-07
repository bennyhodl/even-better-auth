export * from "../../../upstream/better-auth/packages/better-auth/src/context/init-minimal.ts?upstream";
import { minimalVariant } from "../auth-minimal";
import { createBetterAuth } from "../bridge";
/** `initMinimal`: the context of a Rust server for `options`, without Kysely. */
export const initMinimal = (options: any) => createBetterAuth(options, minimalVariant).$context;
