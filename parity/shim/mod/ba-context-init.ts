export * from "../../../upstream/better-auth/packages/better-auth/src/context/init.ts?upstream";
import { fullVariant } from "../auth-full";
import { createBetterAuth } from "../bridge";
/** `init`: the context of a Rust server for `options`. */
export const init = (options: any) => createBetterAuth(options, fullVariant).$context;
