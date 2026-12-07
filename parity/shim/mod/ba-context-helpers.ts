export * from "../../../upstream/better-auth/packages/better-auth/src/context/helpers.ts?upstream";
import { rustTrustedList } from "../standalone";
export const getTrustedOrigins = (options: any, request?: Request) => rustTrustedList("origins", options, request);
export const getTrustedProviders = (options: any, request?: Request) => rustTrustedList("providers", options, request);
