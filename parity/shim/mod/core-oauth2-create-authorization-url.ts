export * from "../../../upstream/better-auth/packages/core/src/oauth2/create-authorization-url.ts?upstream";
import { rustOAuth2 } from "../standalone";
export const createAuthorizationURL = async (input: any): Promise<URL> => new URL(await rustOAuth2("createAuthorizationURL", input));
