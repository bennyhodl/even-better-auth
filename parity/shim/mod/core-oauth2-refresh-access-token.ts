export * from "../../../upstream/better-auth/packages/core/src/oauth2/refresh-access-token.ts?upstream";
import { rustOAuth2, tokenRequest } from "../standalone";
export const refreshAccessTokenRequest = async (input: any) => tokenRequest(await rustOAuth2("refreshAccessTokenRequest", input));
export const refreshAccessToken = (input: any) => rustOAuth2("refreshAccessToken", input);
