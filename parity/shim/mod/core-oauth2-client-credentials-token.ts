export * from "../../../upstream/better-auth/packages/core/src/oauth2/client-credentials-token.ts?upstream";
import { rustOAuth2, tokenRequest } from "../standalone";
export const clientCredentialsTokenRequest = async (input: any) => tokenRequest(await rustOAuth2("clientCredentialsTokenRequest", input));
export const clientCredentialsToken = (input: any) => rustOAuth2("clientCredentialsToken", input);
