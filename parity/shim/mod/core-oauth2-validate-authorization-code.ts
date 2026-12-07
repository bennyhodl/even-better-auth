export * from "../../../upstream/better-auth/packages/core/src/oauth2/validate-authorization-code.ts?upstream";
import { rustOAuth2, tokenRequest } from "../standalone";
export const authorizationCodeRequest = async (input: any) => tokenRequest(await rustOAuth2("authorizationCodeRequest", input));
export const validateAuthorizationCode = (input: any) => rustOAuth2("validateAuthorizationCode", input);
