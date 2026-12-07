export * from "../../../upstream/better-auth/packages/better-auth/src/oauth2/utils.ts?upstream";
import { rust } from "../helpers";
const encrypts = (ctx: any) => !!ctx.options?.account?.encryptOAuthTokens;
export const decryptOAuthToken = (token: string, ctx: any) =>
	token ? rust("decryptOAuthToken", token, encrypts(ctx), ctx.secretConfig) : token;
export const setTokenUtil = (token: string | null | undefined, ctx: any) =>
	token ? rust("setTokenUtil", token, encrypts(ctx), ctx.secretConfig) : token;
