export * from "../../../upstream/better-auth/packages/better-auth/src/crypto/jwt.ts?upstream";
import { rust } from "../helpers";
export const signJWT = async (payload: unknown, secret: string, expiresIn = 3600): Promise<string> =>
	rust("signJWT", payload, secret, expiresIn);
export const verifyJWT = async (token: string, secret: string) => rust("verifyJWT", token, secret);
export const symmetricEncodeJWT = async (payload: unknown, secret: unknown, salt: string, expiresIn = 3600): Promise<string> =>
	rust("symmetricEncodeJWT", payload, secret, salt, expiresIn);
export const symmetricDecodeJWT = async (token: string, secret: unknown, salt: string) =>
	token ? rust("symmetricDecodeJWT", token, secret, salt) : null;
