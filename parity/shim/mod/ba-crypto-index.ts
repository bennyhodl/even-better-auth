export * from "../../../upstream/better-auth/packages/better-auth/src/crypto/index.ts?upstream";
import { rust } from "../helpers";
export const symmetricEncrypt = async (o: { key: unknown; data: string }): Promise<string> => rust("symmetricEncrypt", o);
export const symmetricDecrypt = async (o: { key: unknown; data: string }): Promise<string> => rust("symmetricDecrypt", o);
export const parseEnvelope = (data: string) => rust("parseEnvelope", data);
export const formatEnvelope = (version: number, ciphertext: string): string => rust("formatEnvelope", version, ciphertext);
export { hashPassword, verifyPassword } from "./ba-crypto-password";
export { signJWT, verifyJWT, symmetricEncodeJWT, symmetricDecodeJWT } from "./ba-crypto-jwt";
