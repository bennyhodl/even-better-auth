export * from "../../../upstream/better-auth/packages/better-auth/src/crypto/password.ts?upstream";
import { rust } from "../helpers";
export const hashPassword = async (password: string): Promise<string> => rust("hashPassword", password);
export const verifyPassword = async (data: { hash: string; password: string }): Promise<boolean> => rust("verifyPassword", data);
