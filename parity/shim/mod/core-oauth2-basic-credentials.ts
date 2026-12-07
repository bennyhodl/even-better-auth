export * from "../../../upstream/better-auth/packages/core/src/oauth2/basic-credentials.ts?upstream";
import { rust } from "../helpers";
export const encodeBasicCredentials = (clientId: string, clientSecret: string): string => rust("encodeBasicCredentials", clientId, clientSecret);
export const decodeBasicCredentials = (authorization: string): { clientId: string; clientSecret: string } => rust("decodeBasicCredentials", authorization);
