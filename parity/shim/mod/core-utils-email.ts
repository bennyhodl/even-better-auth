export * from "../../../upstream/better-auth/packages/core/src/utils/email.ts?upstream";
import { rust } from "../helpers";
export const createPlaceholderEmail = (options: { identifier: string; namespace: string }): string =>
	rust("createPlaceholderEmail", options);
