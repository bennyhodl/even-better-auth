export * from "../../../upstream/better-auth/packages/core/src/env/logger.ts?upstream";
import { rust } from "../helpers";
/** `shouldPublishLog`: Rust's level ordering. */
export const shouldPublishLog = (currentLogLevel: string, logLevel: string): boolean => rust("shouldPublishLog", currentLogLevel, logLevel);
