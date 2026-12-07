export * from "../../../upstream/better-auth/packages/better-auth/src/context/secret-utils.ts?upstream";
import { rust } from "../helpers";

type Secret = { version: number; value: string };

export const parseSecretsEnv = (envValue: string | undefined): Secret[] | null =>
	envValue ? rust("parseSecretsEnv", envValue) : null;

export function validateSecretsArray(secrets: Secret[], logger: { warn: (message: string) => void }): void {
	const { warnings } = rust("validateSecretsArray", secrets);
	for (const message of warnings) logger.warn(message);
}

export function buildSecretConfig(secrets: Secret[], legacySecret: string) {
	const c = rust("buildSecretConfig", secrets, legacySecret);
	return { keys: new Map<number, string>(c.keys), currentVersion: c.currentVersion, legacySecret: c.legacySecret ?? undefined };
}
