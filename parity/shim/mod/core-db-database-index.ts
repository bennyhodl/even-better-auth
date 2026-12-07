export * from "../../../upstream/better-auth/packages/core/src/db/database-index.ts?upstream";
import { rust } from "../helpers";

const value = (v: any) => (v && typeof v === "object" && "$undefined" in v ? undefined : v);

export const getDatabaseIndexName = (tableName: string, index: unknown): string => rust("getDatabaseIndexName", tableName, index);
export const getDatabaseFieldIndexName = (tableName: string, columnName: string, unique: boolean): string =>
	rust("getDatabaseFieldIndexName", tableName, columnName, unique);
export const resolveDatabaseTableIndexes = (source: unknown) => rust("resolveDatabaseTableIndexes", source);
export const resolveDatabaseSchemaIndexes = (sources: readonly unknown[]) =>
	new Map<string, unknown[]>(rust("resolveDatabaseSchemaIndexes", sources));
export const getDatabaseIndexStringLength = (input: unknown): number | undefined => value(rust("getDatabaseIndexStringLength", input));
