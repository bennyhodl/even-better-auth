export * from "../../../upstream/better-auth/packages/cimd/src/index.ts?upstream";
import { cimd as upstreamCimd } from "../../../upstream/better-auth/packages/cimd/src/index.ts?upstream";

/**
 * `cimd(...)`: upstream's plugin object, which closes over its options. Rust
 * runs it natively, so the object carries them for it to be adopted.
 */
export function cimd(...args: Parameters<typeof upstreamCimd>): ReturnType<typeof upstreamCimd> {
	return Object.assign(upstreamCimd(...args), { options: args[0] });
}
