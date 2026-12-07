// Rust-backed versions of upstream's pure helpers, with JS argument shapes
// converted for the WASM boundary.
import { BetterAuthError } from "upstream:@better-auth/core/error";
import { callHelper, jsError } from "./wasm";

function toJson(value: unknown): string {
	return (
		JSON.stringify(value, function (key, v) {
			const raw = (this as Record<string, unknown>)[key];
			if (raw instanceof Date) return raw.toISOString();
			if (raw instanceof Headers) return [...raw.entries()];
			if (raw instanceof URLSearchParams) return [...raw.entries()];
			if (raw instanceof Map) return [...raw.entries()];
			if (raw instanceof Request) return { url: raw.url, headers: [...raw.headers.entries()] };
			// Helpers call no user code; a function, or a standard-schema
			// validator (the bridge's validate function), is an inert handle.
			if (typeof raw === "function") return { $fn: 0 };
			if (raw && typeof raw === "object" && "~standard" in raw) return { $fn: 0 };
			return v;
		}) ?? "[]"
	);
}

/** A Request or Headers as Rust's `{ url?, headers }`. */
export function source(v: unknown) {
	if (v instanceof Headers) return { headers: [...v.entries()] };
	if (v && typeof v === "object" && "headers" in v && "url" in v) {
		const r = v as Request;
		return { url: r.url, headers: [...new Headers(r.headers).entries()] };
	}
	return undefined;
}

export function rust(name: string, ...args: unknown[]): any {
	try {
		return callHelper(name, args, toJson);
	} catch (e) {
		throw jsError(e, BetterAuthError as any);
	}
}
