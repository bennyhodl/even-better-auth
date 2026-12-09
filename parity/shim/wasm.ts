// The WASM module, loaded once per test worker, and the record of which
// tests reach it.
import { appendFileSync, mkdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { expect } from "upstream:vitest";
import { Auth, callLent, coreEndpoints, helper, initSync, Standalone } from "../pkg/better_auth_wasm.js";

export { Auth, callLent, coreEndpoints, Standalone };

const here = path.dirname(new URL(import.meta.url).pathname);
initSync({ module: readFileSync(path.join(here, "../pkg/better_auth_wasm_bg.wasm")) });

// Records which tests reach the Rust server, so the gate only counts tests
// that exercise it (see parity/run.ts).
const touchedDir = path.join(here, "../.touched");
const touched = new Set<string>();
export function touch() {
	const { testPath, currentTestName } = expect.getState();
	if (!testPath || !currentTestName) return;
	const key = `${testPath}\u0000${currentTestName}`;
	if (touched.has(key)) return;
	touched.add(key);
	mkdirSync(touchedDir, { recursive: true });
	appendFileSync(path.join(touchedDir, `${process.pid}.jsonl`), `${JSON.stringify([testPath, currentTestName])}\n`);
}


/** Rust error objects thrown back as JS errors of the same name. */
export function jsError(e: any, BetterAuthError?: new (m: string) => Error): Error {
	if (e?.name === "BetterAuthError" && BetterAuthError) return new BetterAuthError(e.message);
	if (e?.name === "TypeError") return new TypeError(e.message);
	const err = new Error(e?.message ?? String(e));
	err.name = e?.name ?? "Error";
	return err;
}

/** Calls a pure Rust helper by its upstream name. */
export function callHelper(name: string, args: unknown[], toJson: (v: unknown) => string): any {
	touch();
	return JSON.parse(helper(name, toJson(args)));
}
