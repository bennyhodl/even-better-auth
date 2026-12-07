// Parity runner.
//
//   node parity/run.ts            run the suite against our server and report
//   node parity/run.ts --upstream also re-run upstream's own server first
//   node parity/run.ts <filter>   only run test files matching <filter>
//                                 (report only; never rewrites the scoreboard)
//   node parity/run.ts --baseline=<results.json>
//                                 for CI: compare against that scoreboard, and
//                                 exit 1 only on a regression from it
//
// Files (all committed):
//   upstream.json  every upstream test id and its status when run against
//                  upstream's own server, plus the submodule commit it was
//                  taken at. The test universe.
//   results.json   every test id and its status against our server.
//   scope.json     tests we deliberately do not run, each with a reason. Whole
//                  files record the upstream blob they were judged at, so a
//                  bump that changes an excluded file is flagged.
//
// The gate: every upstream test that passes upstream and is not excluded
// passes against our server, and reached it (the shim records every test
// that calls into WASM). A passing test that never touched Rust tests
// upstream's JS, so it fails the gate until it is redirected to Rust or
// excluded with a reason. Exit code 1 otherwise.
//
// Until the gate is at 100%, CI passes --baseline with the base branch's
// results.json: a test that passed there and does not pass now fails the run.
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";

const here = import.meta.dirname;
const root = path.resolve(here, "..");
const upstreamDir = path.join(root, "upstream/better-auth");
const vitest = path.join(upstreamDir, "node_modules/.bin/vitest");

type Status = "passed" | "failed" | "skipped" | "untouched";
type Tests = Record<string, Status>;
type Scope = {
	files: Record<string, { reason: string; blob: string }>;
	tests: Record<string, string>;
};
type FileError = { file: string; message: string };

// rolldown's prebuilt native binary needs AVX2; fall back to its WASI build.
const wasiRolldown = path.join(
	here,
	"node_modules/@rolldown/binding-wasm32-wasi/rolldown-binding.wasi.cjs",
);
const cpuHasAvx2 =
	!existsSync("/proc/cpuinfo") ||
	/\bavx2\b/.test(readFileSync("/proc/cpuinfo", "utf8"));
const vitestEnv = {
	...process.env,
	...(cpuHasAvx2 ? {} : { NAPI_RS_NATIVE_LIBRARY_PATH: wasiRolldown }),
};

const args = process.argv.slice(2);
const runUpstream = args.includes("--upstream");
const baseline = args.find((a) => a.startsWith("--baseline="))?.slice("--baseline=".length);
const filters = args.filter((a) => !a.startsWith("--"));
const partial = filters.length > 0;

const readJson = <T>(name: string, fallback: T): T => {
	const p = path.join(here, name);
	return existsSync(p) ? (JSON.parse(readFileSync(p, "utf8")) as T) : fallback;
};
const writeJson = (name: string, value: unknown) =>
	writeFileSync(
		path.join(here, name),
		`${JSON.stringify(value, sortedReplacer, "\t")}\n`,
	);
function sortedReplacer(_key: string, value: unknown) {
	if (value && typeof value === "object" && !Array.isArray(value)) {
		return Object.fromEntries(
			Object.entries(value).sort(([a], [b]) => (a < b ? -1 : 1)),
		);
	}
	return value;
}

const git = (...a: string[]) =>
	execFileSync("git", ["-C", upstreamDir, ...a], { encoding: "utf8" }).trim();

const touchedDir = path.join(here, ".touched");

/** Test ids (file :: name) that called into the Rust server. */
function readTouched(): Set<string> {
	const out = new Set<string>();
	if (!existsSync(touchedDir)) return out;
	for (const f of readdirSync(touchedDir)) {
		for (const line of readFileSync(path.join(touchedDir, f), "utf8").split("\n")) {
			if (!line) continue;
			const [file, name] = JSON.parse(line) as [string, string];
			out.add(`${path.relative(upstreamDir, file)} :: ${name}`);
		}
	}
	return out;
}

/** Runs vitest and returns test statuses plus files that failed to load. */
function runVitest(mode: "upstream" | "ours"): {
	tests: Tests;
	fileErrors: FileError[];
} {
	const out = path.join(here, `.vitest-${mode}.json`);
	rmSync(out, { force: true });
	rmSync(touchedDir, { recursive: true, force: true });
	spawnSync(
		vitest,
		[
			"run",
			"--config",
			path.join(here, "vitest.config.mjs"),
			"--reporter=dot",
			"--reporter=json",
			`--outputFile.json=${out}`,
			// The gate's projects; `probe` holds scratch tests.
			"--project=better-auth",
			"--project=core",
			...filters,
		],
		{
			cwd: root,
			stdio: ["ignore", "inherit", "inherit"],
			env: { ...vitestEnv, PARITY_MODE: mode },
		},
	);
	const report = JSON.parse(readFileSync(out, "utf8")) as {
		testResults: {
			name: string;
			message?: string;
			assertionResults: {
				ancestorTitles: string[];
				title: string;
				status: string;
			}[];
		}[];
	};
	const tests: Tests = {};
	const fileErrors: FileError[] = [];
	for (const file of report.testResults) {
		const rel = path.relative(upstreamDir, file.name);
		if (file.assertionResults.length === 0 && file.message) {
			fileErrors.push({ file: rel, message: file.message });
		}
		for (const t of file.assertionResults) {
			const base = `${rel} :: ${[...t.ancestorTitles, t.title].join(" > ")}`;
			let id = base;
			for (let n = 2; id in tests; n++) id = `${base} (#${n})`;
			tests[id] =
				t.status === "passed"
					? "passed"
					: t.status === "failed"
						? "failed"
						: "skipped";
		}
	}
	return { tests, fileErrors };
}

const fileOf = (id: string) => id.slice(0, id.indexOf(" :: "));
const scope = readJson<Scope>("scope.json", { files: {}, tests: {} });
const excludedReason = (id: string) =>
	scope.files[fileOf(id)]?.reason ?? scope.tests[id];

// 1. The test universe, from upstream's own server.
const commit = git("rev-parse", "HEAD");
const prevUpstream = readJson<{ commit: string; tests: Tests }>(
	"upstream.json",
	{ commit: "", tests: {} },
);
let upstream = prevUpstream;
if (runUpstream || prevUpstream.commit !== commit) {
	if (partial) {
		console.error(
			"upstream.json is stale for this submodule commit; run without a filter first",
		);
		process.exit(2);
	}
	console.log(`\n== upstream server @ ${commit.slice(0, 12)} ==`);
	upstream = { commit, tests: runVitest("upstream").tests };
}

// 2. Our server.
console.log("\n== our server ==");
const ours = runVitest("ours");
const touched = readTouched();
const baseId = (id: string) => id.replace(/ \(#\d+\)$/, "");
for (const [id, status] of Object.entries(ours.tests)) {
	if (status === "passed" && !touched.has(baseId(id))) ours.tests[id] = "untouched";
}
const prevResults = baseline
	? (JSON.parse(readFileSync(baseline, "utf8")) as Tests)
	: readJson<Tests>("results.json", {});

// 3. Report.
const inRun = (id: string) =>
	!partial || filters.some((f) => fileOf(id).includes(f));
const universe = Object.keys(upstream.tests).filter(inRun);
const section = (title: string, ids: string[], note?: (id: string) => string) => {
	if (ids.length === 0) return;
	console.log(`\n${title} (${ids.length})`);
	for (const id of ids.sort()) console.log(`  ${id}${note ? `  — ${note(id)}` : ""}`);
};

if (upstream !== prevUpstream) {
	section(
		"New upstream tests",
		universe.filter((id) => !(id in prevUpstream.tests)),
	);
	section(
		"Removed upstream tests",
		Object.keys(prevUpstream.tests).filter((id) => !(id in upstream.tests)),
	);
}
section(
	"Excluded files changed upstream since they were judged",
	Object.entries(scope.files)
		.filter(([file, { blob }]) => {
			try {
				return git("rev-parse", `HEAD:${file}`) !== blob;
			} catch {
				return true;
			}
		})
		.map(([file]) => file),
);
section(
	"Stale exclusions (test no longer exists upstream)",
	Object.keys(scope.tests).filter((id) => !(id in upstream.tests)),
);
section("Files that failed to load", ours.fileErrors.map((e) => e.file), (f) =>
	(ours.fileErrors.find((e) => e.file === f)?.message ?? "")
		.split("\n")[0]
		.slice(0, 200),
);

const gated = universe.filter(
	(id) => upstream.tests[id] === "passed" && !excludedReason(id),
);
const failing = gated.filter((id) => ours.tests[id] !== "passed");
const untouchedFiles = [...new Set(gated.filter((id) => ours.tests[id] === "untouched").map(fileOf))];
section("Files with passing tests that never reached Rust (redirect or exclude)", untouchedFiles, (f) => {
	const n = gated.filter((id) => fileOf(id) === f && ours.tests[id] === "untouched").length;
	return `${n} tests`;
});
const regressions = failing.filter((id) => prevResults[id] === "passed");
section("Regressions (passed last run, fail now)", regressions);
section(
	"Newly passing",
	gated.filter((id) => ours.tests[id] === "passed" && prevResults[id] !== "passed"),
);
section(
	"Fail upstream in this environment (not gated)",
	universe.filter((id) => upstream.tests[id] === "failed"),
);

const excluded = universe.filter((id) => excludedReason(id));
const passing = gated.length - failing.length;
console.log(
	`\nGate: ${passing}/${gated.length} passing (${((100 * passing) / Math.max(gated.length, 1)).toFixed(1)}%), ${excluded.length} excluded, ${universe.length} upstream tests${partial ? " [partial run]" : ""}`,
);

if (!partial) {
	writeJson("upstream.json", upstream);
	writeJson("results.json", ours.tests);
}
process.exit((baseline ? regressions : failing).length === 0 ? 0 : 1);
