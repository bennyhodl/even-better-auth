# AGENTS.md

Guidance for anyone changing this repository, human or agent.

## What this is

A Rust port of the [better-auth](https://github.com/better-auth/better-auth) server. Upstream is the specification. When the port and upstream disagree, upstream is right, unless the difference is a documented Rust-side addition (typed models, the `Auth` trait, the typed API).

Upstream is pinned as a submodule in `upstream/better-auth`. Read the upstream source for any behavior you port. Don't port from memory or from upstream's docs.

## Layout

```
crates/better-auth/          the library
  src/api/                   router, endpoint context, middleware, routes/
  src/endpoints.rs           the typed API (`auth.api()`)
  src/hooks/                 the `Auth` trait, `Emails`, and how hooks are dispatched
  src/db/                    the adapter trait, internal adapter, transactions, sql/ (sqlx)
  src/plugins/               native plugins; external.rs bridges plugins written in JavaScript
  src/social/                OAuth providers
  tests/                     native integration tests
crates/better-auth-macros/   #[derive(Fields)]
crates/better-auth-wasm/     the WebAssembly build the parity harness drives
parity/                      runs upstream's vitest suite against the WASM build
  shim/                      replaces upstream's server modules with the Rust ones
  run.ts                     the runner and the gate
  results.json, upstream.json  the scoreboard
```

## How the code is built

- **The core is JSON-faithful.** Records are `serde_json` maps, so the core behaves exactly as upstream does with arbitrary fields. The typed layer sits on top: `endpoints.rs` for the API, and `Typed<A>` adapts an `Auth` impl to the internal `RawHooks` trait. JavaScript callbacks in the WASM build go through `CallbackHooks`, which implements the same trait.
- **Hooks see the transaction.** Writes run in a `Scope`, which carries the endpoint, the server and the open transaction. `HookContext::auth()` and `HookContext::transaction()` let a hook call the API inside the write's transaction.
- **Plugins.** `plugins::build` maps a plugin `id` to its native implementation. Error codes are declared with `error_codes!`. Rate-limit rules come from `Plugin::rate_limit`. A plugin with no native port still works in the WASM build through `plugins/external.rs`.
- **Databases.** `db::sql` implements the adapter once for sqlx's Postgres, MySQL and SQLite. On Postgres it reads column types from `information_schema`, so `uuid` and `json` columns bind correctly.
- **`js-json`.** This feature makes JSON output byte-identical to JavaScript's. It enables `serde_json` features for the whole dependency graph, so only the WASM crate turns it on. Code that removes keys from a map calls `db::take`, which keeps key order under either setting.

## Tests

Two suites check the port, and both must stay green.

**Native tests:**

```sh
cargo test --workspace --exclude better-auth-wasm --features better-auth/sqlx-sqlite,better-auth/sqlx-postgres,better-auth/tower,better-auth/reqwest
POSTGRES_URL=postgres://... cargo test --workspace --exclude better-auth-wasm --features better-auth/sqlx-sqlite,better-auth/sqlx-postgres,better-auth/tower,better-auth/reqwest -- --ignored
cargo fmt --all --check
cargo clippy --workspace --exclude better-auth-wasm --all-targets --features better-auth/sqlx-sqlite,better-auth/sqlx-postgres,better-auth/tower,better-auth/reqwest -- -D warnings
cargo clippy -p better-auth-wasm --target wasm32-unknown-unknown
```

The WASM crate builds only for `wasm32-unknown-unknown`, so the native clippy run leaves it out and the second command checks it.

**Parity**, upstream's own tests against the WASM build:

```sh
./parity/build.sh
node parity/run.ts             # full run; rewrites results.json and upstream.json
node parity/run.ts <filter>    # only matching test files; reports, never rewrites
```

A test counts toward the gate only if it passes against upstream's server, passes against ours, and called into Rust. A passing test that never reached Rust is reported as `untouched`. It is testing upstream's JavaScript, so it does not count.

Rules:

- **Never** skip, weaken or delete a test to get green, native or upstream. When a test breaks, find out which change broke it and why.
- Exclusions go in `parity/scope.json`, each with a reason. Adding one needs a maintainer's approval in the PR.
- Commit `results.json` and `upstream.json` from a full run. The runner lists regressions against the previous run, so a PR's diff shows what it changed.
- CI (`.github/workflows/ci.yml`) runs the commands above. Until the gate is at 100%, its parity job fails when a test that passes on the base branch stops passing (`node parity/run.ts --baseline=<the base's results.json>`), or when the committed `results.json` differs from what the run produced.
- Prefer end-to-end tests: an HTTP request or a typed API call against a real database, rather than tests of internals.

## Style

- One place for each thing. Before adding a helper, look for the one that already exists.
- Match the surrounding code: tabs, and doc comments that say why, not what.
- New public API (types, builder methods, traits): show its shape in the issue or PR description before building it out.
- Keep the plugin parity projects in `parity/vitest.config.mjs` passing as you extend a plugin. `plugins` and `api-key` are not in the gate yet.
