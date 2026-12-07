<p align="center">
  <img src="assets/banner.png" alt="even-better-auth: the better-auth server, oxidized.">
</p>

A Rust port of the [better-auth](https://better-auth.com) server.

It speaks better-auth's HTTP protocol and stores data in better-auth's schema. The official better-auth clients (`better-auth/client` and its React, Vue, Svelte and Solid bindings) work against it unchanged, and it can share a database with a TypeScript better-auth server during a migration.

What Rust adds:

- **Typed models.** Your extra user and session columns are Rust structs. `session.user.extra.role` is a `String`, not a `Record<string, unknown>`.
- **Hooks as a trait.** Implement `Auth` for your app and override the hooks you need. The compiler checks their signatures.
- **A typed server API.** `auth.api().sign_in_email(..)` returns typed values and can join a database transaction.
- **Your stack.** Mount it in axum, hyper or any `tower` stack. Use Postgres, MySQL or SQLite through sqlx, or bring your own adapter.

> [!WARNING]
> This is a young port. Most of upstream's test suite passes against it (see [Compatibility](#compatibility)), but it has not had a security review. Read the gaps below before you put it in front of users.

## Quick start

```toml
[dependencies]
better-auth = { git = "https://github.com/bennyhodl/even-better-auth", features = ["sqlx-postgres", "tower", "reqwest"] }
```

```rust
use better_auth::hooks::{Email, EmailKind, Emails, HookContext, HookRequest};
use better_auth::models::{Fields, User};
use better_auth::options::{BaseUrl, EmailAndPasswordOptions};
use better_auth::social::ProviderOptions;
use better_auth::{Auth, BetterAuth, Options, Result};
use serde::{Deserialize, Serialize};

// Extra columns on the user table.
#[derive(Debug, Clone, Serialize, Deserialize, Fields)]
struct UserExt {
    #[field(default = "member", input = false)]
    role: String,
}

// Your application: its models, and the hooks it overrides.
struct App;

impl Auth for App {
    type User = UserExt;
    type Session = ();

    async fn after_user_create(&self, user: User<UserExt>, _: Option<&HookContext>) -> Result<()> {
        println!("welcome, {}", user.email);
        Ok(())
    }
}

// The emails you send. Each kind you send turns its flow on.
struct Mailer;

impl Emails<UserExt> for Mailer {
    fn sends(&self, kind: EmailKind) -> bool {
        matches!(kind, EmailKind::Verification | EmailKind::ResetPassword)
    }

    async fn send(&self, email: Email<UserExt>, _: Option<HookRequest>) -> Result<()> {
        match email {
            Email::Verification(link) => { /* send link.url to link.user.email */ }
            Email::ResetPassword(link) => { /* ... */ }
            _ => {}
        }
        Ok(())
    }
}

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let pool = sqlx::PgPool::connect(&std::env::var("DATABASE_URL")?).await?;
    let options = Options {
        base_url: Some(BaseUrl::Static("http://localhost:3000".into())),
        secret: Some(std::env::var("BETTER_AUTH_SECRET")?),
        email_and_password: EmailAndPasswordOptions { enabled: true, ..Default::default() },
        ..Default::default()
    };

    let auth = BetterAuth::builder(options, App)
        .database(pool)
        .emails(Mailer)
        .social_provider("github", ProviderOptions::new(std::env::var("GITHUB_CLIENT_ID")?, std::env::var("GITHUB_CLIENT_SECRET")?))
        .build()
        .await?;
    auth.migrate().await?;

    // Serve the routes the better-auth clients call.
    let app = axum::Router::new().route_service("/api/auth/{*rest}", auth.service());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

In your own handlers, call the endpoints directly:

```rust
if let Some(session) = auth.api().get_session(&headers).await? {
    println!("{} is a {}", session.user.email, session.user.extra.role);
}
```

A complete server is in [`examples/serve.rs`](crates/better-auth/examples/serve.rs). [`examples/client.mjs`](crates/better-auth/examples/client.mjs) drives it with the official JavaScript client over HTTP.

```sh
cargo run -p better-auth --example serve --features sqlx-sqlite,tower,reqwest
```

## Features

| Area | What is ported |
| --- | --- |
| Email and password | Sign up, sign in, email verification, password reset, change email, change and set password, delete account |
| Sessions | Cookie sessions, cookie cache, list and revoke sessions, freshness, `dontRememberMe` |
| Social sign-in | 36 providers (Google, GitHub, Apple, Microsoft, Discord, ...), account linking, token refresh, ID-token sign-in |
| Security | Trusted origins, CSRF checks, rate limiting, scrypt passwords, signed and encrypted cookies, JWT/JWE |
| Database | Postgres, MySQL and SQLite through sqlx, migrations, custom table and column names, database-generated ids (e.g. `uuid`), secondary storage |
| Hooks | Every database hook (`before_user_create`, `after_session_create`, ...), plus the user and password-reset callbacks |

**Plugins.** `bearer`, `multi-session`, `email-otp` and `api-key` are ported. `api-key` does not support secondary storage yet. `organization` is partly ported: create an organization, add a member (server only), and set the active organization. Other plugins are not available natively yet.

### Cargo features

| Feature | Enables |
| --- | --- |
| `sqlx-postgres`, `sqlx-mysql`, `sqlx-sqlite` | The sqlx database adapters |
| `tower` | `auth.service()`, a `tower::Service` for axum and hyper |
| `reqwest` | The HTTP client for social sign-in |
| `tracing` | Logs through `tracing` instead of stderr |
| `js-json` | JSON byte-identical to JavaScript's (key order, number formatting). It changes `serde_json` for your whole build, so leave it off unless you compare responses byte for byte with a TypeScript server. |

## Hooks and transactions

Hooks get an optional `HookContext`: the endpoint path, the request, and the transaction the write runs in. A hook can call the API inside that transaction, so its writes commit or roll back with the sign-up:

```rust
async fn before_session_create(&self, mut session: NewSession<SessionExt>, ctx: Option<&HookContext>) -> Result<Before<NewSession<SessionExt>>> {
    let Some(ctx) = ctx.filter(|c| c.path.starts_with("/sign-up")) else { return Ok(Before::Continue) };
    let org = ctx
        .auth::<Self>()
        .organization()
        .create(CreateOrganization {
            name: "Personal".into(),
            slug: format!("personal-{}", session.user_id),
            user_id: Some(session.user_id.clone()),
            ..Default::default()
        })
        .in_transaction(ctx.transaction())
        .await?;
    session.extra.active_organization_id = Some(org.organization.id);
    Ok(Before::Change(session))
}
```

Your own code can open a transaction with `auth.transaction(|tx| ...)` and pass it to calls with `.in_transaction(&tx)`.

## Compatibility

Correctness is measured against upstream's own tests. The [`parity`](parity) harness compiles the crate to WebAssembly, swaps it in for the TypeScript server, and runs upstream's vitest suite against it, unchanged. A test counts only if it passes against upstream's server and actually called into Rust.

Against upstream `8382ce6`, on the core and auth test files:

| | Tests |
| --- | ---: |
| Pass against the Rust server | 1,854 |
| Fail | 30 |
| Pass, but only exercise upstream JavaScript the harness doesn't route to Rust yet (not counted) | 596 |
| **Gate** | **1,854 / 2,481 (74.7%)** |

14 of the failures are OpenTelemetry instrumentation tests, which the port doesn't support. The other 16 are in the password, session, update-user, account and account-linking routes. The plugin ports have their own suites (`plugins` and `api-key` in [`parity/vitest.config.mjs`](parity/vitest.config.mjs)), which are not in the gate yet.

Upstream is pinned as a git submodule in [`upstream/better-auth`](upstream).

## Repository layout

| Path | Contents |
| --- | --- |
| [`crates/better-auth`](crates/better-auth) | The library |
| [`crates/better-auth-macros`](crates/better-auth-macros) | `#[derive(Fields)]` for model extensions |
| [`crates/better-auth-wasm`](crates/better-auth-wasm) | The WebAssembly build the parity harness drives |
| [`parity`](parity) | Runs upstream's test suite against the WASM build |
| [`upstream/better-auth`](upstream) | Upstream better-auth, as a submodule |

## Development

```sh
git clone --recurse-submodules https://github.com/bennyhodl/even-better-auth
cd even-better-auth

# Unit, integration and doc tests.
cargo test -p better-auth --features sqlx-sqlite,sqlx-postgres,tower,reqwest

# The Postgres tests need a database.
POSTGRES_URL=postgres://user:password@localhost:5432/better_auth \
  cargo test -p better-auth --features sqlx-sqlite,sqlx-postgres,tower,reqwest -- --ignored
```

The parity harness needs Node 24 or newer, pnpm, the `wasm32-unknown-unknown` target and the matching `wasm-bindgen-cli`:

```sh
(cd upstream/better-auth && pnpm install)
(cd parity && pnpm install)
./parity/build.sh              # build the WASM server into parity/pkg
node parity/run.ts             # run the suite and update the scoreboard
node parity/run.ts session     # only test files matching "session"
```

See [AGENTS.md](AGENTS.md) for how the code is organized and the rules for changing it.

## License

MIT. This is a port of [better-auth](https://github.com/better-auth/better-auth), which is also MIT licensed; see [LICENSE](LICENSE).
