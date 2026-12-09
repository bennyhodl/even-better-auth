//! Model Context Protocol authorization for [`better_auth`]: a port of
//! `@better-auth/mcp` (1.7.27).
//!
//! An MCP server is an OAuth resource server. With the `provider` feature
//! (on by default), [`Options`] is the `mcp(...)` plugin: the OAuth 2.1
//! provider of `better-auth-oauth-provider`, with tokens bound to the MCP
//! resource and the RFC 9728 protected resource metadata served.
//!
//! ```ignore
//! let auth = BetterAuth::builder(options, App)
//!     .database(pool)
//!     .plugin(better_auth::plugins::jwt::Options::default())
//!     .plugin(better_auth_mcp::Options {
//!         resource: "https://example.com/mcp".into(),
//!         provider: better_auth_mcp::provider::Options {
//!             login_page: "/login".into(),
//!             consent_page: "/consent".into(),
//!             ..Default::default()
//!         },
//!     })
//!     .build()
//!     .await?;
//!
//! let mcp = ResourceServer::for_server(&auth, ServerOptions {
//!     resource: Some("https://example.com/mcp".into()),
//!     required_scopes: Some(vec!["mcp:tools".into()]),
//!     ..Default::default()
//! })?;
//! match mcp.verify("POST", "https://example.com/mcp", &headers).await {
//!     Ok(claims) => serve(claims),
//!     Err(rejection) => rejection.into_response(),
//! }
//! ```
//!
//! [`ResourceServer`] checks the access token of each request to the MCP
//! server, with the server's own keys in process or another server's JWKS.
//! Without the `provider` feature the crate is only that check, and does
//! not depend on the provider.

// On wasm32 a callback is a JavaScript function, neither `Send` nor `Sync`,
// and the server is single-threaded; the plugin seam still takes `Arc`.
#![cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]

#[cfg(feature = "provider")]
mod plugin;
mod resource;

#[cfg(feature = "provider")]
pub use better_auth_oauth_provider as provider;
#[cfg(feature = "provider")]
pub use plugin::{Mcp, Options, adopt_host_plugin};
pub use resource::{Claims, Dpop, Options as ResourceOptions, Rejection, ResourceServer, ServerOptions, validate_resource};
