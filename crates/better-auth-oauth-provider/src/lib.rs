//! An OAuth 2.1 and OpenID Connect provider for [`better_auth`]: a port of
//! `@better-auth/oauth-provider` (1.7.27), with the same endpoints, errors
//! and tables, so its clients work unchanged and a database the TypeScript
//! server wrote opens as it is.
//!
//! ```ignore
//! let auth = BetterAuth::builder(options, App)
//!     .database(pool)
//!     .plugin(better_auth::plugins::jwt::Options::default())
//!     .plugin(better_auth_oauth_provider::Options {
//!         login_page: "/login".into(),
//!         consent_page: "/consent".into(),
//!         allow_dynamic_client_registration: true,
//!         ..Default::default()
//!     })
//!     .build()
//!     .await?;
//! ```
//!
//! The provider serves its discovery documents at the issuer's well-known
//! paths (RFC 8414, OpenID Connect Discovery), registers clients (RFC 7591,
//! with initial access tokens), and lets users and administrators manage
//! clients, consents and protected resources (RFC 8707).
//!
//! Companion plugins extend it through [`extend_oauth_provider`]: an
//! [`Extension`] adds discovery metadata and client-id discovery, such as a
//! Client ID Metadata Document resolver, which registers what it resolves
//! with [`register_client_metadata_document`].
//!
//! Authorization, token, introspection, revocation, UserInfo, logout and
//! the device grant are not ported yet.

// On wasm32 a callback is a JavaScript function, neither `Send` nor `Sync`,
// and the server is single-threaded; the plugin seam still takes `Arc`.
#![cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]

mod client_jwks;
mod client_metadata;
mod client_resource;
mod extensions;
mod metadata;
mod middleware;
mod oauth;
mod oauth_client;
mod oauth_consent;
mod oauth_endpoint;
mod oauth_resource;
mod register;
mod resources;
mod schema;
mod signed_query;
mod standard_claims;
mod types;
mod utils;
mod zod;

pub use client_jwks::validate_public_client_jwks;
pub use client_metadata::is_forbidden_cimd_client_metadata_field;
pub use client_resource::protected_resource_metadata;
pub use extensions::{ClientAuthenticationMethod, ClientDiscovery, Extension, Extensions, MetadataInput, MetadataKind, extend_oauth_provider};
pub use metadata::{
	AuthServerOverrides, auth_server_metadata, metadata_response, oauth_authorization_server_metadata, oauth_provider_auth_server_metadata,
	oauth_provider_openid_config_metadata, oidc_server_metadata,
};
pub use oauth::{DEFAULT_OAUTH_SCOPES, OAuthProvider, PLUGIN_ID, adopt_host_plugin};
pub use register::{ClientMetadataDocument, RegistrationResult, oauth_to_schema, register_client_metadata_document, schema_to_oauth};
#[doc(hidden)]
pub use resources::reset_seed_state_for_tests;
pub use schema::schema;
pub use types::*;
pub use utils::verify_oauth_query_params;
pub use zod::{oauth_client_metadata as oauth_client_metadata_schema, resource_uri as resource_uri_schema};

use better_auth::context::AuthContext;
use better_auth::{Error, Result};

/// The provider the server runs, for an endpoint to read its options.
pub(crate) fn provider(auth: &AuthContext) -> Result<&OAuthProvider> {
	better_auth::plugins::find::<OAuthProvider>(auth).ok_or_else(|| Error::internal("the oauth-provider plugin is not enabled"))
}
