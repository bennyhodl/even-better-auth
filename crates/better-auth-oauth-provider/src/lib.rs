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
//! It runs the authorization code flow with PKCE, consent and the login
//! and post-login steps around it (OAuth 2.1, OpenID Connect Core), the
//! token endpoint's grants (authorization code, refresh token with
//! rotation and reuse detection, client credentials, and with
//! [`oauth_device_authorization`] the device grant), JWT or opaque access
//! tokens bound to resources (RFC 8707) and optionally to a DPoP key (RFC
//! 9449), ID tokens, UserInfo, introspection (RFC 7662), revocation (RFC
//! 7009), RP-initiated and back-channel logout, and `private_key_jwt`
//! client authentication (RFC 7523).
//!
//! Companion plugins extend it through [`extend_oauth_provider`]: an
//! [`Extension`] adds token grants, client authentication methods,
//! discovery metadata, token claims and client-id discovery, such as a
//! Client ID Metadata Document resolver, which registers what it resolves
//! with [`register_client_metadata_document`]. A grant issues tokens
//! through [`ProviderApi`].

// On wasm32 a callback is a JavaScript function, neither `Send` nor `Sync`,
// and the server is single-threaded; the plugin seam still takes `Arc`.
#![cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]

mod authorize;
mod claims;
mod claims_request;
mod client_assertion;
mod client_jwks;
mod client_metadata;
mod client_resource;
mod consent;
mod device_code;
mod extensions;
mod introspect;
mod logout;
mod metadata;
mod middleware;
mod oauth;
mod oauth_client;
mod oauth_consent;
mod oauth_endpoint;
mod oauth_resource;
mod register;
mod resource_challenge;
mod resources;
mod revoke;
mod schema;
mod signed_query;
mod standard_claims;
mod state;
mod token;
mod transient;
mod types;
mod userinfo;
mod utils;
mod zod;

pub use client_assertion::{AssertionClaims, consume_client_assertion};
pub use client_jwks::validate_public_client_jwks;
pub use client_metadata::is_forbidden_cimd_client_metadata_field;
pub use client_resource::protected_resource_metadata;
pub use device_code::{DEVICE_CODE_GRANT_TYPE, adopt_host_device_authorization, oauth_device_authorization};
pub use extensions::{
	ClaimInput, ClientAuthenticationInput, ClientAuthenticationMethod, ClientAuthenticationResult, ClientDiscovery, Extension, Extensions,
	MetadataInput, MetadataKind, MetadataRequest, MetadataResource, UserInfoClaimInput, extend_oauth_provider, host_metadata_fetch,
};
pub use metadata::{
	AuthServerOverrides, auth_server_metadata, metadata_response, oauth_authorization_server_metadata, oauth_provider_auth_server_metadata,
	oauth_provider_openid_config_metadata, oidc_server_metadata,
};
pub use oauth::{DEFAULT_OAUTH_SCOPES, OAuthProvider, PLUGIN_ID, adopt_host_plugin};
pub use register::{
	ClientMetadataDocument, RegistrationResult, is_native_private_use_redirect_uri, is_reverse_domain_private_use_redirect_uri, oauth_to_schema,
	register_client_metadata_document, schema_to_oauth,
};
pub use resource_challenge::{ChallengeOptions, create_resource_server_challenge};
#[doc(hidden)]
pub use resources::reset_seed_state_for_tests;
pub use schema::schema;
pub use token::{AuthenticatedClient, AuthenticationRequest, IssueParams, ProviderApi};
pub use transient::{
	DEADLINE_EXCEEDED_CODE, DNS_LOOKUP_ABORTED_CODE, DNS_LOOKUP_LIMIT_CODE, REQUEST_ABORTED_CODE, fetch_error, is_local_capacity_refusal, is_timeout,
	is_transient_abort, is_transient_http_status, is_transient_network_error,
};
pub use types::*;
pub use utils::TokenKind;
pub use utils::verify_oauth_query_params;
pub use zod::{oauth_client_metadata as oauth_client_metadata_schema, resource_uri as resource_uri_schema};

use better_auth::context::AuthContext;
use better_auth::{Error, Result};

/// `metadata.openapi` of the provider's endpoint `key`, as upstream wrote it.
pub(crate) fn openapi(key: &'static str) -> better_auth::api::OpenApi {
	better_auth::api::OpenApi::upstream(PLUGIN_ID, key)
}

/// The provider the server runs, for an endpoint to read its options.
pub(crate) fn provider(auth: &AuthContext) -> Result<&OAuthProvider> {
	better_auth::plugins::find::<OAuthProvider>(auth).ok_or_else(|| Error::internal("the oauth-provider plugin is not enabled"))
}

#[cfg(test)]
mod tests {
	use better_auth::plugins::Plugin;

	/// A misspelled key would document nothing, silently.
	#[test]
	fn every_endpoint_that_names_metadata_has_it() {
		let endpoints = crate::OAuthProvider::new(crate::Options::default()).endpoints();
		let documented: Vec<_> = endpoints.iter().filter_map(|e| Some((e.key.to_string(), e.openapi.clone()?))).collect();
		assert_eq!(documented.len(), 24);
		for (key, openapi) in documented {
			assert!(openapi.get().is_object(), "{key} names metadata that openapi.json lacks");
		}
	}
}
