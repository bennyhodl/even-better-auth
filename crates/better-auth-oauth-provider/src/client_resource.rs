//! What a protected resource on the same server needs from the provider,
//! `client-resource.ts` upstream (`oauthProviderResourceClient`): its RFC
//! 9728 protected resource metadata.
//!
//! The resource verifies the access tokens it receives with core's
//! `AccessTokenVerifier` against the provider's published keys (or its
//! introspection endpoint), and answers a failure with
//! [`create_resource_server_challenge`](crate::create_resource_server_challenge).

use better_auth::context::AuthContext;
use better_auth::oauth2::dpop::SIGNING_ALGORITHMS as DPOP_SIGNING_ALGORITHMS;
use better_auth::{Error, Result};
use serde_json::{Map, Value, json};

use crate::OAuthProvider;
use crate::utils::jwt_options;

/// The authorization server a resource names: the JWT plugin's issuer,
/// else the base URL. `None` for a dynamic base URL, which resolves per
/// request.
fn authorization_server(auth: &AuthContext) -> Result<Option<String>> {
	let provider = better_auth::plugins::find::<OAuthProvider>(auth);
	let issuer = match provider.is_some_and(|p| p.options().disable_jwt_plugin) {
		true => None,
		false => jwt_options(auth)?.jwt.issuer.clone(),
	};
	Ok(issuer.or_else(|| Some(auth.base_url.clone()).filter(|b| !b.is_empty())))
}

/// `getProtectedResourceMetadata`: the RFC 9728 document of a resource
/// this server protects, `overrides` laid over the derived fields. A
/// resource advertises none of the authorization server's own scopes
/// (`openid`), and only scopes the server or `external_scopes` define.
pub fn protected_resource_metadata(
	auth: &AuthContext,
	overrides: Map<String, Value>,
	external_scopes: Option<&[String]>,
) -> Result<Map<String, Value>> {
	let provider = better_auth::plugins::find::<OAuthProvider>(auth);
	let base_url = Some(auth.base_url.clone()).filter(|b| !b.is_empty());
	let resource = overrides
		.get("resource")
		.and_then(Value::as_str)
		.map(String::from)
		.or(base_url)
		.ok_or_else(|| Error::internal("missing required resource"))?;
	let provider_scopes = provider.and_then(|p| p.options().scopes.clone());
	let authorization_servers = overrides.get("authorization_servers").and_then(Value::as_array).map_or(0, Vec::len);
	if provider_scopes.is_some() && external_scopes.is_some() && authorization_servers <= 1 {
		return Err(Error::config("external scopes should not be provided with one authorization server"));
	}
	if let Some(scopes) = overrides.get("scopes_supported").and_then(Value::as_array) {
		let valid: Vec<&String> = provider_scopes.iter().flatten().chain(external_scopes.into_iter().flatten()).collect();
		for scope in scopes.iter().map(better_auth::js::string) {
			if scope == "openid" {
				return Err(Error::config("Only the Auth Server should utilize the openid scope"));
			}
			if !valid.contains(&&scope) {
				return Err(Error::config(format!("Unsupported scope {scope}. If external, please add to \"externalScopes\"")));
			}
		}
	}
	let mut document = Map::new();
	document.insert("resource".into(), json!(resource));
	if let Some(server) = authorization_server(auth)? {
		document.insert("authorization_servers".into(), json!([server]));
	}
	let dpop = provider.and_then(|p| p.options().dpop.as_ref()?.signing_algorithms.clone());
	document.insert("dpop_signing_alg_values_supported".into(), dpop.map_or_else(|| json!(DPOP_SIGNING_ALGORITHMS), |a| json!(a)));
	document.extend(overrides);
	Ok(document)
}
