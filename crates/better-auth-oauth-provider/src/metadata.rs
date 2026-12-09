//! The discovery documents, `metadata.ts` upstream: RFC 8414 authorization
//! server metadata and the OpenID Connect configuration.

use better_auth::api::RawResponse;
use better_auth::context::AuthContext;
use better_auth::oauth2::client_assertion::PRIVATE_KEY_JWT_SIGNING_ALGORITHMS;
use better_auth::oauth2::dpop::SIGNING_ALGORITHMS as DPOP_SIGNING_ALGORITHMS;
use better_auth::plugins::jwt;
use better_auth::{Error, Result};
use http::HeaderMap;
use serde_json::{Map, Value, json};

use crate::OAuthProvider;
use crate::extensions::{
	MetadataKind, apply_metadata_extensions, assert_advertised_auth_methods_supported, merge_discovery_metadata, supported_auth_methods,
	supported_grant_types,
};
use crate::standard_claims::supported_claims;
use crate::utils::{auth_endpoint_url, jwt_options};
use better_auth::api::{Input, Reply};
use better_auth::{Auth, BetterAuth};

/// OIDC Core's authentication context class for authentication below
/// ISO/IEC 29115 level 1: the provider claims no stronger assurance.
pub const LEVEL_0_ACR: &str = "0";

/// Cached for 15 seconds, with a short stale window.
const METADATA_CACHE_CONTROL: &str = "public, max-age=15, stale-while-revalidate=15, stale-if-error=86400";

/// `validateIssuerUrl`: the issuer without its query, fragment and trailing
/// slash; as it is when it does not parse.
pub fn validate_issuer_url(issuer: &str) -> String {
	let Ok(mut url) = url::Url::parse(issuer) else { return issuer.to_string() };
	url.set_query(None);
	url.set_fragment(None);
	let href = url.to_string();
	href.strip_suffix('/').map(String::from).unwrap_or(href)
}

/// The settings [`auth_server_metadata`] derives from the provider.
#[derive(Debug, Clone, Default)]
pub struct AuthServerOverrides {
	pub scopes_supported: Option<Vec<String>>,
	pub dynamic_client_registration_supported: bool,
	pub public_client_supported: bool,
	pub grant_types_supported: Option<Vec<String>>,
	pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
	pub endpoint_auth_methods_supported: Option<Vec<String>>,
	pub jwt_disabled: bool,
	pub dpop_signing_alg_values_supported: Option<Vec<String>>,
}

fn strings(values: &[&str]) -> Value {
	json!(values)
}

/// `authServerMetadata`: the RFC 8414 document for this server.
pub fn auth_server_metadata(auth: &AuthContext, jwt: Option<&jwt::Options>, overrides: &AuthServerOverrides) -> Map<String, Value> {
	let mut m = Map::new();
	let mut put = |key: &str, value: Option<Value>| {
		if let Some(value) = value {
			m.insert(key.into(), value);
		}
	};
	let confidential = || json!(["client_secret_basic", "client_secret_post", "private_key_jwt"]);
	let endpoint_methods = overrides.endpoint_auth_methods_supported.as_ref().map(|m| json!(m)).unwrap_or_else(confidential);
	let issuer = jwt.and_then(|j| j.jwt.issuer.clone()).unwrap_or_else(|| auth.base_url.clone());
	// Back-channel logout needs a Logout Token clients can verify, which
	// needs the JWT plugin's keys.
	let backchannel = !overrides.jwt_disabled;
	put("scopes_supported", overrides.scopes_supported.as_ref().map(|s| json!(s)));
	put("issuer", Some(json!(validate_issuer_url(&issuer))));
	put("authorization_endpoint", Some(json!(auth_endpoint_url(auth, "/oauth2/authorize"))));
	put("token_endpoint", Some(json!(auth_endpoint_url(auth, "/oauth2/token"))));
	let jwks_uri = jwt
		.and_then(|j| j.jwks.remote_url.clone())
		.unwrap_or_else(|| auth_endpoint_url(auth, jwt.and_then(|j| j.jwks.jwks_path.as_deref()).unwrap_or("/jwks")));
	put("jwks_uri", (!overrides.jwt_disabled).then(|| json!(jwks_uri)));
	put("registration_endpoint", overrides.dynamic_client_registration_supported.then(|| json!(auth_endpoint_url(auth, "/oauth2/register"))));
	put("introspection_endpoint", Some(json!(auth_endpoint_url(auth, "/oauth2/introspect"))));
	put("revocation_endpoint", Some(json!(auth_endpoint_url(auth, "/oauth2/revoke"))));
	let code_flow = overrides.grant_types_supported.as_ref().is_none_or(|g| g.iter().any(|g| g == "authorization_code"));
	put("response_types_supported", Some(if code_flow { json!(["code"]) } else { json!([]) }));
	put("response_modes_supported", Some(json!(["query"])));
	put(
		"grant_types_supported",
		Some(
			overrides
				.grant_types_supported
				.as_ref()
				.map(|g| json!(g))
				.unwrap_or_else(|| json!(["authorization_code", "client_credentials", "refresh_token"])),
		),
	);
	let token_methods = overrides.token_endpoint_auth_methods_supported.as_ref().map(|m| json!(m)).unwrap_or_else(|| {
		let none = overrides.public_client_supported.then_some("none");
		json!(none.into_iter().chain(["client_secret_basic", "client_secret_post", "private_key_jwt"]).collect::<Vec<_>>())
	});
	put("token_endpoint_auth_methods_supported", Some(token_methods));
	put("token_endpoint_auth_signing_alg_values_supported", Some(strings(PRIVATE_KEY_JWT_SIGNING_ALGORITHMS)));
	put("introspection_endpoint_auth_methods_supported", Some(endpoint_methods.clone()));
	put("introspection_endpoint_auth_signing_alg_values_supported", Some(strings(PRIVATE_KEY_JWT_SIGNING_ALGORITHMS)));
	put("revocation_endpoint_auth_methods_supported", Some(endpoint_methods));
	put("revocation_endpoint_auth_signing_alg_values_supported", Some(strings(PRIVATE_KEY_JWT_SIGNING_ALGORITHMS)));
	put("code_challenge_methods_supported", Some(json!(["S256"])));
	put("authorization_response_iss_parameter_supported", Some(json!(true)));
	put(
		"dpop_signing_alg_values_supported",
		Some(overrides.dpop_signing_alg_values_supported.as_ref().map(|a| json!(a)).unwrap_or_else(|| strings(DPOP_SIGNING_ALGORITHMS))),
	);
	put("backchannel_logout_supported", Some(json!(backchannel)));
	put("backchannel_logout_session_supported", Some(json!(backchannel)));
	m
}

/// `buildAuthServerMetadata`: the document both discovery endpoints start
/// from.
fn build<'a>(auth: &'a AuthContext, provider: &OAuthProvider) -> Result<(Option<&'a jwt::Options>, Map<String, Value>)> {
	let options = provider.options();
	let jwt = if options.disable_jwt_plugin { None } else { Some(jwt_options(auth)?) };
	let discoveries = provider.client_discoveries();
	let extensions = provider.extensions();
	assert_advertised_auth_methods_supported(provider)?;
	let advertised = options.advertised_metadata.as_ref().and_then(|m| m.token_endpoint_auth_methods_supported.clone());
	// A client discovery produces public clients, as unauthenticated
	// registration does.
	let public_client_supported = match &advertised {
		Some(methods) => methods.iter().any(|m| m == "none"),
		None => options.allow_unauthenticated_client_registration || !discoveries.is_empty(),
	};
	let overrides = AuthServerOverrides {
		scopes_supported: options.advertised_metadata.as_ref().and_then(|m| m.scopes_supported.clone()).or_else(|| options.scopes.clone()),
		dynamic_client_registration_supported: options.allow_dynamic_client_registration,
		public_client_supported,
		grant_types_supported: Some(supported_grant_types(provider)),
		token_endpoint_auth_methods_supported: Some(advertised.unwrap_or_else(|| supported_auth_methods(&extensions, public_client_supported))),
		endpoint_auth_methods_supported: Some(supported_auth_methods(&extensions, false)),
		jwt_disabled: options.disable_jwt_plugin,
		dpop_signing_alg_values_supported: options.dpop.as_ref().and_then(|d| d.signing_algorithms.clone()),
	};
	let mut document = merge_discovery_metadata(&discoveries);
	document.extend(auth_server_metadata(auth, jwt, &overrides));
	Ok((jwt, document))
}

/// `oauthAuthorizationServerMetadata`.
pub async fn oauth_authorization_server_metadata(auth: &AuthContext, provider: &OAuthProvider) -> Result<Map<String, Value>> {
	let (_, document) = build(auth, provider)?;
	apply_metadata_extensions(auth, provider, MetadataKind::AuthorizationServer, document).await
}

/// `oidcServerMetadata`: the authorization server document with OpenID
/// Connect's fields.
pub async fn oidc_server_metadata(auth: &AuthContext, provider: &OAuthProvider) -> Result<Map<String, Value>> {
	let options = provider.options();
	let (jwt, mut document) = build(auth, provider)?;
	document.insert("claims_supported".into(), json!(supported_claims(options)));
	document.insert("claims_parameter_supported".into(), json!(true));
	document.insert("userinfo_endpoint".into(), json!(auth_endpoint_url(auth, "/oauth2/userinfo")));
	let subject_types = if options.pairwise_secret.is_some() { json!(["public", "pairwise"]) } else { json!(["public"]) };
	document.insert("subject_types_supported".into(), subject_types);
	document.insert("acr_values_supported".into(), json!([LEVEL_0_ACR]));
	let algorithms: Vec<String> = match jwt {
		None => vec!["HS256".into()],
		// Every algorithm the JWT plugin can sign with: its primary key's,
		// and each declared one it mints a key for on demand.
		Some(jwt) => {
			let primary = jwt.jwks.key_pair_config.as_ref().map_or(jwt::DEFAULT_ALG.to_string(), |c| c.alg.clone());
			let mut out = vec![primary];
			for config in &jwt.jwks.key_pair_configs {
				if !out.contains(&config.alg) {
					out.push(config.alg.clone());
				}
			}
			out
		}
	};
	document.insert("id_token_signing_alg_values_supported".into(), json!(algorithms));
	document.insert("end_session_endpoint".into(), json!(auth_endpoint_url(auth, "/oauth2/end-session")));
	document.insert("request_parameter_supported".into(), json!(false));
	document.insert("request_uri_parameter_supported".into(), json!(false));
	document.insert("prompt_values_supported".into(), json!(["login", "consent", "create", "select_account", "none"]));
	apply_metadata_extensions(auth, provider, MetadataKind::OpenIdConfiguration, document).await
}

/// `metadataResponse`: a discovery document, cached briefly.
pub fn metadata_response(body: &Map<String, Value>, extra_headers: Option<HeaderMap>) -> Result<RawResponse> {
	let mut headers = extra_headers.unwrap_or_default();
	if !headers.contains_key("cache-control") {
		headers.insert("cache-control", METADATA_CACHE_CONTROL.parse().map_err(|_| Error::internal("cache-control"))?);
	}
	headers.insert("content-type", "application/json".parse().map_err(|_| Error::internal("content-type"))?);
	Ok(RawResponse::new(200, headers, serde_json::to_vec(body)?))
}

/// The JSON body of a call to a metadata endpoint.
async fn call_metadata<A: Auth>(auth: &BetterAuth<A>, key: &str) -> Result<Map<String, Value>> {
	match auth.call(key, Input::default()).await?.result {
		Ok(Reply::Json(Value::Object(document))) => Ok(document),
		Ok(_) => Err(Error::internal(format!("{key} returned no document"))),
		Err(e) => Err(e.into()),
	}
}

/// `oauthProviderAuthServerMetadata`: the authorization server metadata
/// response, for an application to serve at
/// `/.well-known/oauth-authorization-server` when the base path keeps the
/// server's own route off the root.
pub async fn oauth_provider_auth_server_metadata<A: Auth>(auth: &BetterAuth<A>, headers: Option<HeaderMap>) -> Result<RawResponse> {
	metadata_response(&call_metadata(auth, "getOAuthServerConfig").await?, headers)
}

/// `oauthProviderOpenIdConfigMetadata`: the OpenID configuration response,
/// for `/.well-known/openid-configuration` at the root.
pub async fn oauth_provider_openid_config_metadata<A: Auth>(auth: &BetterAuth<A>, headers: Option<HeaderMap>) -> Result<RawResponse> {
	metadata_response(&call_metadata(auth, "getOpenIdConfig").await?, headers)
}
