//! Client registration, `register.ts` upstream: RFC 7591 dynamic
//! registration (`POST /oauth2/register`), the managed create endpoints, and
//! the one operation all of them, and verified client discovery, persist a
//! client through.
//!
//! Metadata moves in its RFC 7591 wire form (`client_name`,
//! `redirect_uris`, ...) and is stored as the `oauthClient` row
//! (`name`, `redirectUris`, ...); [`oauth_to_schema`] and
//! [`schema_to_oauth`] convert between the two.

use std::sync::Mutex;

use better_auth::api::{Ctx, Reply};
use better_auth::db::{Record, Where};
use better_auth::host::{is_loopback_host, is_loopback_ip, is_public_routable_host};
use better_auth::{ApiError, Error, Result};
use serde_json::{Map, Value, json};

use crate::OAuthProvider;
use crate::client_jwks::assert_valid_client_jwks;
use crate::client_metadata::strip_reserved;
use crate::extensions::{is_extension_auth_method, supported_auth_methods, supported_grant_types};
use crate::oauth_client::client_credentials::{normalize_client_credentials_scopes, validate_client_credentials_scopes};
use crate::oauth_client::privileges::{ClientAction, assert_client_privileges};
use crate::oauth_resource::privileges::{ResourceAction, assert_resource_privileges};
use crate::resources::get_resource;
use crate::schema::{CLIENT, CLIENT_RESOURCE};
use crate::utils::initial_access_token;
use crate::utils::{
	challenge_headers, client_reference, epoch_seconds, generate_client_secret, is_insecure_redirect_uri_allowed, is_redirect_uri_transport_allowed,
	iso_at, no_store_headers, oauth_error, parse_client_metadata, random_letters, store_client_secret,
};
use crate::zod::{INSECURE_REDIRECT_URI_MESSAGE, host_of};

/// Where a registration comes from, which decides its defaults and checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationSource {
	/// `POST /oauth2/register`.
	Dynamic,
	/// A signed-in user or an administrator.
	Managed,
	/// A verified client discovery's Client ID Metadata Document.
	ClientMetadataDocument,
}

/// A registration to persist.
#[derive(Debug, Clone)]
pub struct Registration {
	/// The client's metadata, in its RFC 7591 form.
	pub metadata: Map<String, Value>,
	pub source: RegistrationSource,
	pub user_id: Option<String>,
	pub reference_id: Option<String>,
	/// A fixed client id, for a discovered client.
	pub client_id: Option<String>,
	/// Resources to link the client to.
	pub requested_resources: Vec<String>,
	/// The client credentials scope ceiling an administrator set.
	pub client_credentials_scopes: Vec<String>,
	/// The discovery that owns a Client ID Metadata Document registration.
	pub client_discovery_id: Option<String>,
	/// The stored client a document registration replaces.
	pub existing_client: Option<Record>,
}

/// `OAuthClientRegistrationResult`.
#[derive(Debug, Clone)]
pub struct RegistrationResult {
	pub client: Record,
	/// The secret issued, as the client is to use it (before any prefix).
	pub client_secret: Option<String>,
	pub resources: Vec<String>,
	pub created: bool,
}

/// A unique index refused a document registration's write: another
/// request registered the same client first.
struct Collision {
	resource_id: Option<String>,
	cause: Error,
}

fn invalid_metadata(description: impl Into<String>) -> Error {
	oauth_error("BAD_REQUEST", "invalid_client_metadata", description)
}

fn invalid_redirect_uri(description: impl Into<String>) -> Error {
	oauth_error("BAD_REQUEST", "invalid_redirect_uri", description)
}

fn text<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
	map.get(key).and_then(Value::as_str)
}

fn list(map: &Map<String, Value>, key: &str) -> Option<Vec<String>> {
	map.get(key)?.as_array().map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect())
}

/// Sets `key`, or removes it for `None`: JavaScript's `undefined`.
fn set(map: &mut Map<String, Value>, key: &str, value: Option<Value>) {
	match value {
		Some(value) => {
			map.insert(key.into(), value);
		}
		None => {
			better_auth::db::take(map, key);
		}
	}
}

fn has_value(map: &Map<String, Value>, key: &str) -> bool {
	map.get(key).is_some_and(|v| !v.is_null())
}

/// `resolveClientRegistrationScopes`: the scopes a registered client gets.
fn registration_scopes(provider: &OAuthProvider) -> Vec<String> {
	let options = provider.options();
	let mut out: Vec<String> = vec![];
	let defaults = options.client_registration_default_scopes.as_ref().or(options.scopes.as_ref());
	for scope in defaults.into_iter().flatten().chain(options.client_registration_allowed_scopes.iter().flatten()) {
		if !out.contains(scope) {
			out.push(scope.clone());
		}
	}
	out
}

/// `resolveRegistrationGrantTypes`: `authorization_code` unless the client
/// names its grants, which must be at least one.
fn registration_grant_types(metadata: &Map<String, Value>) -> Result<Vec<String>> {
	let grants = list(metadata, "grant_types").unwrap_or_else(|| vec!["authorization_code".into()]);
	if grants.is_empty() {
		return Err(invalid_metadata("grant_types must contain at least one grant type"));
	}
	Ok(grants)
}

/// `resolveMutuallySupportedGrantTypes`: the requested grants this server
/// issues. Clients such as MCP connectors send one grant list to every
/// server; a request sharing none with this one is refused.
fn mutually_supported_grant_types(provider: &OAuthProvider, grants: &[String]) -> Result<Vec<String>> {
	let supported = supported_grant_types(provider);
	let mutual: Vec<String> = grants.iter().filter(|g| supported.contains(g)).cloned().collect();
	if mutual.is_empty() {
		return Err(invalid_metadata(format!("no mutually supported grant_type among {}", grants.join(", "))));
	}
	Ok(mutual)
}

/// `applyOAuthClientRegistrationDefaults`. `default_application_type`
/// `None` leaves an absent `application_type` absent.
fn apply_defaults(client: &Map<String, Value>, default_application_type: Option<&str>) -> Result<Map<String, Value>> {
	let grants = registration_grant_types(client)?;
	let mut out = client.clone();
	if !has_value(client, "token_endpoint_auth_method") {
		out.insert("token_endpoint_auth_method".into(), json!("client_secret_basic"));
	}
	if !has_value(client, "application_type") {
		set(&mut out, "application_type", default_application_type.map(|t| json!(t)));
	}
	let response_types = match client.get("response_types").filter(|v| !v.is_null()) {
		Some(given) => Some(given.clone()),
		None => grants.iter().any(|g| g == "authorization_code").then(|| json!(["code"])),
	};
	out.insert("grant_types".into(), json!(grants));
	set(&mut out, "response_types", response_types);
	Ok(out)
}

fn parse_url(uri: &str) -> Option<url::Url> {
	url::Url::parse(uri).ok()
}

fn is_non_http_redirect_uri(uri: &str) -> bool {
	parse_url(uri).is_some_and(|u| u.scheme() != "http" && u.scheme() != "https")
}

/// The host of an `http:` URI as written, before URL parsing normalizes it.
fn raw_http_hostname(uri: &str) -> Option<String> {
	let rest = uri.get(..7).filter(|p| p.eq_ignore_ascii_case("http://")).map(|_| &uri[7..])?;
	let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
	let host_and_port = &authority[authority.rfind('@').map_or(0, |i| i + 1)..];
	if host_and_port.starts_with('[') {
		let end = host_and_port.find(']')?;
		return Some(host_and_port[..=end].to_lowercase());
	}
	Some(host_and_port.split(':').next().unwrap_or_default().to_lowercase())
}

/// An `http:` redirect URI on one of the exact loopback hosts RFC 8252 §7.3
/// names.
fn is_exact_loopback_http_redirect_uri(uri: &str) -> bool {
	matches!(raw_http_hostname(uri).as_deref(), Some("localhost" | "127.0.0.1" | "[::1]"))
}

fn is_custom_scheme_with_host(uri: &str) -> bool {
	parse_url(uri).is_some_and(|u| u.scheme() != "http" && u.scheme() != "https" && !host_of(&u).is_empty())
}

/// `resolveDynamicRegistrationDefaultApplicationType`: `infer` makes a
/// client with a custom scheme or a loopback `http:` redirect native, since
/// a web client can register neither.
fn dynamic_default_application_type(provider: &OAuthProvider, client: &Map<String, Value>) -> &'static str {
	match provider.options().client_registration_default_application_type.as_deref() {
		Some("native") => "native",
		Some("infer") => {
			let uris = list(client, "redirect_uris").unwrap_or_default();
			if uris.iter().any(|u| is_non_http_redirect_uri(u) || is_exact_loopback_http_redirect_uri(u)) { "native" } else { "web" }
		}
		_ => "web",
	}
}

/// The default `application_type` of a registration from `source`.
fn default_application_type(provider: &OAuthProvider, source: Option<RegistrationSource>, client: &Map<String, Value>) -> Option<&'static str> {
	match source {
		Some(RegistrationSource::ClientMetadataDocument) => None,
		Some(RegistrationSource::Dynamic) => Some(dynamic_default_application_type(provider, client)),
		_ => Some("web"),
	}
}

/// Whether `scheme` is an authority-free reverse-domain private-use scheme
/// (`com.example.app`), RFC 8252 §7.1.
fn is_reverse_domain_scheme(scheme: &str) -> bool {
	let labels: Vec<&str> = scheme.split('.').collect();
	let label = |l: &str, first: bool| {
		let bytes = l.as_bytes();
		!bytes.is_empty()
			&& (if first { bytes[0].is_ascii_alphabetic() } else { bytes[0].is_ascii_alphanumeric() })
			&& bytes[bytes.len() - 1].is_ascii_alphanumeric()
			&& bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
	};
	labels.len() >= 2 && labels.iter().enumerate().all(|(i, l)| label(l, i == 0))
}

const NON_PRIVATE_USE_SCHEMES: [&str; 13] =
	["http", "https", "ws", "wss", "file", "ftp", "mailto", "javascript", "data", "vbscript", "blob", "about", "view-source"];

/// `isReverseDomainPrivateUseRedirectUri`: RFC 8252 §7.1's
/// authority-free form, `com.example.app:/callback`.
pub fn is_reverse_domain_private_use_redirect_uri(url: &url::Url) -> bool {
	let scheme = url.scheme();
	let scheme_specific = &url.as_str()[scheme.len() + 1..];
	scheme != "http"
		&& scheme != "https"
		&& host_of(url).is_empty()
		&& scheme_specific.starts_with('/')
		&& !scheme_specific.starts_with("//")
		&& is_reverse_domain_scheme(scheme)
}

/// `isNativePrivateUseRedirectUri`: RFC 8252's reverse-domain form, or a
/// custom scheme with a host and a path (`cursor://host/callback`), which
/// native MCP clients register.
pub fn is_native_private_use_redirect_uri(url: &url::Url) -> bool {
	let host_bearing = !NON_PRIVATE_USE_SCHEMES.contains(&url.scheme()) && !host_of(url).is_empty() && url.path().starts_with('/');
	is_reverse_domain_private_use_redirect_uri(url) || host_bearing
}

/// `validateClientRedirectUri`: a redirect URI as `application_type`
/// allows it.
async fn validate_client_redirect_uri(provider: &OAuthProvider, uri: &str, application_type: &str) -> Result<()> {
	let Some(url) = parse_url(uri) else { return Err(invalid_redirect_uri(format!("redirect URI must be an absolute URI: {uri}"))) };
	if uri.contains('#') || !url.username().is_empty() || url.password().is_some() {
		return Err(invalid_redirect_uri(format!("redirect URI must not include credentials or a fragment: {uri}")));
	}
	let hostname = url.host_str().unwrap_or_default();
	let is_http = url.scheme() == "http";
	let is_https = url.scheme() == "https";
	let lower = hostname.to_lowercase();
	if lower.len() > "localhost".len() && lower.starts_with("localhost") && lower["localhost".len()..].bytes().all(|b| b == b'.') {
		return Err(invalid_redirect_uri(format!("redirect URI localhost must not include trailing dots: {uri}")));
	}
	let is_loopback = is_loopback_ip(hostname) || hostname == "localhost";
	if application_type == "web" {
		if is_http && is_insecure_redirect_uri_allowed(provider, &url).await {
			return Ok(());
		}
		if !is_https || is_loopback {
			return Err(invalid_redirect_uri(format!("web clients require https redirect URIs on non-loopback hosts: {uri}")));
		}
		return Ok(());
	}
	if is_https {
		if is_loopback {
			return Err(invalid_redirect_uri(format!("native clients must not use https loopback redirect URIs: {uri}")));
		}
		return Ok(());
	}
	if is_http {
		if is_exact_loopback_http_redirect_uri(uri) {
			return Ok(());
		}
		// Loopback hosts keep the exact-host rule; the callback covers others.
		if !is_loopback_host(&host_of(&url)) && is_insecure_redirect_uri_allowed(provider, &url).await {
			return Ok(());
		}
		return Err(invalid_redirect_uri(format!(
			"native clients may use http only on the exact loopback hosts localhost, 127.0.0.1, or [::1]: {uri}"
		)));
	}
	if !is_native_private_use_redirect_uri(&url) {
		return Err(invalid_redirect_uri(format!(
			"native private-use redirect URI schemes must not use a reserved scheme; they must be an authority-free reverse-domain URI or a custom-scheme URI with a host and a path: {uri}"
		)));
	}
	Ok(())
}

/// What [`check_oauth_client`] checks a client against.
#[derive(Debug, Clone, Copy, Default)]
pub struct CheckSettings<'a> {
	pub source: Option<RegistrationSource>,
	/// The discovery that owns a document registration.
	pub client_discovery_id: Option<&'a str>,
}

/// `checkOAuthClient`: whether the client's metadata holds together and
/// this server supports it.
pub async fn check_oauth_client(ctx: &Ctx, provider: &OAuthProvider, client: &Map<String, Value>, settings: CheckSettings<'_>) -> Result<()> {
	let options = provider.options();
	let is_document = settings.source == Some(RegistrationSource::ClientMetadataDocument);
	let client = apply_defaults(client, default_application_type(provider, settings.source, client))?;
	let auth_method = text(&client, "token_endpoint_auth_method").unwrap_or("client_secret_basic").to_string();
	if !supported_auth_methods(&provider.extensions(), true).contains(&auth_method) {
		return Err(invalid_metadata(format!("unsupported token_endpoint_auth_method {auth_method}")));
	}
	if client.get("dpop_bound_access_tokens").is_some_and(|v| !v.is_boolean()) {
		return Err(invalid_metadata("dpop_bound_access_tokens must be a boolean"));
	}
	let grants = list(&client, "grant_types").unwrap_or_default();
	let response_types = list(&client, "response_types");
	let application_type = client.get("application_type").filter(|v| !v.is_null());
	if application_type.is_some_and(|t| t != "web" && t != "native") {
		return Err(invalid_metadata("application_type must be web or native"));
	}
	let redirect_uris = list(&client, "redirect_uris").unwrap_or_default();
	if grants.iter().any(|g| g == "authorization_code") && redirect_uris.is_empty() {
		return Err(oauth_error("BAD_REQUEST", "invalid_redirect_uri", "Redirect URIs are required for authorization_code and implicit grant types"));
	}
	// A document may leave `application_type` out: its URIs are checked
	// against what either type allows, which is the native rule.
	let redirect_type = application_type.and_then(Value::as_str).unwrap_or(if is_document { "native" } else { "web" });
	for uri in &redirect_uris {
		validate_client_redirect_uri(provider, uri, redirect_type).await?;
	}
	for uri in list(&client, "post_logout_redirect_uris").unwrap_or_default() {
		if parse_url(&uri).is_none_or(|u| !u.username().is_empty() || u.password().is_some()) {
			return Err(invalid_redirect_uri(format!("post-logout redirect URI must be an absolute URI without credentials: {uri}")));
		}
		if !is_redirect_uri_transport_allowed(provider, &uri, false).await {
			return Err(invalid_redirect_uri(format!("{INSECURE_REDIRECT_URI_MESSAGE}: {uri}")));
		}
	}
	if is_document {
		// One document serves every server the client talks to, so it lists
		// a union of grants; one in common is enough.
		mutually_supported_grant_types(provider, &grants)?;
	} else {
		let supported = supported_grant_types(provider);
		if let Some(grant) = grants.iter().find(|g| !supported.contains(g)) {
			return Err(invalid_metadata(format!("unsupported grant_type {grant}")));
		}
	}
	let has_code_grant = grants.iter().any(|g| g == "authorization_code");
	let has_code_response = response_types.as_ref().is_some_and(|r| r.iter().any(|t| t == "code"));
	if has_code_grant && !has_code_response {
		return Err(invalid_metadata("When 'authorization_code' grant type is used, 'code' response type must be included"));
	}
	if !has_code_grant && has_code_response {
		return Err(invalid_metadata("When 'code' response type is used, 'authorization_code' grant type must be included"));
	}
	if let Some(subject_type) = client.get("subject_type").filter(|v| !v.is_null()) {
		if subject_type != "public" && subject_type != "pairwise" {
			return Err(invalid_metadata("subject_type must be \"public\" or \"pairwise\""));
		}
		let pairwise = subject_type == "pairwise";
		if pairwise && options.pairwise_secret.is_none() {
			return Err(invalid_metadata("pairwise subject_type requires server pairwiseSecret configuration"));
		}
		// The pairwise sector is the redirect host, and any app can register
		// a custom scheme with any host.
		if pairwise && redirect_uris.iter().any(|u| is_custom_scheme_with_host(u)) {
			return Err(invalid_metadata("pairwise clients cannot use custom-scheme redirect URIs that include a host"));
		}
		if pairwise && redirect_uris.len() > 1 {
			let mut hosts: Vec<String> = redirect_uris.iter().filter_map(|u| parse_url(u)).map(|u| host_of(&u)).collect();
			hosts.sort();
			hosts.dedup();
			if hosts.len() > 1 {
				return Err(invalid_metadata(
					"pairwise clients with redirect_uris on different hosts require a sector_identifier_uri, which is not yet supported. All redirect_uris must share the same host.",
				));
			}
		}
	}
	let validates_registration = matches!(settings.source, Some(RegistrationSource::Dynamic | RegistrationSource::ClientMetadataDocument));
	let allowed = if validates_registration { Some(registration_scopes(provider)) } else { options.scopes.clone() };
	if let Some(allowed) = allowed {
		for scope in text(&client, "scope").unwrap_or_default().split(' ').filter(|s| !s.is_empty()) {
			if !allowed.iter().any(|a| a == scope) {
				return Err(oauth_error("BAD_REQUEST", "invalid_scope", format!("cannot request scope {scope}")));
			}
		}
	}
	if validates_registration && client.get("require_pkce") == Some(&Value::Bool(false)) {
		return Err(invalid_metadata("pkce is required for registered clients."));
	}
	let jwks = client.get("jwks").filter(|v| better_auth::db::schema::truthy(v));
	let jwks_uri = text(&client, "jwks_uri").filter(|u| !u.is_empty());
	if jwks.is_some() && jwks_uri.is_some() {
		return Err(invalid_metadata("jwks and jwks_uri are mutually exclusive"));
	}
	if let Some(jwks_uri) = jwks_uri {
		check_jwks_uri(ctx, provider, &client, jwks_uri, is_document, settings.client_discovery_id).await?;
	}
	if let Some(jwks) = jwks {
		assert_valid_client_jwks(jwks)?;
	}
	// private_key_jwt needs keys; other methods may register keys for other
	// OIDC features.
	if auth_method == "private_key_jwt" && jwks.is_none() && jwks_uri.is_none() {
		return Err(invalid_metadata("private_key_jwt requires either jwks or jwks_uri"));
	}
	if let Some(uri) = client.get("backchannel_logout_uri") {
		check_backchannel_logout_uri(provider, uri)?;
	}
	Ok(())
}

/// The `jwks_uri` rules: HTTPS, no credentials or fragment, a public host,
/// and a trusted origin or, for a discovered client, its document's origin
/// (or one its discovery allows).
async fn check_jwks_uri(
	ctx: &Ctx,
	provider: &OAuthProvider,
	client: &Map<String, Value>,
	jwks_uri: &str,
	is_document: bool,
	discovery_id: Option<&str>,
) -> Result<()> {
	let Some(uri) = parse_url(jwks_uri) else { return Err(invalid_metadata("jwks_uri must be a valid URL")) };
	if uri.scheme() != "https" {
		return Err(invalid_metadata("jwks_uri must use HTTPS"));
	}
	if !uri.username().is_empty() || uri.password().is_some() {
		return Err(invalid_metadata("jwks_uri must not contain credentials"));
	}
	// A bare trailing `#` leaves no fragment on the parsed URL.
	if jwks_uri.contains('#') {
		return Err(invalid_metadata("jwks_uri must not include a fragment component"));
	}
	if !is_public_routable_host(uri.host_str().unwrap_or_default()) {
		return Err(invalid_metadata("jwks_uri must not point to a private or reserved address"));
	}
	if ctx.auth.is_trusted_origin(uri.as_str(), false) {
		return Ok(());
	}
	let client_id = text(client, "client_id").filter(|_| is_document);
	let document_origin = client_id.and_then(parse_url).map(|u| u.origin());
	let same_origin = document_origin.is_some_and(|origin| origin == uri.origin());
	let allowed_cross_origin = match client_id {
		Some(client_id) if !same_origin => {
			let discovery = provider.client_discoveries().into_iter().find(|d| Some(d.id()) == discovery_id);
			match discovery {
				Some(discovery) => match discovery.is_cross_origin_jwks_uri_allowed(ctx, client_id, jwks_uri).await {
					Ok(allowed) => allowed,
					Err(e) => {
						ctx.auth
							.logger
							.error_with(&format!("oauth-provider: client discovery \"{}\" isCrossOriginJwksUriAllowed failed", discovery.id()), e);
						false
					}
				},
				None => false,
			}
		}
		_ => false,
	};
	if !same_origin && !allowed_cross_origin {
		return Err(invalid_metadata("jwks_uri must belong to a trusted origin or the Client ID Metadata Document origin"));
	}
	Ok(())
}

/// The back-channel logout target: HTTPS on a public host, which the
/// server posts Logout Tokens to, so it needs the JWT plugin to sign them.
fn check_backchannel_logout_uri(provider: &OAuthProvider, value: &Value) -> Result<()> {
	if provider.options().disable_jwt_plugin {
		return Err(invalid_metadata("backchannel_logout_uri requires the jwt plugin (disableJwtPlugin must be false)"));
	}
	let raw = value.as_str().unwrap_or_default();
	let Some(url) = parse_url(raw) else { return Err(invalid_metadata("backchannel_logout_uri must be an absolute URL")) };
	// The raw value, since a bare trailing `#` leaves no parsed fragment.
	if raw.contains('#') {
		return Err(invalid_metadata("backchannel_logout_uri must not include a fragment component"));
	}
	if url.scheme() != "https" {
		return Err(invalid_metadata("backchannel_logout_uri must use https"));
	}
	if !url.username().is_empty() || url.password().is_some() {
		return Err(invalid_metadata("backchannel_logout_uri must not contain credentials"));
	}
	if !is_public_routable_host(url.host_str().unwrap_or_default()) {
		return Err(invalid_metadata("backchannel_logout_uri must not point to a private or reserved address"));
	}
	Ok(())
}

/// `assertDynamicRegistrationResourcesAllowed`.
fn assert_dynamic_resources_allowed(provider: &OAuthProvider, requested: &[String]) -> Result<()> {
	let options = provider.options();
	let allowed: Vec<&String> = options
		.client_registration_default_resources
		.iter()
		.flatten()
		.chain(options.client_registration_allowed_resources.iter().flatten())
		.collect();
	for identifier in requested {
		if !allowed.contains(&identifier) {
			return Err(oauth_error(
				"BAD_REQUEST",
				"invalid_target",
				format!("requested resource {identifier} is not allowed for client registration"),
			));
		}
	}
	Ok(())
}

/// `resolveClientRegistrationResources`: the default resources and the
/// requested ones, each of which must exist and be enabled.
async fn registration_resources(ctx: &Ctx, provider: &OAuthProvider, requested: &[String]) -> Result<Vec<String>> {
	let mut resources: Vec<String> = vec![];
	for identifier in provider.options().client_registration_default_resources.iter().flatten().chain(requested) {
		if !resources.contains(identifier) {
			resources.push(identifier.clone());
		}
	}
	for identifier in &resources {
		let Some(row) = get_resource(&ctx.auth, provider, identifier).await? else {
			return Err(oauth_error("BAD_REQUEST", "invalid_target", format!("requested resource {identifier} does not exist")));
		};
		if row.get("disabled").is_some_and(better_auth::db::schema::truthy) {
			return Err(oauth_error("BAD_REQUEST", "invalid_target", format!("requested resource {identifier} is disabled")));
		}
	}
	Ok(resources)
}

/// Client fields a metadata document sets and a refresh clears when the
/// document drops them. `subjectType` is not one: changing it changes every
/// user's `sub` for the client (OIDC Core §8).
const METADATA_DOCUMENT_CLIENT_FIELDS: [&str; 14] = [
	"name",
	"uri",
	"icon",
	"tos",
	"policy",
	"contacts",
	"jwks",
	"jwksUri",
	"softwareId",
	"softwareVersion",
	"softwareStatement",
	"postLogoutRedirectUris",
	"responseTypes",
	"dpopBoundAccessTokens",
];

/// The value a refresh writes for a document field the document left out:
/// a list column is emptied, since some adapters keep lists non-nullable.
fn cleared_document_field(field: &str) -> Value {
	let is_list = crate::schema::base()[crate::schema::CLIENT].fields.get(field).is_some_and(|f| f.kind.is("string[]"));
	if is_list { json!([]) } else { Value::Null }
}

/// `persistOAuthClientRegistration`: normalizes, checks and stores one
/// registration and its resource links, in one transaction. Authorization
/// and ownership are the caller's.
async fn persist(ctx: &mut Ctx, provider: &OAuthProvider, input: Registration) -> std::result::Result<RegistrationResult, Collision> {
	let plain = |cause: Error| Collision { resource_id: None, cause };
	let options = provider.options();
	let source = input.source;
	let is_dynamic = source == RegistrationSource::Dynamic;
	let is_document = source == RegistrationSource::ClientMetadataDocument;
	let mut metadata = input.metadata.clone();
	if is_dynamic && !text(&metadata, "scope").is_some_and(|s| !s.is_empty()) {
		let defaults = options.client_registration_default_scopes.as_ref().or(options.scopes.as_ref());
		set(&mut metadata, "scope", defaults.map(|d| json!(d.join(" "))));
	}
	let body = apply_defaults(&metadata, default_application_type(provider, Some(source), &metadata)).map_err(plain)?;
	let auth_method = text(&body, "token_endpoint_auth_method");
	let is_public = auth_method == Some("none");
	let is_private_key_jwt = auth_method == Some("private_key_jwt");
	let is_extension_method = is_extension_auth_method(provider, auth_method);
	let settings = CheckSettings { source: Some(source), client_discovery_id: input.client_discovery_id.as_deref() };
	check_oauth_client(ctx, provider, &body, settings).await.map_err(plain)?;

	let client_id = match &input.client_id {
		Some(id) => id.clone(),
		None => match &options.generate_client_id {
			Some(generate) => match generate.call(vec![]).await.map_err(plain)? {
				Value::Null => random_letters(32),
				id => better_auth::js::string(&id),
			},
			None => random_letters(32),
		},
	};
	let client_secret =
		if is_public || is_private_key_jwt || is_extension_method { None } else { Some(generate_client_secret(provider).await.map_err(plain)?) };
	let stored_secret = match &client_secret {
		Some(secret) => Some(store_client_secret(ctx, provider, secret).await.map_err(plain)?),
		None => None,
	};
	let pkce_optional = is_dynamic && !is_public && options.client_registration_require_pkce == Some(false);
	let require_pkce = body.get("require_pkce").filter(|v| !v.is_null()).cloned().or(pkce_optional.then_some(Value::Bool(false)));

	let iat = better_auth::runtime::now_ms().div_euclid(1000);
	let mut persistable = body.clone();
	if is_dynamic || is_document {
		persistable.insert("scope".into(), json!(registration_scopes(provider).join(" ")));
	}
	better_auth::db::take(&mut persistable, "resources");
	let (user_id, reference_id) = if is_document { (None, None) } else { (input.user_id.clone(), input.reference_id.clone()) };
	persistable.insert("redirect_uris".into(), body.get("redirect_uris").cloned().unwrap_or_else(|| json!([])));
	better_auth::db::take(&mut persistable, "disabled");
	let expires_at = match (&stored_secret, &options.client_registration_client_secret_expiration) {
		(None, _) => None,
		(Some(_), Some(expiration)) if is_dynamic => Some(json!(better_auth::plugins::jwt::to_exp_jwt(expiration, iat).map_err(plain)?)),
		(Some(_), _) => Some(json!(0)),
	};
	set(&mut persistable, "client_secret_expires_at", expires_at);
	persistable.insert("client_id".into(), json!(client_id));
	set(&mut persistable, "client_secret", stored_secret.clone().map(Value::String));
	persistable.insert("client_id_issued_at".into(), json!(iat));
	set(&mut persistable, "require_pkce", require_pkce);
	set(&mut persistable, "user_id", user_id.filter(|_| reference_id.is_none()).map(Value::String));
	set(&mut persistable, "reference_id", reference_id.map(Value::String));
	let mut schema = oauth_to_schema(&persistable);
	let ceiling = if source == RegistrationSource::Managed { input.client_credentials_scopes.clone() } else { vec![] };
	schema.insert("clientCredentialsScopes".into(), json!(ceiling));
	schema.insert("clientDiscoveryId".into(), if is_document { json!(input.client_discovery_id) } else { Value::Null });
	if is_document && !has_value(&body, "application_type") {
		schema.insert("applicationType".into(), Value::Null);
	}
	let requested = if is_document { vec![] } else { input.requested_resources.clone() };
	if is_dynamic {
		assert_dynamic_resources_allowed(provider, &requested).map_err(plain)?;
	}
	let resources = registration_resources(ctx, provider, &requested).await.map_err(plain)?;

	let existing = input.existing_client.clone().filter(|_| is_document);
	let discovery_id = input.client_discovery_id.clone().filter(|_| is_document);
	let (client_model, link_model) = (provider.model(CLIENT), provider.model(CLIENT_RESOURCE));
	let collision: Mutex<Option<Collision>> = Mutex::new(None);
	let scope = ctx.scope().clone();
	let stored = scope
		.transaction(|scope| {
			let collision = &collision;
			let client_id = client_id.clone();
			let resources = resources.clone();
			async move {
				let db = scope.adapter();
				let (client, created) = match existing {
					Some(existing) => {
						// The server's own fields (disabled, consent and logout
						// settings, the scope ceiling) may change during the
						// refresh's fetch, so the refresh leaves them be.
						let mut refreshed = schema;
						for owned in ["clientCredentialsScopes", "disabled", "skipConsent", "enableEndSession"] {
							better_auth::db::take(&mut refreshed, owned);
						}
						for field in METADATA_DOCUMENT_CLIENT_FIELDS {
							let value = refreshed.get(field).filter(|v| !v.is_null()).cloned().unwrap_or_else(|| cleared_document_field(field));
							refreshed.insert(field.into(), value);
						}
						refreshed.insert("createdAt".into(), existing.get("createdAt").cloned().unwrap_or(Value::Null));
						refreshed.insert("updatedAt".into(), json!(iso_at(iat)));
						let by_owner = [
							Where::eq("clientId", client_id.as_str()),
							Where::eq("clientDiscoveryId", discovery_id.clone().map_or(Value::Null, Value::String)),
						];
						let updated = db.update(&client_model, &by_owner, refreshed).await?;
						let Some(updated) = updated else { return Err(oauth_error("BAD_REQUEST", "invalid_client", "client no longer exists")) };
						(updated, false)
					}
					None => {
						let mut data = schema;
						data.insert("createdAt".into(), json!(iso_at(iat)));
						data.insert("updatedAt".into(), json!(iso_at(iat)));
						match db.create(&client_model, data, false).await {
							Ok(client) => (client, true),
							Err(e) if is_document && better_auth::db::is_unique_violation(&e) => {
								*collision.lock().unwrap() = Some(Collision { resource_id: None, cause: e.clone() });
								return Err(e);
							}
							Err(e) => return Err(e),
						}
					}
				};
				let linked: Vec<String> = if resources.is_empty() {
					vec![]
				} else {
					let query = better_auth::db::FindMany {
						model: link_model.clone(),
						r#where: vec![Where::eq("clientId", client_id.as_str())],
						..Default::default()
					};
					db.find_many(query).await?.iter().filter_map(|l| l.get("resourceId").and_then(Value::as_str).map(String::from)).collect()
				};
				let now = better_auth::time::now_iso();
				for resource_id in resources.iter().filter(|r| !linked.contains(r)) {
					let link = json!({ "clientId": client_id, "resourceId": resource_id, "createdAt": now });
					if let Err(e) = db.create(&link_model, link.as_object().cloned().unwrap_or_default(), false).await {
						if is_document && better_auth::db::is_unique_violation(&e) {
							*collision.lock().unwrap() = Some(Collision { resource_id: Some(resource_id.clone()), cause: e.clone() });
						}
						return Err(e);
					}
				}
				Ok((client, created))
			}
		})
		.await;
	match stored {
		Ok((client, created)) => Ok(RegistrationResult { client, client_secret, resources, created }),
		Err(e) => Err(collision.into_inner().unwrap().unwrap_or(Collision { resource_id: None, cause: e })),
	}
}

/// `persistOAuthClientRegistration` for a registration that cannot collide.
async fn persist_registration(ctx: &mut Ctx, provider: &OAuthProvider, input: Registration) -> Result<RegistrationResult> {
	persist(ctx, provider, input).await.map_err(|c| c.cause)
}

/// `createOAuthClientRegistrationResponse`: the stored client in its wire
/// form, with the secret as issued.
fn registration_response(result: &RegistrationResult, provider: &OAuthProvider) -> Result<Map<String, Value>> {
	let mut client = result.client.clone();
	let prefix = provider.options().prefix.client_secret.clone().unwrap_or_default();
	set(&mut client, "clientSecret", result.client_secret.as_ref().map(|s| json!(format!("{prefix}{s}"))));
	let mut response = schema_to_oauth(&client)?;
	if !result.resources.is_empty() {
		response.insert("resources".into(), json!(result.resources));
	}
	Ok(response)
}

/// The administrative form adds the client credentials scope ceiling.
fn administrative_response(result: &RegistrationResult, provider: &OAuthProvider) -> Result<Map<String, Value>> {
	let mut response = registration_response(result, provider)?;
	let ceiling = result.client.get("clientCredentialsScopes").filter(|v| v.is_array()).cloned().unwrap_or_else(|| json!([]));
	response.insert("client_credentials_scopes".into(), ceiling);
	Ok(response)
}

/// `POST /oauth2/register`.
pub async fn register_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let options = provider.options();
	let body = ctx.body.as_object().cloned().unwrap_or_default();
	if !options.allow_dynamic_client_registration {
		return Err(oauth_error("FORBIDDEN", "access_denied", "Client registration is disabled"));
	}
	// The session first: with the bearer plugin a valid bearer token is a
	// session. Only without one is a Bearer value an initial access token.
	let session = ctx.session_from_ctx(false, false).await?;
	let token = match &session {
		Some(_) => None,
		None => initial_access_token::authorize(ctx, provider, &body).await?,
	};
	if session.is_none() && token.is_none() && !options.allow_unauthenticated_client_registration {
		// No credentials at all: a bare RFC 6750 §3.1 challenge.
		let mut e = ApiError::new("UNAUTHORIZED", Some(json!({ "error_description": "Authentication required for client registration" })));
		e.headers = challenge_headers("Bearer");
		e.headers.extend(no_store_headers());
		return Err(e.into());
	}
	// RFC 7591 §3.2.1: the server may replace requested metadata, so it
	// registers the grants it supports rather than refusing the request.
	let requested_grants = list(&body, "grant_types");
	let grants = match &requested_grants {
		Some(g) if !g.is_empty() => Some(mutually_supported_grant_types(provider, g)?),
		other => other.clone(),
	};
	let dropped_code = requested_grants.as_ref().is_some_and(|g| g.iter().any(|g| g == "authorization_code"))
		&& !grants.as_ref().is_some_and(|g| g.iter().any(|g| g == "authorization_code"));
	let mut metadata = body.clone();
	set(&mut metadata, "grant_types", grants.map(|g| json!(g)));
	// `code` goes with `authorization_code`: the defaults derive the response
	// types from the grants instead.
	if dropped_code {
		better_auth::db::take(&mut metadata, "response_types");
	}
	if session.is_none() && token.is_none() && list(&metadata, "grant_types").is_some_and(|g| g.iter().any(|g| g == "client_credentials")) {
		return Err(invalid_metadata("client_credentials grant requires authenticated registration"));
	}
	let requested_resources: Vec<String> = body
		.get("resources")
		.and_then(Value::as_array)
		.into_iter()
		.flatten()
		.filter_map(Value::as_str)
		.filter(|s| !s.is_empty())
		.map(String::from)
		.collect();
	if let Some(session) = &session {
		assert_client_privileges(ctx, provider, Some(session), ClientAction::Create, None).await?;
	}
	let reference_id = match (token.and_then(|t| t.reference_id), &session) {
		(Some(reference), _) => Some(reference),
		(None, Some(session)) => client_reference(provider, session).await?,
		(None, None) => None,
	};
	let user_id = session.as_ref().filter(|_| reference_id.is_none()).and_then(|s| s.session.get("userId").and_then(Value::as_str).map(String::from));
	let registration = Registration {
		metadata,
		source: RegistrationSource::Dynamic,
		user_id,
		reference_id,
		client_id: None,
		requested_resources,
		client_credentials_scopes: vec![],
		client_discovery_id: None,
		existing_client: None,
	};
	let result = persist_registration(ctx, provider, registration).await?;
	ctx.status = Some(201);
	ctx.json(Value::Object(registration_response(&result, provider)?))
}

/// `createOAuthClientEndpoint`: a client a signed-in user (or, with
/// `admin`, the server) creates.
pub async fn create_oauth_client_endpoint(ctx: &mut Ctx, admin: bool) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let session = ctx.session_from_ctx(false, false).await?;
	assert_client_privileges(ctx, provider, session.as_ref(), ClientAction::Create, None).await?;
	let Some(session) = session else { return Err(ApiError::new("UNAUTHORIZED", None).into()) };
	let reference_id = client_reference(provider, &session).await?;
	let mut metadata = ctx.body.as_object().cloned().unwrap_or_default();
	let raw_ceiling = better_auth::db::take(&mut metadata, "client_credentials_scopes");
	let ceiling = if admin {
		normalize_client_credentials_scopes(raw_ceiling.as_ref().and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str))
	} else {
		vec![]
	};
	let grants = registration_grant_types(&metadata)?;
	validate_client_credentials_scopes(provider, &ceiling, &grants, text(&metadata, "token_endpoint_auth_method"))?;
	if !ceiling.is_empty() {
		assert_client_privileges(ctx, provider, Some(&session), ClientAction::ConfigureClientCredentialsScopes, None).await?;
	}
	let requested = if admin { list(&metadata, "resources") } else { None };
	let mut seen: Vec<&String> = vec![];
	for identifier in requested.iter().flatten() {
		if !seen.contains(&identifier) {
			seen.push(identifier);
			assert_resource_privileges(ctx, provider, Some(&session), ResourceAction::Link, Some(identifier)).await?;
		}
	}
	let user_id = reference_id.is_none().then(|| session.session.get("userId").and_then(Value::as_str).map(String::from)).flatten();
	let registration = Registration {
		metadata,
		source: RegistrationSource::Managed,
		user_id,
		reference_id,
		client_id: None,
		requested_resources: requested.unwrap_or_default(),
		client_credentials_scopes: ceiling,
		client_discovery_id: None,
		existing_client: None,
	};
	let result = persist_registration(ctx, provider, registration).await?;
	let response = if admin { administrative_response(&result, provider)? } else { registration_response(&result, provider)? };
	ctx.status = Some(201);
	ctx.json(Value::Object(response))
}

/// `RegisterClientMetadataDocumentInput`.
#[derive(Debug, Clone)]
pub struct ClientMetadataDocument {
	/// The validated document, in its RFC 7591 form.
	pub metadata: Map<String, Value>,
	pub client_id: String,
	pub client_discovery_id: String,
	/// The stored client the document refreshes.
	pub existing_client: Option<Record>,
}

/// `registerClientMetadataDocument`: creates or refreshes the client a
/// verified Client ID Metadata Document describes. It never issues a
/// secret, keeps the server's own settings on a refresh, and links the
/// default resources in the same transaction.
pub async fn register_client_metadata_document(
	ctx: &mut Ctx,
	provider: &OAuthProvider,
	document: ClientMetadataDocument,
) -> Result<RegistrationResult> {
	if let Some(existing) = &document.existing_client
		&& existing.get("clientDiscoveryId").and_then(Value::as_str) != Some(document.client_discovery_id.as_str())
	{
		return Err(oauth_error("BAD_REQUEST", "invalid_client", "client_id is already owned by a different registration source"));
	}
	if document.metadata.contains_key("backchannel_logout_uri") || document.metadata.contains_key("backchannel_logout_session_required") {
		return Err(invalid_metadata("Client ID Metadata Documents cannot register a back-channel logout target"));
	}
	let method = text(&document.metadata, "token_endpoint_auth_method").unwrap_or("none");
	if method != "none" && method != "private_key_jwt" {
		return Err(invalid_metadata("Client ID Metadata Document clients cannot use a shared secret"));
	}
	let mut metadata = document.metadata.clone();
	metadata.insert("token_endpoint_auth_method".into(), json!(method));
	better_auth::db::take(&mut metadata, "client_secret");
	better_auth::db::take(&mut metadata, "client_secret_expires_at");
	let registration = |existing_client: Option<Record>| Registration {
		metadata: metadata.clone(),
		source: RegistrationSource::ClientMetadataDocument,
		user_id: None,
		reference_id: None,
		client_id: Some(document.client_id.clone()),
		requested_resources: vec![],
		client_credentials_scopes: vec![],
		client_discovery_id: Some(document.client_discovery_id.clone()),
		existing_client,
	};
	let collision = match persist(ctx, provider, registration(document.existing_client.clone())).await {
		Ok(result) => return Ok(result),
		Err(collision) => collision,
	};
	// Another request registered the client first: refresh what it stored,
	// if it is this discovery's.
	let db = ctx.scope().adapter().clone();
	let current = db.find_one(&provider.model(CLIENT), &[Where::eq("clientId", document.client_id.as_str())], None).await?;
	let Some(current) = current.filter(|c| c.get("clientDiscoveryId").and_then(Value::as_str) == Some(document.client_discovery_id.as_str())) else {
		return Err(collision.cause);
	};
	if let Some(resource_id) = &collision.resource_id {
		let link = [Where::eq("clientId", document.client_id.as_str()), Where::eq("resourceId", resource_id.as_str())];
		if db.find_one(&provider.model(CLIENT_RESOURCE), &link, None).await?.is_none() {
			return Err(collision.cause);
		}
	}
	persist(ctx, provider, registration(Some(current))).await.map_err(|c| c.cause)
}

/// `oauthToSchema`: RFC 7591 metadata as an `oauthClient` row. Absent
/// fields stay absent.
pub fn oauth_to_schema(input: &Map<String, Value>) -> Record {
	let mut out = Record::new();
	let copy = |out: &mut Record, from: &str, to: &str| {
		if let Some(value) = input.get(from) {
			out.insert(to.into(), value.clone());
		}
	};
	copy(&mut out, "client_id", "clientId");
	copy(&mut out, "client_secret", "clientSecret");
	copy(&mut out, "disabled", "disabled");
	if let Some(scope) = input.get("scope").and_then(Value::as_str) {
		out.insert("scopes".into(), json!(scope.split(' ').collect::<Vec<_>>()));
	}
	copy(&mut out, "user_id", "userId");
	if let Some(issued_at) = input.get("client_id_issued_at").and_then(Value::as_f64).filter(|t| *t != 0.0) {
		out.insert("createdAt".into(), json!(iso_at(issued_at as i64)));
	}
	let expires_at = input.get("client_secret_expires_at").filter(|v| better_auth::db::schema::truthy(v)).and_then(|v| match v {
		Value::Number(n) => n.as_f64(),
		Value::String(s) => s.trim().parse::<f64>().ok(),
		_ => None,
	});
	if let Some(expires_at) = expires_at {
		out.insert("expiresAt".into(), json!(iso_at(expires_at as i64)));
	}
	for (from, to) in [
		("client_name", "name"),
		("client_uri", "uri"),
		("logo_uri", "icon"),
		("contacts", "contacts"),
		("tos_uri", "tos"),
		("policy_uri", "policy"),
		("software_id", "softwareId"),
		("software_version", "softwareVersion"),
		("software_statement", "softwareStatement"),
		("redirect_uris", "redirectUris"),
		("post_logout_redirect_uris", "postLogoutRedirectUris"),
		("backchannel_logout_uri", "backchannelLogoutUri"),
		("backchannel_logout_session_required", "backchannelLogoutSessionRequired"),
		("token_endpoint_auth_method", "tokenEndpointAuthMethod"),
		("grant_types", "grantTypes"),
		("response_types", "responseTypes"),
	] {
		copy(&mut out, from, to);
	}
	if let Some(jwks) = input.get("jwks").filter(|v| better_auth::db::schema::truthy(v)) {
		out.insert("jwks".into(), json!(jwks.to_string()));
	}
	for (from, to) in [
		("jwks_uri", "jwksUri"),
		("application_type", "applicationType"),
		("skip_consent", "skipConsent"),
		("enable_end_session", "enableEndSession"),
		("require_pkce", "requirePKCE"),
		("dpop_bound_access_tokens", "dpopBoundAccessTokens"),
		("subject_type", "subjectType"),
		("reference_id", "referenceId"),
	] {
		copy(&mut out, from, to);
	}
	let metadata = strip_reserved(Some(input.get("metadata").and_then(Value::as_object).cloned().unwrap_or_default()));
	if let Some(metadata) = metadata.filter(|m| !m.is_empty()) {
		out.insert("metadata".into(), Value::Object(metadata));
	}
	out
}

/// `schemaToOAuth`: an `oauthClient` row in its RFC 7591 form.
pub fn schema_to_oauth(client: &Record) -> Result<Map<String, Value>> {
	let present = |key: &str| client.get(key).filter(|v| !v.is_null()).cloned();
	let mut out = strip_reserved(parse_client_metadata(client.get("metadata"))?).unwrap_or_default();
	let mut put = |key: &str, value: Option<Value>| match value {
		Some(value) => {
			out.insert(key.into(), value);
		}
		None => {
			better_auth::db::take(&mut out, key);
		}
	};
	let has_secret = client.get("clientSecret").is_some_and(better_auth::db::schema::truthy);
	put("client_id", present("clientId"));
	put("client_secret", present("clientSecret"));
	put("client_secret_expires_at", has_secret.then(|| json!(epoch_seconds(client.get("expiresAt")).unwrap_or(0))));
	let scopes = present("scopes").and_then(|s| s.as_array().map(|a| json!(a.iter().map(better_auth::js::string).collect::<Vec<_>>().join(" "))));
	put("scope", scopes);
	put("user_id", present("userId"));
	put("client_id_issued_at", epoch_seconds(client.get("createdAt")).map(|t| json!(t)));
	put("client_name", present("name"));
	put("client_uri", present("uri"));
	put("logo_uri", present("icon"));
	put("contacts", present("contacts"));
	put("tos_uri", present("tos"));
	put("policy_uri", present("policy"));
	let jwks = match present("jwks").filter(better_auth::db::schema::truthy) {
		Some(Value::String(text)) => Some(serde_json::from_str::<Value>(&text)?),
		other => other,
	};
	put("jwks", jwks);
	put("jwks_uri", present("jwksUri"));
	put("software_id", present("softwareId"));
	put("software_version", present("softwareVersion"));
	put("software_statement", present("softwareStatement"));
	put("redirect_uris", Some(present("redirectUris").unwrap_or_else(|| json!([]))));
	put("post_logout_redirect_uris", present("postLogoutRedirectUris"));
	put("backchannel_logout_uri", present("backchannelLogoutUri"));
	put("backchannel_logout_session_required", present("backchannelLogoutSessionRequired"));
	put("token_endpoint_auth_method", present("tokenEndpointAuthMethod"));
	put("grant_types", present("grantTypes"));
	put("response_types", present("responseTypes"));
	put("application_type", present("applicationType"));
	put("disabled", present("disabled"));
	put("skip_consent", present("skipConsent"));
	put("enable_end_session", present("enableEndSession"));
	put("require_pkce", present("requirePKCE"));
	put("dpop_bound_access_tokens", present("dpopBoundAccessTokens"));
	put("subject_type", present("subjectType"));
	put("reference_id", present("referenceId"));
	Ok(out)
}
