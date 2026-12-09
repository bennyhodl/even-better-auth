//! What companion plugins add to the provider, `extensions.ts` upstream: an
//! [`Extension`] in `options.extensions`, or registered from a plugin's
//! `init` with [`extend_oauth_provider`].
//!
//! An extension handles token grants and client authentication methods of
//! its own, adds discovery metadata and token claims, and resolves client
//! ids the provider did not register itself (a Client ID Metadata
//! Document, say).

use std::sync::Arc;

use better_auth::api::Ctx;
use better_auth::context::AuthContext;
use better_auth::db::Record;
use better_auth::oauth2::client_assertion::CLIENT_ASSERTION_TYPE;
use better_auth::runtime::{MaybeSend, MaybeSync};
use better_auth::{Callback, Error, Result};
use indexmap::IndexMap;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::OAuthProvider;
use crate::types::Options;
use crate::utils::oauth_error;

const DEFAULT_GRANT_TYPES: [&str; 3] = ["authorization_code", "client_credentials", "refresh_token"];
const BUILT_IN_CONFIDENTIAL_AUTH_METHODS: [&str; 3] = ["client_secret_basic", "client_secret_post", "private_key_jwt"];

/// Which discovery document metadata is being built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataKind {
	AuthorizationServer,
	OpenIdConfiguration,
}

impl MetadataKind {
	pub fn as_str(self) -> &'static str {
		match self {
			MetadataKind::AuthorizationServer => "oauth-authorization-server",
			MetadataKind::OpenIdConfiguration => "openid-configuration",
		}
	}
}

/// `OAuthMetadataExtensionInput`.
pub struct MetadataInput<'a> {
	pub auth: &'a AuthContext,
	pub options: &'a Options,
	pub kind: MetadataKind,
	/// The document the provider built, before any extension.
	pub document: &'a Map<String, Value>,
}

/// A client authentication method an extension handles: assertions of
/// `assertion_types` (default: the method's name) at the token endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAuthenticationMethod {
	pub method: String,
	pub assertion_types: Option<Vec<String>>,
}

impl ClientAuthenticationMethod {
	pub fn assertion_types(&self) -> Vec<String> {
		self.assertion_types.clone().unwrap_or_else(|| vec![self.method.clone()])
	}
}

/// `ClientDiscovery`: resolves client ids the provider did not register
/// itself.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait ClientDiscovery: MaybeSend + MaybeSync {
	/// Stored on the clients it resolves (`clientDiscoveryId`).
	fn id(&self) -> &str;
	/// Whether `client_id` is one this discovery resolves.
	async fn matches(&self, client_id: &str) -> Result<bool>;
	/// The client for `client_id`, given its stored row if there is one.
	async fn resolve(&self, ctx: &mut Ctx, client_id: &str, existing: Option<Record>) -> Result<Option<Record>>;
	/// Whether the client's `jwks_uri` may be on an origin the default rule
	/// refuses.
	async fn is_cross_origin_jwks_uri_allowed(&self, _ctx: &Ctx, _client_id: &str, _jwks_uri: &str) -> Result<bool> {
		Ok(false)
	}
	/// Seconds a key set fetched for one of its clients may be used past
	/// its freshness when a refetch fails.
	fn jwks_stale_if_error(&self) -> Option<f64> {
		None
	}
	/// Fields it adds to the discovery documents.
	fn discovery_metadata(&self) -> Map<String, Value> {
		Map::new()
	}
	/// `fetchClientMetadataResource`: how its clients' `jwks_uri` is
	/// fetched. A discovered client's keys are fetched only through it, so a
	/// discovery without one cannot serve `private_key_jwt` from a URL.
	fn fetches_metadata_resources(&self) -> bool {
		false
	}
	async fn fetch_metadata_resource(&self, _request: &MetadataRequest) -> Result<MetadataResource> {
		Err(Error::internal("client discovery does not provide a metadata resource transport"))
	}
}

/// A `GET` of a resource a client's metadata names (its metadata document,
/// its `jwks_uri`), as the provider hands it to a discovery's transport.
#[derive(Debug, Clone)]
pub struct MetadataRequest {
	pub url: String,
	/// Lowercase names: `accept`, and a document's conditional validators.
	pub headers: Vec<(String, String)>,
	/// The transport gives up after this long. A timeout after it reached
	/// the host carries the code `ERR_CIMD_REQUEST_ABORTED`, which makes it
	/// transient.
	pub timeout_ms: u64,
	/// The transport stops reading a body once it is longer than this; the
	/// caller refuses a body that is.
	pub max_body_bytes: usize,
}

impl MetadataRequest {
	/// A `GET` of JSON at `url`.
	pub fn json(url: &str, timeout_ms: u64, max_body_bytes: usize) -> Self {
		MetadataRequest { url: url.to_string(), headers: vec![("accept".into(), "application/json".into())], timeout_ms, max_body_bytes }
	}
}

/// A host's `fetchClientMetadataResource(url, init)`, which resolves a
/// `Response`; it reaches us as `{"$response": { status, headers, body,
/// redirected }}`. Redirects are left to the caller (`redirect: "manual"`).
pub async fn host_metadata_fetch(fetch: &Callback, request: &MetadataRequest) -> Result<MetadataResource> {
	let headers: Map<String, Value> = request.headers.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
	// The host's transport honors the deadline through an abort signal.
	let init = json!({ "headers": headers, "redirect": "manual", "signal": { "$signal": { "timeoutMs": request.timeout_ms } } });
	let out = fetch.call(vec![json!(request.url), init]).await?;
	let response = out.get("$response").ok_or_else(|| Error::internal("fetchClientMetadataResource did not resolve a Response"))?;
	let headers = response
		.get("headers")
		.and_then(Value::as_array)
		.map(|pairs| pairs.iter().filter_map(|p| Some((p.get(0)?.as_str()?.to_string(), p.get(1)?.as_str()?.to_string()))).collect())
		.unwrap_or_default();
	Ok(MetadataResource {
		status: response.get("status").and_then(Value::as_u64).unwrap_or(0) as u16,
		headers,
		body: response.get("body").and_then(Value::as_str).unwrap_or_default().as_bytes().to_vec(),
		redirected: response.get("redirected").and_then(Value::as_bool).unwrap_or(false),
	})
}

/// A response to a metadata resource fetch, as `fetch` resolves it.
#[derive(Debug, Clone, Default)]
pub struct MetadataResource {
	pub status: u16,
	pub headers: Vec<(String, String)>,
	pub body: Vec<u8>,
	pub redirected: bool,
}

impl MetadataResource {
	pub fn header(&self, name: &str) -> Option<&str> {
		self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
	}
}

/// What a client authentication strategy is given:
/// `OAuthClientAuthenticationInput`.
pub struct ClientAuthenticationInput<'a> {
	pub assertion: &'a str,
	pub assertion_type: &'a str,
	pub client_id: Option<&'a str>,
	/// The endpoint the assertion was presented to; the strategy binds the
	/// assertion to it.
	pub expected_audience: Option<&'a str>,
}

/// `OAuthClientAuthenticationResult`.
#[derive(Debug, Clone)]
pub struct ClientAuthenticationResult {
	pub client_id: String,
	/// A sender constraint the strategy proved (`cnf`).
	pub confirmation: Option<Value>,
}

/// What a claim contributor is given: `OAuthClaimExtensionInput`.
pub struct ClaimInput<'a> {
	pub user: Option<&'a Record>,
	pub client: &'a Record,
	pub scopes: &'a [String],
	/// `None` at introspection, which re-derives access token claims.
	pub grant_type: Option<&'a str>,
	pub reference_id: Option<&'a str>,
	pub session_id: Option<&'a str>,
	pub resources: Option<&'a [String]>,
	pub metadata: Option<&'a Map<String, Value>>,
}

/// What a UserInfo claim contributor is given:
/// `OAuthUserInfoExtensionInput`.
pub struct UserInfoClaimInput<'a> {
	pub user: &'a Record,
	pub scopes: &'a [String],
	pub jwt: &'a Map<String, Value>,
	pub client: Option<&'a Record>,
	pub requested_claims: &'a [String],
}

/// `OAuthProviderExtension`.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait Extension: MaybeSend + MaybeSync {
	/// The token grant types (absolute URIs) it handles.
	fn grant_types(&self) -> Vec<String> {
		vec![]
	}
	/// The client authentication methods it handles.
	fn client_authentication(&self) -> Vec<ClientAuthenticationMethod> {
		vec![]
	}
	/// Fields to add to a discovery document. The provider keeps every key
	/// it wrote, and the first extension to add a key keeps it.
	async fn metadata(&self, _input: &MetadataInput<'_>) -> Result<Map<String, Value>> {
		Ok(Map::new())
	}
	/// Its client-id discovery sources.
	fn client_discovery(&self) -> Vec<Arc<dyn ClientDiscovery>> {
		vec![]
	}
	/// Answers a token request of one of its [`grant_types`](Self::grant_types)
	/// with the token response. It authenticates the client and issues
	/// tokens through [`ProviderApi`](crate::ProviderApi), bound to the
	/// grant.
	async fn grant(&self, grant_type: &str, _ctx: &mut Ctx) -> Result<Value> {
		Err(oauth_error("BAD_REQUEST", "unsupported_grant_type", format!("unsupported grant_type {grant_type}")))
	}
	/// Verifies an assertion of one of its client authentication methods
	/// and names the client it proves. It binds the assertion to the
	/// expected audience, bounds its lifetime and refuses a replay
	/// ([`consume_client_assertion`](crate::consume_client_assertion)).
	async fn authenticate_client(&self, method: &str, _ctx: &mut Ctx, _input: ClientAuthenticationInput<'_>) -> Result<ClientAuthenticationResult> {
		Err(Error::internal(format!("client authentication method {method} is not implemented")))
	}
	/// Claims to add to an access token. `None` contributes nothing.
	async fn access_token_claims(&self, _ctx: &mut Ctx, _input: &ClaimInput<'_>) -> Result<Option<Map<String, Value>>> {
		Ok(None)
	}
	/// Claims to add to an ID token.
	async fn id_token_claims(&self, _ctx: &mut Ctx, _input: &ClaimInput<'_>) -> Result<Option<Map<String, Value>>> {
		Ok(None)
	}
	/// Whether it adds UserInfo claims, so UserInfo loads the client only
	/// when one does.
	fn has_user_info_claims(&self) -> bool {
		false
	}
	/// Claims to add to a UserInfo response.
	async fn user_info_claims(&self, _ctx: &mut Ctx, _input: &UserInfoClaimInput<'_>) -> Result<Option<Map<String, Value>>> {
		Ok(None)
	}
}

/// `options.extensions`.
#[derive(Clone, Default)]
pub struct Extensions(pub Vec<Arc<dyn Extension>>);

impl std::fmt::Debug for Extensions {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "Extensions({})", self.0.len())
	}
}

/// A host's extensions arrive as objects whose functions are handles.
impl<'de> Deserialize<'de> for Extensions {
	fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
		let hosts = Vec::<HostExtension>::deserialize(d)?;
		Ok(Extensions(hosts.into_iter().map(|h| Arc::new(h) as Arc<dyn Extension>).collect()))
	}
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany<T> {
	One(T),
	Many(Vec<T>),
}

/// A host's `OAuthProviderExtension`.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct HostExtension {
	grants: IndexMap<String, Callback>,
	client_authentication: IndexMap<String, HostStrategy>,
	metadata: Option<Callback>,
	claims: HostClaims,
	#[serde(deserialize_with = "host_discoveries")]
	client_discovery: Vec<Arc<dyn ClientDiscovery>>,
}

/// A host's `OAuthClientAuthenticationStrategy`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HostStrategy {
	#[serde(default)]
	assertion_types: Option<Vec<String>>,
	authenticate: Callback,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct HostClaims {
	access_token: Option<Callback>,
	id_token: Option<Callback>,
	user_info: Option<Callback>,
}

fn host_discoveries<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Vec<Arc<dyn ClientDiscovery>>, D::Error> {
	let discoveries = match Option::<OneOrMany<HostClientDiscovery>>::deserialize(d)? {
		None => vec![],
		Some(OneOrMany::One(one)) => vec![one],
		Some(OneOrMany::Many(many)) => many,
	};
	Ok(discoveries.into_iter().map(|d| Arc::new(d) as Arc<dyn ClientDiscovery>).collect())
}

/// A claim contributor's answer: an object, or nothing.
fn claims_of(value: Value) -> Option<Map<String, Value>> {
	match value {
		Value::Object(claims) => Some(claims),
		_ => None,
	}
}

fn claim_input_json(ctx: &Ctx, input: &ClaimInput<'_>) -> Value {
	json!({
		"ctx": ctx.view(),
		"user": input.user,
		"client": input.client,
		"scopes": input.scopes,
		"grantType": input.grant_type,
		"referenceId": input.reference_id,
		"sessionId": input.session_id,
		"resources": input.resources,
		"metadata": input.metadata,
	})
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Extension for HostExtension {
	fn grant_types(&self) -> Vec<String> {
		self.grants.keys().cloned().collect()
	}
	fn client_authentication(&self) -> Vec<ClientAuthenticationMethod> {
		self.client_authentication
			.iter()
			.map(|(method, strategy)| ClientAuthenticationMethod { method: method.clone(), assertion_types: strategy.assertion_types.clone() })
			.collect()
	}
	async fn metadata(&self, input: &MetadataInput<'_>) -> Result<Map<String, Value>> {
		let Some(metadata) = &self.metadata else { return Ok(Map::new()) };
		let arg = json!({ "type": input.kind.as_str(), "document": input.document });
		Ok(metadata.call(vec![arg]).await?.as_object().cloned().unwrap_or_default())
	}
	fn client_discovery(&self) -> Vec<Arc<dyn ClientDiscovery>> {
		self.client_discovery.clone()
	}
	async fn grant(&self, grant_type: &str, ctx: &mut Ctx) -> Result<Value> {
		let Some(handler) = self.grants.get(grant_type) else {
			return Err(oauth_error("BAD_REQUEST", "unsupported_grant_type", format!("unsupported grant_type {grant_type}")));
		};
		// The provider's functions are lent while the handler runs.
		let (provider, _lent) = crate::token::lend_provider_api(ctx, grant_type);
		handler.call(vec![json!({ "ctx": ctx.view(), "grantType": grant_type, "provider": provider })]).await
	}
	async fn authenticate_client(&self, method: &str, ctx: &mut Ctx, input: ClientAuthenticationInput<'_>) -> Result<ClientAuthenticationResult> {
		let Some(strategy) = self.client_authentication.get(method) else {
			return Err(Error::internal(format!("client authentication method {method} is not implemented")));
		};
		let arg = json!({
			"ctx": ctx.view(),
			"assertion": input.assertion,
			"assertionType": input.assertion_type,
			"clientId": input.client_id,
			"expectedAudience": input.expected_audience,
		});
		let out = strategy.authenticate.call(vec![arg]).await?;
		let client_id = out.get("clientId").map(better_auth::js::string).unwrap_or_default();
		let confirmation = out.get("confirmation").filter(|c| !c.is_null()).cloned();
		Ok(ClientAuthenticationResult { client_id, confirmation })
	}
	async fn access_token_claims(&self, ctx: &mut Ctx, input: &ClaimInput<'_>) -> Result<Option<Map<String, Value>>> {
		let Some(f) = &self.claims.access_token else { return Ok(None) };
		Ok(claims_of(f.call(vec![claim_input_json(ctx, input)]).await?))
	}
	async fn id_token_claims(&self, ctx: &mut Ctx, input: &ClaimInput<'_>) -> Result<Option<Map<String, Value>>> {
		let Some(f) = &self.claims.id_token else { return Ok(None) };
		Ok(claims_of(f.call(vec![claim_input_json(ctx, input)]).await?))
	}
	fn has_user_info_claims(&self) -> bool {
		self.claims.user_info.is_some()
	}
	async fn user_info_claims(&self, ctx: &mut Ctx, input: &UserInfoClaimInput<'_>) -> Result<Option<Map<String, Value>>> {
		let Some(f) = &self.claims.user_info else { return Ok(None) };
		let arg = json!({
			"ctx": ctx.view(),
			"user": input.user,
			"scopes": input.scopes,
			"jwt": input.jwt,
			"client": input.client,
			"requestedClaims": input.requested_claims,
		});
		Ok(claims_of(f.call(vec![arg]).await?))
	}
}

/// A host's `ClientDiscovery`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HostClientDiscovery {
	id: String,
	matches: Callback,
	resolve: Callback,
	#[serde(default)]
	is_cross_origin_jwks_uri_allowed: Option<Callback>,
	#[serde(default)]
	jwks_stale_if_error: Option<f64>,
	#[serde(default)]
	discovery_metadata: Option<Map<String, Value>>,
	#[serde(default)]
	fetch_client_metadata_resource: Option<Callback>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl ClientDiscovery for HostClientDiscovery {
	fn id(&self) -> &str {
		&self.id
	}
	async fn matches(&self, client_id: &str) -> Result<bool> {
		Ok(better_auth::db::schema::truthy(&self.matches.call(vec![json!(client_id)]).await?))
	}
	async fn resolve(&self, ctx: &mut Ctx, client_id: &str, existing: Option<Record>) -> Result<Option<Record>> {
		let existing = existing.map(Value::Object).unwrap_or(Value::Null);
		Ok(self.resolve.call(vec![ctx.view(), json!(client_id), existing]).await?.as_object().cloned())
	}
	async fn is_cross_origin_jwks_uri_allowed(&self, ctx: &Ctx, client_id: &str, jwks_uri: &str) -> Result<bool> {
		let Some(allowed) = &self.is_cross_origin_jwks_uri_allowed else { return Ok(false) };
		Ok(allowed.call(vec![json!({ "clientId": client_id, "jwksUri": jwks_uri }), ctx.view()]).await? == Value::Bool(true))
	}
	fn jwks_stale_if_error(&self) -> Option<f64> {
		self.jwks_stale_if_error
	}
	fn discovery_metadata(&self) -> Map<String, Value> {
		self.discovery_metadata.clone().unwrap_or_default()
	}
	fn fetches_metadata_resources(&self) -> bool {
		self.fetch_client_metadata_resource.is_some()
	}
	async fn fetch_metadata_resource(&self, request: &MetadataRequest) -> Result<MetadataResource> {
		let Some(fetch) = &self.fetch_client_metadata_resource else {
			return Err(Error::internal("client discovery does not provide a metadata resource transport"));
		};
		host_metadata_fetch(fetch, request).await
	}
}

/// `extendOAuthProvider`: registers `extension` with the provider, from a
/// companion plugin's `init`. Registering the same extension again does
/// nothing; one that collides with another's contributions is refused.
pub fn extend_oauth_provider(auth: &AuthContext, extension: Arc<dyn Extension>) -> Result<()> {
	let provider =
		better_auth::plugins::find::<OAuthProvider>(auth).ok_or_else(|| Error::config("extendOAuthProvider requires the oauth-provider plugin."))?;
	provider.extend(extension)
}

fn assert_not_empty(name: &str, value: &str) -> Result<()> {
	if better_auth::js::trim(value).is_empty() {
		return Err(Error::config(format!("OAuth Provider extension {name} cannot be empty")));
	}
	Ok(())
}

fn assert_absolute_uri(name: &str, value: &str) -> Result<()> {
	assert_not_empty(name, value)?;
	if url::Url::parse(value).is_err() {
		return Err(Error::config(format!("OAuth Provider extension {name} must be an absolute URI: {value}")));
	}
	Ok(())
}

fn assert_disjoint(label: &str, values: &[String]) -> Result<()> {
	for (i, value) in values.iter().enumerate() {
		if values[..i].contains(value) {
			return Err(Error::config(format!(
				"OAuth Provider extensions register {label} \"{value}\" more than once. Extension contributions must be disjoint."
			)));
		}
	}
	Ok(())
}

/// `validateOAuthProviderExtensions`: every extension's keys are valid,
/// and no two extensions register the same one, which would leave the
/// second unreachable.
pub fn validate_extensions(extensions: &[Arc<dyn Extension>]) -> Result<()> {
	let (mut grants, mut methods, mut assertion_types, mut discovery_ids) = (vec![], vec![], vec![], vec![]);
	for extension in extensions {
		for grant in extension.grant_types() {
			assert_absolute_uri("grant type", &grant)?;
			grants.push(grant);
		}
		for strategy in extension.client_authentication() {
			assert_not_empty("token_endpoint_auth_method", &strategy.method)?;
			if supported_auth_methods(&[], true).contains(&strategy.method) {
				return Err(Error::config(format!("OAuth Provider extension token_endpoint_auth_method is reserved: {}", strategy.method)));
			}
			let types = strategy.assertion_types();
			if types.is_empty() {
				return Err(Error::config(format!("OAuth Provider extension client_assertion_type list cannot be empty for {}", strategy.method)));
			}
			for assertion_type in types {
				assert_absolute_uri("client_assertion_type", &assertion_type)?;
				if assertion_type == CLIENT_ASSERTION_TYPE {
					return Err(Error::config(format!("OAuth Provider extension client_assertion_type is reserved: {assertion_type}")));
				}
				assertion_types.push(assertion_type);
			}
			methods.push(strategy.method);
		}
		for discovery in extension.client_discovery() {
			assert_not_empty("client discovery id", discovery.id())?;
			discovery_ids.push(discovery.id().to_string());
		}
	}
	assert_disjoint("grant type", &grants)?;
	assert_disjoint("token_endpoint_auth_method", &methods)?;
	assert_disjoint("client_assertion_type", &assertion_types)?;
	assert_disjoint("client discovery id", &discovery_ids)
}

/// `validateAdvertisedAuthMethodsShape`: a non-empty list without
/// duplicates.
pub fn validate_advertised_auth_methods_shape(methods: Option<&[String]>) -> Result<()> {
	let Some(methods) = methods else { return Ok(()) };
	let name = "advertisedMetadata.token_endpoint_auth_methods_supported";
	if methods.is_empty() {
		return Err(Error::config(format!("{name} cannot be empty. Omit it to use the derived list.")));
	}
	for (i, method) in methods.iter().enumerate() {
		if methods[..i].contains(method) {
			return Err(Error::config(format!("{name} lists {method} more than once")));
		}
	}
	Ok(())
}

/// `assertAdvertisedAuthMethodsSupported`: every advertised method is one
/// the server supports. Needs the whole extension set, so it runs when the
/// metadata is built.
pub fn assert_advertised_auth_methods_supported(provider: &OAuthProvider) -> Result<()> {
	let Some(methods) = provider.options().advertised_metadata.as_ref().and_then(|m| m.token_endpoint_auth_methods_supported.as_ref()) else {
		return Ok(());
	};
	let supported = supported_auth_methods(&provider.extensions(), true);
	for method in methods {
		if !supported.contains(method) {
			return Err(Error::config(format!(
				"advertisedMetadata.token_endpoint_auth_methods_supported {method} is not a supported token endpoint auth method"
			)));
		}
	}
	Ok(())
}

fn unique(values: impl IntoIterator<Item = String>) -> Vec<String> {
	let mut out: Vec<String> = vec![];
	for value in values {
		if !out.contains(&value) {
			out.push(value);
		}
	}
	out
}

/// `getSupportedGrantTypes`: the configured grants and the extensions'.
pub fn supported_grant_types(provider: &OAuthProvider) -> Vec<String> {
	let configured = provider.options().grant_types.clone().unwrap_or_else(|| DEFAULT_GRANT_TYPES.iter().map(|g| g.to_string()).collect());
	unique(configured.into_iter().chain(provider.extensions().iter().flat_map(|e| e.grant_types())))
}

/// `getSupportedAuthMethods`: the confidential client authentication
/// methods and the extensions', with `none` first where public clients
/// are allowed (the token endpoint, registration).
pub fn supported_auth_methods(extensions: &[Arc<dyn Extension>], include_none: bool) -> Vec<String> {
	let built_in = include_none.then_some("none").into_iter().chain(BUILT_IN_CONFIDENTIAL_AUTH_METHODS).map(String::from);
	unique(built_in.chain(extensions.iter().flat_map(|e| e.client_authentication()).map(|s| s.method)))
}

/// `isExtensionTokenEndpointAuthMethod`.
pub fn is_extension_auth_method(provider: &OAuthProvider, method: Option<&str>) -> bool {
	method.is_some_and(|method| provider.extensions().iter().flat_map(|e| e.client_authentication()).any(|s| s.method == method))
}

/// `applyOAuthProviderMetadataExtensions`: the extensions' fields under the
/// provider's own; a key two extensions add keeps the first one's value.
/// Each extension sees the provider's document, not the others' additions.
pub async fn apply_metadata_extensions(
	auth: &AuthContext,
	provider: &OAuthProvider,
	kind: MetadataKind,
	document: Map<String, Value>,
) -> Result<Map<String, Value>> {
	let mut next = document.clone();
	for extension in provider.extensions() {
		let contribution = extension.metadata(&MetadataInput { auth, options: provider.options(), kind, document: &document }).await?;
		for (key, value) in contribution {
			if !next.contains_key(&key) {
				next.insert(key, value);
			} else if !document.contains_key(&key) {
				auth.logger.warn(&format!(
					"oauth-provider: two extensions contributed the discovery metadata key \"{key}\" to {}; keeping the first-registered value.",
					kind.as_str()
				));
			}
		}
	}
	Ok(next)
}

/// `mergeDiscoveryMetadata`: every discovery's `discoveryMetadata`, later
/// ones winning.
pub fn merge_discovery_metadata(discoveries: &[Arc<dyn ClientDiscovery>]) -> Map<String, Value> {
	let mut out = Map::new();
	for discovery in discoveries {
		out.extend(discovery.discovery_metadata());
	}
	out
}

/// `getExtensionGrantHandler`: the extension that handles `grant_type`.
pub fn grant_extension(provider: &OAuthProvider, grant_type: &str) -> Option<Arc<dyn Extension>> {
	provider.extensions().into_iter().find(|e| e.grant_types().iter().any(|g| g == grant_type))
}

/// `getExtensionClientAuthenticationStrategy`: the extension and method
/// that consume assertions of `assertion_type`. The `private_key_jwt`
/// assertion type stays the provider's.
pub fn client_authentication_extension(provider: &OAuthProvider, assertion_type: &str) -> Option<(String, Arc<dyn Extension>)> {
	if assertion_type == CLIENT_ASSERTION_TYPE {
		return None;
	}
	provider.extensions().into_iter().find_map(|extension| {
		let method = extension.client_authentication().into_iter().find(|s| s.assertion_types().iter().any(|t| t == assertion_type))?;
		Some((method.method, extension))
	})
}

/// Which claims a contributor adds.
#[derive(Clone, Copy)]
pub enum ClaimTarget<'a> {
	AccessToken(&'a ClaimInput<'a>),
	IdToken(&'a ClaimInput<'a>),
	UserInfo(&'a UserInfoClaimInput<'a>),
}

/// `collectClaims`: every extension's claims for `target`. The first
/// contributor of a key keeps it; a later one is a misconfiguration,
/// warned about.
pub async fn collect_extension_claims(ctx: &mut Ctx, provider: &OAuthProvider, target: ClaimTarget<'_>) -> Result<Map<String, Value>> {
	let mut claims = Map::new();
	for extension in provider.extensions() {
		let contribution = match target {
			ClaimTarget::AccessToken(input) => extension.access_token_claims(ctx, input).await?,
			ClaimTarget::IdToken(input) => extension.id_token_claims(ctx, input).await?,
			ClaimTarget::UserInfo(input) => extension.user_info_claims(ctx, input).await?,
		};
		for (key, value) in contribution.unwrap_or_default() {
			if claims.contains_key(&key) {
				better_auth::logger::Logger::default()
					.warn(&format!("oauth-provider: two extensions contributed the claim \"{key}\"; keeping the first-registered value."));
				continue;
			}
			claims.insert(key, value);
		}
	}
	Ok(claims)
}

/// `hasUserInfoClaimExtension`.
pub fn has_user_info_claim_extension(provider: &OAuthProvider) -> bool {
	provider.extensions().iter().any(|e| e.has_user_info_claims())
}
