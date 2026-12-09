//! What companion plugins add to the provider, `extensions.ts` upstream: an
//! [`Extension`] in `options.extensions`, or registered from a plugin's
//! `init` with [`extend_oauth_provider`].
//!
//! An extension declares the token grants and client authentication
//! methods it handles, adds discovery metadata, and resolves client ids
//! the provider did not register itself (a Client ID Metadata Document,
//! say). Handling a grant or authenticating a client arrives with the token
//! endpoint, as further methods with defaults.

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
	grants: IndexMap<String, Value>,
	client_authentication: IndexMap<String, Value>,
	metadata: Option<Callback>,
	#[serde(deserialize_with = "host_discoveries")]
	client_discovery: Vec<Arc<dyn ClientDiscovery>>,
}

fn host_discoveries<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Vec<Arc<dyn ClientDiscovery>>, D::Error> {
	let discoveries = match Option::<OneOrMany<HostClientDiscovery>>::deserialize(d)? {
		None => vec![],
		Some(OneOrMany::One(one)) => vec![one],
		Some(OneOrMany::Many(many)) => many,
	};
	Ok(discoveries.into_iter().map(|d| Arc::new(d) as Arc<dyn ClientDiscovery>).collect())
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Extension for HostExtension {
	fn grant_types(&self) -> Vec<String> {
		self.grants.keys().cloned().collect()
	}
	fn client_authentication(&self) -> Vec<ClientAuthenticationMethod> {
		let types = |v: &Value| v.get("assertionTypes")?.as_array().map(|a| a.iter().map(better_auth::js::string).collect());
		self.client_authentication
			.iter()
			.map(|(method, strategy)| ClientAuthenticationMethod { method: method.clone(), assertion_types: types(strategy) })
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
