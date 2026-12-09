//! Client ID Metadata Documents for [`better_auth`]'s OAuth provider: a
//! port of `@better-auth/cimd` (1.7.27).
//!
//! A client names itself with an `https` URL as its `client_id`. The
//! provider fetches the document at that URL, validates it
//! (draft-ietf-oauth-client-id-metadata-document), and registers or
//! refreshes the client it describes, with no registration request.
//!
//! The URL is the client's, so every fetch goes through a [`MetadataFetch`]
//! transport that refuses to reach anything but the public internet.
//! [`HttpsFetch`] is that transport for a native server.
//!
//! ```ignore
//! let auth = BetterAuth::builder(options, App)
//!     .database(pool)
//!     .plugin(better_auth::plugins::jwt::Options::default())
//!     .plugin(better_auth_cimd::Options {
//!         metadata_profile: Some(MetadataProfile::Mcp20260728),
//!         ..better_auth_cimd::Options::new(HttpsFetch::new()?)
//!     })
//!     .plugin(provider_options)
//!     .build()
//!     .await?;
//! ```

// On wasm32 a callback is a JavaScript function, neither `Send` nor `Sync`,
// and the server is single-threaded; the plugin seam still takes `Arc`.
#![cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]

mod fetch;
#[cfg(all(feature = "https", not(target_arch = "wasm32")))]
mod https;
mod resolver;
mod store;
mod validate;

use std::sync::Arc;

use better_auth::api::Ctx;
use better_auth::context::AuthContext;
use better_auth::db::Record;
use better_auth::options::PluginOptions;
use better_auth::plugins::{NativePlugin, Plugin};
use better_auth::{Callback, Error, Result};
use better_auth_oauth_provider::{ClientDiscovery, Extension, MetadataRequest, MetadataResource, extend_oauth_provider};
use serde::Deserialize;
use serde_json::{Map, Value, json};

pub use fetch::{HostFetch, MetadataFetch};
#[cfg(all(feature = "https", not(target_arch = "wasm32")))]
pub use https::{Connect, HttpsFetch, Resolve, Stream, SystemResolver, TlsConnector};
pub use store::CIMD_CLIENT_DISCOVERY_ID;
pub use validate::{Validated, ValidationOptions, is_client_id_url_candidate, validate_client_id_url, validate_metadata};

use resolver::{FetchPolicy, MAX_METADATA_STALE_IF_ERROR_MS, Resolver, duration_ms};

pub const PLUGIN_ID: &str = "cimd";

/// `CimdMetadataProfile`: a protocol profile over the generic draft.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum MetadataProfile {
	/// MCP 2026-07-28, which pins draft-00: `client_name` and
	/// `redirect_uris` are required.
	#[serde(rename = "mcp-2026-07-28")]
	Mcp20260728,
}

/// Seconds, or a time string such as `"60m"`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(untagged)]
pub enum Duration {
	Seconds(f64),
	Text(String),
}

impl Duration {
	fn value(&self) -> Value {
		match self {
			Duration::Seconds(s) => json!(s),
			Duration::Text(t) => json!(t),
		}
	}
}

/// `CimdMetadataFetchPolicy`: how many fetches clients can make the server
/// send. Limits refuse at once rather than queue.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MetadataFetchPolicy {
	/// Before retrying a failed fetch for one client. Default 1 second; 0
	/// turns it off.
	pub minimum_fetch_interval: Option<Duration>,
	/// Default 16.
	pub maximum_concurrent_fetches: Option<f64>,
	/// Default 4.
	pub maximum_concurrent_fetches_per_origin: Option<f64>,
	/// Fetch starts in a rolling minute. Default 120.
	pub maximum_fetches_per_minute: Option<f64>,
	/// Default 30.
	pub maximum_fetches_per_origin_per_minute: Option<f64>,
}

/// `CimdOptions`.
#[derive(Clone)]
pub struct Options {
	/// `fetchClientMetadataResource`: how documents and the `jwks_uri`s
	/// they name are fetched.
	pub fetch: Arc<dyn MetadataFetch>,
	pub metadata_profile: Option<MetadataProfile>,
	/// The longest a document is fresh, and how long one with no caching
	/// headers is. Default 60 minutes.
	pub metadata_revalidation_interval: Option<Duration>,
	/// How long past its last validation a stored client still serves when
	/// refreshing its document fails transiently (a timeout after the host
	/// resolved, a known connection error, HTTP 500, 502, 503 or 504). At
	/// most 24 hours. Off by default.
	pub metadata_stale_if_error: Option<Duration>,
	pub metadata_fetch_policy: MetadataFetchPolicy,
	/// Validated documents kept. Default 1000.
	pub max_cache_entries: Option<f64>,
	/// Fields whose URLs must share the `client_id`'s origin. Default
	/// `post_logout_redirect_uris`; empty turns the binding off.
	pub origin_bound_fields: Option<Vec<String>>,
	/// `isMetadataDocumentUrlAllowed(clientIdUrl, ctx)`: application policy
	/// run before a fetch. Not a substitute for the transport's checks.
	pub is_metadata_document_url_allowed: Option<Callback>,
	/// `isCrossOriginJwksUriAllowed({ clientId, jwksUri }, ctx)`: allows a
	/// `jwks_uri` on an origin that is neither trusted nor the client's.
	pub is_cross_origin_jwks_uri_allowed: Option<Callback>,
	/// `onClientCreated({ client, clientMetadataDocument, context })`.
	pub on_client_created: Option<Callback>,
	/// `onClientRefreshed({ client, previousClient, clientMetadataDocument, context })`.
	pub on_client_refreshed: Option<Callback>,
}

impl Options {
	/// The options with their defaults, fetching with `fetch`.
	pub fn new(fetch: impl MetadataFetch + 'static) -> Self {
		Options {
			fetch: Arc::new(fetch),
			metadata_profile: None,
			metadata_revalidation_interval: None,
			metadata_stale_if_error: None,
			metadata_fetch_policy: MetadataFetchPolicy::default(),
			max_cache_entries: None,
			origin_bound_fields: None,
			is_metadata_document_url_allowed: None,
			is_cross_origin_jwks_uri_allowed: None,
			on_client_created: None,
			on_client_refreshed: None,
		}
	}
}

/// The options as the resolver and store use them, checked.
pub(crate) struct Settings {
	pub fetch: Arc<dyn MetadataFetch>,
	pub metadata_profile: Option<MetadataProfile>,
	pub revalidation_interval_ms: i64,
	pub stale_if_error_ms: Option<i64>,
	pub policy: FetchPolicy,
	pub max_cache_entries: usize,
	pub origin_bound_fields: Option<Vec<String>>,
	pub is_metadata_document_url_allowed: Option<Callback>,
	pub on_client_created: Option<Callback>,
	pub on_client_refreshed: Option<Callback>,
}

fn positive_integer(value: Option<f64>, default: usize, name: &str) -> Result<usize> {
	let value = value.unwrap_or(default as f64);
	if value.fract() != 0.0 || value < 1.0 || !value.is_finite() {
		return Err(Error::config(format!("cimd metadataFetchPolicy.{name} must be a positive integer")));
	}
	Ok(value as usize)
}

impl Settings {
	/// The checks `createCimdResolver` runs on the options.
	fn new(o: &Options) -> Result<Settings> {
		let max_cache_entries = o.max_cache_entries.unwrap_or(1000.0);
		if max_cache_entries.fract() != 0.0 || max_cache_entries < 1.0 || !max_cache_entries.is_finite() {
			return Err(Error::config("cimd maxCacheEntries must be a positive integer"));
		}
		let p = &o.metadata_fetch_policy;
		let interval = p.minimum_fetch_interval.clone().unwrap_or(Duration::Seconds(1.0));
		let minimum_fetch_interval_ms = duration_ms(&interval.value()).filter(|ms| *ms >= 0).ok_or_else(|| {
			Error::config("cimd metadataFetchPolicy.minimumFetchInterval must be a non-negative number of seconds or duration string")
		})?;
		let policy = FetchPolicy {
			minimum_fetch_interval_ms,
			maximum_concurrent_fetches: positive_integer(p.maximum_concurrent_fetches, 16, "maximumConcurrentFetches")?,
			maximum_concurrent_fetches_per_origin: positive_integer(p.maximum_concurrent_fetches_per_origin, 4, "maximumConcurrentFetchesPerOrigin")?,
			maximum_fetches_per_minute: positive_integer(p.maximum_fetches_per_minute, 120, "maximumFetchesPerMinute")?,
			maximum_fetches_per_origin_per_minute: positive_integer(p.maximum_fetches_per_origin_per_minute, 30, "maximumFetchesPerOriginPerMinute")?,
		};
		let stale_if_error_ms = match &o.metadata_stale_if_error {
			None => None,
			Some(value) => Some(duration_ms(&value.value()).filter(|ms| (0..=MAX_METADATA_STALE_IF_ERROR_MS).contains(ms)).ok_or_else(|| {
				Error::config("cimd metadataStaleIfError must be a non-negative number of seconds or duration string of at most 24 hours")
			})?),
		};
		let revalidation = o.metadata_revalidation_interval.clone().unwrap_or(Duration::Text("60m".into()));
		Ok(Settings {
			fetch: o.fetch.clone(),
			metadata_profile: o.metadata_profile,
			revalidation_interval_ms: duration_ms(&revalidation.value()).unwrap_or(0).max(0),
			stale_if_error_ms,
			policy,
			max_cache_entries: max_cache_entries as usize,
			origin_bound_fields: o.origin_bound_fields.clone(),
			is_metadata_document_url_allowed: o.is_metadata_document_url_allowed.clone(),
			on_client_created: o.on_client_created.clone(),
			on_client_refreshed: o.on_client_refreshed.clone(),
		})
	}
}

/// `createCimdClientDiscovery`: Client ID Metadata Documents as a client
/// discovery source of the provider.
pub struct CimdDiscovery {
	resolver: Resolver,
	settings: Arc<Settings>,
	is_cross_origin_jwks_uri_allowed: Option<Callback>,
}

impl CimdDiscovery {
	pub fn new(options: &Options) -> Result<Self> {
		let settings = Arc::new(Settings::new(options)?);
		Ok(CimdDiscovery {
			resolver: Resolver::new(settings.clone()),
			settings,
			is_cross_origin_jwks_uri_allowed: options.is_cross_origin_jwks_uri_allowed.clone(),
		})
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl ClientDiscovery for CimdDiscovery {
	fn id(&self) -> &str {
		CIMD_CLIENT_DISCOVERY_ID
	}
	async fn matches(&self, client_id: &str) -> Result<bool> {
		Ok(is_client_id_url_candidate(client_id))
	}
	async fn resolve(&self, ctx: &mut Ctx, client_id: &str, existing: Option<Record>) -> Result<Option<Record>> {
		self.resolver.resolve(ctx, client_id, existing).await
	}
	async fn is_cross_origin_jwks_uri_allowed(&self, ctx: &Ctx, client_id: &str, jwks_uri: &str) -> Result<bool> {
		let Some(allowed) = &self.is_cross_origin_jwks_uri_allowed else { return Ok(false) };
		Ok(allowed.call(vec![json!({ "clientId": client_id, "jwksUri": jwks_uri }), ctx.view()]).await? == Value::Bool(true))
	}
	fn jwks_stale_if_error(&self) -> Option<f64> {
		self.settings.stale_if_error_ms.map(|ms| ms as f64 / 1000.0)
	}
	fn discovery_metadata(&self) -> Map<String, Value> {
		let mut metadata = Map::new();
		metadata.insert("client_id_metadata_document_supported".into(), json!(true));
		metadata
	}
	fn fetches_metadata_resources(&self) -> bool {
		true
	}
	async fn fetch_metadata_resource(&self, request: &MetadataRequest) -> Result<MetadataResource> {
		self.settings.fetch.fetch(request).await
	}
}

/// The extension the plugin registers: one client discovery.
struct CimdExtension(Arc<dyn ClientDiscovery>);

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Extension for CimdExtension {
	fn client_discovery(&self) -> Vec<Arc<dyn ClientDiscovery>> {
		vec![self.0.clone()]
	}
}

/// `cimd(...)`: extends the provider with Client ID Metadata Documents.
pub struct Cimd {
	/// The discovery, or why the options were refused; the server then
	/// fails to start.
	discovery: std::result::Result<Arc<CimdExtension>, Error>,
}

impl Cimd {
	pub fn new(options: Options) -> Self {
		Cimd { discovery: CimdDiscovery::new(&options).map(|d| Arc::new(CimdExtension(Arc::new(d)))) }
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for Cimd {
	fn id(&self) -> &str {
		PLUGIN_ID
	}

	async fn init(&self, ctx: &mut AuthContext) -> Result<()> {
		let extension = self.discovery.clone()?;
		extend_oauth_provider(ctx, extension)
	}
}

impl From<Options> for PluginOptions {
	fn from(options: Options) -> PluginOptions {
		PluginOptions { id: PLUGIN_ID.into(), native: Some(NativePlugin(Arc::new(Cimd::new(options)))), ..Default::default() }
	}
}

/// A host's `cimd(...)` options, whose functions are handles.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HostOptions {
	fetch_client_metadata_resource: Callback,
	#[serde(default)]
	metadata_profile: Option<MetadataProfile>,
	#[serde(default)]
	metadata_revalidation_interval: Option<Duration>,
	#[serde(default)]
	metadata_stale_if_error: Option<Duration>,
	#[serde(default)]
	metadata_fetch_policy: MetadataFetchPolicy,
	#[serde(default)]
	max_cache_entries: Option<f64>,
	#[serde(default)]
	origin_bound_fields: Option<Vec<String>>,
	#[serde(default)]
	is_metadata_document_url_allowed: Option<Callback>,
	#[serde(default)]
	is_cross_origin_jwks_uri_allowed: Option<Callback>,
	#[serde(default)]
	on_client_created: Option<Callback>,
	#[serde(default)]
	on_client_refreshed: Option<Callback>,
}

/// A host's `cimd(...)` plugin object, run natively: the shim gives it the
/// options upstream's factory closes over.
pub fn adopt_host_plugin(p: &mut PluginOptions) {
	let raw = p.rest.get("options").cloned().unwrap_or(Value::Null);
	let plugin = match p.typed::<HostOptions>(&raw) {
		Ok(o) => Cimd::new(Options {
			fetch: Arc::new(HostFetch(o.fetch_client_metadata_resource)),
			metadata_profile: o.metadata_profile,
			metadata_revalidation_interval: o.metadata_revalidation_interval,
			metadata_stale_if_error: o.metadata_stale_if_error,
			metadata_fetch_policy: o.metadata_fetch_policy,
			max_cache_entries: o.max_cache_entries,
			origin_bound_fields: o.origin_bound_fields,
			is_metadata_document_url_allowed: o.is_metadata_document_url_allowed,
			is_cross_origin_jwks_uri_allowed: o.is_cross_origin_jwks_uri_allowed,
			on_client_created: o.on_client_created,
			on_client_refreshed: o.on_client_refreshed,
		}),
		Err(e) => Cimd { discovery: Err(Error::config(format!("Invalid cimd options: {e}"))) },
	};
	p.native = Some(NativePlugin(Arc::new(plugin)));
}
