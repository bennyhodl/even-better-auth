//! The plugin, `plugin.ts` upstream: the OAuth provider configured for an
//! MCP server, which also serves that server's RFC 9728 protected resource
//! metadata.

use std::sync::Arc;

use better_auth::Result;
use better_auth::api::router::HttpRequest;
use better_auth::api::{Endpoint, RawResponse};
use better_auth::context::AuthContext;
use better_auth::oauth2::dpop::SIGNING_ALGORITHMS as DPOP_SIGNING_ALGORITHMS;
use better_auth::options::PluginOptions;
use better_auth::plugins::{Hook, NativePlugin, OnRequest, Plugin, RateLimitRule};
use better_auth_oauth_provider::{OAuthProvider, ResourceInput, metadata_response};
use http::HeaderMap;
use serde_json::{Map, Value, json};

use crate::resource::validate_resource;

const PROTECTED_RESOURCE_METADATA_PATH: &str = "/.well-known/oauth-protected-resource";
/// Scopes of the authorization server itself (identity, refresh tokens),
/// which a resource does not advertise.
const AUTHORIZATION_SERVER_ONLY_SCOPES: [&str; 6] = ["openid", "profile", "email", "phone", "address", "offline_access"];

/// Seconds a rotated refresh token may be presented again for the same
/// response, so a client that retries a refresh recovers the response it
/// lost. The provider alone stays strict.
const DEFAULT_REFRESH_TOKEN_REUSE_INTERVAL: i64 = 30;

/// `McpOptions`: the OAuth provider's options and the MCP resource.
#[derive(Debug, Clone, Default)]
pub struct Options {
	/// The canonical protected resource identifier (RFC 8707, RFC 9728) of
	/// the MCP server. Issued tokens are bound to it, and the protected
	/// resource metadata names it. An `https` URL without query, fragment or
	/// credentials; `http` only on a loopback host.
	pub resource: String,
	/// The provider's options. `refresh_token_reuse_interval` defaults to 30
	/// seconds here; set it to 0 for strict replay handling.
	pub provider: better_auth_oauth_provider::Options,
}

/// `mcp(...)`: the OAuth provider, with its tokens bound to the MCP
/// resource and newly registered clients linked to it. It is the provider,
/// so it cannot run beside a separate one; companion plugins such as CIMD
/// extend it as they extend the provider.
pub struct Mcp {
	provider: OAuthProvider,
	resource: String,
}

impl Mcp {
	pub fn new(options: Options) -> Self {
		let Options { resource, provider: mut o } = options;
		o.refresh_token_reuse_interval.get_or_insert(DEFAULT_REFRESH_TOKEN_REUSE_INTERVAL);
		if !o.resources.iter().any(|r| r.input().identifier == resource) {
			o.resources.push(ResourceInput::Identifier(resource.clone()));
		}
		let defaults = o.client_registration_default_resources.get_or_insert_with(Vec::new);
		if !defaults.contains(&resource) {
			defaults.push(resource.clone());
		}
		Mcp { provider: OAuthProvider::new(o), resource }
	}

	/// The provider this plugin runs.
	pub fn provider(&self) -> &OAuthProvider {
		&self.provider
	}

	pub fn resource(&self) -> &str {
		&self.resource
	}

	/// `buildResourceServerMetadata`: the RFC 9728 document of the MCP
	/// server, whose authorization server is this provider. It advertises
	/// only the scopes of the resource itself.
	pub fn protected_resource_metadata(&self, auth: &AuthContext) -> Map<String, Value> {
		let o = self.provider.options();
		let scopes = o.advertised_metadata.as_ref().and_then(|m| m.scopes_supported.clone()).or_else(|| o.scopes.clone()).unwrap_or_default();
		let resource_scopes: Vec<String> = scopes.into_iter().filter(|s| !AUTHORIZATION_SERVER_ONLY_SCOPES.contains(&s.as_str())).collect();
		let dpop_bound = o.resources.iter().any(|r| match r {
			ResourceInput::Policy(policy) => policy.identifier == self.resource && policy.dpop_bound_access_tokens_required == Some(true),
			ResourceInput::Identifier(_) => false,
		});
		let algorithms = o.dpop.as_ref().and_then(|d| d.signing_algorithms.clone());
		let mut metadata = Map::new();
		metadata.insert("resource".into(), json!(self.resource));
		metadata.insert("authorization_servers".into(), json!([self.provider.issuer(auth)]));
		metadata.insert("bearer_methods_supported".into(), json!(["header"]));
		metadata.insert("dpop_signing_alg_values_supported".into(), algorithms.map_or_else(|| json!(DPOP_SIGNING_ALGORITHMS), |a| json!(a)));
		if dpop_bound {
			metadata.insert("dpop_bound_access_tokens_required".into(), json!(true));
		}
		if !resource_scopes.is_empty() {
			metadata.insert("scopes_supported".into(), json!(resource_scopes));
		}
		metadata
	}

	/// The protected resource document, at the well-known root and with the
	/// resource's path inserted after it (RFC 9728 §3.1).
	fn serve_protected_resource_metadata(&self, auth: &AuthContext, req: &HttpRequest) -> Result<Option<RawResponse>> {
		let Ok(url) = url::Url::parse(&req.url) else { return Ok(None) };
		let mut request_path = url.path().to_string();
		if auth.options.advanced.skip_trailing_slashes {
			let trimmed = request_path.trim_end_matches('/');
			request_path = if trimmed.is_empty() { "/".into() } else { trimmed.to_string() };
		}
		let resource_path = url::Url::parse(&self.resource).map(|u| u.path().strip_suffix('/').unwrap_or(u.path()).to_string()).unwrap_or_default();
		if request_path != PROTECTED_RESOURCE_METADATA_PATH && request_path != format!("{PROTECTED_RESOURCE_METADATA_PATH}{resource_path}") {
			return Ok(None);
		}
		if req.method != "GET" && req.method != "HEAD" {
			let mut headers = HeaderMap::new();
			headers.insert("allow", "GET, HEAD".parse().unwrap());
			return Ok(Some(RawResponse::new(405, headers, vec![])));
		}
		let mut response = metadata_response(&self.protected_resource_metadata(auth), None)?;
		if req.method == "HEAD" {
			response.body.clear();
		}
		Ok(Some(response))
	}
}

impl From<Options> for PluginOptions {
	fn from(options: Options) -> PluginOptions {
		let schema = better_auth_oauth_provider::schema(&options.provider.schema);
		PluginOptions {
			id: better_auth_oauth_provider::PLUGIN_ID.into(),
			schema,
			native: Some(NativePlugin(Arc::new(Mcp::new(options)))),
			..Default::default()
		}
	}
}

/// A host's `mcp(...)` plugin object, run natively. Upstream's factory
/// already applied the MCP defaults to the provider options it carries; the
/// host marks the object with the resource (`mcpResource`).
pub fn adopt_host_plugin(p: &mut PluginOptions) {
	let resource = p.rest.get("mcpResource").and_then(Value::as_str).unwrap_or_default().to_string();
	let provider = OAuthProvider::from_host(p);
	p.schema = better_auth_oauth_provider::schema(&provider.options().schema);
	p.native = Some(NativePlugin(Arc::new(Mcp { provider, resource })));
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for Mcp {
	fn id(&self) -> &str {
		self.provider.id()
	}

	async fn init(&self, ctx: &mut AuthContext) -> Result<()> {
		// Upstream's factory throws; a Rust builder cannot, so the server
		// fails to start instead.
		validate_resource(&self.resource)?;
		self.provider.init(ctx).await
	}

	/// The provider's discovery documents first, then the protected
	/// resource document on the paths it leaves.
	async fn on_request(&self, auth: &AuthContext, req: &HttpRequest) -> Result<Option<OnRequest>> {
		if let Some(handled) = self.provider.on_request(auth, req).await? {
			return Ok(Some(handled));
		}
		Ok(self.serve_protected_resource_metadata(auth, req)?.map(OnRequest::Respond))
	}

	async fn on_response(&self, res: &RawResponse) -> Result<Option<RawResponse>> {
		self.provider.on_response(res).await
	}

	fn endpoints(&self) -> Vec<Endpoint> {
		self.provider.endpoints()
	}

	fn hooks(&self) -> Option<Arc<dyn better_auth::hooks::RawHooks>> {
		self.provider.hooks()
	}

	fn before(&self) -> Vec<Hook> {
		self.provider.before()
	}

	fn after(&self) -> Vec<Hook> {
		self.provider.after()
	}

	async fn rate_limit(&self, path: &str) -> Result<Option<RateLimitRule>> {
		self.provider.rate_limit(path).await
	}

	fn rate_limit_windows(&self) -> Vec<i64> {
		self.provider.rate_limit_windows()
	}

	fn extends(&self) -> Option<&dyn Plugin> {
		Some(&self.provider)
	}
}
