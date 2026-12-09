//! The plugin, `oauth.ts` upstream: the options with their defaults, the
//! checks of the configuration, `init`, the discovery documents at their
//! well-known paths, the endpoints, the hooks that carry an authorization
//! across login and logout, and the rate limits.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use better_auth::api::router::HttpRequest;
use better_auth::api::session::session_middleware;
use better_auth::api::{Ctx, Endpoint, RawResponse, Reply};
use better_auth::context::AuthContext;
use better_auth::db::Record;
use better_auth::oauth2::jwks::JwksClient;
use better_auth::options::{GenerateId, PluginOptions};
use better_auth::plugins::{Hook, HookResult, Matcher, NativePlugin, OnRequest, Plugin, RateLimitRule};
use better_auth::runtime::boxed;
use better_auth::validation::{self as v, Schema};
use better_auth::{ApiError, Error, Result};
use http::HeaderMap;
use serde_json::{Value, json};

use crate::client_assertion::ClientJwksCache;
use crate::extensions::{ClientDiscovery, Extension, validate_advertised_auth_methods_shape, validate_extensions};
use crate::logout::{LogoutPlan, SessionLogoutHooks};
use crate::metadata::{metadata_response, oauth_authorization_server_metadata, oidc_server_metadata};
use crate::oauth_endpoint::FieldCode;
use crate::resources::{ResourceState, log_enforce_per_client_resources, log_startup_seed_failure, seed_resources_once};
use crate::signed_query::{ISSUED_AT_PARAM, POST_LOGIN_CLEARED_PARAM, Params, signed_query_issued_at};
use crate::standard_claims::claims_for_scopes;
use crate::state::{AuthorizeSettings, OAuthRequestState};
use crate::types::{Options, RateLimitSetting, StoreClientSecret};
use crate::utils::{jwt_options, verify_oauth_query_params};

/// The scopes a server accepts when its configuration names none. The MCP
/// preset advertises the same ones.
pub const DEFAULT_OAUTH_SCOPES: [&str; 4] = ["openid", "profile", "email", "offline_access"];

pub const PLUGIN_ID: &str = "oauth-provider";

/// The OAuth 2.1 / OpenID Connect provider as the server runs it: its
/// options with upstream's defaults applied, the extensions companion
/// plugins registered, and what it caches.
pub struct OAuthProvider {
	options: Options,
	/// Why a host's options could not be read.
	invalid: Option<String>,
	extensions: RwLock<Vec<Arc<dyn Extension>>>,
	/// Rows of the clients in `cachedTrustedClients`.
	trusted_clients: Mutex<HashMap<String, Record>>,
	resources: ResourceState,
	/// The key sets this server's tokens are verified with.
	jwks: OnceLock<JwksClient>,
	/// Where the keys read in process are cached.
	own_jwks: better_auth::oauth2::jwks::JwksCacheKey,
	/// The key sets of clients' `jwks_uri`s.
	client_jwks: ClientJwksCache,
	/// Logouts planned before a session's deletion, applied after it.
	logout_plans: Mutex<HashMap<String, LogoutPlan>>,
}

impl OAuthProvider {
	/// The plugin for `options`, with upstream's defaults filled in.
	pub fn new(options: Options) -> Self {
		OAuthProvider::build(resolve(options), None)
	}

	/// From a host's plugin object, whose `options` upstream's factory
	/// already resolved; resolving again changes nothing.
	pub fn from_host(p: &PluginOptions) -> Self {
		let raw = p.rest.get("options").cloned().filter(Value::is_object).unwrap_or_else(|| json!({}));
		match p.typed::<Options>(&raw) {
			Ok(options) => OAuthProvider::build(resolve(options), None),
			Err(e) => OAuthProvider::build(Options::default(), Some(e.to_string())),
		}
	}

	fn build(options: Options, invalid: Option<String>) -> Self {
		let extensions = RwLock::new(options.extensions.0.clone());
		OAuthProvider {
			options,
			invalid,
			extensions,
			trusted_clients: Mutex::default(),
			resources: ResourceState::default(),
			jwks: OnceLock::new(),
			own_jwks: Default::default(),
			client_jwks: ClientJwksCache::default(),
			logout_plans: Mutex::default(),
		}
	}

	pub fn options(&self) -> &Options {
		&self.options
	}

	/// `getIssuer`: the issuer the discovery documents publish, which a
	/// resource server names as its authorization server.
	pub fn issuer(&self, auth: &AuthContext) -> String {
		crate::authorize::issuer(auth, self)
	}

	/// The registered extensions, in registration order.
	pub fn extensions(&self) -> Vec<Arc<dyn Extension>> {
		self.extensions.read().unwrap().clone()
	}

	/// `extendOAuthProvider` on this provider.
	pub fn extend(&self, extension: Arc<dyn Extension>) -> Result<()> {
		let mut extensions = self.extensions.write().unwrap();
		if extensions.iter().any(|e| Arc::ptr_eq(e, &extension)) {
			return Ok(());
		}
		let mut next = extensions.clone();
		next.push(extension);
		validate_extensions(&next)?;
		*extensions = next;
		Ok(())
	}

	/// `getClientDiscoveries`: every extension's client discovery sources,
	/// in order.
	pub fn client_discoveries(&self) -> Vec<Arc<dyn ClientDiscovery>> {
		self.extensions().iter().flat_map(|e| e.client_discovery()).collect()
	}

	/// `storeClientSecret`, defaulted: hashed when the JWT plugin signs ID
	/// tokens, else encrypted, since ID tokens are then signed with it.
	pub fn store_client_secret(&self) -> StoreClientSecret {
		self.options
			.store_client_secret
			.clone()
			.unwrap_or_else(|| StoreClientSecret::Named(if self.options.disable_jwt_plugin { "encrypted" } else { "hashed" }.into()))
	}

	pub(crate) async fn is_trusted_client(&self, client_id: &str) -> Result<bool> {
		match &self.options.cached_trusted_clients {
			Some(set) => set.has(client_id).await,
			None => Ok(false),
		}
	}

	/// A trusted client's cached row, until its `expiresAt`.
	pub(crate) fn cached_trusted_client(&self, client_id: &str) -> Option<Record> {
		let mut cache = self.trusted_clients.lock().unwrap();
		let entry = cache.get(client_id)?;
		let expired = entry.get("expiresAt").and_then(better_auth::time::to_ms).is_some_and(|at| at < better_auth::runtime::now_ms());
		if expired {
			cache.remove(client_id);
			return None;
		}
		Some(entry.clone())
	}

	pub(crate) fn cache_trusted_client(&self, client_id: &str, client: Record) {
		self.trusted_clients.lock().unwrap().insert(client_id.to_string(), client);
	}

	/// The model name `options.schema` gives `table`, which upstream passes
	/// to the adapter in the places it reads one.
	pub(crate) fn model(&self, table: &str) -> String {
		self.options.schema.get(table).and_then(|t| t.model_name.clone()).filter(|m| !m.is_empty()).unwrap_or_else(|| table.to_string())
	}

	pub(crate) fn resource_state(&self) -> &ResourceState {
		&self.resources
	}

	pub(crate) fn jwks_client(&self, auth: &AuthContext) -> &JwksClient {
		self.jwks.get_or_init(|| JwksClient::new(auth.http.clone(), auth.logger.clone()))
	}

	pub(crate) fn own_jwks_cache_key(&self) -> &better_auth::oauth2::jwks::JwksCacheKey {
		&self.own_jwks
	}

	pub(crate) fn client_jwks_cache(&self) -> &ClientJwksCache {
		&self.client_jwks
	}

	pub(crate) fn logout_plans(&self) -> &Mutex<HashMap<String, LogoutPlan>> {
		&self.logout_plans
	}

	/// The checks upstream's factory runs on its options.
	fn validate(&self) -> Result<()> {
		if let Some(e) = &self.invalid {
			return Err(Error::config(format!("Invalid oauth-provider options: {e}")));
		}
		let o = &self.options;
		let scopes = o.scopes.clone().unwrap_or_default();
		for scope in o.client_registration_allowed_scopes.iter().flatten() {
			if !scopes.contains(scope) {
				return Err(Error::config(format!("clientRegistrationAllowedScope {scope} not found in scopes")));
			}
		}
		for scope in o.advertised_metadata.as_ref().and_then(|m| m.scopes_supported.as_ref()).into_iter().flatten() {
			if !scopes.contains(scope) {
				return Err(Error::config(format!("advertisedMetadata.scopes_supported {scope} not found in scopes")));
			}
		}
		if o.require_open_id && !scopes.iter().any(|s| s == "openid") {
			return Err(Error::config("requireOpenId requires openid in scopes"));
		}
		let configured: Vec<String> = o.resources.iter().map(|r| r.input().identifier).collect();
		for (name, identifiers) in [
			("clientRegistrationDefaultResources", &o.client_registration_default_resources),
			("clientRegistrationAllowedResources", &o.client_registration_allowed_resources),
		] {
			for identifier in identifiers.iter().flatten() {
				if !configured.contains(identifier) {
					return Err(Error::config(format!("{name} resource {identifier} not found in resources")));
				}
			}
		}
		validate_extensions(&o.extensions.0)?;
		validate_advertised_auth_methods_shape(o.advertised_metadata.as_ref().and_then(|m| m.token_endpoint_auth_methods_supported.as_deref()))?;
		if o.pairwise_secret.as_ref().is_some_and(|s| s.encode_utf16().count() < 32) {
			return Err(Error::config("pairwiseSecret must be at least 32 characters long for adequate HMAC-SHA256 security"));
		}
		let grants = o.grant_types.clone().unwrap_or_default();
		if grants.iter().any(|g| g == "refresh_token") && !grants.iter().any(|g| g == "authorization_code") {
			return Err(Error::config("refresh_token grant requires authorization_code grant"));
		}
		let store = self.store_client_secret();
		if o.disable_jwt_plugin && store.is_hashed() {
			return Err(Error::config("unable to store hashed secrets because id tokens will be signed with secret"));
		}
		if !o.disable_jwt_plugin && store.is_encrypted() {
			return Err(Error::config("encryption method not recommended, please use 'hashed' or the 'hash' function"));
		}
		Ok(())
	}

	/// The discovery document a request to one of the issuer's well-known
	/// paths asks for. RFC 8414 inserts the issuer's path after the
	/// well-known segment; some clients append it instead, so both answer.
	async fn issuer_metadata(&self, auth: &AuthContext, req: &HttpRequest) -> Result<Option<RawResponse>> {
		let Ok(url) = url::Url::parse(&req.url) else { return Ok(None) };
		let mut request_path = url.path().to_string();
		if auth.options.advanced.skip_trailing_slashes {
			let trimmed = request_path.trim_end_matches('/');
			request_path = if trimmed.is_empty() { "/".into() } else { trimmed.to_string() };
		}
		let issuer = match self.options.disable_jwt_plugin {
			true => auth.base_url.clone(),
			false => jwt_options(auth)?.jwt.issuer.clone().unwrap_or_else(|| auth.base_url.clone()),
		};
		let path_of = |u: &str| url::Url::parse(u).ok().map(|u| u.path().trim_end_matches('/').to_string());
		let issuer_path = path_of(&issuer).or_else(|| path_of(&auth.base_url)).unwrap_or_default();
		let is_auth_server =
			[format!("/.well-known/oauth-authorization-server{issuer_path}"), format!("{issuer_path}/.well-known/oauth-authorization-server")]
				.contains(&request_path);
		let has_openid = self.options.scopes.as_ref().is_some_and(|s| s.iter().any(|s| s == "openid"));
		let is_openid = has_openid && request_path == format!("{issuer_path}/.well-known/openid-configuration");
		if !is_auth_server && !is_openid {
			return Ok(None);
		}
		if req.method != "GET" && req.method != "HEAD" {
			let mut headers = HeaderMap::new();
			headers.insert("allow", "GET, HEAD".parse().unwrap());
			return Ok(Some(RawResponse::new(405, headers, vec![])));
		}
		let document = if has_openid { oidc_server_metadata(auth, self).await? } else { oauth_authorization_server_metadata(auth, self).await? };
		let mut response = metadata_response(&document, None)?;
		if req.method == "HEAD" {
			response.body.clear();
		}
		Ok(Some(response))
	}
}

/// The options as upstream's factory leaves them: registration scopes
/// joined to the default ones, scopes deduplicated, the advertised claims
/// derived, and the defaults filled in.
fn resolve(mut o: Options) -> Options {
	if let Some(defaults) = &o.client_registration_default_scopes {
		let mut allowed = o.client_registration_allowed_scopes.clone().unwrap_or_default();
		for scope in defaults {
			if !allowed.contains(scope) {
				allowed.push(scope.clone());
			}
		}
		o.client_registration_allowed_scopes = Some(allowed);
	}
	let configured = o.scopes.clone().unwrap_or_else(|| DEFAULT_OAUTH_SCOPES.iter().map(|s| s.to_string()).collect());
	let mut scopes: Vec<String> = vec![];
	for scope in configured.into_iter().filter(|s| !s.is_empty()) {
		if !scopes.contains(&scope) {
			scopes.push(scope);
		}
	}
	o.claims = Some(claims_for_scopes(&scopes));
	o.scopes = Some(scopes);
	o.code_expires_in.get_or_insert(600);
	o.access_token_expires_in.get_or_insert(3600);
	o.m2m_access_token_expires_in.get_or_insert(3600);
	o.refresh_token_expires_in.get_or_insert(2_592_000);
	o.refresh_token_reuse_interval.get_or_insert(0);
	if o.store_tokens.is_none() {
		o.store_tokens = Some(crate::types::StoreTokens::Named("hashed".into()));
	}
	o.grant_types.get_or_insert_with(|| vec!["authorization_code".into(), "client_credentials".into(), "refresh_token".into()]);
	o
}

impl From<Options> for PluginOptions {
	fn from(options: Options) -> PluginOptions {
		let schema = crate::schema::schema(&options.schema);
		let plugin = OAuthProvider::new(options);
		PluginOptions { id: PLUGIN_ID.into(), schema, native: Some(NativePlugin(Arc::new(plugin))), ..Default::default() }
	}
}

/// A host's `oauthProvider(...)` plugin object, run natively: nothing of its
/// JavaScript side runs.
pub fn adopt_host_plugin(p: &mut PluginOptions) {
	let plugin = OAuthProvider::from_host(p);
	p.schema = crate::schema::schema(&plugin.options.schema);
	p.native = Some(NativePlugin(Arc::new(plugin)));
}

/// The rate limit `setting` sets, or `default` when it sets none.
fn rule(setting: Option<RateLimitSetting>, window: i64, max: i64) -> Option<RateLimitRule> {
	match setting {
		Some(RateLimitSetting::Off(_)) => None,
		Some(RateLimitSetting::Rule { window, max }) => Some(RateLimitRule { window, max }),
		None => Some(RateLimitRule { window, max }),
	}
}

impl OAuthProvider {
	/// The plugin's rate limit rules, by path.
	fn rate_limits(&self) -> Vec<(&'static str, Option<RateLimitRule>)> {
		let r = &self.options.rate_limit;
		vec![
			("/oauth2/token", rule(r.token, 60, 20)),
			("/oauth2/authorize", rule(r.authorize, 60, 30)),
			("/oauth2/introspect", rule(r.introspect, 60, 100)),
			("/oauth2/revoke", rule(r.revoke, 60, 30)),
			("/oauth2/register", rule(r.register, 60, 5)),
			("/oauth2/client/rotate-keys", rule(r.rotate_client_keys, 60, 5)),
			("/oauth2/userinfo", rule(r.userinfo, 60, 60)),
		]
	}
}

/// Whether the request carries a signed authorization query.
fn has_oauth_query(ctx: &Ctx) -> bool {
	ctx.body.get("oauth_query").is_some_and(better_auth::db::schema::truthy)
}

/// A request that carries a signed authorization query must carry this
/// server's signature, unexpired; the query, without its signature fields,
/// is the request's authorization state.
fn verify_oauth_query(ctx: &mut Ctx) -> better_auth::runtime::BoxFuture<'_, HookResult> {
	boxed(async move {
		let query = ctx.body.get("oauth_query").map(better_auth::js::string).unwrap_or_default();
		if !verify_oauth_query_params(&query, &ctx.auth.secret) {
			return Err(ApiError::new("BAD_REQUEST", Some(json!({ "error": "invalid_signature" }))).into());
		}
		let mut params = Params::parse(&query);
		let post_login_cleared_for_session = params.get(POST_LOGIN_CLEARED_PARAM).map(String::from);
		for name in ["sig", "exp", ISSUED_AT_PARAM, POST_LOGIN_CLEARED_PARAM] {
			params.delete(name);
		}
		let issued_at = signed_query_issued_at(&query);
		let query = params.to_query();
		// A social or SSO sign-in leaves for the provider: the query rides the
		// OAuth state, where the client cannot reach it, and resumes on the
		// callback.
		if ctx.path == "/sign-in/social" || ctx.path == "/sign-in/sso" {
			let mut server_context = serde_json::Map::new();
			server_context.insert("query".into(), json!(query));
			if let Some(issued_at) = issued_at {
				server_context.insert(SIGNED_QUERY_ISSUED_AT_MS.into(), json!(issued_at));
			}
			better_auth::api::oauth::add_oauth_server_context(ctx, server_context);
		}
		OAuthRequestState { query: Some(query), signed_query_issued_at: issued_at, post_login_cleared_for_session }.set(ctx);
		Ok(None)
	})
}

/// The server context key of the signed query's issue time, ms.
const SIGNED_QUERY_ISSUED_AT_MS: &str = "signedQueryIssuedAtMs";

/// An issue time as the state stored it: a positive number of ms, given as
/// a number or text.
fn issued_at_ms(value: &Value) -> Option<i64> {
	let ms = match value {
		Value::Number(n) => n.as_f64(),
		Value::String(s) => s.trim().parse::<f64>().ok(),
		_ => None,
	}?;
	(ms.is_finite() && ms > 0.0).then_some(ms as i64)
}

/// The session token a response sets: the user just signed in.
fn session_cookie_set(ctx: &Ctx) -> Option<String> {
	let set_cookies: Vec<&str> = ctx.response_headers.get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()).collect();
	if set_cookies.is_empty() {
		return None;
	}
	let cookies = better_auth::cookies::parse_set_cookie_header(&set_cookies.join(", "));
	let value = cookies.get(&ctx.auth.cookies.session_token.name)?.get("value")?.as_str()?.to_string();
	Some(value.split('.').next().unwrap_or_default().to_string())
}

/// After a sign-in that carried an authorization's signed query, the
/// authorization resumes for the new session, without the `login` prompt
/// it just satisfied (and `max_age` with it, when the session is newer than
/// the query).
fn resume_after_login(ctx: &mut Ctx) -> better_auth::runtime::BoxFuture<'_, HookResult> {
	boxed(async move {
		let Some(token) = session_cookie_set(ctx).filter(|t| !t.is_empty()) else { return Ok(None) };
		// The query this request carried, or the one a social sign-in's state
		// brought back through the provider.
		let state = OAuthRequestState::get(ctx).unwrap_or_default();
		let server_context = better_auth::api::oauth::oauth_server_context(ctx);
		let carried = server_context.and_then(|c| c.get("query")).and_then(Value::as_str).map(String::from);
		let carried_issued_at = server_context.and_then(|c| c.get(SIGNED_QUERY_ISSUED_AT_MS)).and_then(issued_at_ms);
		let Some(query) = state.query.clone().or(carried).filter(|q| !q.is_empty()) else { return Ok(None) };
		let signed_query_issued_at = state.signed_query_issued_at.or(carried_issued_at);
		let scope = ctx.scope().clone();
		let Some(session) = ctx.internal().find_session(&scope, &token).await? else { return Ok(None) };
		let fresh = crate::utils::is_session_fresh_for_signed_query(session.session.get("createdAt"), signed_query_issued_at);
		ctx.session = Some(session);
		let fetch_mode = ctx.request_header("sec-fetch-mode").map(str::to_lowercase);
		let accept = ctx.request_header("accept").unwrap_or_default().to_lowercase();
		let navigation = match fetch_mode.as_deref() {
			Some(mode) => mode == "navigate",
			None => accept.contains("text/html") || accept.contains("application/xhtml+xml"),
		};
		let mut next = Params::parse(&query).without_prompt("login");
		if fresh {
			next.delete("max_age");
		}
		ctx.query = Value::Object(next.to_map());
		let reply = crate::authorize::run_authorize(ctx, AuthorizeSettings::default(), !navigation).await;
		Ok(Some(reply.map_err(|e| match e {
			Error::Api(api) => *api,
			other => ApiError::msg("INTERNAL_SERVER_ERROR", other.to_string()),
		})))
	})
}

async fn server_config(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let has_openid = provider.options.scopes.as_ref().is_some_and(|s| s.iter().any(|s| s == "openid"));
	let document =
		if has_openid { oidc_server_metadata(&auth, provider).await? } else { oauth_authorization_server_metadata(&auth, provider).await? };
	ctx.json(Value::Object(document))
}

async fn openid_config(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	if provider.options.scopes.as_ref().is_some_and(|s| !s.iter().any(|s| s == "openid")) {
		return Err(ApiError::new("NOT_FOUND", None).into());
	}
	ctx.json(Value::Object(oidc_server_metadata(&auth, provider).await?))
}

fn register_endpoint() -> Endpoint {
	use crate::oauth_endpoint::invalid_request;
	Endpoint {
		body: Some(crate::zod::client_registration_request),
		no_store: true,
		on_validation_error: Some(|issues| {
			let by_field = [
				("redirect_uris", FieldCode::Fixed("invalid_redirect_uri")),
				("post_logout_redirect_uris", FieldCode::Fixed("invalid_redirect_uri")),
				("software_statement", FieldCode::Fixed("invalid_software_statement")),
				// RFC 8707 §2: a malformed resource is `invalid_target`, as an
				// unknown one is.
				("resources", FieldCode::Fixed("invalid_target")),
			];
			invalid_request(issues, &by_field, "invalid_client_metadata")
		}),
		openapi: Some(crate::openapi("registerOAuthClient")),
		..Endpoint::new("registerOAuthClient", "/oauth2/register", &["POST"], |ctx| boxed(crate::register::register_endpoint(ctx)))
	}
}

/// A body field that is a string when given.
fn text() -> Schema {
	v::optional(v::string())
}

/// The client authentication fields every client-authenticated endpoint
/// takes in its body.
fn client_authentication_fields() -> Vec<(&'static str, Schema)> {
	vec![("client_id", text()), ("client_secret", text()), ("client_assertion", text()), ("client_assertion_type", text())]
}

fn claims_parameter(value: &Value) -> Option<&'static str> {
	(!crate::claims_request::is_valid(Some(value))).then_some("claims must be a valid Claims request object")
}

fn consent_body() -> Schema {
	v::object(vec![
		("accept", v::describe(v::boolean(), "Accept or deny user consent for a set of scopes")),
		(
			"scope",
			v::describe(
				text(),
				"List of accept of accepted space-separated scopes. If none is provided, then all originally requested scopes are accepted.",
			),
		),
		(
			"claims",
			v::describe(
				v::optional(Schema::Refine(Box::new(Schema::Union(vec![v::string(), v::record(v::any())])), claims_parameter)),
				"Accepted OIDC claims request object. If none is provided, then all originally requested claims are accepted.",
			),
		),
		("oauth_query", v::describe(text(), "The redirected page's query parameters")),
	])
}

fn continue_body() -> Schema {
	let flag = |description: &'static str| v::describe(v::optional(v::boolean()), description);
	v::object(vec![
		("selected", flag("Confirms an account has been selected and authorization can proceed.")),
		("created", flag("Confirms an account was registered")),
		("postLogin", flag("Resumes after the post login page. postLogin.shouldRedirect runs again with isContinuation: true.")),
		("oauth_query", v::describe(text(), "The redirected page's query parameters")),
	])
}

fn token_body() -> Schema {
	let mut fields = vec![("grant_type", v::trimmed(v::nonempty()))];
	fields.extend(client_authentication_fields());
	fields.extend([
		("code", text()),
		("code_verifier", text()),
		("redirect_uri", v::optional(crate::zod::redirect_uri_syntax())),
		("refresh_token", text()),
		("resource", v::optional(Schema::Union(vec![crate::zod::resource_uri(), crate::zod::nonempty_array(crate::zod::resource_uri())]))),
		("scope", text()),
	]);
	v::loose(fields)
}

/// The body of introspection and revocation.
fn token_lookup_body() -> Schema {
	let mut fields = client_authentication_fields();
	fields.extend([("token", v::string()), ("token_type_hint", text())]);
	v::object(fields)
}

fn end_session_request() -> Schema {
	v::optional(v::object(vec![
		("id_token_hint", text()),
		("client_id", text()),
		("post_logout_redirect_uri", v::optional(crate::zod::redirect_uri_syntax())),
		("state", text()),
	]))
}

fn oauth_validation_error(issues: &[better_auth::validation::Issue]) -> Error {
	crate::oauth_endpoint::invalid_request(issues, &[], "invalid_request")
}

/// The grant, token, logout and key rotation endpoints.
fn flow_endpoints() -> Vec<Endpoint> {
	vec![
		crate::authorize::endpoint(),
		Endpoint {
			body: Some(consent_body),
			middleware: &[session_middleware],
			openapi: Some(crate::openapi("oauth2Consent")),
			..Endpoint::new("oauth2Consent", "/oauth2/consent", &["POST"], |ctx| boxed(crate::consent::consent_endpoint(ctx)))
		},
		Endpoint {
			body: Some(continue_body),
			middleware: &[session_middleware],
			openapi: Some(crate::openapi("oauth2Continue")),
			..Endpoint::new("oauth2Continue", "/oauth2/continue", &["POST"], |ctx| boxed(crate::consent::continue_endpoint(ctx)))
		},
		Endpoint {
			// RFC 8707 §2: `resource` may repeat, which only the raw body keeps.
			clone_request: true,
			body: Some(token_body),
			no_store: true,
			allowed_media_types: Some(&["application/x-www-form-urlencoded"]),
			on_validation_error: Some(|issues| {
				let by_field = [
					("grant_type", FieldCode::Map { missing: Some("invalid_request"), invalid: Some("unsupported_grant_type") }),
					("resource", FieldCode::Map { missing: None, invalid: Some("invalid_target") }),
				];
				crate::oauth_endpoint::invalid_request(issues, &by_field, "invalid_request")
			}),
			openapi: Some(crate::openapi("oauth2Token")),
			..Endpoint::new("oauth2Token", "/oauth2/token", &["POST"], |ctx| boxed(crate::token::token_endpoint(ctx)))
		},
		Endpoint {
			// Credential cardinality is checked on the raw form body.
			clone_request: true,
			body: Some(token_lookup_body),
			no_store: true,
			allowed_media_types: Some(&["application/x-www-form-urlencoded"]),
			on_validation_error: Some(oauth_validation_error),
			openapi: Some(crate::openapi("oauth2Introspect")),
			..Endpoint::new("oauth2Introspect", "/oauth2/introspect", &["POST"], |ctx| boxed(crate::introspect::introspect_endpoint(ctx)))
		},
		Endpoint {
			clone_request: true,
			body: Some(token_lookup_body),
			allowed_media_types: Some(&["application/x-www-form-urlencoded"]),
			on_validation_error: Some(oauth_validation_error),
			openapi: Some(crate::openapi("oauth2Revoke")),
			..Endpoint::new("oauth2Revoke", "/oauth2/revoke", &["POST"], |ctx| boxed(crate::revoke::revoke_endpoint(ctx)))
		},
		Endpoint {
			body: Some(|| v::optional(v::loose(vec![("access_token", text())]))),
			no_store: true,
			allowed_media_types: Some(&["application/x-www-form-urlencoded"]),
			openapi: Some(crate::openapi("oauth2UserInfo")),
			..Endpoint::new("oauth2UserInfo", "/oauth2/userinfo", &["GET", "POST"], |ctx| boxed(crate::userinfo::user_info_endpoint(ctx)))
		},
		Endpoint {
			body: Some(end_session_request),
			query: Some(end_session_request),
			no_store: true,
			// The generated client sends JSON.
			allowed_media_types: Some(&["application/x-www-form-urlencoded", "application/json"]),
			on_validation_error: Some(oauth_validation_error),
			openapi: Some(crate::openapi("oauth2EndSession")),
			..Endpoint::new("oauth2EndSession", "/oauth2/end-session", &["GET", "POST"], |ctx| boxed(crate::logout::end_session_endpoint(ctx)))
		},
		Endpoint {
			body: Some(|| v::object(vec![("action", Schema::Literal(json!("confirm")))])),
			no_store: true,
			allowed_media_types: Some(&["application/x-www-form-urlencoded"]),
			on_validation_error: Some(oauth_validation_error),
			..Endpoint::new("oauth2EndSessionConfirmation", "/oauth2/end-session/confirm", &["POST"], |ctx| {
				boxed(crate::logout::end_session_confirmation_endpoint(ctx))
			})
		},
	]
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for OAuthProvider {
	fn id(&self) -> &str {
		PLUGIN_ID
	}

	async fn init(&self, ctx: &mut AuthContext) -> Result<()> {
		self.validate()?;
		// Sessions are looked up by id in the database.
		if ctx.options.secondary_storage.is_some() && !ctx.options.session.store_session_in_database {
			return Err(Error::config("OAuth Provider requires `session.storeSessionInDatabase: true` when using secondaryStorage"));
		}
		// A replayed rotation assertion would hand over a client's keys, so
		// rotation needs single-use assertions, which these setups don't
		// enforce.
		if self.options.allow_client_key_rotation {
			let serial = matches!(&ctx.options.advanced.database.generate_id, Some(GenerateId::Named(n)) if n == "serial");
			let gap = if ctx.adapter.id() == "memory" {
				Some("the memory adapter")
			} else if serial {
				Some("`advanced.database.generateId: \"serial\"`")
			} else {
				None
			};
			if let Some(gap) = gap {
				return Err(Error::config(format!("`allowClientKeyRotation` requires single-use client assertions, which {gap} does not enforce")));
			}
		}
		// A failed seed must not fail startup: a resource lookup retries it.
		if let Err(e) = seed_resources_once(ctx, self).await {
			log_startup_seed_failure(ctx, &e);
		}
		log_enforce_per_client_resources(self);
		// An invalid configured issuer fails now. A dynamic base URL resolves
		// per request, so there is nothing to check for it.
		if !self.options.disable_jwt_plugin {
			let jwt = jwt_options(ctx)?;
			let issuer = jwt.jwt.issuer.clone().unwrap_or_else(|| ctx.base_url.clone());
			let dynamic = jwt.jwt.issuer.is_none() && ctx.is_dynamic();
			if url::Url::parse(&issuer).is_err() && !(dynamic && issuer.is_empty()) {
				return Err(Error::internal(format!("Invalid URL: {issuer}")));
			}
		}
		Ok(())
	}

	async fn on_request(&self, auth: &AuthContext, req: &HttpRequest) -> Result<Option<OnRequest>> {
		Ok(self.issuer_metadata(auth, req).await?.map(OnRequest::Respond))
	}

	fn endpoints(&self) -> Vec<Endpoint> {
		let mut endpoints = vec![
			Endpoint {
				server_only: true,
				..Endpoint::new("getOAuthServerConfig", "/.well-known/oauth-authorization-server", &["GET"], |ctx| boxed(server_config(ctx)))
			},
			Endpoint {
				server_only: true,
				..Endpoint::new("getOpenIdConfig", "/.well-known/openid-configuration", &["GET"], |ctx| boxed(openid_config(ctx)))
			},
		];
		endpoints.extend(flow_endpoints());
		endpoints.push(register_endpoint());
		endpoints.extend(crate::oauth_client::endpoints());
		endpoints.extend(crate::oauth_consent::endpoints());
		endpoints.extend(crate::oauth_resource::endpoints());
		endpoints
	}

	fn hooks(&self) -> Option<Arc<dyn better_auth::hooks::RawHooks>> {
		Some(Arc::new(SessionLogoutHooks))
	}

	fn before(&self) -> Vec<Hook> {
		vec![Hook { matcher: Matcher::Native(has_oauth_query), handler: Arc::new(verify_oauth_query) }]
	}

	fn after(&self) -> Vec<Hook> {
		vec![Hook { matcher: Matcher::Native(|ctx| session_cookie_set(ctx).is_some()), handler: Arc::new(resume_after_login) }]
	}

	async fn rate_limit(&self, path: &str) -> Result<Option<RateLimitRule>> {
		Ok(self.rate_limits().into_iter().find(|(p, _)| *p == path).and_then(|(_, rule)| rule))
	}

	fn rate_limit_windows(&self) -> Vec<i64> {
		self.rate_limits().into_iter().filter_map(|(_, rule)| rule.map(|r| r.window)).collect()
	}
}
