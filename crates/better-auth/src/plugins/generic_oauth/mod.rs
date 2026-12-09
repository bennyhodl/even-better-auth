//! The generic OAuth plugin: any OAuth 2.0 / OpenID Connect provider as a
//! social provider, `plugins/generic-oauth` upstream.
//!
//! The plugin has no endpoints. Its `init` builds one [`Provider`] per
//! [`Config`] (reading the discovery document when there is one) and puts
//! them ahead of the configured social providers, so sign-in goes through
//! `/sign-in/social` and `/callback/:id`. A provider whose discovery failed
//! is kept aside and built again when a request names it.

mod providers;

use std::sync::{Arc, Mutex};

use indexmap::IndexMap;
use serde::Deserialize;
use serde_json::{Map, Value, json};

pub use self::providers::{HelperOptions, auth0, gumroad, hubspot, keycloak, line, microsoft_entra_id, okta, patreon, slack, yandex};
use super::{Hook, Matcher, NativePlugin, Plugin};
use crate::api::Ctx;
use crate::callback::Callback;
use crate::context::AuthContext;
use crate::error::{ApiError, Error, Result};
use crate::http_client::{FetchRequest, FetchResult, SharedHttp};
use crate::logger::Logger;
use crate::oauth2::{self, AuthorizationUrl, Client, TokenCall, TokenEndpointAuth, Tokens, jwks};
use crate::options::PluginOptions;
use crate::runtime::boxed;
use crate::social::{
	AuthorizationRequest, CodeExchange, IdTokenConfig, Provider, ProviderOptions, TokenEndpointAuthOption, UserInfo, UserInfoInput,
	verify_provider_id_token,
};

crate::error::error_codes! {
	/// `GENERIC_OAUTH_ERROR_CODES` upstream.
	INVALID_OAUTH_CONFIGURATION = "Invalid OAuth configuration",
	TOKEN_URL_NOT_FOUND = "Invalid OAuth configuration. Token URL not found.",
}

/// A request waits on a discovery retry, so it is bounded.
const DISCOVERY_RETRY_TIMEOUT_MS: u64 = 10_000;
const MAX_DISCOVERY_REDIRECTS: usize = 5;

/// `refreshTokenParams`: extra token endpoint parameters for a refresh, or
/// a function of the refreshing endpoint's context returning them.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum RefreshTokenParams {
	Fn(Callback),
	Static(IndexMap<String, String>),
}

/// `GenericOAuthConfig`: one provider. Functions are [`Callback`]s taking
/// upstream's arguments: `accountSubject({ tokens, profile })`,
/// `getToken({ code, redirectURI, codeVerifier, deviceId })`,
/// `getUserInfo(tokens)` and `mapProfileToUser(profile)`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Config {
	pub provider_id: String,
	/// Defaults to the provider id.
	pub name: Option<String>,
	/// The provider's stable id for the user. Default: the ID token's `sub`
	/// for an OpenID Connect provider, the profile's `id` otherwise.
	pub account_subject: Option<Callback>,
	/// Fills in the endpoints left unset below.
	pub discovery_url: Option<String>,
	/// Refuse to build the provider unless discovery published a key set
	/// to verify ID tokens against.
	pub require_id_token_verification: bool,
	pub authorization_url: Option<String>,
	pub token_url: Option<String>,
	pub user_info_url: Option<String>,
	pub end_session_endpoint: Option<String>,
	#[serde(rename = "postLogoutRedirectURI")]
	pub post_logout_redirect_uri: Option<String>,
	pub disable_provider_logout: bool,
	pub client_id: String,
	pub client_secret: Option<String>,
	pub token_endpoint_auth: Option<TokenEndpointAuthOption>,
	pub scopes: Option<Vec<String>>,
	#[serde(rename = "redirectURI")]
	pub redirect_uri: Option<String>,
	pub response_type: Option<String>,
	/// `query` or `form_post`.
	pub response_mode: Option<String>,
	pub prompt: Option<String>,
	/// Default `true`.
	pub pkce: Option<bool>,
	pub access_type: Option<String>,
	/// The access token's lifetime in seconds, for a provider whose token
	/// response has no `expires_in`.
	pub access_token_expires_in: Option<f64>,
	/// Exchanges the code in place of the token endpoint request.
	pub get_token: Option<Callback>,
	/// Fetches the profile in place of the ID token and user info endpoint.
	pub get_user_info: Option<Callback>,
	pub map_profile_to_user: Option<Callback>,
	pub authorization_url_params: Option<IndexMap<String, String>>,
	pub token_url_params: Option<IndexMap<String, String>>,
	pub refresh_token_params: Option<RefreshTokenParams>,
	pub disable_implicit_sign_up: bool,
	pub disable_sign_up: bool,
	/// `basic` or `post`; `token_endpoint_auth` wins over it.
	pub authentication: Option<String>,
	/// Sent with the discovery request, and with the key set request when
	/// the key set is on the discovery document's origin.
	pub discovery_headers: Option<IndexMap<String, String>>,
	/// Sent with token endpoint requests.
	pub authorization_headers: Option<IndexMap<String, String>>,
	pub override_user_info: bool,
	pub require_email_verification: bool,
	pub allow_idp_initiated: bool,
	pub disable_id_token_nonce_binding: bool,
}

/// `genericOAuth({ config })`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Options {
	pub config: Vec<Config>,
}

impl From<Options> for PluginOptions {
	fn from(o: Options) -> PluginOptions {
		let mut seen: Vec<&str> = vec![];
		let mut duplicates: Vec<&str> = vec![];
		for c in &o.config {
			let id = c.provider_id.as_str();
			if seen.contains(&id) && !duplicates.contains(&id) {
				duplicates.push(id);
			}
			seen.push(id);
		}
		if !duplicates.is_empty() {
			Logger::default().warn(&format!("Duplicate provider IDs found: {}", duplicates.join(", ")));
		}
		PluginOptions { id: "generic-oauth".into(), native: Some(NativePlugin(Arc::new(GenericOAuth::from_options(o)))), ..Default::default() }
	}
}

pub struct GenericOAuth {
	/// The configuration, or why a host's options could not be read.
	config: std::result::Result<Vec<Arc<Config>>, String>,
	/// Providers skipped because discovery failed, by id.
	pending: Mutex<IndexMap<String, Arc<Config>>>,
}

impl GenericOAuth {
	fn from_options(o: Options) -> Self {
		GenericOAuth { config: Ok(o.config.into_iter().map(Arc::new).collect()), pending: Default::default() }
	}

	/// From a host's plugin object: `options.config`, functions as handles.
	pub fn new(p: &PluginOptions) -> Self {
		match p.typed::<Options>(p.rest.get("options").unwrap_or(&Value::Null)) {
			Ok(o) => Self::from_options(o),
			Err(e) => GenericOAuth { config: Err(e.to_string()), pending: Default::default() },
		}
	}

	fn pending(&self) -> std::sync::MutexGuard<'_, IndexMap<String, Arc<Config>>> {
		self.pending.lock().unwrap_or_else(|e| e.into_inner())
	}

	/// `retryDiscovery`. Each request runs its own retry, so none waits on
	/// another's; the first to succeed installs the provider.
	async fn retry_discovery(&self, auth: &AuthContext, provider_id: &str) -> Result<()> {
		let Some(config) = self.pending().get(provider_id).cloned() else { return Ok(()) };
		let Some(provider) = build_providers(&[config], auth, Some(DISCOVERY_RETRY_TIMEOUT_MS)).await?.pop() else { return Ok(()) };
		if self.pending().shift_remove(provider_id).is_some() {
			auth.social_providers.prepend(vec![provider]);
		}
		Ok(())
	}
}

/// `requestedProviderId`: the provider a request names.
fn requested_provider_id(ctx: &Ctx) -> Option<&str> {
	fn named(v: Option<&Value>) -> Option<&Value> {
		v.filter(|v| !v.is_null())
	}
	named(ctx.body.get("provider"))
		.or_else(|| named(ctx.body.get("providerId")))
		.or_else(|| named(ctx.query.get("provider")))
		.or_else(|| named(ctx.params.get("id")))
		.and_then(Value::as_str)
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for GenericOAuth {
	fn id(&self) -> &str {
		"generic-oauth"
	}

	async fn init(&self, ctx: &mut AuthContext) -> Result<()> {
		let config = self.config.as_ref().map_err(|e| Error::config(format!("Invalid generic OAuth options: {e}")))?;
		let built = build_providers(config, ctx, None).await?;
		*self.pending() =
			config.iter().filter(|c| !built.iter().any(|p| p.id() == c.provider_id)).map(|c| (c.provider_id.clone(), c.clone())).collect();
		for p in &built {
			if ctx.provider(p.id()).is_some() {
				ctx.logger.warn(&format!("Generic OAuth provider \"{}\" shadows a built-in social provider with the same ID", p.id()));
			}
		}
		ctx.social_providers.prepend(built);
		Ok(())
	}

	fn before(&self) -> Vec<Hook> {
		/// The plugin and the provider a request names.
		fn named(ctx: &Ctx) -> Option<(&GenericOAuth, &str)> {
			super::find::<GenericOAuth>(&ctx.auth).zip(requested_provider_id(ctx))
		}
		vec![Hook {
			matcher: Matcher::Native(|ctx| named(ctx).is_some_and(|(plugin, id)| plugin.pending().contains_key(id))),
			handler: Arc::new(|ctx| {
				boxed(async move {
					let auth = ctx.auth.clone();
					if let Some((plugin, id)) = named(ctx) {
						plugin.retry_discovery(&auth, id).await?;
					}
					Ok(None)
				})
			}),
		}]
	}
}

/// What discovery (or the configuration alone) settled for a provider.
#[derive(Default)]
struct Endpoints {
	authorization: Option<String>,
	token: Option<String>,
	user_info: Option<String>,
	end_session: Option<String>,
	issuer: Option<String>,
	/// The discovery document lists ID token signing algorithms.
	is_oidc: bool,
	id_token: Option<IdTokenConfig>,
}

/// `fetchDiscovery`: the discovery document, or `None` when the provider
/// did not answer with one. With `headers`, redirects are followed here and
/// only within the configured origin: a client following them itself would
/// forward the headers to another origin.
async fn fetch_discovery(http: &SharedHttp, url: &str, headers: Option<&IndexMap<String, String>>, timeout_ms: Option<u64>) -> Result<Option<Value>> {
	let mut target = url.to_string();
	let mut hop = 0;
	loop {
		let mut req = FetchRequest { timeout_ms, ..FetchRequest::get(&target) };
		match headers {
			Some(h) => {
				req.manual_redirects = true;
				for (k, v) in h {
					req = req.header(k, v.clone());
				}
			}
			None => req = req.follow_redirects(),
		}
		let data = match http.fetch(req).await? {
			FetchResult::Redirect { location: Some(location), .. } => {
				let origin = |u: &str| url::Url::parse(u).map(|u| u.origin()).map_err(|e| Error::internal(format!("Invalid URL: {e}")));
				let next = url::Url::parse(&target).and_then(|t| t.join(&location)).map_err(|e| Error::internal(format!("Invalid URL: {e}")))?;
				if next.origin() != origin(url)? {
					return Err(Error::internal(format!(
						"discovery redirected to {}; with discoveryHeaders set, only same-origin redirects are followed. Set discoveryUrl to the final URL.",
						next.origin().ascii_serialization()
					)));
				}
				if hop >= MAX_DISCOVERY_REDIRECTS {
					return Err(Error::internal(format!(
						"discovery redirected more than {MAX_DISCOVERY_REDIRECTS} times. Set discoveryUrl to the final URL."
					)));
				}
				target = next.to_string();
				hop += 1;
				continue;
			}
			FetchResult::Data(data) if data.is_object() => data,
			_ => return Ok(None),
		};
		// The issuer must be a syntactically valid URL.
		if let Some(issuer) = data.get("issuer").and_then(Value::as_str).filter(|s| !s.is_empty())
			&& url::Url::parse(issuer).is_err()
		{
			return Ok(None);
		}
		return Ok(Some(data));
	}
}

/// `buildProviders`: a provider per config. A provider whose discovery left
/// it unusable is logged and left out; a configuration that can never work
/// is an error.
async fn build_providers(configs: &[Arc<Config>], auth: &AuthContext, discovery_timeout: Option<u64>) -> Result<Vec<Arc<dyn Provider>>> {
	let mut out: Vec<Arc<dyn Provider>> = vec![];
	for c in configs {
		let id = &c.provider_id;
		let mut e = Endpoints {
			authorization: c.authorization_url.clone(),
			token: c.token_url.clone(),
			user_info: c.user_info_url.clone(),
			end_session: c.end_session_endpoint.clone(),
			..Default::default()
		};
		if let Some(discovery_url) = &c.discovery_url {
			let discovered = match fetch_discovery(&auth.http, discovery_url, c.discovery_headers.as_ref(), discovery_timeout).await {
				Ok(d) => d,
				Err(err) => {
					auth.logger.error(&format!("Discovery fetch failed for \"{id}\": {err}"));
					None
				}
			};
			if let Some(d) = discovered {
				let s = |k: &str| d.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from);
				e.authorization = e.authorization.or_else(|| s("authorization_endpoint"));
				e.token = e.token.or_else(|| s("token_endpoint"));
				e.user_info = e.user_info.or_else(|| s("userinfo_endpoint"));
				e.end_session = e.end_session.or_else(|| s("end_session_endpoint"));
				e.issuer = s("issuer");
				let algorithms: Vec<String> = d
					.get("id_token_signing_alg_values_supported")
					.and_then(Value::as_array)
					.map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
					.unwrap_or_default();
				e.is_oidc = !algorithms.is_empty();
				if let (Some(jwks_uri), Some(issuer)) = (s("jwks_uri"), e.issuer.clone()) {
					let base = url::Url::parse(discovery_url);
					let Ok(jwks_url) = base.clone().and_then(|b| b.join(&jwks_uri)) else {
						auth.logger.error(&format!("Provider \"{id}\": invalid jwks_uri \"{jwks_uri}\" in discovery document. Provider skipped."));
						continue;
					};
					// The key set request refuses redirects, so these headers
					// stay on the discovery origin.
					let same_origin = base.is_ok_and(|b| b.origin() == jwks_url.origin());
					let jwks_headers = c.discovery_headers.iter().flatten().filter(|_| same_origin).map(|(k, v)| (k.clone(), v.clone())).collect();
					e.id_token = Some(IdTokenConfig {
						jwks_url: Some(jwks_url.to_string()),
						issuer: vec![issuer],
						audience: vec![c.client_id.clone()],
						algorithms,
						// jose's `createRemoteJWKSet` upstream.
						plain_fetch: true,
						jwks_cache: Some(jwks::JwksCache::default()),
						jwks_headers,
						..Default::default()
					});
				}
			}
			if e.authorization.is_none() || (e.token.is_none() && c.get_token.is_none()) {
				auth.logger
					.error(&format!("Provider \"{id}\": discovery left no usable authorization endpoint or token exchange. Provider skipped."));
				continue;
			}
		}
		if c.require_id_token_verification && e.id_token.is_none() {
			let message = format!("Provider \"{id}\": requires verified ID tokens, but discovery did not provide a usable issuer and jwks_uri.");
			if c.discovery_url.is_some() {
				auth.logger.error(&format!("{message} Provider skipped."));
				continue;
			}
			return Err(Error::internal(message));
		}
		let has_secret = c.client_secret.as_deref().is_some_and(|s| !s.is_empty());
		let method = c.token_endpoint_auth.as_ref().map(|a| a.method.as_str());
		match method {
			Some(m @ ("private_key_jwt" | "none")) if has_secret => {
				return Err(Error::internal(format!("Provider \"{id}\": tokenEndpointAuth.method \"{m}\" cannot be combined with clientSecret")));
			}
			Some(m @ ("client_secret_basic" | "client_secret_post")) if !has_secret => {
				return Err(Error::internal(format!("Provider \"{id}\": tokenEndpointAuth.method \"{m}\" requires clientSecret")));
			}
			None if !has_secret && c.authentication.as_deref() == Some("basic") => {
				return Err(Error::internal(format!("Provider \"{id}\": authentication \"basic\" requires clientSecret")));
			}
			_ => {}
		}
		out.push(Arc::new(GenericProvider {
			name: c.name.clone().unwrap_or_else(|| id.clone()),
			options: ProviderOptions {
				client_id: json!(c.client_id),
				client_secret: c.client_secret.clone(),
				redirect_uri: c.redirect_uri.clone(),
				token_endpoint_auth: c.token_endpoint_auth.clone(),
				disable_implicit_sign_up: c.disable_implicit_sign_up,
				disable_sign_up: c.disable_sign_up,
				override_user_info_on_sign_in: c.override_user_info,
				require_email_verification: c.require_email_verification,
				..Default::default()
			},
			config: c.clone(),
			endpoints: e,
			http: auth.http.clone(),
			logger: auth.logger.clone(),
			base_url: auth.base_url.clone(),
		}));
	}
	Ok(out)
}

struct GenericProvider {
	config: Arc<Config>,
	name: String,
	/// What the sign-in endpoints read off any provider.
	options: ProviderOptions,
	endpoints: Endpoints,
	http: SharedHttp,
	logger: Logger,
	base_url: String,
}

fn pairs(map: &Option<IndexMap<String, String>>) -> Vec<(String, String)> {
	map.iter().flatten().map(|(k, v)| (k.clone(), v.clone())).collect()
}

/// A JavaScript-falsy value: what `a && b` and `!a` test.
fn truthy(v: Option<&Value>) -> bool {
	v.is_some_and(crate::db::schema::truthy)
}

impl GenericProvider {
	fn pkce(&self) -> bool {
		self.config.pkce.unwrap_or(true)
	}

	/// The token endpoint call both grants share. `tokenEndpointAuth` wins
	/// over the older `authentication`.
	fn token_call<'a>(&self, endpoint: &'a str, additional_params: Vec<(String, String)>) -> TokenCall<'a> {
		let c = &self.config;
		let auth = match (&c.token_endpoint_auth, c.authentication.as_deref()) {
			(Some(_), _) => self.options.token_auth(),
			(None, Some("basic")) => TokenEndpointAuth::Basic,
			(None, _) => TokenEndpointAuth::Default,
		};
		TokenCall {
			client: Client {
				client_id: json!(c.client_id),
				client_secret: c.client_secret.clone(),
				client_key: None,
				redirect_uri: c.redirect_uri.clone(),
			},
			token_endpoint: endpoint,
			auth,
			headers: pairs(&c.authorization_headers),
			additional_params,
			resource: vec![],
		}
	}

	fn token_url(&self) -> Result<&str> {
		self.endpoints.token.as_deref().ok_or_else(|| ApiError::from_code("BAD_REQUEST", codes::TOKEN_URL_NOT_FOUND).into())
	}

	/// `fetchUserInfo`: the profile from the ID token's claims when they
	/// name a subject and an email, else from the user info endpoint.
	/// `claims` are the ID token's when it was verified; otherwise it is
	/// decoded as received from the token endpoint.
	async fn fetch_user_info(&self, tokens: &Tokens, claims: Option<&Map<String, Value>>) -> Result<Option<Value>> {
		if let Some(id_token) = tokens.id_token.as_deref().filter(|t| !t.is_empty()) {
			let decoded = claims.cloned().or_else(|| oauth2::decode_jwt(id_token));
			if let Some(decoded) = decoded.filter(|d| truthy(d.get("sub")) && truthy(d.get("email"))) {
				let mut profile = Map::new();
				profile.insert("id".into(), decoded["sub"].clone());
				profile.insert("emailVerified".into(), json!(decoded.get("email_verified").and_then(oauth2::parse_string_boolean).unwrap_or(false)));
				if let Some(picture) = decoded.get("picture") {
					profile.insert("image".into(), picture.clone());
				}
				profile.extend(decoded);
				return Ok(Some(Value::Object(profile)));
			}
		}
		let (Some(url), Some(access_token)) = (&self.endpoints.user_info, tokens.access_token.as_deref().filter(|t| !t.is_empty())) else {
			return Ok(None);
		};
		let request = FetchRequest::get(url).follow_redirects().header("authorization", format!("Bearer {access_token}"));
		let Some(data) = self.http.fetch(request).await?.data().filter(crate::db::schema::truthy) else { return Ok(None) };
		let mut profile = data.as_object().cloned().unwrap_or_default();
		profile.insert("emailVerified".into(), json!(profile.get("email_verified").and_then(oauth2::parse_string_boolean).unwrap_or(false)));
		match profile.get("picture").cloned() {
			Some(picture) => profile.insert("image".into(), picture),
			None => crate::db::take(&mut profile, "image"),
		};
		Ok(Some(Value::Object(profile)))
	}

	/// `resolveUserInfo`. `claims` are a verified ID token's: the profile
	/// must then describe the same subject.
	async fn resolve_user_info(&self, tokens: &Tokens, tokens_json: Value, claims: Option<&Map<String, Value>>) -> Result<Option<UserInfo>> {
		let c = &self.config;
		let raw = match &c.get_user_info {
			Some(f) => Some(f.call(vec![tokens_json]).await?),
			None => self.fetch_user_info(tokens, claims).await?,
		};
		let Some(raw) = raw.filter(crate::db::schema::truthy) else { return Ok(None) };
		// A custom profile may use another identifier and leave `sub` out.
		let requires_subject_match = c.get_user_info.is_none() || raw.get("sub").is_some_and(|s| !s.is_null());
		let profile_subject = raw.get("sub").map_or_else(|| "undefined".to_string(), crate::js::string);
		if let Some(subject) = claims.and_then(|claims| claims.get("sub"))
			&& requires_subject_match
			&& subject.as_str() != Some(profile_subject.as_str())
		{
			return Ok(None);
		}
		let mut user = Map::new();
		if let Some(email) = raw.get("email") {
			user.insert("email".into(), email.clone());
		}
		user.insert("emailVerified".into(), json!(raw.get("emailVerified").and_then(oauth2::parse_string_boolean).unwrap_or(false)));
		for key in ["image", "name"] {
			if let Some(v) = raw.get(key) {
				user.insert(key.into(), v.clone());
			}
		}
		if let Some(map) = &c.map_profile_to_user
			&& let Value::Object(mapped) = map.call(vec![raw.clone()]).await?
		{
			user.extend(mapped);
		}
		if user.get("image").is_some_and(Value::is_null) {
			crate::db::take(&mut user, "image");
		}
		Ok(Some(UserInfo { user, data: raw }))
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for GenericProvider {
	fn id(&self) -> &str {
		&self.config.provider_id
	}
	fn name(&self) -> &str {
		&self.name
	}
	fn options(&self) -> &ProviderOptions {
		&self.options
	}
	fn requires_id_token_nonce(&self) -> bool {
		self.endpoints.id_token.is_some() && !self.config.disable_id_token_nonce_binding
	}
	fn issuer(&self) -> Option<String> {
		self.endpoints.issuer.clone()
	}
	fn allow_idp_initiated(&self) -> bool {
		self.config.allow_idp_initiated
	}
	fn id_token(&self) -> Option<IdTokenConfig> {
		self.endpoints.id_token.clone()
	}
	fn http(&self) -> &SharedHttp {
		&self.http
	}

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let c = &self.config;
		let Some(endpoint) = self.endpoints.authorization.as_deref() else {
			return Err(ApiError::from_code("BAD_REQUEST", codes::INVALID_OAUTH_CONFIGURATION).into());
		};
		let mut scopes = req.scopes.clone();
		scopes.extend(c.scopes.iter().flatten().cloned());
		if self.endpoints.is_oidc && !scopes.iter().any(|s| s == "openid") {
			scopes.insert(0, "openid".into());
		}
		// Request parameters replace configured ones of the same name.
		let mut additional_params = pairs(&c.authorization_url_params);
		additional_params.extend(req.additional_params.iter().cloned());
		oauth2::create_authorization_url(AuthorizationUrl {
			client_id: oauth2::primary_client_id(&self.options.client_id),
			configured_redirect_uri: c.redirect_uri.as_deref(),
			redirect_uri: &req.redirect_uri,
			authorization_endpoint: endpoint,
			state: &req.state,
			code_verifier: self.pkce().then_some(req.code_verifier.as_str()),
			scopes,
			prompt: c.prompt.as_deref(),
			access_type: c.access_type.as_deref(),
			response_type: c.response_type.as_deref(),
			response_mode: c.response_mode.as_deref(),
			nonce: req.id_token_nonce.as_deref(),
			login_hint: req.login_hint.as_deref(),
			additional_params,
			..Default::default()
		})
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		let c = &self.config;
		let tokens = match &c.get_token {
			Some(get_token) => {
				let mut data = json!({ "code": req.code, "redirectURI": req.redirect_uri });
				if let Some(v) = &req.code_verifier {
					data["codeVerifier"] = json!(v);
				}
				if let Some(d) = &req.device_id {
					data["deviceId"] = json!(d);
				}
				Tokens::from_json(&get_token.call(vec![data]).await?)
			}
			None => {
				let call = self.token_call(self.token_url()?, pairs(&c.token_url_params));
				let verifier = req.code_verifier.as_deref().filter(|_| self.pkce());
				oauth2::validate_authorization_code(self.http.as_ref(), &call, &req.code, verifier, &req.redirect_uri, None).await?
			}
		};
		Ok(Some(oauth2::apply_default_access_token_expiry(tokens, c.access_token_expires_in)))
	}

	fn has_user_info_from_id_token(&self) -> bool {
		true
	}
	async fn user_info_from_id_token(&self, id_token: &str) -> Result<Option<UserInfo>> {
		let claims = match &self.endpoints.id_token {
			// The sign-in endpoint verified the token against this config.
			Some(_) => match oauth2::decode_jwt(id_token) {
				Some(claims) => Some(claims),
				None => return Ok(None),
			},
			None => None,
		};
		let tokens = Tokens { id_token: Some(id_token.into()), ..Default::default() };
		self.resolve_user_info(&tokens, json!({ "idToken": id_token }), claims.as_ref()).await
	}

	async fn get_user_info(&self, tokens: &Tokens, input: &UserInfoInput) -> Result<Option<UserInfo>> {
		let id_token = tokens.id_token.as_deref().filter(|t| !t.is_empty());
		let (Some(id_token), Some(_)) = (id_token, &self.endpoints.id_token) else {
			return self.resolve_user_info(tokens, tokens.to_json(), None).await;
		};
		let valid = verify_provider_id_token(self, id_token, input.expected_id_token_nonce.as_deref(), Value::Null).await;
		let Some(claims) = valid.then(|| oauth2::decode_jwt(id_token)).flatten() else {
			self.logger.error(&format!(
				"Provider \"{}\": id_token failed verification against the discovery JWKS or expected nonce",
				self.config.provider_id
			));
			return Ok(None);
		};
		self.resolve_user_info(tokens, tokens.to_json(), Some(&claims)).await
	}

	fn can_refresh(&self) -> bool {
		true
	}
	async fn refresh_access_token(&self, refresh_token: &str, ctx: &Value) -> Result<Tokens> {
		let c = &self.config;
		let endpoint = self.token_url()?;
		let params = match &c.refresh_token_params {
			Some(RefreshTokenParams::Static(params)) => params.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
			Some(RefreshTokenParams::Fn(f)) => match f.call(vec![ctx.clone()]).await? {
				Value::Object(params) => params.iter().map(|(k, v)| (k.clone(), crate::js::string(v))).collect(),
				_ => vec![],
			},
			None => vec![],
		};
		let mut call = self.token_call(endpoint, params);
		call.client.redirect_uri = None;
		let tokens = oauth2::refresh_access_token(self.http.as_ref(), &call, refresh_token).await?;
		Ok(oauth2::apply_default_access_token_expiry(tokens, c.access_token_expires_in))
	}

	fn supports_end_session(&self) -> bool {
		true
	}
	async fn end_session_url(&self, id_token: Option<&str>, post_logout: Option<&str>, state: Option<&str>) -> Result<Option<String>> {
		let c = &self.config;
		if c.disable_provider_logout {
			return Ok(None);
		}
		let Some(mut url) = self.endpoints.end_session.as_deref().and_then(|e| url::Url::parse(e).ok()) else { return Ok(None) };
		let id_token = id_token.filter(|t| !t.is_empty());
		if let Some(t) = id_token {
			crate::url::set_query_param(&mut url, "id_token_hint", t);
		}
		let post_logout = match post_logout.or(c.post_logout_redirect_uri.as_deref()).filter(|s| !s.is_empty()) {
			Some(uri) => Some(
				url::Url::parse(&self.base_url)
					.and_then(|base| base.join(uri))
					.map_err(|e| Error::internal(format!("Invalid URL: {e}")))?
					.to_string(),
			),
			None => None,
		};
		match post_logout {
			Some(uri) => {
				crate::url::set_query_param(&mut url, "post_logout_redirect_uri", &uri);
				crate::url::set_query_param(&mut url, "client_id", &c.client_id);
				if let Some(state) = state.filter(|s| !s.is_empty()) {
					crate::url::set_query_param(&mut url, "state", state);
				}
			}
			None if id_token.is_none() => crate::url::set_query_param(&mut url, "client_id", &c.client_id),
			None => {}
		}
		Ok(Some(url.to_string()))
	}

	async fn account_subject(&self, tokens: &Tokens, profile: &Value) -> Result<Value> {
		let or_empty = |v: Option<&Value>| v.filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!(""));
		if let Some(f) = &self.config.account_subject {
			return f.call(vec![json!({ "tokens": tokens.to_json(), "profile": profile })]).await;
		}
		if !self.endpoints.is_oidc {
			return Ok(or_empty(profile.get("id")));
		}
		// The token was verified on the way in, so it names the subject;
		// the profile only describes it.
		if let (Some(_), Some(id_token)) = (&self.endpoints.id_token, tokens.id_token.as_deref().filter(|t| !t.is_empty())) {
			return Ok(or_empty(oauth2::decode_jwt(id_token).as_ref().and_then(|claims| claims.get("sub"))));
		}
		Ok(or_empty(profile.get("sub")))
	}
}
