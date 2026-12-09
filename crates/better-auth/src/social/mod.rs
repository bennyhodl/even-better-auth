//! Social (OAuth) providers, `core/social-providers` upstream.
//!
//! Every provider implements [`Provider`]. The shared [`Base`] carries the
//! provider options and HTTP client and applies the user overrides every
//! upstream provider honours (`getUserInfo`, `mapProfileToUser`,
//! `refreshAccessToken`).

mod providers;

pub(crate) use self::providers::placeholder_email;
pub use providers::IDS as PROVIDER_IDS;

/// Builds one provider by id (`google`, `github`, ...): `None` for an unknown
/// id, an error when its options are invalid (upstream's factory throws).
pub fn create_provider(id: &str, base: Base) -> Result<Option<Arc<dyn Provider>>> {
	let Some(p) = providers::create(id, base) else { return Ok(None) };
	p.validate_options()?;
	Ok(Some(p))
}

use std::sync::Arc;

use indexmap::IndexMap;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::callback::Callback;
use crate::error::{Error, Result};
use crate::http_client::{FetchRequest, FetchResult, SharedHttp};
use crate::logger::Logger;
use crate::oauth2::{self, AuthorizationUrl, Client, TokenCall, TokenEndpointAuth, Tokens, jwks};
use crate::options::Options;
use crate::runtime::{MaybeSend, MaybeSync};

/// `ProviderOptions` plus provider-specific settings in `extra`.
/// Checks an ID token's claims beyond the standard ones.
pub type ClaimsCheck = Arc<crate::dyn_send_sync!(Fn(&Map<String, Value>) -> bool)>;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ProviderOptions {
	pub client_id: Value,
	pub client_secret: Option<String>,
	pub scope: Vec<String>,
	pub disable_default_scope: bool,
	#[serde(rename = "redirectURI")]
	pub redirect_uri: Option<String>,
	pub authorization_endpoint: Option<String>,
	pub client_key: Option<String>,
	pub disable_id_token_sign_in: bool,
	pub verify_id_token: Option<Callback>,
	pub get_user_info: Option<Callback>,
	pub refresh_access_token: Option<Callback>,
	pub map_profile_to_user: Option<Callback>,
	/// `getAccountFields(tokens, userInfo)`: extra account columns to store.
	pub get_account_fields: Option<Callback>,
	pub disable_implicit_sign_up: bool,
	pub disable_sign_up: bool,
	pub prompt: Option<String>,
	pub response_mode: Option<String>,
	pub override_user_info_on_sign_in: bool,
	pub require_email_verification: bool,
	pub enabled: Option<bool>,
	pub token_endpoint_auth: Option<TokenEndpointAuthOption>,
	pub client_assertion: Option<Callback>,
	#[serde(flatten)]
	pub extra: IndexMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenEndpointAuthOption {
	pub method: String,
	#[serde(default)]
	pub get_client_assertion: Option<Callback>,
	#[serde(default)]
	pub customize_request: Option<Callback>,
}

impl ProviderOptions {
	/// A provider's OAuth client credentials.
	pub fn new(client_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
		ProviderOptions { client_id: Value::String(client_id.into()), client_secret: Some(client_secret.into()), ..Default::default() }
	}

	pub fn str(&self, key: &str) -> Option<&str> {
		self.extra.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
	}
	pub fn flag(&self, key: &str) -> Option<bool> {
		self.extra.get(key).and_then(Value::as_bool)
	}
	pub fn primary_client_id(&self) -> Option<String> {
		oauth2::primary_client_id(&self.client_id)
	}
	pub fn client_ids(&self) -> Vec<String> {
		match &self.client_id {
			Value::Array(a) => a.iter().filter_map(Value::as_str).map(String::from).collect(),
			Value::String(s) => vec![s.clone()],
			_ => vec![],
		}
	}
	pub fn client(&self) -> Client {
		Client {
			client_id: self.client_id.clone(),
			client_secret: self.client_secret.clone(),
			client_key: self.client_key.clone(),
			redirect_uri: self.redirect_uri.clone(),
		}
	}
	pub fn token_auth(&self) -> TokenEndpointAuth {
		match &self.token_endpoint_auth {
			None => TokenEndpointAuth::Default,
			Some(a) => match a.method.as_str() {
				"client_secret_basic" => TokenEndpointAuth::Basic,
				"client_secret_post" => TokenEndpointAuth::Post,
				"none" => TokenEndpointAuth::None,
				"private_key_jwt" => a.get_client_assertion.clone().map(TokenEndpointAuth::PrivateKeyJwt).unwrap_or_default(),
				"custom" => a.customize_request.clone().map(TokenEndpointAuth::Custom).unwrap_or_default(),
				_ => TokenEndpointAuth::Default,
			},
		}
	}
}

/// A `socialProviders` entry: options, or a function returning them.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum ProviderConfig {
	Fn(Callback),
	Options(Box<ProviderOptions>),
}

/// The authorization request the endpoints build.
#[derive(Debug, Clone, Default)]
pub struct AuthorizationRequest {
	pub state: String,
	pub code_verifier: String,
	pub scopes: Vec<String>,
	pub redirect_uri: String,
	pub display: Option<String>,
	pub login_hint: Option<String>,
	pub id_token_nonce: Option<String>,
	pub additional_params: Vec<(String, String)>,
}

/// Inputs to code exchange.
#[derive(Debug, Clone, Default)]
pub struct CodeExchange {
	pub code: String,
	pub redirect_uri: String,
	pub code_verifier: Option<String>,
	pub device_id: Option<String>,
}

/// What `getUserInfo` receives besides the tokens.
#[derive(Debug, Clone, Default)]
pub struct UserInfoInput {
	pub expected_id_token_nonce: Option<String>,
	/// Apple's first-sign-in `user` form field, parsed.
	pub user: Option<Value>,
}

/// `{ user, data }`: the normalized user and the raw profile.
#[derive(Debug, Clone)]
pub struct UserInfo {
	pub user: Map<String, Value>,
	pub data: Value,
}

impl UserInfo {
	pub fn from_json(v: &Value) -> Option<UserInfo> {
		Some(UserInfo { user: v.get("user")?.as_object()?.clone(), data: v.get("data").cloned().unwrap_or(Value::Null) })
	}
}

/// How a provider's ID tokens are verified.
#[derive(Clone, Default)]
pub struct IdTokenConfig {
	pub jwks_url: Option<String>,
	/// Keys supplied inline instead of fetched.
	pub jwks: Option<Value>,
	pub issuer: Vec<String>,
	pub audience: Vec<String>,
	pub algorithms: Vec<String>,
	pub max_token_age: Option<i64>,
	pub nonce_sha256: bool,
	pub allow_opaque_token: bool,
	/// Keeps fetched keys between tokens; `None` fetches them every time.
	pub jwks_cache: Option<jwks::JwksCache>,
	/// The keys come from jose's `createRemoteJWKSet` upstream, which uses
	/// the platform `fetch` (other providers fetch theirs with better-fetch).
	pub plain_fetch: bool,
	/// Headers sent with the key set request, for a key set behind a gate.
	pub jwks_headers: Vec<(String, String)>,
	pub verify_claims: Option<ClaimsCheck>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait Provider: MaybeSend + MaybeSync {
	fn id(&self) -> &str;
	fn name(&self) -> &str;
	fn options(&self) -> &ProviderOptions;
	/// The callback path, `/callback/<id>` by default.
	fn callback_path(&self) -> String {
		format!("/callback/{}", self.id())
	}
	fn requires_id_token_nonce(&self) -> bool {
		false
	}
	fn issuer(&self) -> Option<String> {
		None
	}
	fn allow_idp_initiated(&self) -> bool {
		false
	}
	/// The checks upstream's factory runs on its options; a failure means
	/// the provider cannot be built.
	fn validate_options(&self) -> Result<()> {
		Ok(())
	}
	/// `disableSignUp`: no new users through this provider.
	fn disable_sign_up(&self) -> bool {
		self.options().disable_sign_up
	}
	/// `disableImplicitSignUp`: new users only when sign-up is requested.
	fn disable_implicit_sign_up(&self) -> bool {
		self.options().disable_implicit_sign_up
	}
	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url>;
	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>>;
	async fn get_user_info(&self, tokens: &Tokens, input: &UserInfoInput) -> Result<Option<UserInfo>>;
	/// Whether `getUserInfoFromIdToken` exists: the user comes from the ID
	/// token itself instead of the user info API.
	fn has_user_info_from_id_token(&self) -> bool {
		false
	}
	/// `getUserInfoFromIdToken`, called only when
	/// [`has_user_info_from_id_token`](Self::has_user_info_from_id_token).
	async fn user_info_from_id_token(&self, _id_token: &str) -> Result<Option<UserInfo>> {
		Ok(None)
	}
	/// Whether `refreshAccessToken` exists.
	fn can_refresh(&self) -> bool {
		self.options().refresh_access_token.is_some()
	}
	/// `refreshAccessToken(refreshToken, ctx)`. `ctx` is the endpoint context
	/// the refresh runs in ([`Ctx::view`](crate::api::Ctx::view)), for a
	/// provider whose refresh depends on the request (`OAuthRefreshContext`).
	async fn refresh_access_token(&self, refresh_token: &str, _ctx: &Value) -> Result<Tokens> {
		match &self.options().refresh_access_token {
			Some(f) => Ok(Tokens::from_json(&f.call(vec![json!(refresh_token)]).await?)),
			None => Err(Error::internal("refreshAccessToken is not supported")),
		}
	}
	fn supports_revoke(&self) -> bool {
		false
	}
	async fn revoke_token(&self, _token: &str) -> Result<()> {
		Ok(())
	}
	fn supports_end_session(&self) -> bool {
		false
	}
	async fn end_session_url(&self, _id_token: Option<&str>, _post_logout: Option<&str>, _state: Option<&str>) -> Result<Option<String>> {
		Ok(None)
	}
	/// ID token verification settings, when the provider supports ID token
	/// sign-in.
	fn id_token(&self) -> Option<IdTokenConfig> {
		None
	}
	/// `accountSubject`: the provider's stable id for the user.
	async fn account_subject(&self, tokens: &Tokens, profile: &Value) -> Result<Value>;
	/// The client the provider's requests go through, shared so a key set
	/// fetch can outlive the request that started it.
	fn http(&self) -> &SharedHttp;
}

/// The options and HTTP client every provider carries.
#[derive(Clone)]
pub struct Base {
	pub options: ProviderOptions,
	pub http: SharedHttp,
	pub logger: Logger,
	/// This provider's remote key set cache, for providers that keep one.
	pub jwks_cache: jwks::JwksCache,
}

impl Base {
	/// Default scopes unless disabled, then configured, then requested.
	pub fn scopes(&self, defaults: &[&str], requested: &[String]) -> Vec<String> {
		let mut s: Vec<String> = if self.options.disable_default_scope { vec![] } else { defaults.iter().map(|x| x.to_string()).collect() };
		s.extend(self.options.scope.iter().cloned());
		s.extend(requested.iter().cloned());
		s
	}

	pub fn auth_url<'a>(&'a self, endpoint: &'a str, req: &'a AuthorizationRequest, scopes: Vec<String>) -> AuthorizationUrl<'a> {
		AuthorizationUrl {
			client_id: self.options.primary_client_id(),
			configured_redirect_uri: self.options.redirect_uri.as_deref(),
			configured_authorization_endpoint: self.options.authorization_endpoint.as_deref(),
			redirect_uri: &req.redirect_uri,
			authorization_endpoint: endpoint,
			state: &req.state,
			code_verifier: Some(&req.code_verifier),
			scopes,
			login_hint: req.login_hint.as_deref(),
			prompt: self.options.prompt.as_deref(),
			additional_params: req.additional_params.clone(),
			..Default::default()
		}
	}

	/// A token request with upstream's default client authentication
	/// (`client_secret_post` with a secret, else `none`). Providers that
	/// honour `tokenEndpointAuth` set `auth` themselves.
	pub fn token_call<'a>(&self, endpoint: &'a str) -> TokenCall<'a> {
		TokenCall { client: self.options.client(), token_endpoint: endpoint, auth: TokenEndpointAuth::Default, ..Default::default() }
	}

	/// `validateAuthorizationCode` against `endpoint`.
	pub async fn exchange(&self, endpoint: &str, req: &CodeExchange) -> Result<Tokens> {
		oauth2::validate_authorization_code(
			self.http.as_ref(),
			&self.token_call(endpoint),
			&req.code,
			req.code_verifier.as_deref(),
			&req.redirect_uri,
			req.device_id.as_deref(),
		)
		.await
	}

	/// The default `refreshAccessToken` against `endpoint`, or the user's.
	pub async fn refresh(&self, endpoint: &str, refresh_token: &str) -> Result<Tokens> {
		if let Some(f) = &self.options.refresh_access_token {
			return Ok(Tokens::from_json(&f.call(vec![json!(refresh_token)]).await?));
		}
		let call = TokenCall {
			client: Client {
				client_id: self.options.client_id.clone(),
				client_secret: self.options.client_secret.clone(),
				client_key: self.options.client_key.clone(),
				redirect_uri: None,
			},
			token_endpoint: endpoint,
			auth: TokenEndpointAuth::Default,
			..Default::default()
		};
		oauth2::refresh_access_token(self.http.as_ref(), &call, refresh_token).await
	}

	/// The user's `getUserInfo` override, when set.
	pub async fn user_info_override(&self, tokens: &Tokens) -> Option<Result<Option<UserInfo>>> {
		let f = self.options.get_user_info.as_ref()?;
		Some(f.call(vec![tokens.to_json()]).await.map(|v| UserInfo::from_json(&v)))
	}

	/// Builds `{ user, data }`, merging `mapProfileToUser` over `user`.
	pub async fn user_info(&self, user: Map<String, Value>, profile: Value) -> Result<Option<UserInfo>> {
		let mut user = user;
		if let Some(map) = &self.options.map_profile_to_user
			&& let Value::Object(extra) = map.call(vec![profile.clone()]).await?
		{
			user.extend(extra);
		}
		Ok(Some(UserInfo { user, data: profile }))
	}

	/// A GET returning JSON data, or `None` on an error response.
	pub async fn get_json(&self, url: &str, headers: &[(&str, String)]) -> Result<Option<Value>> {
		let mut req = FetchRequest::get(url).follow_redirects();
		for (k, v) in headers {
			req = req.header(k, v.clone());
		}
		Ok(self.http.fetch(req).await?.data())
	}

	/// Like [`get_json`](Base::get_json), refusing redirects.
	pub async fn get_json_strict(&self, url: &str, headers: &[(&str, String)]) -> Result<FetchResult> {
		let mut req = FetchRequest::get(url);
		for (k, v) in headers {
			req = req.header(k, v.clone());
		}
		self.http.fetch(req).await
	}
}

/// Builds a user map from `(field, value)` pairs, skipping absent values
/// the way JS object spreads of `undefined` keep keys out of JSON.
pub fn user_map(pairs: &[(&str, Value)]) -> Map<String, Value> {
	pairs.iter().filter(|(_, v)| !v.is_null()).map(|(k, v)| ((*k).to_string(), v.clone())).collect()
}

/// `supportsIdTokenSignIn`.
pub fn supports_id_token_sign_in(p: &dyn Provider) -> bool {
	let o = p.options();
	!o.disable_id_token_sign_in && (p.id_token().is_some() || o.verify_id_token.is_some())
}

/// `verifyProviderIdToken`: the user's `verifyIdToken`, or the provider's
/// JWKS check. Any failure is `false`.
pub async fn verify_provider_id_token(p: &dyn Provider, token: &str, nonce: Option<&str>, ctx_view: Value) -> bool {
	let o = p.options();
	if o.disable_id_token_sign_in {
		return false;
	}
	if let Some(f) = &o.verify_id_token {
		let mut args = vec![json!(token)];
		args.push(nonce.map(|n| json!(n)).unwrap_or(json!({ "$undefined": true })));
		args.push(ctx_view);
		return f.call(args).await.ok() == Some(Value::Bool(true));
	}
	let Some(cfg) = p.id_token() else { return false };
	if token.split('.').count() != 3 {
		return cfg.allow_opaque_token;
	}
	verify_id_token(p.http(), token, &cfg, nonce).await.is_ok()
}

/// `verifyIdToken`: signature and standard claims (30 s tolerance), then
/// nonce and custom claim checks.
pub async fn verify_id_token(http: &SharedHttp, token: &str, cfg: &IdTokenConfig, nonce: Option<&str>) -> Result<Map<String, Value>> {
	if cfg.audience.iter().all(|a| a.is_empty()) {
		return Err(Error::internal("ID token audience is not configured"));
	}
	let opts = jwks::VerifyOptions {
		issuer: cfg.issuer.clone(),
		audience: cfg.audience.clone(),
		algorithms: cfg.algorithms.clone(),
		max_token_age: cfg.max_token_age,
		required_claims: ["iss", "sub", "aud", "exp", "iat"].iter().map(|s| s.to_string()).collect(),
		clock_tolerance: 30,
		..Default::default()
	};
	let payload = match (&cfg.jwks, &cfg.jwks_url) {
		(Some(keys), _) => jwks::verify_with_jwks(token, keys, &opts)?.payload,
		(None, Some(url)) => {
			let fetch = jwks::KeySetFetch { cache: cfg.jwks_cache.as_ref(), plain_fetch: cfg.plain_fetch, headers: &cfg.jwks_headers };
			jwks::verify_with_jwks_url(http, token, url, &opts, fetch).await?
		}
		(None, None) => return Err(Error::internal("no JWKS configured")),
	};
	if let Some(n) = nonce
		&& !jwks::nonce_matches(payload.get("nonce"), n, cfg.nonce_sha256)
	{
		return Err(Error::internal("ID token nonce does not match"));
	}
	if let Some(check) = &cfg.verify_claims
		&& !check(&payload)
	{
		return Err(Error::internal("ID token claims were rejected"));
	}
	Ok(payload)
}

/// `ctx.socialProviders`: the providers sign-in can use, first match by id.
/// Clones share the list, so a provider a plugin adds while the server runs
/// (generic OAuth, once a provider's discovery succeeds) is there for every
/// later request.
#[derive(Clone, Default)]
pub struct Providers(Arc<std::sync::RwLock<Vec<Arc<dyn Provider>>>>);

impl Providers {
	pub fn new(list: Vec<Arc<dyn Provider>>) -> Self {
		Providers(Arc::new(std::sync::RwLock::new(list)))
	}
	pub fn list(&self) -> Vec<Arc<dyn Provider>> {
		self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
	}
	pub fn get(&self, id: &str) -> Option<Arc<dyn Provider>> {
		self.0.read().unwrap_or_else(|e| e.into_inner()).iter().find(|p| p.id() == id).cloned()
	}
	/// Puts `providers` ahead of the ones already there.
	pub fn prepend(&self, providers: Vec<Arc<dyn Provider>>) {
		self.0.write().unwrap_or_else(|e| e.into_inner()).splice(0..0, providers);
	}
	pub fn replace(&self, list: Vec<Arc<dyn Provider>>) {
		*self.0.write().unwrap_or_else(|e| e.into_inner()) = list;
	}
}

/// Builds the configured providers, `createAuthContext`'s provider list.
pub async fn build_providers(options: &Options, http: &SharedHttp, logger: &Logger) -> Result<Vec<Arc<dyn Provider>>> {
	let mut out: Vec<Arc<dyn Provider>> = vec![];
	for (key, config) in &options.social_providers {
		let Some(config) = config else { continue };
		let opts = match config {
			ProviderConfig::Options(o) => (**o).clone(),
			ProviderConfig::Fn(f) => {
				let v = f.call(vec![]).await?;
				if v.is_null() {
					continue;
				}
				serde_json::from_value::<ProviderOptions>(v).map_err(|e| Error::internal(e.to_string()))?
			}
		};
		if opts.enabled == Some(false) {
			continue;
		}
		if opts.primary_client_id().is_none() {
			logger.warn(&format!("Social provider {key} is missing clientId or clientSecret"));
		}
		let base = Base { options: opts, http: http.clone(), logger: logger.clone(), jwks_cache: Default::default() };
		if let Some(p) = create_provider(key, base)? {
			out.push(p);
		}
	}
	Ok(out)
}
