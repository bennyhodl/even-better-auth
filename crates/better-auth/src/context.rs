//! The resolved configuration every endpoint runs against, `AuthContext`
//! upstream (`createAuthContext`).

use std::sync::Arc;

use crate::cookies::{AuthCookies, CookieFactory};
use crate::crypto::{PasswordHasher, SecretConfig};
use crate::db::secondary::SecondaryStorage;
use crate::db::{Adapter, InternalAdapter, Schema};
use crate::error::{Error, Result};
use crate::id::IdGenerator;
use crate::logger::Logger;
use crate::options::{BaseUrl, Options, RefreshCache, SecretEntry, StringsOrFn, VersionedSecret};
use crate::social::Provider;
use crate::url;

pub const DEFAULT_SECRET: &str = "better-auth-secret-12345678901234567890";

#[derive(Debug, Clone)]
pub struct SessionConfig {
	pub update_age: i64,
	pub expires_in: i64,
	pub fresh_age: i64,
	/// `cookieRefreshCache`: refresh the cookie cache this many seconds
	/// before it expires, for stateless setups.
	pub cookie_refresh_cache: Option<i64>,
	/// Signs and verifies `jwt` cookie-cache values in place of the secret
	/// (a plugin's `init` sets it, e.g. JWKS-backed JWTs).
	pub cookie_cache_signer: Option<Arc<dyn CookieCacheSigner>>,
}

/// `cookieCacheSigner`: signs a cookie-cache payload into the cookie value,
/// and verifies one back into the payload and its expiry (milliseconds).
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait CookieCacheSigner: crate::runtime::MaybeSend + crate::runtime::MaybeSync {
	async fn sign(&self, ctx: &crate::api::Ctx, data: &serde_json::Value, max_age: i64) -> Result<String>;
	async fn verify(&self, ctx: &crate::api::Ctx, value: &str) -> Result<Option<(crate::db::Record, i64)>>;
}

impl std::fmt::Debug for dyn CookieCacheSigner {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str("CookieCacheSigner")
	}
}

/// A JavaScript host's `cookieCacheSigner`: `sign(ctx, data, maxAge)` and
/// `verify(ctx, value)` returning `{ payload, expiresAt }` or nothing.
#[derive(Debug, Clone)]
pub struct CallbackCookieCacheSigner {
	pub sign: crate::callback::Callback,
	pub verify: crate::callback::Callback,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl CookieCacheSigner for CallbackCookieCacheSigner {
	async fn sign(&self, ctx: &crate::api::Ctx, data: &serde_json::Value, max_age: i64) -> Result<String> {
		let signed = self.sign.call(vec![ctx.external_view(), data.clone(), serde_json::json!(max_age)]).await?;
		signed.as_str().map(String::from).ok_or_else(|| Error::internal("cookieCacheSigner.sign returned no value"))
	}
	async fn verify(&self, ctx: &crate::api::Ctx, value: &str) -> Result<Option<(crate::db::Record, i64)>> {
		let verified = self.verify.call(vec![ctx.external_view(), serde_json::json!(value)]).await?;
		let (Some(payload), Some(expires_at)) = (verified.get("payload").and_then(serde_json::Value::as_object), crate::time::to_ms(&verified["expiresAt"])) else {
			return Ok(None);
		};
		Ok(Some((payload.clone(), expires_at)))
	}
}

#[derive(Debug, Clone)]
pub struct RateLimitConfig {
	pub enabled: bool,
	pub window: i64,
	pub max: i64,
	pub storage: String,
}

#[derive(Debug, Clone)]
pub struct OAuthConfig {
	pub store_state_strategy: String,
	pub skip_state_cookie_check: bool,
}

#[derive(Clone)]
pub struct AuthContext {
	pub options: Arc<Options>,
	pub app_name: String,
	/// The full base URL including the base path, e.g.
	/// `http://localhost:3000/api/auth`. Empty for an unresolved dynamic
	/// base URL.
	pub base_url: String,
	pub base_path: String,
	pub secret: String,
	/// Present when `secrets` (rotation) is configured.
	pub secret_config: Option<SecretConfig>,
	pub schema: Arc<Schema>,
	pub cookie_factory: CookieFactory,
	pub cookies: AuthCookies,
	pub trusted_origins: Vec<String>,
	pub trusted_providers: Vec<String>,
	pub session_config: SessionConfig,
	pub rate_limit: RateLimitConfig,
	pub oauth_config: OAuthConfig,
	pub logger: Logger,
	pub ids: IdGenerator,
	pub secondary: Option<SecondaryStorage>,
	pub password: PasswordHasher,
	pub min_password_length: usize,
	pub max_password_length: usize,
	pub adapter: Arc<dyn Adapter>,
	pub internal: InternalAdapter,
	/// The application's hooks.
	pub hooks: Arc<dyn crate::hooks::RawHooks>,
	pub social_providers: Vec<Arc<dyn Provider>>,
	pub plugins: Vec<Arc<dyn crate::plugins::Plugin>>,
	pub http: crate::http_client::SharedHttp,
	pub skip_csrf_check: bool,
	/// `skipOriginCheck`: `true` skips every origin check, a list of paths
	/// skips them for those paths and their children.
	pub skip_origin_check: SkipOriginCheck,
	/// Whether a database or secondary storage holds sessions.
	pub stateful: bool,
	pub has_database: bool,
}

/// `parseSecretsEnv`: `BETTER_AUTH_SECRETS` (`"<version>:<secret>,..."`).
pub fn parse_secrets_env(value: &str) -> Result<Vec<VersionedSecret>> {
	value
		.split(',')
		.enumerate()
		.map(|(i, entry)| {
			let entry = entry.trim();
			let Some((v, s)) = entry.split_once(':') else {
				return Err(Error::config(format!(
					"Invalid BETTER_AUTH_SECRETS entry at position {}. Expected format: \"<version>:<secret>\"",
					i + 1
				)));
			};
			let version = crate::js::parse_int(v).and_then(|n| u32::try_from(n).ok()).ok_or_else(|| {
				Error::config(format!(
					"Invalid version in BETTER_AUTH_SECRETS entry at position {}. Version must be a non-negative integer.",
					i + 1
				))
			})?;
			let s = s.trim();
			if s.is_empty() {
				return Err(Error::config(format!("Empty secret value for version {version} in BETTER_AUTH_SECRETS.")));
			}
			Ok(VersionedSecret { version, value: s.to_string() })
		})
		.collect()
}

/// `buildSecretConfig`: the keys by version, the first one current. The
/// default secret is never a legacy secret.
pub fn build_secret_config(list: &[VersionedSecret], legacy: &str) -> SecretConfig {
	SecretConfig {
		current_version: list[0].version,
		keys: list.iter().map(|s| (s.version, s.value.clone())).collect(),
		legacy_secret: (!legacy.is_empty() && legacy != DEFAULT_SECRET).then(|| legacy.to_string()),
	}
}

fn estimate_entropy(s: &str) -> f64 {
	let unique: std::collections::HashSet<char> = s.chars().collect();
	if unique.is_empty() {
		return 0.0;
	}
	(unique.len() as f64).log2() * s.chars().count() as f64
}

impl AuthContext {
	/// Runs the application's hook for `event`, when it has one.
	pub async fn user_event(&self, event: crate::hooks::UserEvent, arg: serde_json::Value, request: serde_json::Value) -> Result<()> {
		if !self.hooks.handles(crate::hooks::HookPoint::Event(event)) {
			return Ok(());
		}
		self.hooks.user_event(event, arg, request).await
	}

	/// `createAuthContext`. `has_database` says whether a database is
	/// configured (as opposed to a stateless, cookie-only setup).
	pub async fn new(
		mut options: Options,
		adapter: Arc<dyn Adapter>,
		http: crate::http_client::SharedHttp,
		has_database: bool,
		hooks: Arc<dyn crate::hooks::RawHooks>,
	) -> Result<AuthContext> {
		let stateful = has_database || options.secondary_storage.is_some();
		let cc = &mut options.session.cookie_cache;
		if !stateful {
			// defu: only fill what the user left unset.
			if !cc.enabled {
				cc.enabled = true;
			}
			cc.strategy.get_or_insert_with(|| "jwe".into());
			cc.refresh_cache.get_or_insert(RefreshCache::Enabled(true));
			let expires = options.session.expires_in.filter(|v| *v != 0).unwrap_or(60 * 60 * 24 * 7);
			cc.max_age.get_or_insert(expires);
		}
		if !has_database {
			options.account.store_account_cookie = true;
		}
		let logger = Logger::new(&options.logger);
		let dynamic = matches!(options.base_url, Some(BaseUrl::Dynamic(_)));
		if let Some(BaseUrl::Dynamic(d)) = &options.base_url
			&& d.allowed_hosts.is_empty()
		{
			return Err(Error::config(
				"baseURL.allowedHosts cannot be empty. Provide at least one allowed host pattern (e.g., [\"myapp.com\", \"*.vercel.app\"]).",
			));
		}
		let base_url = if dynamic {
			None
		} else {
			let static_url = match &options.base_url {
				Some(BaseUrl::Static(s)) => Some(s.as_str()),
				_ => None,
			};
			url::get_base_url(static_url, options.base_path.as_deref(), None, true, false)?
		};
		if base_url.is_none() && !dynamic {
			logger.warn("[better-auth] Base URL is not set. Set the baseURL option or BETTER_AUTH_URL env, or use a dynamic baseURL with allowedHosts for multi-host setups. Without it the origin is derived from the incoming request, and callbacks and redirects may not work correctly.");
		}

		let secrets: Option<Vec<SecretEntry>> = match &options.secrets {
			Some(s) => Some(s.clone()),
			None => crate::env::var("BETTER_AUTH_SECRETS")
				.filter(|v| !v.is_empty())
				.map(|v| parse_secrets_env(&v))
				.transpose()?
				.map(|list| list.into_iter().map(|s| SecretEntry { version: serde_json::json!(s.version), value: s.value }).collect()),
		};
		let legacy = options
			.secret
			.clone()
			.filter(|s| !s.is_empty())
			.or_else(|| crate::env::var("BETTER_AUTH_SECRET").filter(|s| !s.is_empty()))
			.or_else(|| crate::env::var("AUTH_SECRET").filter(|s| !s.is_empty()))
			.unwrap_or_default();
		let (secret, secret_config) = match secrets {
			Some(list) => {
				let list = validate_secrets(&list, &logger)?;
				(list[0].value.clone(), Some(build_secret_config(&list, &legacy)))
			}
			None => {
				let s = if legacy.is_empty() { DEFAULT_SECRET.to_string() } else { legacy };
				validate_secret(&s, &logger)?;
				(s, None)
			}
		};
		options.secret = Some(secret.clone());
		if !dynamic {
			options.base_url = Some(BaseUrl::Static(base_url.as_deref().and_then(url::get_origin).unwrap_or_default()));
		}
		let base_path = options.base_path.clone().filter(|p| !p.is_empty()).unwrap_or_else(|| "/api/auth".into());
		options.base_path = Some(base_path.clone());

		if let Some(proxies) = options.advanced.ip_address.trusted_proxies.as_ref().filter(|p| !p.is_empty()) {
			let invalid = crate::ip::find_invalid_trusted_proxies(proxies);
			if !invalid.is_empty() {
				logger.warn(&format!(
					"Ignoring invalid `advanced.ipAddress.trustedProxies` entries: {}. Each entry must be an IP address or CIDR range.",
					invalid.join(", ")
				));
			}
		}

		let cookie_factory = CookieFactory::new(&options)?;
		let cookies = AuthCookies::new(&cookie_factory, &options);
		let schema = Arc::new(Schema::from_options(&options));
		let ids = IdGenerator::new(&options);
		let secondary = options.secondary_storage.as_ref().map(SecondaryStorage::new);
		let social_providers = crate::social::build_providers(&options, &http, &logger).await?;
		let options = Arc::new(options);

		let cache_max_age = options.session.cookie_cache.max_age.filter(|v| *v != 0).unwrap_or(60 * 5);
		let cookie_refresh_cache = match &options.session.cookie_cache.refresh_cache {
			Some(rc) if stateful && !matches!(rc, RefreshCache::Enabled(false)) => {
				logger.warn("[better-auth] `session.cookieCache.refreshCache` is enabled while `database` or `secondaryStorage` is configured. `refreshCache` is meant for stateless (DB-less) setups. Disabling `refreshCache` — remove it from your config to silence this warning.");
				None
			}
			None | Some(RefreshCache::Enabled(false)) => None,
			Some(RefreshCache::Enabled(true)) => Some(cache_max_age / 5),
			Some(RefreshCache::Config { update_age }) => Some(update_age.unwrap_or(cache_max_age / 5)),
		};
		let session_config = SessionConfig {
			update_age: options.session.update_age.unwrap_or(24 * 60 * 60),
			expires_in: options.session.expires_in.filter(|v| *v != 0).unwrap_or(60 * 60 * 24 * 7),
			fresh_age: options.session.fresh_age.unwrap_or(60 * 60 * 24),
			cookie_refresh_cache,
			cookie_cache_signer: None,
		};
		let rl = &options.rate_limit;
		let rate_limit = RateLimitConfig {
			enabled: rl.enabled.unwrap_or_else(crate::env::is_production),
			window: rl.window.filter(|v| *v != 0).unwrap_or(10),
			max: rl.max.filter(|v| *v != 0).unwrap_or(100),
			storage: rl
				.storage
				.clone()
				.filter(|s| !s.is_empty())
				.unwrap_or_else(|| if options.secondary_storage.is_some() { "secondary-storage" } else { "memory" }.into()),
		};
		let plugins = crate::plugins::build(&options);
		if let Some(message) = crate::plugins::endpoint_conflicts(&crate::plugins::routes(&plugins)) {
			logger.error(&message);
		}
		let plugin_hooks: Vec<_> = plugins.iter().filter_map(|p| p.hooks()).collect();
		let internal = InternalAdapter::new(
			options.clone(),
			schema.clone(),
			secondary.clone(),
			plugin_hooks,
			hooks.clone(),
			ids.clone(),
			logger.clone(),
		);
		let mut ctx = AuthContext {
			app_name: options.app_name.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| "Better Auth".into()),
			base_url: base_url.unwrap_or_default(),
			base_path,
			secret,
			secret_config,
			schema,
			cookie_factory,
			cookies,
			trusted_origins: vec![],
			trusted_providers: vec![],
			session_config,
			rate_limit,
			oauth_config: OAuthConfig {
				store_state_strategy: options
					.account
					.store_state_strategy
					.clone()
					.unwrap_or_else(|| if stateful { "database" } else { "cookie" }.into()),
				skip_state_cookie_check: options.account.skip_state_cookie_check,
			},
			logger,
			ids,
			secondary,
			password: PasswordHasher {
				hash: options.email_and_password.password.hash.clone(),
				verify: options.email_and_password.password.verify.clone(),
			},
			min_password_length: options.email_and_password.min_password_length.filter(|v| *v != 0).unwrap_or(8),
			max_password_length: options.email_and_password.max_password_length.filter(|v| *v != 0).unwrap_or(128),
			adapter,
			internal,
			hooks,
			social_providers,
			plugins,
			http,
			skip_csrf_check: options.advanced.disable_csrf_check.unwrap_or(false),
			skip_origin_check: match &options.advanced.disable_origin_check {
				Some(v) => SkipOriginCheck::from_json(v),
				None if crate::env::is_test() => SkipOriginCheck::All,
				None => SkipOriginCheck::None,
			},
			stateful,
			has_database,
			options,
		};
		ctx.trusted_origins = ctx.compute_trusted_origins(None).await?;
		ctx.trusted_providers = ctx.compute_trusted_providers(None).await?;
		for p in ctx.plugins.clone() {
			p.init(&mut ctx).await?;
		}
		let validate = ctx.options.advanced.database.validate_schema;
		if !ctx.adapter.validates_schema() && validate != Some(false) {
			let message = format!(
				"Schema validation is not available for adapter \"{}\". Skipping schema validation. Database operations will proceed normally.",
				ctx.adapter.id()
			);
			if validate == Some(true) { ctx.logger.warn(&message) } else { ctx.logger.debug(&message) }
		}
		Ok(ctx)
	}

	/// `getTrustedOrigins`: the base URL's origin, configured origins, and
	/// `BETTER_AUTH_TRUSTED_ORIGINS`. `request` is passed to a function
	/// `trustedOrigins`.
	pub async fn compute_trusted_origins(&self, request: Option<serde_json::Value>) -> Result<Vec<String>> {
		trusted_origins(&self.options, request).await
	}

	pub async fn compute_trusted_providers(&self, request: Option<serde_json::Value>) -> Result<Vec<String>> {
		trusted_providers(&self.options, request).await
	}

	/// The provider with `id`.
	pub fn provider(&self, id: &str) -> Option<Arc<dyn Provider>> {
		self.social_providers.iter().find(|p| p.id() == id).cloned()
	}

	/// `isTrustedOrigin`.
	pub fn is_trusted_origin(&self, url: &str, allow_relative_paths: bool) -> bool {
		self.trusted_origins.iter().any(|o| url::matches_origin_pattern(url, o, allow_relative_paths))
	}

	/// `createAuthCookie`: a cookie by name with this context's settings.
	pub fn create_cookie(&self, name: &str, overrides: crate::options::CookieAttributes) -> crate::cookies::AuthCookie {
		self.cookie_factory.create(name, overrides)
	}

	/// Rebuilds cookie settings for a resolved base URL, as upstream does for
	/// dynamic base URLs with cross-subdomain cookies.
	pub fn resolve_cookies_for(&mut self, base_url: &str) -> Result<()> {
		let cross = self.options.advanced.cross_sub_domain_cookies.as_ref().is_some_and(|c| c.enabled);
		if !cross {
			return Ok(());
		}
		let mut opts = (*self.options).clone();
		opts.base_url = Some(BaseUrl::Static(url::get_origin(base_url).unwrap_or_default()));
		self.cookie_factory = CookieFactory::new(&opts)?;
		self.cookies = AuthCookies::new(&self.cookie_factory, &opts);
		Ok(())
	}

	pub fn is_dynamic(&self) -> bool {
		matches!(self.options.base_url, Some(BaseUrl::Dynamic(_)))
	}

	/// The secret to encrypt with: the rotation config when present.
	pub fn symmetric_key(&self) -> crate::crypto::SymmetricKey<'_> {
		match &self.secret_config {
			Some(c) => crate::crypto::SymmetricKey::Config(c),
			None => crate::crypto::SymmetricKey::Secret(&self.secret),
		}
	}
}

fn validate_secret(secret: &str, logger: &Logger) -> Result<()> {
	if crate::env::is_test() {
		return Ok(());
	}
	if secret == DEFAULT_SECRET && crate::env::is_production() {
		return Err(Error::config(
			"You are using the default secret. Please set `BETTER_AUTH_SECRET` in your environment variables or pass `secret` in your auth config.",
		));
	}
	if secret.is_empty() {
		return Err(Error::config(
			"BETTER_AUTH_SECRET is missing. Set it in your environment or pass `secret` to betterAuth({ secret }).",
		));
	}
	if secret.len() < 32 {
		logger.warn("[better-auth] Warning: your BETTER_AUTH_SECRET should be at least 32 characters long for adequate security. Generate one with `npx auth secret` or `openssl rand -base64 32`.");
	}
	if estimate_entropy(secret) < 120.0 {
		logger.warn("[better-auth] Warning: your BETTER_AUTH_SECRET appears low-entropy. Use a randomly generated secret for production.");
	}
	Ok(())
}

/// `validateSecretsArray`: at least one entry, each with a non-negative
/// integer version (a number or its exact decimal string) and a value,
/// versions unique. Warns about a weak current secret.
pub fn validate_secrets(list: &[SecretEntry], logger: &Logger) -> Result<Vec<VersionedSecret>> {
	if list.is_empty() {
		return Err(Error::config("`secrets` array must contain at least one entry."));
	}
	let mut out: Vec<VersionedSecret> = vec![];
	for s in list {
		let given = crate::js::string(&s.version);
		let version = crate::js::parse_int(&given)
			.filter(|v| v.to_string() == given.trim())
			.and_then(|v| u32::try_from(v).ok())
			.ok_or_else(|| Error::config(format!("Invalid version {given} in `secrets`. Version must be a non-negative integer.")))?;
		if s.value.is_empty() {
			return Err(Error::config(format!("Empty secret value for version {version} in `secrets`.")));
		}
		if out.iter().any(|o| o.version == version) {
			return Err(Error::config(format!("Duplicate version {version} in `secrets`. Each version must be unique.")));
		}
		out.push(VersionedSecret { version, value: s.value.clone() });
	}
	let current = &out[0];
	if current.value.len() < 32 {
		logger.warn(&format!(
			"[better-auth] Warning: the current secret (version {}) should be at least 32 characters long for adequate security.",
			current.version
		));
	}
	if estimate_entropy(&current.value) < 120.0 {
		logger.warn("[better-auth] Warning: the current secret appears low-entropy. Use a randomly generated secret for production.");
	}
	Ok(out)
}

/// `getTrustedOrigins`: the base URL's origin (from the request when no base
/// URL is configured; every allowed host for a dynamic one), configured
/// origins (a list, or a function of the request), and
/// `BETTER_AUTH_TRUSTED_ORIGINS`. `request` is `{"$request": {...}}`.
pub async fn trusted_origins(options: &Options, request: Option<serde_json::Value>) -> Result<Vec<String>> {
	let mut out: Vec<String> = vec![];
	match &options.base_url {
		Some(BaseUrl::Dynamic(d)) => out.extend(url::dynamic_trusted_origins(d)),
		other => {
			let configured = match other {
				Some(BaseUrl::Static(s)) => Some(s.as_str()),
				_ => None,
			};
			let req = request.as_ref().and_then(|r| r.get("$request"));
			let headers = req.map(|r| crate::api::external::pairs_to_headers(&r["headers"])).unwrap_or_default();
			let source = req.map(|r| url::Source { headers: &headers, url: r.get("url").and_then(serde_json::Value::as_str) });
			let base_path = options.base_path.as_deref().unwrap_or("/api/auth");
			if let Some(origin) = url::get_base_url(configured, Some(base_path), source, true, false).ok().flatten().and_then(|u| url::get_origin(&u)) {
				out.push(origin);
			}
		}
	}
	match &options.trusted_origins {
		Some(StringsOrFn::List(list)) => out.extend(list.iter().flatten().cloned()),
		Some(StringsOrFn::Fn(f)) => {
			let v = f.call(vec![request.unwrap_or(serde_json::Value::Null)]).await?;
			if let Some(arr) = v.as_array() {
				out.extend(arr.iter().filter_map(|s| s.as_str().map(String::from)));
			}
		}
		None => {}
	}
	if let Some(env) = crate::env::var("BETTER_AUTH_TRUSTED_ORIGINS") {
		out.extend(env.split(',').map(String::from));
	}
	Ok(out.into_iter().filter(|s| !s.is_empty()).collect())
}

/// `getTrustedProviders`: `account.accountLinking.trustedProviders`, a list
/// or a function of the request.
pub async fn trusted_providers(options: &Options, request: Option<serde_json::Value>) -> Result<Vec<String>> {
	Ok(match &options.account.account_linking.trusted_providers {
		None => vec![],
		Some(StringsOrFn::List(l)) => l.iter().flatten().filter(|s| !s.is_empty()).cloned().collect(),
		Some(StringsOrFn::Fn(f)) => f
			.call(vec![request.unwrap_or(serde_json::Value::Null)])
			.await?
			.as_array()
			.map(|a| a.iter().filter_map(|s| s.as_str().filter(|s| !s.is_empty()).map(String::from)).collect())
			.unwrap_or_default(),
	})
}

/// Which requests skip origin checks, `skipOriginCheck` upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkipOriginCheck {
	None,
	All,
	Paths(Vec<String>),
}

impl SkipOriginCheck {
	/// From `true`/`false` or a list of paths.
	pub fn from_json(v: &serde_json::Value) -> Self {
		match v {
			serde_json::Value::Bool(true) => SkipOriginCheck::All,
			serde_json::Value::Array(a) => SkipOriginCheck::Paths(a.iter().filter_map(|p| p.as_str().map(String::from)).collect()),
			_ => SkipOriginCheck::None,
		}
	}
	pub fn to_json(&self) -> serde_json::Value {
		match self {
			SkipOriginCheck::None => false.into(),
			SkipOriginCheck::All => true.into(),
			SkipOriginCheck::Paths(p) => serde_json::json!(p),
		}
	}
}
