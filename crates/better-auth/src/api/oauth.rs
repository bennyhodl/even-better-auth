//! The OAuth sign-in flow: state, callback exchange, account linking and
//! user provisioning, `better-auth/src/oauth2` upstream.

use std::sync::Arc;

use serde_json::{Map, Value, json};

use super::{Ctx, routes::create_email_verification_token};
use crate::crypto::{SecretConfig, SymmetricKey, symmetric_decrypt, symmetric_encrypt};
use crate::db::schema::{Action, parse_input, truthy};
use crate::db::{AccountOwner, Record, SessionWithUser, str_field};
use crate::error::{ApiError, Error, Result};
use crate::id::{URL_SAFE, random_string};
use crate::oauth2::{Tokens, merge_scopes, parse_string_boolean};
use crate::options::CookieAttributes;
use crate::runtime;
use crate::social::{CodeExchange, Provider, UserInfoInput};
use crate::time;
use crate::url::{append_query_params, encode_uri_component};

pub const NO_CODE: &str = "no_code";
pub const PROVIDER_NOT_FOUND: &str = "oauth_provider_not_found";
pub const ISSUER_MISMATCH: &str = "issuer_mismatch";
pub const INVALID_CODE: &str = "invalid_code";
pub const NONCE_BINDING_MISSING: &str = "nonce_binding_missing";
pub const UNABLE_TO_GET_USER_INFO: &str = "unable_to_get_user_info";
pub const NO_CALLBACK_URL: &str = "no_callback_url";
pub const UNABLE_TO_LINK_ACCOUNT: &str = "unable_to_link_account";
pub const EMAIL_DOES_NOT_MATCH: &str = "email_does_not_match";
pub const ACCOUNT_ALREADY_LINKED_TO_DIFFERENT_USER: &str = "account_already_linked_to_different_user";
pub const EMAIL_NOT_FOUND: &str = "email_not_found";
pub const EMAIL_NOT_VERIFIED: &str = "email_not_verified";

/// `missingEmailLogMessage`.
pub fn missing_email_log_message(provider_id: &str, id_token: bool) -> String {
	let where_ = if id_token { " in the id token" } else { "" };
	format!(
		"Provider \"{provider_id}\" did not return an email{where_}. Either request the provider's email scope, or create a placeholder via `mapProfileToUser`. See https://www.better-auth.com/docs/concepts/oauth#handling-providers-without-email"
	)
}

/// `redirectOnError`: a redirect to `error_url` with `error` (and a
/// description) appended.
pub fn redirect_on_error(ctx: &mut Ctx, error_url: &str, error: &str, description: Option<&str>) -> Error {
	let mut params = vec![("error", error)];
	if let Some(d) = description.filter(|d| !d.is_empty()) {
		params.push(("error_description", d));
	}
	match append_query_params(error_url, &params) {
		Ok(url) => ctx.redirect(&url).into(),
		Err(e) => e,
	}
}

// ---- purpose keys and token storage -----------------------------------------

fn derive_secret(secret: &str, purpose: &str) -> String {
	let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(b"better-auth:oauth-encryption:v1"), secret.as_bytes());
	let mut out = [0u8; 32];
	hk.expand(format!("better-auth:{purpose}:v1").as_bytes(), &mut out).expect("32 bytes is a valid HKDF length");
	hex::encode(out)
}

/// `derivePurposeKey`: a per-purpose key from the secret (or each
/// versioned secret).
pub enum PurposeKey {
	Secret(String),
	Config(SecretConfig),
}

impl PurposeKey {
	pub fn new(ctx: &Ctx, purpose: &str) -> PurposeKey {
		match &ctx.auth.secret_config {
			None => PurposeKey::Secret(derive_secret(&ctx.auth.secret, purpose)),
			Some(c) => PurposeKey::Config(SecretConfig {
				current_version: c.current_version,
				keys: c.keys.iter().map(|(v, s)| (*v, derive_secret(s, purpose))).collect(),
				legacy_secret: c.legacy_secret.as_deref().map(|s| derive_secret(s, purpose)),
			}),
		}
	}
	pub fn key(&self) -> SymmetricKey<'_> {
		match self {
			PurposeKey::Secret(s) => SymmetricKey::Secret(s),
			PurposeKey::Config(c) => SymmetricKey::Config(c),
		}
	}
}

/// `setTokenUtil`: encrypts a provider token when `encryptOAuthTokens`.
pub fn set_token(ctx: &Ctx, token: Option<&str>) -> Result<Option<String>> {
	encrypt_oauth_token(token, ctx.auth.options.account.encrypt_o_auth_tokens, ctx.auth.symmetric_key())
}

/// Encrypts a provider token when `encrypt` (`encryptOAuthTokens`) is on.
pub fn encrypt_oauth_token(token: Option<&str>, encrypt: bool, key: SymmetricKey) -> Result<Option<String>> {
	match token {
		Some(t) if !t.is_empty() && encrypt => symmetric_encrypt(key, t).map(Some),
		other => Ok(other.map(String::from)),
	}
}

fn is_likely_encrypted(token: &str) -> bool {
	token.starts_with("$ba$") || (token.len().is_multiple_of(2) && !token.is_empty() && token.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// `decryptOAuthToken`.
pub fn decrypt_token(ctx: &Ctx, token: &str) -> Result<String> {
	decrypt_oauth_token(token, ctx.auth.options.account.encrypt_o_auth_tokens, ctx.auth.symmetric_key())
}

/// Decrypts a stored provider token. Tokens stored before encryption was
/// enabled (not hex or `$ba$`) come back as they are.
pub fn decrypt_oauth_token(token: &str, encrypt: bool, key: SymmetricKey) -> Result<String> {
	if token.is_empty() || !encrypt || !is_likely_encrypted(token) {
		return Ok(token.to_string());
	}
	symmetric_decrypt(key, token)
}

// ---- state --------------------------------------------------------------------

/// The data carried through the provider round trip, `StateData`.
pub type StateData = Map<String, Value>;

const STATE_KEYS: [&str; 11] = [
	"callbackURL",
	"codeVerifier",
	"errorURL",
	"newUserURL",
	"expiresAt",
	"oauthState",
	"link",
	"requestSignUp",
	"idTokenNonce",
	"serverContext",
	"additionalData",
];

fn state_identifier(state: &str) -> String {
	format!("auth-state:{state}")
}

/// `generateIdTokenNonce`.
pub fn id_token_nonce(provider: &dyn Provider) -> Option<String> {
	provider.requires_id_token_nonce().then(|| random_string(32, URL_SAFE))
}

/// Where the server context of the flow being started waits for
/// [`generate_state`] in the request state.
const SERVER_CONTEXT_KEY: &str = "oauth.serverContext";

/// `addOAuthServerContext`: attaches server-trusted values to the OAuth flow
/// this request starts, so they survive the provider redirect. A plugin's
/// `before` hook on a sign-in path calls it; [`generate_state`] embeds the
/// values, and on the callback they are `serverContext` of the request's
/// OAuth state ([`Ctx::oauth_state`]). Unlike the body's `additionalData`,
/// a client cannot set them. Calls merge, later keys winning.
pub fn add_oauth_server_context(ctx: &mut Ctx, values: Map<String, Value>) {
	let mut current = ctx.request_state.get(SERVER_CONTEXT_KEY).and_then(Value::as_object).cloned().unwrap_or_default();
	current.extend(values);
	ctx.request_state.insert(SERVER_CONTEXT_KEY.into(), Value::Object(current));
}

/// `getOAuthState().serverContext`: the server context the callback's state
/// carried.
pub fn oauth_server_context(ctx: &Ctx) -> Option<&Map<String, Value>> {
	ctx.oauth_state.as_ref()?.get("serverContext")?.as_object()
}

/// `generateState`: stores the state data (cookie or verification row) and
/// returns `(state, codeVerifier)`.
pub async fn generate_state(
	ctx: &mut Ctx,
	link: Option<Value>,
	additional_data: Option<Value>,
	id_token_nonce: Option<String>,
) -> Result<(String, String)> {
	let callback_url = ctx.body_str("callbackURL").filter(|s| !s.is_empty()).map(String::from).or_else(|| match &ctx.auth.options.base_url {
		Some(crate::options::BaseUrl::Static(s)) if !s.is_empty() => Some(s.clone()),
		_ => None,
	});
	let Some(callback_url) = callback_url else {
		return Err(ApiError::from_code("BAD_REQUEST", crate::error::codes::CALLBACK_URL_REQUIRED).into());
	};
	let code_verifier = random_string(128, URL_SAFE);
	let mut data = StateData::new();
	if let Some(Value::Object(extra)) = additional_data {
		data.extend(extra);
	}
	data.insert("callbackURL".into(), json!(callback_url));
	data.insert("codeVerifier".into(), json!(code_verifier));
	// Server-owned keys are assigned after the client's `additionalData`, and
	// an absent one removes the client's value, so none can be smuggled in.
	let fields = [
		("errorURL", ctx.body.get("errorCallbackURL").cloned()),
		("newUserURL", ctx.body.get("newUserCallbackURL").cloned()),
		("link", link),
		("serverContext", ctx.request_state.get(SERVER_CONTEXT_KEY).filter(|c| c.as_object().is_some_and(|c| !c.is_empty())).cloned()),
		("expiresAt", Some(json!(runtime::now_ms() + 10 * 60 * 1000))),
		("requestSignUp", ctx.body.get("requestSignUp").cloned()),
		("idTokenNonce", id_token_nonce.map(Value::String)),
	];
	for (k, v) in fields {
		match v.filter(|v| !v.is_null()) {
			Some(v) => {
				data.insert(k.into(), v);
			}
			None => {
				crate::db::take(&mut data, k);
			}
		}
	}
	// During sign-in the request's OAuth state is the state just made.
	ctx.oauth_state = Some(Value::Object(data.clone()));
	let state = random_string(32, URL_SAFE);
	let mut stored = data.clone();
	stored.insert("oauthState".into(), json!(state));
	if ctx.auth.oauth_config.store_state_strategy == "cookie" {
		let key = PurposeKey::new(ctx, "oauth-state-cookie");
		let encrypted = symmetric_encrypt(key.key(), &Value::Object(stored).to_string())?;
		let cookie = ctx.auth.create_cookie("oauth_state", CookieAttributes { max_age: Some(600), ..Default::default() });
		ctx.set_cookie(&cookie.name, &encrypted, &cookie.attributes)?;
		return Ok((state, code_verifier));
	}
	let cookie = ctx.auth.create_cookie("state", CookieAttributes { max_age: Some(300), ..Default::default() });
	ctx.set_signed_cookie(&cookie.name, &state, &cookie.attributes)?;
	let mut v = Record::new();
	v.insert("value".into(), json!(Value::Object(stored).to_string()));
	v.insert("identifier".into(), json!(state_identifier(&state)));
	v.insert("expiresAt".into(), json!(time::iso_in(600)));
	let scope = ctx.scope().clone();
	let created = ctx.internal().create_verification_value(&scope, v).await;
	match created {
		Ok(Some(_)) => Ok((state, code_verifier)),
		Ok(None) => {
			ctx.auth.logger.error("Failed to create verification");
			Err(ApiError::msg("INTERNAL_SERVER_ERROR", "Unable to create verification").into())
		}
		Err(e) => {
			ctx.auth.logger.error_with("Failed to create verification", &e);
			Err(ApiError::msg("INTERNAL_SERVER_ERROR", "Unable to create verification").with_cause(&e).into())
		}
	}
}

struct StateError {
	code: &'static str,
	error_url: Option<String>,
}

fn parse_state_data(raw: &str) -> Option<StateData> {
	let v: StateData = serde_json::from_str(raw).ok()?;
	v.get("callbackURL")?.as_str()?;
	v.get("codeVerifier")?.as_str()?;
	v.get("expiresAt")?.as_f64()?;
	for k in ["errorURL", "newUserURL", "oauthState", "idTokenNonce"] {
		if v.get(k).is_some_and(|x| !x.is_string()) {
			return None;
		}
	}
	if v.get("requestSignUp").is_some_and(|x| !x.is_boolean()) {
		return None;
	}
	if v.get("serverContext").is_some_and(|x| !x.is_object()) {
		return None;
	}
	if let Some(link) = v.get("link") {
		link.get("email")?.as_str()?;
		link.get("userId")?;
	}
	Some(v)
}

async fn parse_generic_state(ctx: &mut Ctx, state: Option<&str>) -> std::result::Result<StateData, StateError> {
	let Some(state) = state.filter(|s| !s.is_empty()) else {
		return Err(StateError { code: "state_not_found", error_url: None });
	};
	let data = if ctx.auth.oauth_config.store_state_strategy == "cookie" {
		let cookie = ctx.auth.create_cookie("oauth_state", CookieAttributes::default());
		let Some(encrypted) = ctx.get_cookie(&cookie.name) else {
			return Err(StateError { code: "state_mismatch", error_url: None });
		};
		let key = PurposeKey::new(ctx, "oauth-state-cookie");
		let data = symmetric_decrypt(key.key(), &encrypted)
			.ok()
			.and_then(|d| parse_state_data(&d))
			.ok_or(StateError { code: "state_invalid", error_url: None })?;
		if data.get("oauthState").and_then(Value::as_str) != Some(state) {
			return Err(StateError { code: "state_security_mismatch", error_url: data.get("errorURL").and_then(Value::as_str).map(String::from) });
		}
		let _ = ctx.expire_cookie(&cookie);
		data
	} else {
		let scope = ctx.scope().clone();
		let found = ctx
			.internal()
			.find_verification_value(&scope, &state_identifier(state))
			.await
			.map_err(|_| StateError { code: "internal_server_error", error_url: None })?;
		let Some(found) = found else {
			return Err(StateError { code: "state_mismatch", error_url: None });
		};
		let data =
			parse_state_data(str_field(&found, "value").unwrap_or_default()).ok_or(StateError { code: "internal_server_error", error_url: None })?;
		let error_url = data.get("errorURL").and_then(Value::as_str).map(String::from);
		if let Some(s) = data.get("oauthState").and_then(Value::as_str)
			&& s != state
		{
			return Err(StateError { code: "state_security_mismatch", error_url });
		}
		let cookie = ctx.auth.create_cookie("state", CookieAttributes::default());
		let cookie_value = ctx.signed_cookie(&cookie.name);
		if !ctx.auth.oauth_config.skip_state_cookie_check && cookie_value.as_deref() != Some(state) {
			return Err(StateError { code: "state_security_mismatch", error_url });
		}
		let _ = ctx.expire_cookie(&cookie);
		let _ = ctx.internal().delete_verification_by_identifier(&scope, &state_identifier(state)).await;
		data
	};
	if data.get("expiresAt").and_then(Value::as_f64).is_some_and(|e| (e as i64) < runtime::now_ms()) {
		return Err(StateError { code: "state_mismatch", error_url: data.get("errorURL").and_then(Value::as_str).map(String::from) });
	}
	Ok(data)
}

/// `parseState`: reads the state, redirecting to the error URL on failure.
pub async fn parse_state(ctx: &mut Ctx) -> Result<StateData> {
	let state = ctx.query_str("state").or_else(|| ctx.body_str("state")).map(String::from);
	let error_url = ctx.auth.options.on_api_error.error_url.clone().unwrap_or_else(|| format!("{}/error", ctx.auth.base_url));
	match parse_generic_state(ctx, state.as_deref()).await {
		Ok(mut data) => {
			if !data.get("errorURL").is_some_and(|v| v.as_str().is_some_and(|s| !s.is_empty())) {
				data.insert("errorURL".into(), json!(error_url));
			}
			ctx.oauth_state = Some(Value::Object(data.clone()));
			Ok(data)
		}
		Err(e) => {
			ctx.auth.logger.error("Failed to parse state");
			let code = if e.code == "state_security_mismatch" { "state_mismatch" } else { e.code };
			let url = e.error_url.unwrap_or(error_url);
			Err(redirect_on_error(ctx, &url, code, None))
		}
	}
}

/// The `StateData` keys better-auth owns; anything else is
/// `additionalData` from the sign-in request.
pub fn is_internal_state_key(k: &str) -> bool {
	STATE_KEYS[..10].contains(&k)
}

// ---- callback exchange ------------------------------------------------------

pub struct Exchanged {
	pub tokens: Tokens,
	pub user_info: Map<String, Value>,
	pub profile: Value,
	pub provider_id: String,
	pub account_id: String,
}

/// `resolveOAuthAccountKey`: the account id for the provider's subject.
pub async fn account_key(provider: &dyn Provider, tokens: &Tokens, profile: &Value) -> Result<String> {
	account_id_from_subject(&provider.account_subject(tokens, profile).await?)
}

/// The account id an `accountSubject` value stands for (`String(subject)`),
/// rejecting empty, `undefined`, `null` and non-finite subjects.
pub fn account_id_from_subject(subject: &Value) -> Result<String> {
	if let Value::Number(n) = subject
		&& n.as_f64().is_some_and(|f| !f.is_finite())
	{
		return Err(Error::config("OAUTH_ACCOUNT_SUBJECT_INVALID"));
	}
	let id = crate::js::string(subject);
	if id.trim().is_empty() || id == "undefined" || id == "null" {
		return Err(Error::config("OAUTH_ACCOUNT_SUBJECT_INVALID"));
	}
	Ok(id)
}

/// What a provider's callback carried, with the state it was started with.
pub struct CallbackParams<'a> {
	pub code: &'a str,
	pub code_verifier: &'a str,
	pub iss: Option<&'a str>,
	pub device_id: Option<&'a str>,
	/// Apple's `user` form field, as JSON.
	pub user: Option<&'a str>,
	pub id_token_nonce: Option<&'a str>,
}

/// `exchangeOAuthCallback`.
pub async fn exchange_callback(
	ctx: &mut Ctx,
	provider: &Arc<dyn Provider>,
	params: CallbackParams<'_>,
) -> std::result::Result<Exchanged, &'static str> {
	let CallbackParams { code, code_verifier, iss, device_id, user, id_token_nonce } = params;
	if let (Some(iss), Some(expected)) = (iss, provider.issuer())
		&& iss != expected
	{
		ctx.auth.logger.error("OAuth issuer mismatch");
		return Err(ISSUER_MISMATCH);
	}
	if provider.requires_id_token_nonce() && id_token_nonce.is_none() {
		ctx.auth.logger.error("OAuth id_token nonce binding required but no expected nonce was found in state");
		return Err(NONCE_BINDING_MISSING);
	}
	let redirect_uri = format!("{}{}", ctx.auth.base_url, provider.callback_path());
	let tokens = provider
		.validate_authorization_code(CodeExchange {
			code: code.into(),
			redirect_uri,
			code_verifier: Some(code_verifier.into()),
			device_id: device_id.map(String::from),
		})
		.await;
	let tokens = match tokens {
		Ok(Some(t)) => t,
		Ok(None) => return Err(INVALID_CODE),
		Err(e) => {
			ctx.auth.logger.error_with("Failed to validate authorization code", e);
			return Err(INVALID_CODE);
		}
	};
	let input = UserInfoInput { expected_id_token_nonce: id_token_nonce.map(String::from), user: user.and_then(|u| serde_json::from_str(u).ok()) };
	let info = match provider.get_user_info(&tokens, &input).await {
		Ok(Some(i)) => i,
		_ => {
			ctx.auth.logger.error("Unable to get user info");
			return Err(UNABLE_TO_GET_USER_INFO);
		}
	};
	let account_id = match account_key(provider.as_ref(), &tokens, &info.data).await {
		Ok(id) => id,
		Err(_) => {
			ctx.auth.logger.error("Unable to derive provider account identity");
			return Err(UNABLE_TO_GET_USER_INFO);
		}
	};
	Ok(Exchanged { tokens, user_info: info.user, profile: info.data, provider_id: provider.id().to_string(), account_id })
}

// ---- account data -------------------------------------------------------------

/// The account fields an OAuth sign-in writes.
#[derive(Debug, Clone, Default)]
pub struct OAuthAccount {
	pub provider_id: String,
	pub account_id: String,
	pub access_token: Option<String>,
	pub refresh_token: Option<String>,
	pub id_token: Option<String>,
	pub access_token_expires_at: Option<String>,
	pub refresh_token_expires_at: Option<String>,
	pub scope: Option<String>,
}

impl OAuthAccount {
	pub fn from_tokens(provider_id: &str, account_id: &str, t: &Tokens) -> Self {
		OAuthAccount {
			provider_id: provider_id.into(),
			account_id: account_id.into(),
			access_token: t.access_token.clone(),
			refresh_token: t.refresh_token.clone(),
			id_token: t.id_token.clone(),
			access_token_expires_at: t.access_token_expires_at.clone(),
			refresh_token_expires_at: t.refresh_token_expires_at.clone(),
			scope: (!t.scopes.is_empty()).then(|| t.scopes.join(",")),
		}
	}

	/// The stored fields, tokens encrypted when configured. Absent values
	/// are left out (`undefined` upstream).
	fn record(&self, ctx: &Ctx, include_key: bool) -> Result<Record> {
		let mut r = Record::new();
		let mut put = |k: &str, v: Option<String>| {
			if let Some(v) = v {
				r.insert(k.into(), json!(v));
			}
		};
		if include_key {
			put("providerId", Some(self.provider_id.clone()));
			put("accountId", Some(self.account_id.clone()));
		}
		put("accessToken", set_token(ctx, self.access_token.as_deref())?);
		put("refreshToken", set_token(ctx, self.refresh_token.as_deref())?);
		put("idToken", self.id_token.clone());
		put("accessTokenExpiresAt", self.access_token_expires_at.clone());
		put("refreshTokenExpiresAt", self.refresh_token_expires_at.clone());
		put("scope", self.scope.clone());
		Ok(r)
	}
}

/// `parseAdditionalUserInputFromProviderProfile`.
pub async fn provider_profile_input(ctx: &Ctx, profile: &Map<String, Value>, action: Action) -> Result<Record> {
	let fields = ctx.auth.schema.input_fields("user");
	let allowed: Record =
		profile.iter().filter(|(k, _)| fields.get(*k).and_then(|f| f.input) != Some(false)).map(|(k, v)| (k.clone(), v.clone())).collect();
	parse_input(&allowed, &fields, action).await
}

/// `applyUpdateUserInfoOnLink`.
pub async fn apply_update_user_info_on_link(ctx: &mut Ctx, user_id: &str, info: &Map<String, Value>) -> Option<Record> {
	if !ctx.auth.options.account.account_linking.update_user_info_on_link {
		return None;
	}
	let mut rest = info.clone();
	crate::db::take(&mut rest, "email");
	crate::db::take(&mut rest, "emailVerified");
	let name = crate::db::take(&mut rest, "name");
	let image = crate::db::take(&mut rest, "image");
	let result: Result<Option<Record>> = async {
		let extra = provider_profile_input(ctx, &rest, Action::Update).await?;
		let mut update = Record::new();
		if let Some(n) = name {
			update.insert("name".into(), n);
		}
		if let Some(i) = image {
			update.insert("image".into(), i);
		}
		update.extend(extra);
		let scope = ctx.scope().clone();
		ctx.internal().update_user(&scope, user_id, update).await
	}
	.await;
	match result {
		Ok(u) => u,
		Err(e) => {
			ctx.auth.logger.log(crate::logger::Level::Warn, "Could not update user info on account link", vec![json!(e.to_string())]);
			None
		}
	}
}

async fn link_session_live(ctx: &mut Ctx, link: &Value) -> bool {
	let Some(enc) = link.get("encryptedSessionToken").and_then(Value::as_str) else { return true };
	if !ctx.auth.stateful {
		return true;
	}
	let key = PurposeKey::new(ctx, "oauth-link-session-token");
	let Ok(token) = symmetric_decrypt(key.key(), enc) else { return false };
	let scope = ctx.scope().clone();
	let Ok(Some(s)) = ctx.internal().find_session(&scope, &token).await else { return false };
	let user_id = link.get("userId").map(json_id).unwrap_or_default();
	str_field(&s.session, "userId") == Some(user_id.as_str())
		&& s.session.get("expiresAt").and_then(time::to_ms).is_some_and(|e| e > runtime::now_ms())
}

fn json_id(v: &Value) -> String {
	match v {
		Value::String(s) => s.clone(),
		other => other.to_string(),
	}
}

/// Account columns Better Auth owns: `getAccountFields` can never write
/// them, so the hook cannot rebind an account or replace its tokens.
const RESERVED_ACCOUNT_FIELDS: &[&str] = &[
	"id",
	"userId",
	"providerId",
	"accountId",
	"accessToken",
	"refreshToken",
	"idToken",
	"accessTokenExpiresAt",
	"refreshTokenExpiresAt",
	"scope",
	"password",
	"createdAt",
	"updatedAt",
];

/// `resolveOAuthAccountFields`: the provider's `getAccountFields`, limited
/// to declared account fields the client may set (`input` not `false`) and
/// passed through their validators, as `mapProfileToUser` values are for
/// user fields. `None` when there is nothing to store. Transforms are left
/// to the adapter, which runs them on every account write.
pub async fn resolve_account_fields(ctx: &Ctx, provider: &dyn Provider, tokens: &Tokens, user_info: &Map<String, Value>) -> Result<Option<Record>> {
	let Some(f) = &provider.options().get_account_fields else { return Ok(None) };
	let Value::Object(fields) = f.call(vec![tokens.to_json(), Value::Object(user_info.clone())]).await? else { return Ok(None) };
	let declared = ctx.auth.schema.tables.get("account").map(|t| t.fields.clone()).unwrap_or_default();
	let accepted: Record = fields
		.into_iter()
		.filter(|(k, _)| !RESERVED_ACCOUNT_FIELDS.contains(&k.as_str()) && declared.get(k).is_some_and(|d| d.input != Some(false)))
		.collect();
	if accepted.is_empty() {
		return Ok(None);
	}
	let validation = declared.into_iter().map(|(k, mut f)| {
		f.transform = Default::default();
		(k, f)
	});
	let parsed = parse_input(&accepted, &validation.collect::<indexmap::IndexMap<_, _>>(), Action::Update).await?;
	Ok((!parsed.is_empty()).then_some(parsed))
}

/// `{ ...accountFields, ...data }`: the hook's fields first, Better Auth's
/// own values over them.
fn with_account_fields(fields: Option<&Record>, data: Record) -> Record {
	let mut out = fields.cloned().unwrap_or_default();
	out.extend(data);
	out
}

pub enum LinkResult {
	Linked,
	Failed { code: String, message: Option<String> },
}

fn link_failed(code: &str) -> LinkResult {
	LinkResult::Failed { code: code.into(), message: None }
}

/// `linkOAuthAccount`: attaches the provider account to the signed-in user
/// who started the link.
pub async fn link_oauth_account(
	ctx: &mut Ctx,
	link: &Value,
	user_info: &Map<String, Value>,
	account: &OAuthAccount,
	profile: &Value,
	scopes: &[String],
	account_fields: Option<&Record>,
) -> Result<LinkResult> {
	let mut info = user_info.clone();
	let verified = info.get("emailVerified").and_then(parse_string_boolean).unwrap_or(false);
	info.insert("emailVerified".into(), json!(verified));
	if !link_session_live(ctx, link).await {
		return Ok(link_failed(UNABLE_TO_LINK_ACCOUNT));
	}
	let link_user = link.get("userId").map(json_id).unwrap_or_default();
	if ctx.auth.hooks.handles(crate::hooks::HookPoint::ValidateUserInfo) {
		let mut user = info.clone();
		user.insert("id".into(), json!(link_user));
		let source = json!({ "action": "link-account", "method": "oauth", "oauth": { "providerId": account.provider_id, "profile": profile } });
		if let Err(e) = crate::validate::assert_valid_user_info(&*ctx.auth.hooks, ctx.scope(), &user, &source).await {
			match e.as_api().and_then(|a| a.code().map(String::from)) {
				Some(code) => {
					return Ok(LinkResult::Failed { code, message: e.as_api().map(|a| a.message()) });
				}
				None => return Err(e),
			}
		}
	}
	let trusted = ctx.auth.trusted_providers.contains(&account.provider_id);
	let linking = &ctx.auth.options.account.account_linking;
	if (!trusted && !verified) || linking.enabled == Some(false) {
		ctx.auth.logger.error("Unable to link account - untrusted provider");
		return Ok(link_failed(UNABLE_TO_LINK_ACCOUNT));
	}
	let email = info.get("email").and_then(Value::as_str).map(str::to_lowercase);
	let link_email = link.get("email").and_then(Value::as_str).unwrap_or_default().to_lowercase();
	if email.as_deref() != Some(link_email.as_str()) && !linking.allow_different_emails {
		return Ok(link_failed(EMAIL_DOES_NOT_MATCH));
	}
	let scope = ctx.scope().clone();
	let existing = ctx.internal().find_account_by_key(&scope, &account.provider_id, &account.account_id).await?;
	if let Some(existing) = existing {
		if existing.get("userId").map(json_id) != Some(link_user.clone()) {
			return Ok(link_failed(ACCOUNT_ALREADY_LINKED_TO_DIFFERENT_USER));
		}
		let merged = merge_scopes(str_field(&existing, "scope"), scopes);
		let mut update = account.record(ctx, false)?;
		crate::db::take(&mut update, "scope");
		let mut ordered = Record::new();
		ordered.insert("providerId".into(), json!(account.provider_id));
		ordered.extend(update);
		if !merged.is_empty() {
			ordered.insert("scope".into(), json!(merged));
		}
		let ordered = with_account_fields(account_fields, ordered);
		ctx.internal().update_account(&scope, str_field(&existing, "id").unwrap_or_default(), ordered).await?;
	} else {
		let mut data = Record::new();
		data.insert("userId".into(), json!(link_user));
		data.extend(account.record(ctx, true)?);
		let scope_value = if scopes.is_empty() { account.scope.clone() } else { Some(scopes.join(",")) };
		match scope_value {
			Some(s) => {
				data.insert("scope".into(), json!(s));
			}
			None => {
				crate::db::take(&mut data, "scope");
			}
		}
		let data = with_account_fields(account_fields, data);
		if ctx.internal().create_account(&scope, data).await?.is_none() {
			return Ok(link_failed(UNABLE_TO_LINK_ACCOUNT));
		}
	}
	apply_update_user_info_on_link(ctx, &link_user, &info).await;
	Ok(LinkResult::Linked)
}

/// What [`handle_oauth_user_info`] produced.
pub struct Handled {
	pub error: Option<String>,
	pub session: Option<SessionWithUser>,
	pub is_register: bool,
}

fn handled_error(e: &str, is_register: bool) -> Handled {
	Handled { error: Some(e.into()), session: None, is_register }
}

pub struct UserInfoOptions {
	pub callback_url: Option<String>,
	pub disable_sign_up: bool,
	pub override_user_info: bool,
	pub source: Value,
	/// From [`resolve_account_fields`].
	pub account_fields: Option<Record>,
}

/// `handleOAuthUserInfo`: signs in the owner of the provider account,
/// links it to a user with the same email when allowed, or creates a user.
pub async fn handle_oauth_user_info(ctx: &mut Ctx, user_info: Map<String, Value>, account: OAuthAccount, opts: UserInfoOptions) -> Result<Handled> {
	let mut info = user_info;
	let verified = info.get("emailVerified").and_then(parse_string_boolean).unwrap_or(false);
	info.insert("emailVerified".into(), json!(verified));
	let email = info.get("email").and_then(Value::as_str).unwrap_or_default().to_lowercase();
	let scope = ctx.scope().clone();
	let error_url = ctx.auth.options.on_api_error.error_url.clone().unwrap_or_else(|| format!("{}/error", ctx.auth.base_url));

	let owner = match ctx.internal().find_account_owner_by_key(&scope, &account.provider_id, &account.account_id).await {
		Ok(o) => o,
		Err(e) => {
			ctx.auth.logger.error_with("Better auth was unable to query your database.\nError: ", e);
			return Err(redirect_on_error(ctx, &error_url, "internal_server_error", None));
		}
	};
	if let Some(AccountOwner::Orphaned { .. }) = owner {
		ctx.auth.logger.error("OAuth account references a missing user. Repair the account before retrying authentication.");
		return Ok(handled_error("unable to link account", false));
	}
	let db_user: Option<(Record, Option<Record>, Vec<Record>)> = match owner {
		Some(AccountOwner::Owned { user, account }) => Some((user, Some(account.clone()), vec![account])),
		_ => match ctx.internal().find_user_by_email(&scope, &email, true).await {
			Ok(Some(f)) => Some((f.user, None, f.accounts)),
			Ok(None) => None,
			Err(e) => {
				ctx.auth.logger.error_with("Better auth was unable to query your database.\nError: ", e);
				return Err(redirect_on_error(ctx, &error_url, "internal_server_error", None));
			}
		},
	};
	let mut user = db_user.as_ref().map(|d| d.0.clone());
	let is_register = user.is_none();

	if let Some((db, linked, accounts)) = db_user {
		let db_id = str_field(&db, "id").unwrap_or_default().to_string();
		let linked = linked.or_else(|| {
			accounts
				.iter()
				.find(|a| str_field(a, "providerId") == Some(&account.provider_id) && str_field(a, "accountId") == Some(&account.account_id))
				.cloned()
		});
		let db_verified = db.get("emailVerified").is_some_and(truthy);
		match linked {
			None => {
				let linking = &ctx.auth.options.account.account_linking;
				let trusted = ctx.auth.trusted_providers.contains(&account.provider_id);
				let require_local = linking.require_local_email_verified.unwrap_or(true);
				if (!trusted && !verified) || (require_local && !db_verified) || linking.enabled == Some(false) || linking.disable_implicit_linking {
					if crate::env::is_development() {
						ctx.auth.logger.warn(&format!("User already exist but account isn't linked to {}. To read more about how account linking works in Better Auth see https://www.better-auth.com/docs/concepts/users-accounts#account-linking.", account.provider_id));
					}
					return Ok(Handled { error: Some("account not linked".into()), session: None, is_register: false });
				}
				let linked_result: Result<Option<Record>> = async {
					if ctx.auth.hooks.handles(crate::hooks::HookPoint::ValidateUserInfo) {
						let mut u = info.clone();
						u.insert("id".into(), json!(db_id));
						u.insert("email".into(), json!(email));
						let mut source = opts.source.clone();
						source["action"] = json!("link-account");
						crate::validate::assert_valid_user_info(&*ctx.auth.hooks, ctx.scope(), &u, &source).await?;
					}
					let mut data = account.record(ctx, true)?;
					data.insert("userId".into(), json!(db_id));
					let mut ordered = Record::new();
					for k in [
						"providerId",
						"accountId",
						"userId",
						"accessToken",
						"refreshToken",
						"idToken",
						"accessTokenExpiresAt",
						"refreshTokenExpiresAt",
						"scope",
					] {
						if let Some(v) = data.get(k) {
							ordered.insert(k.into(), v.clone());
						}
					}
					ctx.internal().link_account(&scope, with_account_fields(opts.account_fields.as_ref(), ordered)).await
				}
				.await;
				let created = match linked_result {
					Ok(Some(a)) => a,
					Ok(None) => return Ok(Handled { error: Some("unable to link account".into()), session: None, is_register: false }),
					Err(e) if e.as_api().is_some() => return Err(e),
					Err(e) => {
						ctx.auth.logger.error_with("Unable to link account", e);
						return Ok(Handled { error: Some("unable to link account".into()), session: None, is_register: false });
					}
				};
				if ctx.auth.options.account.store_account_cookie {
					ctx.set_account_cookie(&Value::Object(created))?;
				}
				if verified && !db_verified && email == str_field(&db, "email").unwrap_or_default() {
					let mut u = Record::new();
					u.insert("emailVerified".into(), json!(true));
					ctx.internal().update_user(&scope, &db_id, u).await?;
				}
				if let Some(u) = apply_update_user_info_on_link(ctx, &db_id, &info).await {
					user = Some(u);
				}
			}
			Some(linked) => {
				if ctx.auth.hooks.handles(crate::hooks::HookPoint::ValidateUserInfo) {
					let mut u = info.clone();
					u.insert("id".into(), json!(db_id));
					u.insert("email".into(), json!(email));
					let mut source = opts.source.clone();
					source["action"] = json!("sign-in");
					crate::validate::assert_valid_user_info(&*ctx.auth.hooks, ctx.scope(), &u, &source).await?;
				}
				let update_on_sign_in = ctx.auth.options.account.update_account_on_sign_in != Some(false);
				let fresh = if update_on_sign_in {
					let mut f = Record::new();
					f.insert("providerId".into(), json!(account.provider_id));
					if let Some(t) = &account.id_token {
						f.insert("idToken".into(), json!(t));
					}
					if let Some(t) = set_token(ctx, account.access_token.as_deref())? {
						f.insert("accessToken".into(), json!(t));
					}
					if let Some(t) = set_token(ctx, account.refresh_token.as_deref())? {
						f.insert("refreshToken".into(), json!(t));
					}
					if let Some(t) = &account.access_token_expires_at {
						f.insert("accessTokenExpiresAt".into(), json!(t));
					}
					if let Some(t) = &account.refresh_token_expires_at {
						f.insert("refreshTokenExpiresAt".into(), json!(t));
					}
					f
				} else {
					Record::new()
				};
				let fresh = if update_on_sign_in { with_account_fields(opts.account_fields.as_ref(), fresh) } else { fresh };
				if ctx.auth.options.account.store_account_cookie {
					let mut c = linked.clone();
					c.extend(fresh.clone());
					ctx.set_account_cookie(&Value::Object(c))?;
				}
				if !fresh.is_empty() {
					let updated = ctx.internal().update_account(&scope, str_field(&linked, "id").unwrap_or_default(), fresh).await?;
					if updated.is_none() {
						return Ok(Handled { error: Some("unable to update account".into()), session: None, is_register: false });
					}
				}
				if verified && !db_verified && email == str_field(&db, "email").unwrap_or_default() {
					let mut u = Record::new();
					u.insert("emailVerified".into(), json!(true));
					ctx.internal().update_user(&scope, &db_id, u).await?;
				}
			}
		}
		if opts.override_user_info {
			let mut rest = info.clone();
			for k in ["id", "email", "emailVerified"] {
				crate::db::take(&mut rest, k);
			}
			let name = crate::db::take(&mut rest, "name");
			let image = crate::db::take(&mut rest, "image");
			let extra = provider_profile_input(ctx, &rest, Action::Update).await?;
			let mut update = Record::new();
			if let Some(n) = name {
				update.insert("name".into(), n);
			}
			if let Some(i) = image {
				update.insert("image".into(), i);
			}
			update.extend(extra);
			update.insert("email".into(), json!(email));
			let ev = if email == str_field(&db, "email").unwrap_or_default() { db_verified || verified } else { verified };
			update.insert("emailVerified".into(), json!(ev));
			let updated = ctx.internal().update_user(&scope, &db_id, update).await?;
			if updated.is_none() {
				ctx.auth.logger.warn("Could not update user info during OAuth sign in; preserving existing user for session.");
			}
			if let Some(u) = updated {
				user = Some(u);
			}
		}
	} else {
		if opts.disable_sign_up {
			return Ok(handled_error("signup disabled", false));
		}
		let mut rest = info.clone();
		for k in ["id", "email", "emailVerified"] {
			crate::db::take(&mut rest, k);
		}
		let name = crate::db::take(&mut rest, "name");
		let image = crate::db::take(&mut rest, "image");
		let created: Result<Option<(Record, Option<Record>)>> = async {
			let extra = provider_profile_input(ctx, &rest, Action::Create).await?;
			let account_data = with_account_fields(opts.account_fields.as_ref(), account.record(ctx, true)?);
			let internal = ctx.internal().clone();
			let source = opts.source.clone();
			let mut new_user = Record::new();
			if let Some(n) = name {
				new_user.insert("name".into(), n);
			}
			if let Some(i) = image {
				new_user.insert("image".into(), i);
			}
			new_user.extend(extra);
			new_user.insert("email".into(), json!(email));
			new_user.insert("emailVerified".into(), json!(verified));
			scope
				.transaction(move |scope| async move {
					let Some(u) = internal.create_user(&scope, new_user, source).await? else { return Ok(None) };
					let mut a = account_data;
					a.insert("userId".into(), u["id"].clone());
					let acc = internal.create_account(&scope, a).await?;
					Ok(Some((u, acc)))
				})
				.await
		}
		.await;
		match created {
			Ok(Some((u, acc))) => {
				user = Some(u);
				if ctx.auth.options.account.store_account_cookie
					&& let Some(a) = acc
				{
					ctx.set_account_cookie(&Value::Object(a))?;
				}
			}
			Ok(None) => return Ok(handled_error("unable to create user", false)),
			Err(e) if e.as_api().is_some() => return Err(e),
			Err(e) => {
				ctx.auth.logger.error_with("Unable to create OAuth user", e);
				return Ok(handled_error("unable to create user", false));
			}
		}
	}
	let Some(user) = user else { return Ok(handled_error("unable to create user", false)) };
	let require_verification = ctx.auth.provider(&account.provider_id).is_some_and(|p| p.options().require_email_verification);
	let user_verified = user.get("emailVerified").is_some_and(truthy);
	let send_on_sign_up = ctx.auth.options.email_verification.send_on_sign_up.unwrap_or(require_verification);
	if is_register && !user_verified && send_on_sign_up {
		dispatch_verification_email(ctx, &user, opts.callback_url.as_deref()).await;
	}
	if require_verification && !user_verified {
		if !is_register && ctx.auth.options.email_verification.send_on_sign_in == Some(true) {
			dispatch_verification_email(ctx, &user, opts.callback_url.as_deref()).await;
		}
		return Ok(handled_error(EMAIL_NOT_VERIFIED, is_register));
	}
	let uid = str_field(&user, "id").unwrap_or_default().to_string();
	let Some(session) = ctx.internal().create_session(&scope, &uid, false, None, false, false).await? else {
		return Ok(handled_error("unable to create session", false));
	};
	Ok(Handled { error: None, session: Some(SessionWithUser { session, user }), is_register })
}

async fn dispatch_verification_email(ctx: &mut Ctx, user: &Record, callback_url: Option<&str>) {
	let Some(send) = ctx.auth.options.email_verification.send_verification_email.clone() else { return };
	let token = create_email_verification_token(
		&ctx.auth.secret,
		str_field(user, "email").unwrap_or_default(),
		None,
		ctx.auth.options.email_verification.expires_in,
		Some(json!({ "userId": user.get("id") })),
	);
	let url = format!(
		"{}/verify-email?token={token}&callbackURL={}",
		ctx.auth.base_url,
		encode_uri_component(callback_url.filter(|s| !s.is_empty()).unwrap_or("/"))
	);
	if let Err(e) = send.call(vec![json!({ "user": user, "url": url, "token": token }), ctx.request_json()]).await {
		ctx.auth.logger.error_with("Failed to send OAuth verification email", e);
	}
}

/// Sets the session cookie after a successful OAuth sign-in.
pub async fn finish_sign_in(ctx: &mut Ctx, session: &SessionWithUser) -> Result<()> {
	ctx.set_session_cookie(session, None, CookieAttributes::default()).await
}
