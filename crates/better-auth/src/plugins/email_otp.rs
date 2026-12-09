//! The email OTP plugin: one-time codes sent by email, here for verifying
//! codes and resetting a password with one.
//!
//! Ported: `sendVerificationOTP`, `checkVerificationOTP`,
//! `requestPasswordResetEmailOTP`, `forgetPasswordEmailOTP`,
//! `resetPasswordEmailOTP`, the sign-up OTP, and the rate limits. Not yet:
//! sign-in, email verification and email change by OTP, and
//! `overrideDefaultEmailVerification`.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Hook, HookResult, Matcher, Plugin, RateLimitRule};
use crate::api::middleware::form_csrf;
use crate::api::routes::{assert_password_not_too_long, assert_password_not_too_short, run_callback};
use crate::api::{Ctx, Endpoint, Reply};
use crate::callback::Callback;
use crate::context::AuthContext;
use crate::db::{Record, Scope, str_field};
use crate::error::{ApiError, Error, Result, codes as base};
use crate::options::PluginOptions;
use crate::runtime::boxed;
use crate::validation as v;

crate::error::error_codes! {
	/// `EMAIL_OTP_ERROR_CODES` upstream.
	OTP_EXPIRED = "OTP expired",
	INVALID_OTP = "Invalid OTP",
	TOO_MANY_ATTEMPTS = "Too many attempts",
}

/// What a code is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OtpType {
	EmailVerification,
	SignIn,
	ForgetPassword,
	ChangeEmail,
}

impl OtpType {
	pub const ALL: [OtpType; 4] = [OtpType::EmailVerification, OtpType::SignIn, OtpType::ForgetPassword, OtpType::ChangeEmail];
	const NAMES: &'static [&'static str] = &["email-verification", "sign-in", "forget-password", "change-email"];

	fn as_str(self) -> &'static str {
		match self {
			OtpType::EmailVerification => "email-verification",
			OtpType::SignIn => "sign-in",
			OtpType::ForgetPassword => "forget-password",
			OtpType::ChangeEmail => "change-email",
		}
	}

	fn parse(s: &str) -> Option<OtpType> {
		OtpType::ALL.into_iter().find(|t| t.as_str() == s)
	}
}

/// A code to email: `sendVerificationOTP({ email, otp, type })`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Otp {
	pub email: String,
	pub otp: String,
	#[serde(rename = "type")]
	pub kind: OtpType,
}

/// How codes are stored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StoreOtp {
	#[default]
	Plain,
	/// SHA-256; the code can't be read back (`resendStrategy: "reuse"` then
	/// sends a new one).
	Hashed,
	/// Encrypted with the server secret.
	Encrypted,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResendStrategy {
	/// A new code each time.
	#[default]
	Rotate,
	/// Resend the unexpired code.
	Reuse,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct RateLimit {
	pub window: i64,
	pub max: i64,
}

/// `emailOTP({ ... })`. The codes are sent by your
/// [`Emails`](crate::hooks::Emails) as [`Email::Otp`](crate::hooks::Email::Otp).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Options {
	/// Digits in a code. Default 6.
	pub otp_length: usize,
	/// Seconds a code is valid. Default 300.
	pub expires_in: i64,
	/// Wrong guesses before a code is spent. Default 3.
	pub allowed_attempts: u32,
	#[serde(rename = "storeOTP", skip_serializing_if = "is_plain")]
	pub store_otp: StoreOtp,
	pub resend_strategy: ResendStrategy,
	/// Send a verification code on sign-up.
	pub send_verification_on_sign_up: bool,
	/// Don't create users signing in by code.
	pub disable_sign_up: bool,
	/// Every OTP path's limit. Default 3 per 60 seconds.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub rate_limit: Option<RateLimit>,
}

fn is_plain(s: &StoreOtp) -> bool {
	*s == StoreOtp::Plain
}

impl Default for Options {
	fn default() -> Self {
		Options {
			otp_length: 6,
			expires_in: 300,
			allowed_attempts: 3,
			store_otp: StoreOtp::Plain,
			resend_strategy: ResendStrategy::Rotate,
			send_verification_on_sign_up: false,
			disable_sign_up: false,
			rate_limit: None,
		}
	}
}

impl From<Options> for PluginOptions {
	fn from(o: Options) -> PluginOptions {
		let mut rest = indexmap::IndexMap::new();
		rest.insert("options".into(), serde_json::to_value(o).expect("options serialize"));
		PluginOptions { id: "email-otp".into(), rest, ..Default::default() }
	}
}

/// How codes are stored, with a JavaScript host's own functions.
#[derive(Clone)]
enum Store {
	Builtin(StoreOtp),
	Hash(Callback),
	Crypt { encrypt: Callback, decrypt: Callback },
}

struct Config {
	options: Options,
	/// `overrideDefaultEmailVerification`: a JavaScript host's `init` sends
	/// the verification email as a code; then the sign-up hook stays off.
	overrides_email_verification: bool,
	store: Store,
	send: Option<Callback>,
	generate: Option<Callback>,
}

pub struct EmailOtp(Arc<Config>);

impl EmailOtp {
	pub fn new(p: &PluginOptions) -> Self {
		let raw = p.rest.get("options").cloned().unwrap_or(Value::Null);
		let mut plain = raw.clone();
		// `storeOTP` as an object holds a host's functions; as a string, a
		// built-in store.
		let custom_store = match plain.get("storeOTP") {
			Some(Value::Object(_)) => plain.as_object_mut().and_then(|o| o.remove("storeOTP")),
			_ => None,
		};
		let options: Options = serde_json::from_value(plain).unwrap_or_default();
		let store = match custom_store {
			Some(s) => match (
				s.get("hash").and_then(|f| p.callback(f)),
				s.get("encrypt").and_then(|f| p.callback(f)),
				s.get("decrypt").and_then(|f| p.callback(f)),
			) {
				(Some(hash), _, _) => Store::Hash(hash),
				(None, Some(encrypt), Some(decrypt)) => Store::Crypt { encrypt, decrypt },
				_ => Store::Builtin(StoreOtp::Plain),
			},
			None => Store::Builtin(options.store_otp),
		};
		let callback = |k: &str| raw.get(k).and_then(|f| p.callback(f));
		let overrides_email_verification = raw.get("overrideDefaultEmailVerification").is_some_and(crate::db::schema::truthy);
		EmailOtp(Arc::new(Config {
			send: callback("sendVerificationOTP"),
			generate: callback("generateOTP"),
			store,
			options,
			overrides_email_verification,
		}))
	}
}

fn identifier(kind: OtpType, email: &str) -> String {
	format!("{}-otp-{email}", kind.as_str())
}

fn split_at_last_colon(s: &str) -> (&str, &str) {
	match s.rfind(':') {
		Some(i) => (&s[..i], &s[i + 1..]),
		None => (s, ""),
	}
}

fn hash_otp(otp: &str) -> String {
	crate::crypto::b64url_encode(&crate::crypto::sha256(otp.as_bytes()))
}

fn constant_time_eq(a: &str, b: &str) -> bool {
	a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn in_seconds(secs: i64) -> String {
	crate::time::iso(crate::runtime::from_ms(crate::runtime::now_ms() + secs * 1000))
}

fn expired(row: &Record) -> bool {
	row.get("expiresAt").and_then(crate::time::to_ms).is_some_and(|e| e < crate::runtime::now_ms())
}

fn as_string(v: Value) -> Result<String> {
	v.as_str().map(String::from).ok_or_else(|| Error::internal("the OTP store function did not return a string"))
}

impl Config {
	async fn store_otp(&self, auth: &AuthContext, otp: &str) -> Result<String> {
		Ok(match &self.store {
			Store::Builtin(StoreOtp::Plain) => otp.to_string(),
			Store::Builtin(StoreOtp::Hashed) => hash_otp(otp),
			Store::Builtin(StoreOtp::Encrypted) => crate::crypto::symmetric_encrypt(auth.symmetric_key(), otp)?,
			Store::Hash(f) => as_string(f.call(vec![json!(otp)]).await?)?,
			Store::Crypt { encrypt, .. } => as_string(encrypt.call(vec![json!(otp)]).await?)?,
		})
	}

	async fn verify_stored(&self, auth: &AuthContext, stored: &str, otp: &str) -> Result<bool> {
		Ok(match &self.store {
			Store::Builtin(StoreOtp::Plain) => constant_time_eq(otp, stored),
			Store::Builtin(StoreOtp::Hashed) => constant_time_eq(&hash_otp(otp), stored),
			Store::Builtin(StoreOtp::Encrypted) => constant_time_eq(&crate::crypto::symmetric_decrypt(auth.symmetric_key(), stored)?, otp),
			Store::Hash(f) => constant_time_eq(&as_string(f.call(vec![json!(otp)]).await?)?, stored),
			Store::Crypt { decrypt, .. } => constant_time_eq(&as_string(decrypt.call(vec![json!(stored)]).await?)?, otp),
		})
	}

	/// The code a stored value holds; `None` when it is hashed.
	async fn retrieve(&self, auth: &AuthContext, stored: &str) -> Result<Option<String>> {
		Ok(match &self.store {
			Store::Builtin(StoreOtp::Plain) => Some(stored.to_string()),
			Store::Builtin(StoreOtp::Encrypted) => Some(crate::crypto::symmetric_decrypt(auth.symmetric_key(), stored)?),
			Store::Crypt { decrypt, .. } => Some(as_string(decrypt.call(vec![json!(stored)]).await?)?),
			Store::Builtin(StoreOtp::Hashed) | Store::Hash(_) => None,
		})
	}

	fn allowed_attempts(&self) -> u32 {
		if self.options.allowed_attempts == 0 { 3 } else { self.options.allowed_attempts }
	}

	async fn generate(&self, ctx: &Ctx, email: &str, kind: OtpType) -> Result<String> {
		if let Some(f) = &self.generate {
			let v = f.call(vec![json!({ "email": email, "type": kind.as_str() }), ctx.view()]).await?;
			if let Some(s) = v.as_str().filter(|s| !s.is_empty()) {
				return Ok(s.to_string());
			}
		}
		Ok(crate::id::random_string(self.options.otp_length, b"0123456789"))
	}

	/// `tryReuseOTP`.
	async fn try_reuse(&self, ctx: &Ctx, identifier: &str) -> Result<Option<String>> {
		let scope = ctx.scope();
		let Some(existing) = ctx.internal().find_verification_value(scope, identifier).await? else { return Ok(None) };
		if expired(&existing) {
			return Ok(None);
		}
		let (stored, attempts) = split_at_last_colon(str_field(&existing, "value").unwrap_or_default());
		if attempts.parse::<u32>().is_ok_and(|a| a >= self.allowed_attempts()) {
			return Ok(None);
		}
		let Some(plain) = self.retrieve(&ctx.auth, stored).await? else { return Ok(None) };
		let mut update = Record::new();
		update.insert("expiresAt".into(), json!(in_seconds(self.options.expires_in)));
		ctx.internal().update_verification_by_identifier(scope, identifier, update).await?;
		Ok(Some(plain))
	}

	/// `resolveOTP`: the code to send, reused or newly stored.
	async fn resolve(&self, ctx: &Ctx, email: &str, kind: OtpType) -> Result<String> {
		let identifier = identifier(kind, email);
		if self.options.resend_strategy == ResendStrategy::Reuse
			&& let Some(otp) = self.try_reuse(ctx, &identifier).await?
		{
			return Ok(otp);
		}
		let otp = self.generate(ctx, email, kind).await?;
		let stored = self.store_otp(&ctx.auth, &otp).await?;
		let row = || {
			let mut r = Record::new();
			r.insert("value".into(), json!(format!("{stored}:0")));
			r.insert("identifier".into(), json!(identifier));
			r.insert("expiresAt".into(), json!(in_seconds(self.options.expires_in)));
			r
		};
		let scope = ctx.scope();
		if ctx.internal().create_verification_value(scope, row()).await.is_err() {
			ctx.internal().delete_verification_by_identifier(scope, &identifier).await?;
			ctx.internal().create_verification_value(scope, row()).await?;
		}
		Ok(otp)
	}

	async fn send(&self, ctx: &Ctx, otp: Otp) {
		if let Some(f) = &self.send {
			run_callback(ctx, f, vec![serde_json::to_value(otp).expect("an OTP serializes"), ctx.view()]).await;
		}
	}
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OnSuccess {
	Consume,
	Restore,
}

/// `atomicVerifyOTP`: the consume is the one gate, so only one caller at a
/// time compares a guess. A wrong guess puts the code back with one more
/// attempt counted; `Restore` puts a right one back unchanged.
async fn atomic_verify(config: &Config, auth: &AuthContext, scope: &Scope, identifier: &str, provided: &str, on_success: OnSuccess) -> Result<()> {
	let internal = &auth.internal;
	if let Some(existing) = internal.find_verification_value(scope, identifier).await?
		&& expired(&existing)
	{
		internal.delete_verification_by_identifier(scope, identifier).await?;
		return Err(ApiError::from_code("BAD_REQUEST", codes::OTP_EXPIRED).into());
	}
	let Some(consumed) = internal.consume_verification_value(scope, identifier).await? else {
		return Err(ApiError::from_code("BAD_REQUEST", codes::INVALID_OTP).into());
	};
	let value = str_field(&consumed, "value").unwrap_or_default().to_string();
	let (otp, attempts) = split_at_last_colon(&value);
	let used = attempts.parse::<u32>().unwrap_or(0);
	if used >= config.allowed_attempts() {
		return Err(ApiError::from_code("FORBIDDEN", codes::TOO_MANY_ATTEMPTS).into());
	}
	let row = |value: String| {
		let mut r = Record::new();
		r.insert("value".into(), json!(value));
		r.insert("identifier".into(), json!(identifier));
		r.insert("expiresAt".into(), consumed.get("expiresAt").cloned().unwrap_or(Value::Null));
		r
	};
	if !config.verify_stored(auth, otp, provided).await? {
		internal.create_verification_value(scope, row(format!("{otp}:{}", used + 1))).await?;
		return Err(ApiError::from_code("BAD_REQUEST", codes::INVALID_OTP).into());
	}
	if on_success == OnSuccess::Consume {
		return Ok(());
	}
	// A code issued meanwhile replaces this one.
	if internal.find_verification_value(scope, identifier).await?.is_some() {
		return Err(ApiError::from_code("BAD_REQUEST", codes::INVALID_OTP).into());
	}
	if internal.create_verification_value(scope, row(value.clone())).await?.is_none() {
		return Err(ApiError::msg("INTERNAL_SERVER_ERROR", "Unable to complete OTP verification").into());
	}
	Ok(())
}

fn config(ctx: &Ctx) -> Arc<Config> {
	super::find::<EmailOtp>(&ctx.auth).expect("the email-otp plugin serves its own endpoints").0.clone()
}

/// The request's email, lowercased and checked.
fn email(ctx: &Ctx) -> Result<String> {
	let email = ctx.body_str("email").unwrap_or_default().to_lowercase();
	if !v::is_email(&email) {
		return Err(ApiError::from_code("BAD_REQUEST", base::INVALID_EMAIL).into());
	}
	Ok(email)
}

fn otp_type(ctx: &Ctx) -> OtpType {
	ctx.body_str("type").and_then(OtpType::parse).unwrap_or(OtpType::EmailVerification)
}

async fn send_verification_otp(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	if config.send.is_none() {
		ctx.auth.logger.error("send email verification is not implemented");
		return Err(ApiError::msg("BAD_REQUEST", "send email verification is not implemented").into());
	}
	let email = email(ctx)?;
	let kind = otp_type(ctx);
	if kind == OtpType::ChangeEmail {
		ctx.auth.logger.error("Use the /email-otp/request-email-change endpoint to send OTP for changing email");
		return Err(ApiError::msg("BAD_REQUEST", "Invalid OTP type").into());
	}
	let id = identifier(kind, &email);
	let otp = config.resolve(ctx, &email, kind).await?;
	let should_send = kind == OtpType::SignIn && !config.options.disable_sign_up;
	let scope = ctx.scope().clone();
	let user = ctx.internal().find_user_by_email(&scope, &email, false).await?;
	if user.is_none() && !should_send {
		ctx.internal().delete_verification_by_identifier(&scope, &id).await?;
		return ctx.json(json!({ "success": true }));
	}
	// Deliver to the address on the account, not the request string.
	let to = user.as_ref().and_then(|u| str_field(&u.user, "email")).map(String::from).unwrap_or(email);
	config.send(ctx, Otp { email: to, otp, kind }).await;
	ctx.json(json!({ "success": true }))
}

async fn check_verification_otp(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let email = email(ctx)?;
	let id = identifier(otp_type(ctx), &email);
	let otp = ctx.body_str("otp").unwrap_or_default().to_string();
	let scope = ctx.scope().clone();
	atomic_verify(&config, &ctx.auth, &scope, &id, &otp, OnSuccess::Restore).await?;
	if ctx.internal().find_user_by_email(&scope, &email, false).await?.is_none() {
		// The caller holds the code already: naming a missing user leaks nothing.
		return Err(ApiError::from_code("BAD_REQUEST", base::USER_NOT_FOUND).into());
	}
	ctx.json(json!({ "success": true }))
}

/// `requestPasswordResetEmailOTP` and the deprecated `forgetPasswordEmailOTP`.
async fn request_password_reset(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let email = email(ctx)?;
	let id = identifier(OtpType::ForgetPassword, &email);
	let otp = config.resolve(ctx, &email, OtpType::ForgetPassword).await?;
	let scope = ctx.scope().clone();
	let Some(user) = ctx.internal().find_user_by_email(&scope, &email, false).await? else {
		ctx.internal().delete_verification_by_identifier(&scope, &id).await?;
		return ctx.json(json!({ "success": true }));
	};
	let to = str_field(&user.user, "email").unwrap_or_default().to_string();
	config.send(ctx, Otp { email: to, otp, kind: OtpType::ForgetPassword }).await;
	ctx.json(json!({ "success": true }))
}

static FORGET_PASSWORD_DEPRECATED: AtomicBool = AtomicBool::new(false);

async fn forget_password(ctx: &mut Ctx) -> Result<Reply> {
	crate::logger::deprecation(
		&FORGET_PASSWORD_DEPRECATED,
		"The \"/forget-password/email-otp\" endpoint is deprecated. Please use \"/email-otp/request-password-reset\" instead. This endpoint will be removed in the next major version.",
	);
	request_password_reset(ctx).await
}

async fn reset_password(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let email = email(ctx)?;
	let password = ctx.body_str("password").unwrap_or_default().to_string();
	assert_password_not_too_short(ctx, &password)?;
	assert_password_not_too_long(ctx, &password)?;
	// Checked without spending it, so a rejected password leaves it usable;
	// spent inside the reset's transaction.
	let id = identifier(OtpType::ForgetPassword, &email);
	let otp = ctx.body_str("otp").unwrap_or_default().to_string();
	let scope = ctx.scope().clone();
	atomic_verify(&config, &ctx.auth, &scope, &id, &otp, OnSuccess::Restore).await?;
	let Some(user) = ctx.internal().find_user_by_email(&scope, &email, false).await? else {
		return Err(ApiError::from_code("BAD_REQUEST", base::USER_NOT_FOUND).into());
	};
	let user_id = str_field(&user.user, "id").unwrap_or_default().to_string();
	let hash = ctx.auth.password.hash(&password).await?;
	let auth = ctx.auth.clone();
	crate::api::routes::reset_credential_password(ctx, &user_id, hash, move |scope| async move {
		atomic_verify(&config, &auth, &scope, &id, &otp, OnSuccess::Consume).await
	})
	.await?;
	ctx.auth.user_event(crate::hooks::UserEvent::PasswordReset, json!({ "user": user.user }), ctx.request_json()).await?;
	if !user.user.get("emailVerified").is_some_and(crate::db::schema::truthy) {
		let mut update = Record::new();
		update.insert("emailVerified".into(), json!(true));
		ctx.internal().update_user(&scope, &user_id, update).await?;
	}
	ctx.json(json!({ "success": true }))
}

/// The JSON an endpoint returned, for after hooks (`getEndpointResponse`).
fn endpoint_response(ctx: &Ctx) -> Option<Value> {
	match ctx.returned.as_ref()?.as_ref().ok()? {
		Reply::Json(v) => Some(v.clone()),
		Reply::Response(raw) => serde_json::from_slice(&raw.body).ok(),
	}
}

/// `sendVerificationOnSignUp`: a code for the address just signed up.
async fn send_on_sign_up(ctx: &mut Ctx, config: Arc<Config>) -> HookResult {
	let Some(email) = endpoint_response(ctx).and_then(|r| r["user"]["email"].as_str().map(String::from)) else { return Ok(None) };
	let otp = config.generate(ctx, &email, OtpType::EmailVerification).await?;
	let stored = config.store_otp(&ctx.auth, &otp).await?;
	let mut row = Record::new();
	row.insert("value".into(), json!(format!("{stored}:0")));
	row.insert("identifier".into(), json!(identifier(OtpType::EmailVerification, &email)));
	row.insert("expiresAt".into(), json!(in_seconds(config.options.expires_in)));
	let scope = ctx.scope().clone();
	ctx.internal().create_verification_value(&scope, row).await?;
	config.send(ctx, Otp { email, otp, kind: OtpType::EmailVerification }).await;
	Ok(None)
}

const RATE_LIMITED: &[&str] = &[
	"/email-otp/send-verification-otp",
	"/email-otp/check-verification-otp",
	"/email-otp/verify-email",
	"/sign-in/email-otp",
	"/email-otp/request-password-reset",
	"/email-otp/reset-password",
	"/forget-password/email-otp",
	"/email-otp/request-email-change",
	"/email-otp/change-email",
];

impl EmailOtp {
	fn rule(&self) -> RateLimitRule {
		let r = self.0.options.rate_limit;
		let pick = |x: Option<i64>, d: i64| x.filter(|x| *x != 0).unwrap_or(d);
		RateLimitRule { window: pick(r.map(|r| r.window), 60), max: pick(r.map(|r| r.max), 3) }
	}
}

fn email_body() -> v::Schema {
	v::object(vec![("email", v::describe(v::string(), "Email address to send the OTP"))])
}

fn otp_type_schema() -> v::Schema {
	v::describe(v::Schema::Enum(OtpType::NAMES), "Type of the OTP")
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for EmailOtp {
	fn id(&self) -> &str {
		"email-otp"
	}

	fn endpoints(&self) -> Vec<Endpoint> {
		vec![
			Endpoint {
				operation_id: Some("sendEmailVerificationOTP"),
				middleware: &[form_csrf],
				body: Some(|| v::object(vec![("email", v::describe(v::string(), "Email address to send the OTP")), ("type", otp_type_schema())])),
				openapi: Some(|| crate::api::openapi::metadata("email-otp", "sendVerificationOTP")),
				..Endpoint::new("sendVerificationOTP", "/email-otp/send-verification-otp", &["POST"], |ctx| boxed(send_verification_otp(ctx)))
			},
			Endpoint {
				operation_id: Some("verifyEmailWithOTP"),
				body: Some(|| {
					v::object(vec![
						("email", v::describe(v::string(), "Email address the OTP was sent to")),
						("type", otp_type_schema()),
						("otp", v::describe(v::string(), "OTP to verify")),
					])
				}),
				openapi: Some(|| crate::api::openapi::metadata("email-otp", "checkVerificationOTP")),
				..Endpoint::new("checkVerificationOTP", "/email-otp/check-verification-otp", &["POST"], |ctx| boxed(check_verification_otp(ctx)))
			},
			Endpoint {
				operation_id: Some("requestPasswordResetWithEmailOTP"),
				body: Some(email_body),
				openapi: Some(|| crate::api::openapi::metadata("email-otp", "requestPasswordResetEmailOTP")),
				..Endpoint::new("requestPasswordResetEmailOTP", "/email-otp/request-password-reset", &["POST"], |ctx| {
					boxed(request_password_reset(ctx))
				})
			},
			Endpoint {
				operation_id: Some("forgetPasswordWithEmailOTP"),
				body: Some(email_body),
				openapi: Some(|| crate::api::openapi::metadata("email-otp", "forgetPasswordEmailOTP")),
				..Endpoint::new("forgetPasswordEmailOTP", "/forget-password/email-otp", &["POST"], |ctx| boxed(forget_password(ctx)))
			},
			Endpoint {
				operation_id: Some("resetPasswordWithEmailOTP"),
				body: Some(|| {
					v::object(vec![
						("email", v::describe(v::string(), "Email address to reset the password")),
						("otp", v::describe(v::string(), "OTP sent to the email")),
						("password", v::describe(v::string(), "New password")),
					])
				}),
				openapi: Some(|| crate::api::openapi::metadata("email-otp", "resetPasswordEmailOTP")),
				..Endpoint::new("resetPasswordEmailOTP", "/email-otp/reset-password", &["POST"], |ctx| boxed(reset_password(ctx)))
			},
		]
	}

	fn after(&self) -> Vec<Hook> {
		if !self.0.options.send_verification_on_sign_up || self.0.overrides_email_verification {
			return vec![];
		}
		let config = self.0.clone();
		vec![Hook {
			matcher: Matcher::Native(|ctx| ctx.path.starts_with("/sign-up")),
			handler: Arc::new(move |ctx| boxed(send_on_sign_up(ctx, config.clone()))),
		}]
	}

	async fn rate_limit(&self, path: &str) -> Result<Option<RateLimitRule>> {
		Ok(RATE_LIMITED.contains(&path).then(|| self.rule()))
	}

	fn rate_limit_windows(&self) -> Vec<i64> {
		vec![self.rule().window; RATE_LIMITED.len()]
	}
}
