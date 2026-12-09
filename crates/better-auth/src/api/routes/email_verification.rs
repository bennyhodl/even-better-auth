//! `POST /send-verification-email`, `GET /verify-email`.

use crate::hooks::UserEvent;
use serde_json::{Value, json};

use super::{create_email_verification_token, run_callback};
use crate::api::{Ctx, Endpoint, Reply};
use crate::db::schema::truthy;
use crate::db::{Record, SessionWithUser, str_field};
use crate::error::{ApiError, Error, ErrorCode, Result, codes};
use crate::jwt::JwtError;
use crate::options::CookieAttributes;
use crate::runtime::{self, boxed};
use crate::url::{append_query_params, encode_uri_component};
use crate::validation as v;

pub fn endpoints() -> Vec<Endpoint> {
	vec![
		Endpoint {
			operation_id: Some("sendVerificationEmail"),
			clone_request: true,
			body: Some(|| {
				v::object(vec![
					("email", v::describe(v::email(), "The email to send the verification email to")),
					("callbackURL", v::optional(v::describe(v::string(), "The URL to use for email verification callback"))),
				])
			}),
			openapi: Some(|| crate::api::openapi::metadata("core", "sendVerificationEmail")),
			..Endpoint::new("sendVerificationEmail", "/send-verification-email", &["POST"], |ctx| boxed(send_verification_email(ctx)))
		},
		Endpoint {
			operation_id: Some("verifyEmail"),
			query: Some(|| {
				v::object(vec![
					("token", v::describe(v::string(), "The token to verify the email")),
					("callbackURL", v::optional(v::describe(v::string(), "The URL to redirect to after email verification"))),
				])
			}),
			middleware: &[callback_origin_check],
			openapi: Some(|| crate::api::openapi::metadata("core", "verifyEmail")),
			..Endpoint::new("verifyEmail", "/verify-email", &["GET"], |ctx| boxed(verify_email(ctx)))
		},
	]
}

fn callback_origin_check(ctx: &mut Ctx) -> runtime::BoxFuture<'_, Result<()>> {
	boxed(async move {
		let url = ctx.query_str("callbackURL").map(String::from);
		crate::api::middleware::origin_check_values(ctx, &[url])
	})
}

/// `sendVerificationEmailFn`.
pub async fn send_verification_email_fn(ctx: &mut Ctx, user: &Record) -> Result<()> {
	let Some(send) = ctx.auth.options.email_verification.send_verification_email.clone() else {
		ctx.auth.logger.error("Verification email isn't enabled.");
		return Err(ApiError::from_code("BAD_REQUEST", codes::VERIFICATION_EMAIL_NOT_ENABLED).into());
	};
	let token = create_email_verification_token(
		&ctx.auth.secret,
		str_field(user, "email").unwrap_or_default(),
		None,
		ctx.auth.options.email_verification.expires_in,
		Some(json!({ "userId": user.get("id") })),
	);
	let callback = encode_uri_component(ctx.body_str("callbackURL").filter(|s| !s.is_empty()).unwrap_or("/"));
	let url = format!("{}/verify-email?token={token}&callbackURL={callback}", ctx.auth.base_url);
	send.call(vec![json!({ "user": user, "url": url, "token": token }), ctx.request_json()]).await?;
	Ok(())
}

async fn send_verification_email(ctx: &mut Ctx) -> Result<Reply> {
	if ctx.auth.options.email_verification.send_verification_email.is_none() {
		ctx.auth.logger.error("Verification email isn't enabled.");
		return Err(ApiError::from_code("BAD_REQUEST", codes::VERIFICATION_EMAIL_NOT_ENABLED).into());
	}
	let email = ctx.body_str("email").unwrap_or_default().to_string();
	let session = ctx.session_from_ctx(false, false).await?;
	let Some(session) = session else {
		const MINIMUM_MS: i64 = 500;
		let start = runtime::now_ms();
		let scope = ctx.scope().clone();
		let found = ctx.internal().find_user_by_email(&scope, &email, false).await?;
		let mut error: Option<Error> = None;
		match found {
			Some(f) if !f.user.get("emailVerified").is_some_and(truthy) => {
				if let Err(e) = send_verification_email_fn(ctx, &f.user).await {
					error = Some(e);
				}
			}
			_ => {
				create_email_verification_token(&ctx.auth.secret, &email, None, ctx.auth.options.email_verification.expires_in, None);
			}
		}
		runtime::sleep(MINIMUM_MS - (runtime::now_ms() - start)).await;
		if let Some(e) = error {
			return Err(e);
		}
		return ctx.json(json!({ "status": true }));
	};
	if str_field(&session.user, "email").unwrap_or_default().to_lowercase() != email.to_lowercase() {
		return Err(ApiError::from_code("BAD_REQUEST", codes::EMAIL_MISMATCH).into());
	}
	if session.user.get("emailVerified").is_some_and(truthy) {
		return Err(ApiError::from_code("BAD_REQUEST", codes::EMAIL_ALREADY_VERIFIED).into());
	}
	send_verification_email_fn(ctx, &session.user).await?;
	ctx.json(json!({ "status": true }))
}

fn redirect_on_error(ctx: &mut Ctx, code: ErrorCode) -> Error {
	if let Some(cb) = ctx.query_str("callbackURL").filter(|s| !s.is_empty()).map(String::from) {
		return match append_query_params(&cb, &[("error", code.code)]) {
			Ok(url) => ctx.redirect(&url).into(),
			Err(e) => e,
		};
	}
	ApiError::from_code("UNAUTHORIZED", code).into()
}

fn redirect_or(ctx: &mut Ctx, body: Value) -> Result<Reply> {
	if let Some(cb) = ctx.query_str("callbackURL").filter(|s| !s.is_empty()).map(String::from) {
		return Err(ctx.redirect(&cb).into());
	}
	ctx.json(body)
}

async fn verify_email(ctx: &mut Ctx) -> Result<Reply> {
	let token = ctx.query_str("token").unwrap_or_default().to_string();
	let payload = match crate::jwt::verify_detailed(&token, &ctx.auth.secret) {
		Ok(p) => p,
		Err(JwtError::Expired) => return Err(redirect_on_error(ctx, codes::TOKEN_EXPIRED)),
		Err(JwtError::Invalid) => return Err(redirect_on_error(ctx, codes::INVALID_TOKEN)),
	};
	let email = payload.get("email").and_then(Value::as_str).unwrap_or_default().to_string();
	if !v::is_email(&email) {
		return Err(ApiError::msg("INTERNAL_SERVER_ERROR", "Invalid email address").into());
	}
	let get = |k: &str| payload.get(k).and_then(Value::as_str).map(String::from);
	let (update_to, request_type, user_id) = (get("updateTo"), get("requestType"), get("userId"));
	let scope = ctx.scope().clone();
	let opts = ctx.auth.options.clone();
	let callback_enc = encode_uri_component(ctx.query_str("callbackURL").filter(|s| !s.is_empty()).unwrap_or("/"));

	if let Some(update_to) = update_to.filter(|u| !u.is_empty()) {
		let Some(user_id) = user_id.filter(|u| !u.is_empty()) else {
			return Err(redirect_on_error(ctx, codes::INVALID_TOKEN));
		};
		let Some(bound) = ctx.internal().find_user_by_id(&scope, &user_id).await? else {
			return Err(redirect_on_error(ctx, codes::USER_NOT_FOUND));
		};
		if str_field(&bound, "email").unwrap_or_default().to_lowercase() != email {
			return Err(redirect_on_error(ctx, codes::INVALID_TOKEN));
		}
		let session = ctx.session_from_ctx(false, false).await?;
		if let Some(s) = &session
			&& s.user.get("id") != bound.get("id")
		{
			return Err(redirect_on_error(ctx, codes::INVALID_USER));
		}
		let bound_id = str_field(&bound, "id").unwrap_or_default().to_string();
		match request_type.as_deref() {
			Some("change-email-confirmation") => {
				let new_token = create_email_verification_token(
					&ctx.auth.secret,
					&email,
					Some(&update_to),
					opts.email_verification.expires_in,
					Some(json!({ "requestType": "change-email-verification", "userId": bound_id })),
				);
				let url = format!("{}/verify-email?token={new_token}&callbackURL={callback_enc}", ctx.auth.base_url);
				if let Some(send) = &opts.email_verification.send_verification_email {
					let mut u = bound.clone();
					u.insert("email".into(), json!(update_to));
					run_callback(ctx, send, vec![json!({ "user": u, "url": url, "token": new_token }), ctx.request_json()]).await;
				}
				return redirect_or(ctx, json!({ "status": true }));
			}
			Some("change-email-verification") => {
				let verified = bound.get("emailVerified").cloned().unwrap_or(Value::Bool(false));
				let mut update = Record::new();
				update.insert("email".into(), json!(update_to));
				update.insert("emailVerified".into(), verified.clone());
				let updated = ctx.internal().update_user(&scope, &bound_id, update).await?;
				if truthy(&verified) {
					let user = updated.clone().map(Value::Object).unwrap_or(Value::Null);
					ctx.auth.user_event(UserEvent::AfterEmailVerification, user, ctx.request_json()).await?;
				}
				if let Some(s) = session {
					let mut u = s.user.clone();
					u.insert("email".into(), json!(update_to));
					u.insert("emailVerified".into(), verified);
					ctx.set_session_cookie(&SessionWithUser { session: s.session, user: u }, None, CookieAttributes::default()).await?;
				}
				let out = updated.map(|u| Value::Object(ctx.auth.schema.filter_output("user", &u))).unwrap_or(Value::Null);
				return redirect_or(ctx, json!({ "status": true, "user": out }));
			}
			_ => {
				let mut update = Record::new();
				update.insert("email".into(), json!(update_to));
				update.insert("emailVerified".into(), json!(false));
				let updated = ctx.internal().update_user(&scope, &bound_id, update).await?;
				let new_token = create_email_verification_token(&ctx.auth.secret, &update_to, None, None, Some(json!({ "userId": bound_id })));
				if let Some(send) = &opts.email_verification.send_verification_email {
					let url = format!("{}/verify-email?token={new_token}&callbackURL={callback_enc}", ctx.auth.base_url);
					let u = updated.clone().map(Value::Object).unwrap_or(Value::Null);
					run_callback(ctx, send, vec![json!({ "user": u, "url": url, "token": new_token }), ctx.request_json()]).await;
				}
				if let Some(s) = session {
					let mut u = s.user.clone();
					u.insert("email".into(), json!(update_to));
					u.insert("emailVerified".into(), json!(false));
					ctx.set_session_cookie(&SessionWithUser { session: s.session, user: u }, None, CookieAttributes::default()).await?;
				}
				let out = updated.map(|u| Value::Object(ctx.auth.schema.filter_output("user", &u))).unwrap_or(Value::Null);
				return redirect_or(ctx, json!({ "status": true, "user": out }));
			}
		}
	}

	let Some(found) = ctx.internal().find_user_by_email(&scope, &email, false).await? else {
		return Err(redirect_on_error(ctx, codes::USER_NOT_FOUND));
	};
	if let Some(uid) = user_id.filter(|u| !u.is_empty())
		&& Some(uid.as_str()) != str_field(&found.user, "id")
	{
		return Err(redirect_on_error(ctx, codes::INVALID_TOKEN));
	}
	if found.user.get("emailVerified").is_some_and(truthy) {
		return redirect_or(ctx, json!({ "status": true, "user": null }));
	}
	ctx.auth.user_event(UserEvent::BeforeEmailVerification, Value::Object(found.user.clone()), ctx.request_json()).await?;
	let mut update = Record::new();
	update.insert("emailVerified".into(), json!(true));
	let updated = ctx.internal().update_user_by_email(&scope, &email, update).await?;
	ctx.auth.user_event(UserEvent::AfterEmailVerification, updated.map(Value::Object).unwrap_or(Value::Null), ctx.request_json()).await?;
	if opts.email_verification.auto_sign_in_after_verification == Some(true) {
		let current = ctx.session_from_ctx(false, false).await?;
		match current.filter(|c| str_field(&c.user, "email") == Some(email.as_str())) {
			None => {
				let uid = str_field(&found.user, "id").unwrap_or_default().to_string();
				let Some(session) = ctx.internal().create_session(&scope, &uid, false, None, false, false).await? else {
					return Err(ApiError::from_code("INTERNAL_SERVER_ERROR", codes::FAILED_TO_CREATE_SESSION).into());
				};
				let mut u = found.user.clone();
				u.insert("emailVerified".into(), json!(true));
				ctx.set_session_cookie(&SessionWithUser { session, user: u }, None, CookieAttributes::default()).await?;
			}
			Some(c) => {
				let mut u = c.user.clone();
				u.insert("emailVerified".into(), json!(true));
				ctx.set_session_cookie(&SessionWithUser { session: c.session, user: u }, None, CookieAttributes::default()).await?;
			}
		}
	}
	redirect_or(ctx, json!({ "status": true, "user": null }))
}
