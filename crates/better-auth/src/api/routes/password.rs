//! Password reset and verification.

use serde_json::{Value, json};

use super::{assert_password_not_too_long, assert_password_not_too_short, run_callback};
use crate::api::session::sensitive_session_middleware;
use crate::api::{Ctx, Endpoint, Reply};
use crate::db::{Record, str_field};
use crate::error::{ApiError, Result, codes};
use crate::id::generate_id;
use crate::runtime::{self, boxed};
use crate::url::encode_uri_component;
use crate::validation as v;

pub fn endpoints() -> Vec<Endpoint> {
	vec![
		Endpoint {
			body: Some(|| {
				v::object(vec![
					("email", v::describe(v::email(), "The email address of the user to send a password reset email to")),
					(
						"redirectTo",
						v::optional(v::describe(
							v::string(),
							"The URL to redirect the user to reset their password. If the token isn't valid or expired, it'll be redirected with a query parameter `?error=INVALID_TOKEN`. If the token is valid, it'll be redirected with a query parameter `?token=VALID_TOKEN",
						)),
					),
				])
			}),
			middleware: &[redirect_origin_check],
			openapi: Some(|| crate::api::openapi::metadata("core", "requestPasswordReset")),
			..Endpoint::new("requestPasswordReset", "/request-password-reset", &["POST"], |ctx| boxed(request_password_reset(ctx)))
		},
		Endpoint {
			operation_id: Some("resetPasswordCallback"),
			query: Some(|| v::object(vec![("callbackURL", v::describe(v::string(), "The URL to redirect the user to reset their password"))])),
			middleware: &[callback_origin_check],
			openapi: Some(|| crate::api::openapi::metadata("core", "requestPasswordResetCallback")),
			..Endpoint::new("requestPasswordResetCallback", "/reset-password/:token", &["GET"], |ctx| boxed(request_password_reset_callback(ctx)))
		},
		Endpoint {
			operation_id: Some("resetPassword"),
			query: Some(|| v::optional(v::object(vec![("token", v::optional(v::string()))]))),
			body: Some(|| {
				v::object(vec![
					("newPassword", v::describe(v::string(), "The new password to set")),
					("token", v::optional(v::describe(v::string(), "The token to reset the password"))),
				])
			}),
			openapi: Some(|| crate::api::openapi::metadata("core", "resetPassword")),
			..Endpoint::new("resetPassword", "/reset-password", &["POST"], |ctx| boxed(reset_password(ctx)))
		},
		Endpoint {
			body: Some(|| v::object(vec![("password", v::describe(v::string(), "The password to verify"))])),
			middleware: &[sensitive_session_middleware],
			openapi: Some(|| crate::api::openapi::metadata("core", "verifyPassword")),
			..Endpoint::new("verifyPassword", "/verify-password", &["POST"], |ctx| boxed(verify_password(ctx)))
		},
	]
}

fn redirect_origin_check(ctx: &mut Ctx) -> runtime::BoxFuture<'_, Result<()>> {
	boxed(async move {
		let url = ctx.body_str("redirectTo").map(String::from);
		crate::api::middleware::origin_check_values(ctx, &[url])
	})
}

fn callback_origin_check(ctx: &mut Ctx) -> runtime::BoxFuture<'_, Result<()>> {
	boxed(async move {
		let url = ctx.query_str("callbackURL").map(String::from);
		crate::api::middleware::origin_check_values(ctx, &[url])
	})
}

const RESET_MESSAGE: &str = "If this email exists in our system, check your email for the reset link";

async fn request_password_reset(ctx: &mut Ctx) -> Result<Reply> {
	let opts = ctx.auth.options.clone();
	let Some(send) = &opts.email_and_password.send_reset_password else {
		ctx.auth.logger.error("Reset password isn't enabled.Please pass an emailAndPassword.sendResetPassword function in your auth config!");
		return Err(ApiError::from_code("BAD_REQUEST", codes::RESET_PASSWORD_DISABLED).into());
	};
	let email = ctx.body_str("email").unwrap_or_default().to_string();
	let redirect_to = ctx.body_str("redirectTo").filter(|s| !s.is_empty()).map(String::from);
	let scope = ctx.scope().clone();
	let Some(found) = ctx.internal().find_user_by_email(&scope, &email, true).await? else {
		generate_id(24);
		ctx.internal().find_verification_value(&scope, "dummy-verification-token").await?;
		ctx.auth.logger.warn("Reset Password: User not found");
		return ctx.json(json!({ "status": true, "message": RESET_MESSAGE }));
	};
	let expires_in = opts.email_and_password.reset_password_token_expires_in.filter(|v| *v != 0).unwrap_or(60 * 60);
	let token = generate_id(24);
	let mut data = Record::new();
	data.insert("value".into(), found.user["id"].clone());
	data.insert("identifier".into(), json!(format!("reset-password:{token}")));
	data.insert("expiresAt".into(), json!(crate::time::iso_in(expires_in)));
	ctx.internal().create_verification_value(&scope, data).await?;
	let callback = redirect_to.map(|r| encode_uri_component(&r)).unwrap_or_default();
	let url = format!("{}/reset-password/{token}?callbackURL={callback}", ctx.auth.base_url);
	run_callback(ctx, send, vec![json!({ "user": found.user, "url": url, "token": token }), ctx.request_json()]).await;
	ctx.json(json!({ "status": true, "message": RESET_MESSAGE }))
}

fn with_query(base: &str, url: &str, query: &[(&str, &str)]) -> String {
	let Ok(mut u) = ::url::Url::parse(base).and_then(|b| b.join(url)) else { return url.to_string() };
	for (k, v) in query {
		let mut pairs: Vec<(String, String)> = u.query_pairs().filter(|(name, _)| name != k).map(|(a, b)| (a.into_owned(), b.into_owned())).collect();
		pairs.push(((*k).into(), (*v).into()));
		u.query_pairs_mut().clear().extend_pairs(pairs);
	}
	u.to_string()
}

async fn request_password_reset_callback(ctx: &mut Ctx) -> Result<Reply> {
	let token = ctx.params.get("token").and_then(Value::as_str).unwrap_or_default().to_string();
	let callback = ctx.query_str("callbackURL").unwrap_or_default().to_string();
	let base = ctx.auth.base_url.clone();
	let error_url = |cb: &str| {
		if cb.is_empty() {
			with_query(&format!("{base}/error"), &format!("{base}/error"), &[("error", "INVALID_TOKEN")])
		} else {
			with_query(&base, cb, &[("error", "INVALID_TOKEN")])
		}
	};
	if token.is_empty() || callback.is_empty() {
		let url = error_url(&callback);
		return Err(ctx.redirect(&url).into());
	}
	let scope = ctx.scope().clone();
	let found = ctx.internal().find_verification_value(&scope, &format!("reset-password:{token}")).await?;
	let valid = found.as_ref().and_then(|v| v.get("expiresAt")).and_then(crate::time::to_ms).is_some_and(|e| e >= runtime::now_ms());
	if !valid {
		let url = error_url(&callback);
		return Err(ctx.redirect(&url).into());
	}
	let url = with_query(&base, &callback, &[("token", &token)]);
	Err(ctx.redirect(&url).into())
}

async fn reset_password(ctx: &mut Ctx) -> Result<Reply> {
	let token = ctx.body_str("token").filter(|s| !s.is_empty()).or_else(|| ctx.query_str("token").filter(|s| !s.is_empty())).map(String::from);
	let Some(token) = token else {
		return Err(ApiError::from_code("BAD_REQUEST", codes::INVALID_TOKEN).into());
	};
	let new_password = ctx.body_str("newPassword").unwrap_or_default().to_string();
	assert_password_not_too_short(ctx, &new_password)?;
	assert_password_not_too_long(ctx, &new_password)?;
	let id = format!("reset-password:{token}");
	let scope = ctx.scope().clone();
	let found = ctx.internal().find_verification_value(&scope, &id).await?;
	let Some(found) = found.filter(|v| v.get("expiresAt").and_then(crate::time::to_ms).is_some_and(|e| e >= runtime::now_ms())) else {
		return Err(ApiError::from_code("BAD_REQUEST", codes::INVALID_TOKEN).into());
	};
	let user_id = str_field(&found, "value").unwrap_or_default().to_string();
	let Some(user) = ctx.internal().find_user_by_id(&scope, &user_id).await? else {
		return Err(ApiError::from_code("BAD_REQUEST", codes::USER_NOT_FOUND).into());
	};
	let hash = ctx.auth.password.hash(&new_password).await?;
	let internal = ctx.internal().clone();
	reset_credential_password(ctx, &user_id, hash, move |scope| async move {
		if internal.consume_verification_value(&scope, &id).await?.is_none() {
			return Err(ApiError::from_code("BAD_REQUEST", codes::INVALID_TOKEN).into());
		}
		Ok(())
	})
	.await?;
	ctx.auth.user_event(crate::hooks::UserEvent::PasswordReset, json!({ "user": user }), ctx.request_json()).await?;
	ctx.json(json!({ "status": true }))
}

/// `resetCredentialPassword`: in one transaction, spends the proof of the
/// reset (`consume`), ends the user's sessions when configured, and sets
/// the credential password, creating the account when there is none.
pub(crate) async fn reset_credential_password<F, Fut>(ctx: &Ctx, user_id: &str, hash: String, consume: F) -> Result<()>
where
	F: FnOnce(crate::db::Scope) -> Fut + runtime::MaybeSend,
	Fut: std::future::Future<Output = Result<()>> + runtime::MaybeSend,
{
	let internal = ctx.internal().clone();
	let revoke = ctx.auth.options.email_and_password.revoke_sessions_on_password_reset;
	let user_id = user_id.to_string();
	ctx.scope()
		.transaction(move |scope| async move {
			consume(scope.clone()).await?;
			if revoke {
				internal.delete_user_sessions(&scope, &user_id).await?;
			}
			if internal.find_credential_account(&scope, &user_id).await?.is_none() {
				let mut a = Record::new();
				a.insert("userId".into(), json!(user_id));
				a.insert("providerId".into(), json!("credential"));
				a.insert("accountId".into(), json!(user_id));
				a.insert("password".into(), json!(hash));
				internal.create_account(&scope, a).await?;
				return Ok(());
			}
			internal.update_password(&scope, &user_id, &hash).await
		})
		.await
}

async fn verify_password(ctx: &mut Ctx) -> Result<Reply> {
	let password = ctx.body_str("password").unwrap_or_default().to_string();
	let session = ctx.current_session().clone();
	assert_password_not_too_long(ctx, &password)?;
	let scope = ctx.scope().clone();
	let uid = str_field(&session.user, "id").unwrap_or_default().to_string();
	let account = ctx.internal().find_credential_account(&scope, &uid).await?;
	let valid = match account.as_ref().and_then(|a| str_field(a, "password")).filter(|p| !p.is_empty()) {
		Some(hash) => ctx.auth.password.verify(hash, &password).await?,
		None => false,
	};
	if !valid {
		return Err(ApiError::from_code("BAD_REQUEST", codes::INVALID_PASSWORD).into());
	}
	ctx.json(json!({ "status": true }))
}
