//! `POST /sign-in/email` (social sign-in lives in `crate::social`).

use serde_json::{Value, json};

use super::create_email_verification_token;
use crate::api::middleware::form_csrf;
use crate::api::{Ctx, Endpoint, Reply};
use crate::db::{SessionWithUser, str_field};
use crate::error::{ApiError, Result, codes};
use crate::options::CookieAttributes;
use crate::runtime::boxed;
use crate::url::encode_uri_component;
use crate::validation as v;

pub fn email_endpoint() -> Endpoint {
	Endpoint {
		operation_id: Some("signInEmail"),
		middleware: &[form_csrf],
		clone_request: true,
		body: Some(|| {
			v::object(vec![
				("email", v::describe(v::string(), "Email of the user")),
				("password", v::describe(v::string(), "Password of the user")),
				("callbackURL", v::optional(v::describe(v::string(), "Callback URL to use as a redirect for email verification"))),
				("rememberMe", v::optional(v::describe(v::boolean(), "If this is false, the session will not be remembered. Default is `true`."))),
			])
		}),
		allowed_media_types: Some(&["application/x-www-form-urlencoded", "application/json"]),
		openapi: Some(|| crate::api::openapi::metadata("core", "signInEmail")),
		..Endpoint::new("signInEmail", "/sign-in/email", &["POST"], |ctx| boxed(sign_in_email(ctx)))
	}
}

async fn sign_in_email(ctx: &mut Ctx) -> Result<Reply> {
	let opts = ctx.auth.options.clone();
	if !opts.email_and_password.enabled {
		ctx.auth.logger.error("Email and password is not enabled. Make sure to enable it in the options on you `auth.ts` file. Check `https://better-auth.com/docs/authentication/email-password` for more!");
		return Err(ApiError::from_code("BAD_REQUEST", codes::EMAIL_PASSWORD_DISABLED).into());
	}
	let email = ctx.body_str("email").unwrap_or_default().to_string();
	let password = ctx.body_str("password").unwrap_or_default().to_string();
	if !v::is_email(&email) {
		return Err(ApiError::from_code("BAD_REQUEST", codes::INVALID_EMAIL).into());
	}
	super::assert_password_not_too_long(ctx, &password)?;
	let scope = ctx.scope().clone();
	let record = ctx.internal().find_user_by_email(&scope, &email.to_lowercase(), true).await?;
	let credential = record.as_ref().and_then(|r| {
		let uid = str_field(&r.user, "id");
		r.accounts.iter().find(|a| str_field(a, "providerId") == Some("credential") && str_field(a, "accountId") == uid).cloned()
	});
	let (Some(record), Some(credential)) = (record, credential) else {
		ctx.auth.password.hash(&password).await?;
		ctx.auth.logger.warn("User not found");
		return Err(ApiError::from_code("UNAUTHORIZED", codes::INVALID_EMAIL_OR_PASSWORD).into());
	};
	let user = record.user;
	let Some(hash) = str_field(&credential, "password").filter(|p| !p.is_empty()).map(String::from) else {
		ctx.auth.password.hash(&password).await?;
		ctx.auth.logger.warn("Password not found");
		return Err(ApiError::from_code("UNAUTHORIZED", codes::INVALID_EMAIL_OR_PASSWORD).into());
	};
	if !ctx.auth.password.verify(&hash, &password).await? {
		ctx.auth.logger.warn("Invalid password");
		return Err(ApiError::from_code("UNAUTHORIZED", codes::INVALID_EMAIL_OR_PASSWORD).into());
	}
	let verified = user.get("emailVerified").is_some_and(crate::db::schema::truthy);
	if opts.email_and_password.require_email_verification && !verified {
		let ev = &opts.email_verification;
		let Some(send) = &ev.send_verification_email else {
			return Err(ApiError::from_code("FORBIDDEN", codes::EMAIL_NOT_VERIFIED).into());
		};
		if ev.send_on_sign_in == Some(true) {
			let uid = str_field(&user, "id").unwrap_or_default();
			let token = create_email_verification_token(
				&ctx.auth.secret,
				str_field(&user, "email").unwrap_or_default(),
				None,
				ev.expires_in,
				Some(json!({ "userId": uid })),
			);
			let callback = encode_uri_component(ctx.body_str("callbackURL").unwrap_or("/"));
			let url = format!("{}/verify-email?token={token}&callbackURL={callback}", ctx.auth.base_url);
			super::run_callback(ctx, send, vec![json!({ "user": user, "url": url, "token": token }), ctx.request_json()]).await;
		}
		return Err(ApiError::from_code("FORBIDDEN", codes::EMAIL_NOT_VERIFIED).into());
	}
	let dont_remember = ctx.body.get("rememberMe") == Some(&Value::Bool(false));
	let uid = str_field(&user, "id").unwrap_or_default().to_string();
	let Some(session) = ctx.internal().create_session(&scope, &uid, dont_remember, None, false, false).await? else {
		ctx.auth.logger.error("Failed to create session");
		return Err(ApiError::from_code("UNAUTHORIZED", codes::FAILED_TO_CREATE_SESSION).into());
	};
	let token = session["token"].clone();
	ctx.set_session_cookie(&SessionWithUser { session, user: user.clone() }, Some(dont_remember), CookieAttributes::default()).await?;
	let callback = ctx.body_str("callbackURL").filter(|s| !s.is_empty()).map(String::from);
	if let Some(cb) = &callback {
		ctx.set_header("Location", cb);
	}
	let mut out = json!({
		"redirect": callback.is_some(),
		"token": token,
		"user": ctx.auth.schema.filter_output("user", &user),
	});
	if let Some(cb) = ctx.body.get("callbackURL") {
		out["url"] = cb.clone();
	}
	// Keep upstream's key order: redirect, token, url, user.
	let ordered = json!({
		"redirect": out["redirect"],
		"token": out["token"],
	});
	let mut ordered = ordered.as_object().cloned().unwrap_or_default();
	if let Some(u) = out.get("url") {
		ordered.insert("url".into(), u.clone());
	}
	ordered.insert("user".into(), out["user"].clone());
	ctx.json(Value::Object(ordered))
}
