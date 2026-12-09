//! User self-service: update user, change password/email, set password,
//! delete user.

use serde_json::{Value, json};

use super::{assert_password_not_too_long, assert_password_not_too_short, create_email_verification_token, run_callback};
use crate::api::session::{sensitive_session_middleware, session_middleware};
use crate::api::{Ctx, Endpoint, Reply};
use crate::db::schema::{Action, parse_input, truthy};
use crate::db::{Record, SessionWithUser, str_field};
use crate::error::{ApiError, Result, codes};
use crate::options::CookieAttributes;
use crate::runtime::{self, boxed};
use crate::url::encode_uri_component;
use crate::validation as v;

pub fn endpoints() -> Vec<Endpoint> {
	vec![
		Endpoint {
			operation_id: Some("updateUser"),
			body: Some(|| v::keyed_record(v::describe(v::string(), "Field name must be a string"), v::any())),
			middleware: &[session_middleware],
			openapi: Some(|| crate::api::openapi::metadata("core", "updateUser")),
			..Endpoint::new("updateUser", "/update-user", &["POST"], |ctx| boxed(update_user(ctx)))
		},
		Endpoint {
			operation_id: Some("changePassword"),
			body: Some(|| {
				v::object(vec![
					("newPassword", v::describe(v::string(), "The new password to set")),
					("currentPassword", v::describe(v::string(), "The current password is required")),
					("revokeOtherSessions", v::optional(v::describe(v::boolean(), "Must be a boolean value"))),
				])
			}),
			middleware: &[sensitive_session_middleware],
			openapi: Some(|| crate::api::openapi::metadata("core", "changePassword")),
			..Endpoint::new("changePassword", "/change-password", &["POST"], |ctx| boxed(change_password(ctx)))
		},
		Endpoint {
			body: Some(|| v::object(vec![("newPassword", v::describe(v::string(), "The new password to set is required"))])),
			middleware: &[sensitive_session_middleware],
			server_only: true,
			// `createAuthEndpoint.serverOnly`: no path, so no HTTP route.
			..Endpoint::new("setPassword", "", &["POST"], |ctx| boxed(set_password(ctx)))
		},
		Endpoint {
			body: Some(|| {
				v::object(vec![
					("callbackURL", v::optional(v::describe(v::string(), "The callback URL to redirect to after the user is deleted"))),
					("password", v::optional(v::describe(v::string(), "The password of the user is required to delete the user"))),
					("token", v::optional(v::describe(v::string(), "The token to delete the user is required"))),
				])
			}),
			middleware: &[sensitive_session_middleware],
			openapi: Some(|| crate::api::openapi::metadata("core", "deleteUser")),
			..Endpoint::new("deleteUser", "/delete-user", &["POST"], |ctx| boxed(delete_user(ctx)))
		},
		Endpoint {
			query: Some(|| {
				v::object(vec![
					("token", v::describe(v::string(), "The token to verify the deletion request")),
					("callbackURL", v::optional(v::describe(v::string(), "The URL to redirect to after deletion"))),
				])
			}),
			middleware: &[callback_origin_check],
			openapi: Some(|| crate::api::openapi::metadata("core", "deleteUserCallback")),
			..Endpoint::new("deleteUserCallback", "/delete-user/callback", &["GET"], |ctx| boxed(delete_user_callback(ctx)))
		},
		Endpoint {
			body: Some(|| {
				v::object(vec![
					("newEmail", v::describe(v::email(), "The new email address to set must be a valid email address")),
					("callbackURL", v::optional(v::describe(v::string(), "The URL to redirect to after email verification"))),
				])
			}),
			middleware: &[sensitive_session_middleware],
			openapi: Some(|| crate::api::openapi::metadata("core", "changeEmail")),
			..Endpoint::new("changeEmail", "/change-email", &["POST"], |ctx| boxed(change_email(ctx)))
		},
	]
}

fn callback_origin_check(ctx: &mut Ctx) -> runtime::BoxFuture<'_, Result<()>> {
	boxed(async move {
		let url = ctx.query_str("callbackURL").map(String::from);
		crate::api::middleware::origin_check_values(ctx, &[url])
	})
}

async fn update_user(ctx: &mut Ctx) -> Result<Reply> {
	let Value::Object(mut body) = ctx.body.clone() else {
		return Err(ApiError::from_code("BAD_REQUEST", codes::BODY_MUST_BE_AN_OBJECT).into());
	};
	if body.get("email").is_some_and(truthy) {
		return Err(ApiError::from_code("BAD_REQUEST", codes::EMAIL_CAN_NOT_BE_UPDATED).into());
	}
	let name = crate::db::take(&mut body, "name");
	let image = crate::db::take(&mut body, "image");
	let session = ctx.current_session().clone();
	let additional = parse_input(&body, &ctx.auth.schema.input_fields("user"), Action::Update).await?;
	if name.is_none() && image.is_none() && additional.is_empty() {
		return Err(ApiError::msg("BAD_REQUEST", "No fields to update").into());
	}
	let mut data = Record::new();
	if let Some(n) = &name {
		data.insert("name".into(), n.clone());
	}
	if let Some(i) = &image {
		data.insert("image".into(), i.clone());
	}
	data.extend(additional.clone());
	let scope = ctx.scope().clone();
	let uid = str_field(&session.user, "id").unwrap_or_default().to_string();
	let user = ctx.internal().update_user(&scope, &uid, data.clone()).await?;
	let updated = user.unwrap_or_else(|| {
		let mut u = session.user.clone();
		u.extend(data);
		u
	});
	ctx.set_session_cookie(&SessionWithUser { session: session.session, user: updated }, None, CookieAttributes::default()).await?;
	ctx.json(json!({ "status": true }))
}

async fn change_password(ctx: &mut Ctx) -> Result<Reply> {
	let new_password = ctx.body_str("newPassword").unwrap_or_default().to_string();
	let current_password = ctx.body_str("currentPassword").unwrap_or_default().to_string();
	let revoke = ctx.body.get("revokeOtherSessions").is_some_and(truthy);
	let session = ctx.current_session().clone();
	assert_password_not_too_short(ctx, &new_password)?;
	assert_password_not_too_long(ctx, &new_password)?;
	assert_password_not_too_long(ctx, &current_password)?;
	let scope = ctx.scope().clone();
	let uid = str_field(&session.user, "id").unwrap_or_default().to_string();
	let account = ctx.internal().find_credential_account(&scope, &uid).await?;
	let Some(account) = account.filter(|a| str_field(a, "password").is_some_and(|p| !p.is_empty())) else {
		return Err(ApiError::from_code("BAD_REQUEST", codes::CREDENTIAL_ACCOUNT_NOT_FOUND).into());
	};
	let hash = ctx.auth.password.hash(&new_password).await?;
	if !ctx.auth.password.verify(str_field(&account, "password").unwrap_or_default(), &current_password).await? {
		return Err(ApiError::from_code("BAD_REQUEST", codes::INVALID_PASSWORD).into());
	}
	let internal = ctx.internal().clone();
	let account_id = str_field(&account, "id").unwrap_or_default().to_string();
	let new_session = scope
		.transaction(move |scope| async move {
			if revoke {
				internal.delete_user_sessions(&scope, &uid).await?;
			}
			let mut update = Record::new();
			update.insert("password".into(), json!(hash));
			internal.update_account(&scope, &account_id, update).await?;
			if !revoke {
				return Ok(None);
			}
			let created = internal.create_session(&scope, &uid, false, None, false, true).await?;
			match created {
				Some(c) => Ok(Some(c)),
				None => Err(ApiError::from_code("INTERNAL_SERVER_ERROR", codes::FAILED_TO_GET_SESSION).into()),
			}
		})
		.await?;
	let mut token = Value::Null;
	if let Some(s) = new_session {
		token = s["token"].clone();
		ctx.set_session_cookie(&SessionWithUser { session: s, user: session.user.clone() }, None, CookieAttributes::default()).await?;
	}
	ctx.json(json!({ "token": token, "user": ctx.auth.schema.filter_output("user", &session.user) }))
}

async fn set_password(ctx: &mut Ctx) -> Result<Reply> {
	let new_password = ctx.body_str("newPassword").unwrap_or_default().to_string();
	let session = ctx.current_session().clone();
	assert_password_not_too_short(ctx, &new_password)?;
	assert_password_not_too_long(ctx, &new_password)?;
	let scope = ctx.scope().clone();
	let uid = str_field(&session.user, "id").unwrap_or_default().to_string();
	let account = ctx.internal().find_credential_account(&scope, &uid).await?;
	let hash = ctx.auth.password.hash(&new_password).await?;
	let Some(account) = account else {
		let mut a = Record::new();
		a.insert("userId".into(), json!(uid));
		a.insert("providerId".into(), json!("credential"));
		a.insert("accountId".into(), json!(uid));
		a.insert("password".into(), json!(hash));
		ctx.internal().link_account(&scope, a).await?;
		return ctx.json(json!({ "status": true }));
	};
	if str_field(&account, "password").is_none_or(str::is_empty) {
		let mut update = Record::new();
		update.insert("password".into(), json!(hash));
		ctx.internal().update_account(&scope, str_field(&account, "id").unwrap_or_default(), update).await?;
		return ctx.json(json!({ "status": true }));
	}
	Err(ApiError::from_code("BAD_REQUEST", codes::PASSWORD_ALREADY_SET).into())
}

async fn delete_current_user(ctx: &mut Ctx, user: &Record) -> Result<()> {
	ctx.auth.user_event(crate::hooks::UserEvent::BeforeDelete, Value::Object(user.clone()), ctx.request_json()).await?;
	let scope = ctx.scope().clone();
	let uid = str_field(user, "id").unwrap_or_default().to_string();
	ctx.internal().delete_user(&scope, &uid).await?;
	ctx.internal().delete_user_sessions(&scope, &uid).await?;
	ctx.delete_session_cookie(false)?;
	ctx.auth.user_event(crate::hooks::UserEvent::AfterDelete, Value::Object(user.clone()), ctx.request_json()).await?;
	Ok(())
}

async fn delete_user_with_token(ctx: &mut Ctx, user: &Record, token: &str) -> Result<()> {
	let scope = ctx.scope().clone();
	let v = ctx.internal().consume_verification_value(&scope, &format!("delete-account-{token}")).await?;
	if v.as_ref().and_then(|v| v.get("value")) != user.get("id") || v.is_none() {
		return Err(ApiError::from_code("NOT_FOUND", codes::INVALID_TOKEN).into());
	}
	delete_current_user(ctx, user).await
}

async fn delete_user(ctx: &mut Ctx) -> Result<Reply> {
	let opts = ctx.auth.options.clone();
	if !opts.user.delete_user.enabled {
		ctx.auth.logger.error("Delete user is disabled. Enable it in the options");
		return Err(ApiError::new("NOT_FOUND", None).into());
	}
	let session = ctx.current_session().clone();
	let scope = ctx.scope().clone();
	let uid = str_field(&session.user, "id").unwrap_or_default().to_string();
	let password = ctx.body_str("password").filter(|p| !p.is_empty()).map(String::from);
	if let Some(pw) = &password {
		assert_password_not_too_long(ctx, pw)?;
		let account = ctx.internal().find_credential_account(&scope, &uid).await?;
		let Some(hash) = account.as_ref().and_then(|a| str_field(a, "password")).filter(|p| !p.is_empty()).map(String::from) else {
			return Err(ApiError::from_code("BAD_REQUEST", codes::CREDENTIAL_ACCOUNT_NOT_FOUND).into());
		};
		if !ctx.auth.password.verify(&hash, pw).await? {
			return Err(ApiError::from_code("BAD_REQUEST", codes::INVALID_PASSWORD).into());
		}
	}
	if let Some(token) = ctx.body_str("token").filter(|t| !t.is_empty()).map(String::from) {
		delete_user_with_token(ctx, &session.user, &token).await?;
		return ctx.json(json!({ "success": true, "message": "User deleted" }));
	}
	if let Some(send) = &opts.user.delete_user.send_delete_account_verification {
		let token = crate::id::random_string(32, b"0123456789abcdefghijklmnopqrstuvwxyz");
		let expires = opts.user.delete_user.delete_token_expires_in.filter(|v| *v != 0).unwrap_or(60 * 60 * 24);
		let mut data = Record::new();
		data.insert("value".into(), json!(uid));
		data.insert("identifier".into(), json!(format!("delete-account-{token}")));
		data.insert("expiresAt".into(), json!(crate::time::iso_in(expires)));
		ctx.internal().create_verification_value(&scope, data).await?;
		let callback = encode_uri_component(ctx.body_str("callbackURL").filter(|s| !s.is_empty()).unwrap_or("/"));
		let url = format!("{}/delete-user/callback?token={token}&callbackURL={callback}", ctx.auth.base_url);
		run_callback(ctx, send, vec![json!({ "user": session.user, "url": url, "token": token }), ctx.request_json()]).await;
		return ctx.json(json!({ "success": true, "message": "Verification email sent" }));
	}
	let fresh_age = ctx.auth.session_config.fresh_age;
	if password.is_none() && fresh_age != 0 {
		let created = session.session.get("createdAt").and_then(crate::time::to_ms).unwrap_or(0);
		if runtime::now_ms() - created >= fresh_age * 1000 {
			return Err(ApiError::from_code("BAD_REQUEST", codes::SESSION_EXPIRED).into());
		}
	}
	delete_current_user(ctx, &session.user).await?;
	ctx.json(json!({ "success": true, "message": "User deleted" }))
}

async fn delete_user_callback(ctx: &mut Ctx) -> Result<Reply> {
	if !ctx.auth.options.user.delete_user.enabled {
		ctx.auth.logger.error("Delete user is disabled. Enable it in the options");
		return Err(ApiError::from_code("NOT_FOUND", codes::NOT_FOUND).into());
	}
	let stateful = ctx.auth.stateful;
	let Some(session) = ctx.session_from_ctx(stateful, false).await? else {
		return Err(ApiError::from_code("NOT_FOUND", codes::FAILED_TO_GET_USER_INFO).into());
	};
	let token = ctx.query_str("token").unwrap_or_default().to_string();
	delete_user_with_token(ctx, &session.user, &token).await?;
	if let Some(cb) = ctx.query_str("callbackURL").filter(|s| !s.is_empty()).map(String::from) {
		return Err(ctx.redirect(&cb).into());
	}
	ctx.json(json!({ "success": true, "message": "User deleted" }))
}

async fn change_email(ctx: &mut Ctx) -> Result<Reply> {
	let opts = ctx.auth.options.clone();
	if !opts.user.change_email.enabled {
		ctx.auth.logger.error("Change email is disabled.");
		return Err(ApiError::from_code("BAD_REQUEST", codes::CHANGE_EMAIL_DISABLED).into());
	}
	let new_email = ctx.body_str("newEmail").unwrap_or_default().to_lowercase();
	let session = ctx.current_session().clone();
	let user = &session.user;
	let email = str_field(user, "email").unwrap_or_default().to_string();
	if new_email == email {
		ctx.auth.logger.warn("Email is the same");
		return Err(ApiError::msg("BAD_REQUEST", "Email is the same").into());
	}
	let verified = user.get("emailVerified") == Some(&Value::Bool(true));
	let can_update_without = !verified && opts.user.change_email.update_email_without_verification;
	let send_verification = opts.email_verification.send_verification_email.clone();
	let send_confirmation = if send_verification.is_some() && user.get("emailVerified").is_some_and(truthy) {
		opts.user.change_email.send_change_email_confirmation.clone()
	} else {
		None
	};
	if !can_update_without && send_confirmation.is_none() && send_verification.is_none() {
		ctx.auth.logger.error("Verification email isn't enabled.");
		return Err(ApiError::msg("BAD_REQUEST", "Verification email isn't enabled").into());
	}
	let scope = ctx.scope().clone();
	let uid = str_field(user, "id").unwrap_or_default().to_string();
	let expires = opts.email_verification.expires_in;
	let callback = encode_uri_component(ctx.body_str("callbackURL").filter(|s| !s.is_empty()).unwrap_or("/"));
	if ctx.internal().find_user_by_email(&scope, &new_email, false).await?.is_some() {
		create_email_verification_token(&ctx.auth.secret, &email, Some(&new_email), expires, Some(json!({ "userId": uid })));
		ctx.auth.logger.info("Change email attempt for existing email");
		return ctx.json(json!({ "status": true }));
	}
	if can_update_without {
		let mut update = Record::new();
		update.insert("email".into(), json!(new_email));
		ctx.internal().update_user(&scope, &uid, update).await?;
		let mut new_user = user.clone();
		new_user.insert("email".into(), json!(new_email));
		ctx.set_session_cookie(&SessionWithUser { session: session.session.clone(), user: new_user.clone() }, None, CookieAttributes::default())
			.await?;
		if let Some(send) = &send_verification {
			let token = create_email_verification_token(&ctx.auth.secret, &new_email, None, expires, Some(json!({ "userId": uid })));
			let url = format!("{}/verify-email?token={token}&callbackURL={callback}", ctx.auth.base_url);
			run_callback(ctx, send, vec![json!({ "user": new_user, "url": url, "token": token }), ctx.request_json()]).await;
		}
		return ctx.json(json!({ "status": true }));
	}
	if let Some(send) = &send_confirmation {
		let token = create_email_verification_token(
			&ctx.auth.secret,
			&email,
			Some(&new_email),
			expires,
			Some(json!({ "requestType": "change-email-confirmation", "userId": uid })),
		);
		let url = format!("{}/verify-email?token={token}&callbackURL={callback}", ctx.auth.base_url);
		run_callback(ctx, send, vec![json!({ "user": user, "newEmail": new_email, "url": url, "token": token }), ctx.request_json()]).await;
		return ctx.json(json!({ "status": true }));
	}
	let Some(send) = send_verification else {
		ctx.auth.logger.error("Verification email isn't enabled.");
		return Err(ApiError::msg("BAD_REQUEST", "Verification email isn't enabled").into());
	};
	let token = create_email_verification_token(
		&ctx.auth.secret,
		&email,
		Some(&new_email),
		expires,
		Some(json!({ "requestType": "change-email-verification", "userId": uid })),
	);
	let url = format!("{}/verify-email?token={token}&callbackURL={callback}", ctx.auth.base_url);
	let mut new_user = user.clone();
	new_user.insert("email".into(), json!(new_email));
	run_callback(ctx, &send, vec![json!({ "user": new_user, "url": url, "token": token }), ctx.request_json()]).await;
	ctx.json(json!({ "status": true }))
}
