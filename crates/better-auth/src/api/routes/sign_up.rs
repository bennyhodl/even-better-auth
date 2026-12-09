//! `POST /sign-up/email`.

use serde_json::{Value, json};

use crate::api::middleware::form_csrf;
use crate::api::{Ctx, Endpoint, Reply};
use crate::db::schema::{Action, parse_input};
use crate::db::{Record, SessionWithUser, str_field};
use crate::error::{ApiError, Error, Result, codes};
use crate::options::CookieAttributes;
use crate::runtime::boxed;
use crate::url::encode_uri_component;
use crate::validation as v;

pub fn endpoint() -> Endpoint {
	Endpoint {
		operation_id: Some("signUpWithEmailAndPassword"),
		middleware: &[form_csrf],
		body: Some(|| {
			v::loose(vec![
				("name", v::string()),
				("email", v::email()),
				("password", v::nonempty()),
				("image", v::optional(v::string())),
				("callbackURL", v::optional(v::string())),
				("rememberMe", v::optional(v::boolean())),
			])
		}),
		clone_request: true,
		allowed_media_types: Some(&["application/x-www-form-urlencoded", "application/json"]),
		openapi: Some(|| crate::api::openapi::metadata("core", "signUpEmail")),
		..Endpoint::new("signUpEmail", "/sign-up/email", &["POST"], |ctx| boxed(async move { ctx.in_transaction(|ctx| boxed(sign_up(ctx))).await }))
	}
}

/// `createEmailVerificationToken`: a JWT carrying the email (and the new
/// email for a change).
pub fn create_email_verification_token(secret: &str, email: &str, update_to: Option<&str>, expires_in: Option<i64>, extra: Option<Value>) -> String {
	let mut payload = json!({ "email": email.to_lowercase() });
	if let Some(u) = update_to {
		payload["updateTo"] = json!(u.to_lowercase());
	}
	if let Some(Value::Object(m)) = extra {
		for (k, val) in m {
			payload[k] = val;
		}
	}
	crate::jwt::sign(&payload, secret, expires_in.unwrap_or(3600))
}

async fn sign_up(ctx: &mut Ctx) -> Result<Reply> {
	let scope = ctx.scope().clone();
	let body = ctx.body.clone();
	let opts = ctx.auth.options.clone();
	let ep = &opts.email_and_password;
	if !ep.enabled || ep.disable_sign_up {
		return Err(ApiError::from_code("BAD_REQUEST", codes::EMAIL_PASSWORD_SIGN_UP_DISABLED).into());
	}
	let mut rest = body.as_object().cloned().unwrap_or_default();
	let name = crate::db::take(&mut rest, "name").unwrap_or(Value::Null);
	let email = crate::db::take(&mut rest, "email").and_then(|e| e.as_str().map(String::from)).unwrap_or_default();
	let password = crate::db::take(&mut rest, "password");
	let image = crate::db::take(&mut rest, "image");
	crate::db::take(&mut rest, "callbackURL");
	let remember_me = crate::db::take(&mut rest, "rememberMe");
	if !v::is_email(&email) {
		return Err(ApiError::from_code("BAD_REQUEST", codes::INVALID_EMAIL).into());
	}
	let Some(Value::String(password)) = password.filter(crate::db::schema::truthy) else {
		return Err(ApiError::from_code("BAD_REQUEST", codes::INVALID_PASSWORD).into());
	};
	super::assert_password_not_too_short(ctx, &password)?;
	super::assert_password_not_too_long(ctx, &password)?;
	let generic_duplicate = ep.require_email_verification || ep.auto_sign_in == Some(false);
	let skip_auto_sign_in = ep.auto_sign_in == Some(false) || generic_duplicate;
	let additional = parse_input(&rest, &ctx.auth.schema.input_fields("user"), Action::Create).await?;
	let normalized = email.to_lowercase();

	let auth = ctx.auth.clone();
	let synthetic = |additional: Record| {
		let auth = auth.clone();
		let name = name.clone();
		let image = image.clone();
		let normalized = normalized.clone();
		async move {
			let now = crate::time::now_iso();
			let id = auth.ids.generate("user", None).await?.unwrap_or_else(|| crate::id::generate_id(32));
			let mut core = Record::new();
			core.insert("name".into(), name);
			core.insert("email".into(), json!(normalized));
			core.insert("emailVerified".into(), json!(false));
			core.insert("image".into(), image.unwrap_or(Value::Null));
			core.insert("createdAt".into(), json!(now));
			core.insert("updatedAt".into(), json!(now));
			let user = match &auth.options.email_and_password.custom_synthetic_user {
				Some(f) => {
					let keys: Vec<String> = auth.options.user.table.additional_fields.keys().cloned().collect();
					let fields: Record = additional.iter().filter(|(k, _)| keys.contains(k)).map(|(k, v)| (k.clone(), v.clone())).collect();
					let custom = f.call(vec![json!({ "coreFields": core, "additionalFields": fields, "id": id })]).await?;
					auth.schema.synthetic_user(custom.as_object().unwrap_or(&Record::new())).await?
				}
				None => {
					let mut data = core;
					data.extend(additional);
					data.insert("id".into(), json!(id));
					auth.schema.synthetic_user(&data).await?
				}
			};
			Ok::<_, Error>(Reply::Json(json!({ "token": null, "user": auth.schema.filter_output("user", &user) })))
		}
	};

	let existing = ctx.internal().find_user_by_email(&scope, &normalized, false).await?;
	if let Some(found) = existing {
		ctx.auth.logger.info(&format!("Sign-up attempt for existing email: {email}"));
		if generic_duplicate {
			ctx.auth.password.hash(&password).await?;
			let event = crate::hooks::UserEvent::ExistingUserSignUp;
			if ctx.auth.hooks.handles(crate::hooks::HookPoint::Event(event)) {
				let (hooks, arg, request) = (ctx.auth.hooks.clone(), json!({ "user": found.user }), ctx.request_json());
				let logger = ctx.auth.logger.clone();
				scope
					.after_commit(move || {
						boxed(async move {
							if let Err(e) = hooks.user_event(event, arg, request).await {
								logger.error_with("Failed to run onExistingUserSignUp after sign-up", e);
							}
							Ok(())
						})
					})
					.await?;
			}
			return synthetic(additional).await;
		}
		return Err(ApiError::from_code("UNPROCESSABLE_ENTITY", codes::USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL).into());
	}
	let hash = ctx.auth.password.hash(&password).await?;
	let mut data = Record::new();
	data.insert("email".into(), json!(normalized));
	data.insert("name".into(), name.clone());
	if let Some(i) = &image {
		data.insert("image".into(), i.clone());
	}
	data.extend(additional.clone());
	data.insert("emailVerified".into(), json!(false));
	let created = match ctx.internal().create_user(&scope, data, json!({ "method": "email-password" })).await {
		Ok(Some(u)) => u,
		Ok(None) => return Err(ApiError::from_code("UNPROCESSABLE_ENTITY", codes::FAILED_TO_CREATE_USER).into()),
		Err(Error::Api(e)) => {
			if e.status_code() == 403 && generic_duplicate {
				return synthetic(additional).await;
			}
			return Err(Error::Api(e));
		}
		Err(e) => {
			ctx.auth.logger.error_with("Failed to create user", &e);
			return Err(ApiError::from_code("UNPROCESSABLE_ENTITY", codes::FAILED_TO_CREATE_USER).into());
		}
	};
	let user_id = str_field(&created, "id").unwrap_or_default().to_string();
	let mut account = Record::new();
	account.insert("userId".into(), json!(user_id));
	account.insert("providerId".into(), json!("credential"));
	account.insert("accountId".into(), json!(user_id));
	account.insert("password".into(), json!(hash));
	ctx.internal().link_account(&scope, account).await?;

	let ev = &opts.email_verification;
	let send = ev.send_on_sign_up.unwrap_or(ep.require_email_verification);
	if send && let Some(f) = &ev.send_verification_email {
		let callback = encode_uri_component(body.get("callbackURL").and_then(Value::as_str).unwrap_or("/"));
		let user_email = str_field(&created, "email").unwrap_or_default();
		let token = create_email_verification_token(&ctx.auth.secret, user_email, None, ev.expires_in, Some(json!({ "userId": user_id })));
		let url = format!("{}/verify-email?token={token}&callbackURL={callback}", ctx.auth.base_url);
		let args = vec![json!({ "user": created, "url": url, "token": token }), ctx.request_json()];
		let (f, logger) = (f.clone(), ctx.auth.logger.clone());
		scope
			.after_commit(move || {
				boxed(async move {
					if let Err(e) = f.call(args).await {
						logger.error_with("Failed to send the sign-up verification email", e);
					}
					Ok(())
				})
			})
			.await?;
	}
	let output = ctx.auth.schema.filter_output("user", &created);
	if skip_auto_sign_in {
		return ctx.json(json!({ "token": null, "user": output }));
	}
	let dont_remember = remember_me == Some(Value::Bool(false));
	let session = ctx.internal().create_session(&scope, &user_id, dont_remember, None, false, true).await?;
	let Some(session) = session else {
		return Err(ApiError::from_code("BAD_REQUEST", codes::FAILED_TO_CREATE_SESSION).into());
	};
	let token = session["token"].clone();
	ctx.set_session_cookie(&SessionWithUser { session, user: created }, Some(dont_remember), CookieAttributes::default()).await?;
	ctx.json(json!({ "token": token, "user": output }))
}
