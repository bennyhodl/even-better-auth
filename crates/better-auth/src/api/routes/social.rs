//! `POST /sign-in/social` and `GET|POST /callback/:id`.

use serde_json::{Map, Value, json};

use crate::api::oauth::{self, Handled, OAuthAccount, UserInfoOptions};
use crate::api::{Ctx, Endpoint, Reply};
use crate::db::str_field;
use crate::error::{ApiError, Error, Result, codes};
use crate::runtime::boxed;
use crate::social::{AuthorizationRequest, supports_id_token_sign_in, verify_provider_id_token};
use crate::url::append_query_params;
use crate::validation::{self as v, Schema};

pub(super) fn additional_params() -> Schema {
	v::optional(v::describe(
		v::record(v::string()),
		"Extra query parameters to append to the provider authorization URL (e.g. Cognito identity_provider, Google hd).",
	))
}

/// `SocialProviderListEnum`: a known provider's id, or any other string.
pub(super) fn provider() -> Schema {
	Schema::Union(vec![Schema::Enum(crate::social::PROVIDER_IDS), v::string()])
}

pub fn sign_in_social_body() -> Schema {
	v::object(vec![
		("callbackURL", v::optional(v::describe(v::string(), "Callback URL to redirect to after the user has signed in"))),
		("newUserCallbackURL", v::optional(v::string())),
		("errorCallbackURL", v::optional(v::describe(v::string(), "Callback URL to redirect to if an error happens"))),
		("provider", provider()),
		(
			"disableRedirect",
			v::optional(v::describe(v::boolean(), "Disable automatic redirection to the provider. Useful for handling the redirection yourself")),
		),
		(
			"idToken",
			v::optional(v::object(vec![
				("token", v::describe(v::string(), "ID token from the provider")),
				("nonce", v::optional(v::describe(v::string(), "Nonce used to generate the token"))),
				("accessToken", v::optional(v::describe(v::string(), "Access token from the provider"))),
				("refreshToken", v::optional(v::describe(v::string(), "Refresh token from the provider"))),
				("expiresAt", v::optional(v::describe(v::number(), "Expiry date of the token"))),
				(
					"user",
					v::optional(v::describe(
						v::object(vec![
							("name", v::optional(v::object(vec![("firstName", v::optional(v::string())), ("lastName", v::optional(v::string()))]))),
							("email", v::optional(v::string())),
						]),
						"The user object from the provider. Only available for some providers like Apple.",
					)),
				),
			])),
		),
		(
			"scopes",
			v::optional(v::describe(
				v::array(v::string()),
				"Array of scopes to request from the provider. This will override the default scopes passed.",
			)),
		),
		(
			"requestSignUp",
			v::optional(v::describe(v::boolean(), "Explicitly request sign-up. Useful when disableImplicitSignUp is true for this provider")),
		),
		("loginHint", v::optional(v::describe(v::string(), "The login hint to use for the authorization code request"))),
		("additionalParams", additional_params()),
		("additionalData", v::describe(v::optional(v::record(v::any())), "Additional data to be passed through the OAuth flow")),
	])
}

/// The `additionalParams` refinement: no reserved OAuth parameters.
pub fn check_additional_params(ctx: &Ctx) -> Result<Vec<(String, String)>> {
	let Some(Value::Object(m)) = ctx.body.get("additionalParams") else { return Ok(vec![]) };
	if m.keys().any(|k| crate::oauth2::RESERVED_AUTHORIZATION_PARAMS.contains(&k.as_str())) {
		let msg = format!(
			"[body.additionalParams] additionalParams cannot include reserved OAuth parameters: {}",
			crate::oauth2::RESERVED_AUTHORIZATION_PARAMS.join(", ")
		);
		return Err(crate::api::validation_error(&msg));
	}
	Ok(m.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string())).collect())
}

pub fn endpoints() -> Vec<Endpoint> {
	vec![
		Endpoint {
			operation_id: Some("socialSignIn"),
			body: Some(sign_in_social_body),
			openapi: Some(|| crate::api::openapi::metadata("core", "signInSocial")),
			..Endpoint::new("signInSocial", "/sign-in/social", &["POST"], |ctx| boxed(sign_in_social(ctx)))
		},
		Endpoint {
			operation_id: Some("handleOAuthCallback"),
			body: Some(|| v::optional(callback_schema())),
			query: Some(|| v::optional(callback_schema())),
			allowed_media_types: Some(&["application/x-www-form-urlencoded", "application/json"]),
			..Endpoint::new("callbackOAuth", "/callback/:id", &["GET", "POST"], |ctx| boxed(callback(ctx)))
		},
	]
}

async fn sign_in_social(ctx: &mut Ctx) -> Result<Reply> {
	let additional = check_additional_params(ctx)?;
	let provider_id = ctx.body_str("provider").unwrap_or_default().to_string();
	let Some(provider) = ctx.auth.provider(&provider_id) else {
		ctx.auth.logger.error("Provider not found. Make sure to add the provider in your auth config");
		return Err(ApiError::from_code("NOT_FOUND", codes::PROVIDER_NOT_FOUND).into());
	};
	if let Some(id_token) = ctx.body.get("idToken").cloned().filter(|v| v.is_object()) {
		if !supports_id_token_sign_in(provider.as_ref()) {
			ctx.auth.logger.error("Provider does not support id token verification");
			return Err(ApiError::from_code("NOT_FOUND", codes::ID_TOKEN_NOT_SUPPORTED).into());
		}
		let token = id_token["token"].as_str().unwrap_or_default().to_string();
		let nonce = id_token.get("nonce").and_then(Value::as_str);
		if !verify_provider_id_token(provider.as_ref(), &token, nonce, ctx.view()).await {
			ctx.auth.logger.warn("Invalid id token");
			return Err(ApiError::from_code("UNAUTHORIZED", codes::INVALID_TOKEN).into());
		}
		let s = |k: &str| id_token.get(k).and_then(Value::as_str).map(String::from);
		let tokens = crate::oauth2::Tokens {
			id_token: Some(token.clone()),
			access_token: s("accessToken"),
			refresh_token: s("refreshToken"),
			..Default::default()
		};
		let info = if provider.has_user_info_from_id_token() {
			provider.user_info_from_id_token(&token).await?
		} else {
			let input = crate::social::UserInfoInput { user: id_token.get("user").cloned(), ..Default::default() };
			provider.get_user_info(&tokens, &input).await?
		};
		let Some(info) = info else {
			ctx.auth.logger.error("Failed to get user info");
			return Err(ApiError::from_code("UNAUTHORIZED", codes::FAILED_TO_GET_USER_INFO).into());
		};
		if !info.user.get("email").and_then(Value::as_str).is_some_and(|e| !e.is_empty()) {
			ctx.auth.logger.error(&oauth::missing_email_log_message(&provider_id, true));
			return Err(ApiError::from_code("UNAUTHORIZED", codes::USER_EMAIL_NOT_FOUND).into());
		}
		let account_id = oauth::account_key(provider.as_ref(), &tokens, &info.data)
			.await
			.map_err(|_| Error::from(ApiError::from_code("UNAUTHORIZED", codes::FAILED_TO_GET_USER_INFO)))?;
		let mut user = info.user.clone();
		user.insert("id".into(), json!(account_id));
		user.insert("name".into(), json!(info.user.get("name").and_then(Value::as_str).unwrap_or_default()));
		let verified = info.user.get("emailVerified").cloned().filter(crate::db::schema::truthy).unwrap_or(json!(false));
		user.insert("emailVerified".into(), verified);
		let account = OAuthAccount {
			provider_id: provider_id.clone(),
			account_id,
			access_token: s("accessToken"),
			id_token: Some(token.clone()),
			..Default::default()
		};
		let account_fields = oauth::resolve_account_fields(ctx, provider.as_ref(), &tokens, &info.user).await?;
		let request_sign_up = ctx.body.get("requestSignUp").is_some_and(crate::db::schema::truthy);
		let handled = oauth::handle_oauth_user_info(
			ctx,
			user,
			account,
			UserInfoOptions {
				callback_url: ctx.body_str("callbackURL").map(String::from),
				disable_sign_up: (provider.disable_implicit_sign_up() && !request_sign_up) || provider.disable_sign_up(),
				override_user_info: false,
				source: json!({ "method": "oauth", "oauth": { "providerId": provider_id, "profile": info.data } }),
				account_fields,
			},
		)
		.await?;
		let Handled { error, session, .. } = handled;
		if let Some(e) = error {
			if e == oauth::EMAIL_NOT_VERIFIED {
				return Err(ApiError::from_code("FORBIDDEN", codes::EMAIL_NOT_VERIFIED).into());
			}
			return Err(ApiError::coded("UNAUTHORIZED", codes::OAUTH_LINK_ERROR.code, e).into());
		}
		let session = session.expect("handled sign-in has a session");
		oauth::finish_sign_in(ctx, &session).await?;
		return ctx.json(json!({
			"redirect": false,
			"token": session.session["token"],
			"user": ctx.auth.schema.filter_output("user", &session.user),
		}));
	}
	let nonce = oauth::id_token_nonce(provider.as_ref());
	let (state, verifier) = oauth::generate_state(ctx, None, ctx.body.get("additionalData").cloned(), nonce.clone()).await?;
	let url = provider
		.create_authorization_url(AuthorizationRequest {
			state,
			code_verifier: verifier,
			id_token_nonce: nonce,
			redirect_uri: format!("{}{}", ctx.auth.base_url, provider.callback_path()),
			scopes: ctx.body.get("scopes").and_then(|s| serde_json::from_value(s.clone()).ok()).unwrap_or_default(),
			login_hint: ctx.body_str("loginHint").map(String::from),
			additional_params: additional,
			display: None,
		})
		.await?;
	let redirect = !ctx.body.get("disableRedirect").is_some_and(crate::db::schema::truthy);
	if redirect {
		ctx.set_header("Location", url.as_str());
	}
	ctx.json(json!({ "url": url.as_str(), "redirect": redirect }))
}

fn callback_schema() -> Schema {
	v::object(vec![
		("code", v::optional(v::string())),
		("error", v::optional(v::string())),
		("device_id", v::optional(v::string())),
		("error_description", v::optional(v::string())),
		("state", v::optional(v::string())),
		("user", v::optional(v::string())),
		("iss", v::optional(v::string())),
	])
}

async fn callback(ctx: &mut Ctx) -> Result<Reply> {
	let default_error_url = ctx.auth.options.on_api_error.error_url.clone().unwrap_or_else(|| format!("{}/error", ctx.auth.base_url));
	let id = ctx.params.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
	if ctx.method == "POST" {
		let schema = callback_schema();
		let parse = |v: &Value| crate::validation::validate(&schema, Some(v)).ok().flatten().and_then(|v| v.as_object().cloned());
		let post = if ctx.body.is_null() { Some(Map::new()) } else { parse(&ctx.body) };
		let query = if ctx.query.is_null() { Some(Map::new()) } else { parse(&ctx.query) };
		let (Some(mut merged), Some(q)) = (post, query) else {
			return Err(ApiError::coded("BAD_REQUEST", codes::VALIDATION_ERROR.code, "Invalid callback request").into());
		};
		merged.extend(q);
		let order = ["code", "error", "device_id", "error_description", "state", "user", "iss"];
		let params: Vec<(&str, String)> = order
			.iter()
			.filter_map(|k| merged.get(*k).filter(|v| !v.is_null()).map(|v| (*k, v.as_str().map(String::from).unwrap_or_else(|| v.to_string()))))
			.collect();
		let q = crate::url::form_urlencode(&params.iter().map(|(k, v)| (*k, v.as_str())).collect::<Vec<_>>());
		let url = format!("{}/callback/{id}?{q}", ctx.auth.base_url);
		return Err(ctx.redirect(&url).into());
	}
	let q = |k: &str| ctx.query.get(k).and_then(Value::as_str).map(String::from);
	let (code, error, state, error_description, device_id, user, iss) =
		(q("code"), q("error"), q("state"), q("error_description"), q("device_id"), q("user"), q("iss"));
	if state.is_none()
		&& code.is_some()
		&& let Some(provider) = ctx.auth.provider(&id)
		&& provider.allow_idp_initiated()
	{
		let nonce = oauth::id_token_nonce(provider.as_ref());
		let (fresh, verifier) = oauth::generate_state(ctx, None, None, nonce.clone()).await?;
		let url = provider
			.create_authorization_url(AuthorizationRequest {
				state: fresh,
				code_verifier: verifier,
				id_token_nonce: nonce,
				redirect_uri: format!("{}{}", ctx.auth.base_url, provider.callback_path()),
				..Default::default()
			})
			.await?;
		return Err(ctx.redirect(url.as_str()).into());
	}
	if state.as_deref().is_none_or(str::is_empty) {
		ctx.auth.logger.error("State not found");
		let url = append_query_params(&default_error_url, &[("error", "state_not_found")])?;
		return Err(ctx.redirect(&url).into());
	}
	let data = oauth::parse_state(ctx).await?;
	let get = |k: &str| data.get(k).and_then(Value::as_str).map(String::from);
	let error_url = get("errorURL").unwrap_or_else(|| default_error_url.clone());
	let redirect_err = |ctx: &mut Ctx, e: &str, d: Option<&str>| -> Result<Reply> { Err(oauth::redirect_on_error(ctx, &error_url, e, d)) };
	if let Some(e) = error.as_deref().filter(|e| !e.is_empty()) {
		return redirect_err(ctx, e, error_description.as_deref());
	}
	let Some(code) = code.filter(|c| !c.is_empty()) else {
		ctx.auth.logger.warn("Code not found");
		return redirect_err(ctx, oauth::NO_CODE, None);
	};
	let Some(provider) = ctx.auth.provider(&id) else {
		ctx.auth.logger.warn("OAuth provider not found");
		return redirect_err(ctx, oauth::PROVIDER_NOT_FOUND, None);
	};
	let verifier = get("codeVerifier").unwrap_or_default();
	let nonce = get("idTokenNonce");
	let params = oauth::CallbackParams {
		code: &code,
		code_verifier: &verifier,
		iss: iss.as_deref(),
		device_id: device_id.as_deref(),
		user: user.as_deref(),
		id_token_nonce: nonce.as_deref(),
	};
	let exchanged = match oauth::exchange_callback(ctx, &provider, params).await {
		Ok(x) => x,
		Err(e) => return redirect_err(ctx, e, None),
	};
	let Some(callback_url) = get("callbackURL").filter(|s| !s.is_empty()) else {
		ctx.auth.logger.error("No callback URL found");
		return redirect_err(ctx, oauth::NO_CALLBACK_URL, None);
	};
	let account = OAuthAccount::from_tokens(&exchanged.provider_id, &exchanged.account_id, &exchanged.tokens);
	let account_fields = match oauth::resolve_account_fields(ctx, provider.as_ref(), &exchanged.tokens, &exchanged.user_info).await {
		Ok(f) => f,
		Err(e) => {
			if let Some(code) = e.as_api().and_then(|a| a.code().map(String::from)) {
				let message = e.as_api().map(|a| a.message());
				return redirect_err(ctx, &code, message.as_deref());
			}
			ctx.auth.logger.error_with("getAccountFields failed", e);
			return redirect_err(ctx, oauth::UNABLE_TO_GET_USER_INFO, None);
		}
	};
	if let Some(link) = data.get("link").cloned() {
		match oauth::link_oauth_account(
			ctx,
			&link,
			&exchanged.user_info,
			&account,
			&exchanged.profile,
			&exchanged.tokens.scopes,
			account_fields.as_ref(),
		)
		.await?
		{
			oauth::LinkResult::Linked => return Err(ctx.redirect(&callback_url).into()),
			oauth::LinkResult::Failed { code, message } => return redirect_err(ctx, &code, message.as_deref()),
		}
	}
	if !exchanged.user_info.get("email").and_then(Value::as_str).is_some_and(|e| !e.is_empty()) {
		ctx.auth.logger.error(&oauth::missing_email_log_message(provider.id(), false));
		return redirect_err(ctx, oauth::EMAIL_NOT_FOUND, None);
	}
	let mut user = exchanged.user_info.clone();
	user.insert("id".into(), json!(exchanged.account_id));
	user.insert("name".into(), json!(exchanged.user_info.get("name").and_then(Value::as_str).unwrap_or_default()));
	let o = provider.options();
	let request_sign_up = data.get("requestSignUp").is_some_and(crate::db::schema::truthy);
	let handled = oauth::handle_oauth_user_info(
		ctx,
		user,
		account,
		UserInfoOptions {
			callback_url: Some(callback_url.clone()),
			disable_sign_up: (provider.disable_implicit_sign_up() && !request_sign_up) || provider.disable_sign_up(),
			override_user_info: o.override_user_info_on_sign_in,
			source: json!({ "method": "oauth", "oauth": { "providerId": provider.id(), "profile": exchanged.profile } }),
			account_fields,
		},
	)
	.await;
	let handled = match handled {
		Ok(h) => h,
		Err(e) => {
			if let Some(api) = e.as_api()
				&& let Some(code) = api.code()
				&& !api.is_redirect()
			{
				let (code, msg) = (code.to_string(), api.message());
				return redirect_err(ctx, &code, Some(&msg));
			}
			return Err(e);
		}
	};
	if let Some(e) = handled.error {
		let code = e.split(' ').collect::<Vec<_>>().join("_");
		ctx.auth.logger.error(&code);
		return redirect_err(ctx, &code, None);
	}
	let session = handled.session.expect("handled sign-in has a session");
	oauth::finish_sign_in(ctx, &session).await?;
	let to = if handled.is_register { get("newUserURL").filter(|s| !s.is_empty()).unwrap_or(callback_url) } else { callback_url };
	let _ = str_field(&session.session, "token");
	Err(ctx.redirect(&to).into())
}
