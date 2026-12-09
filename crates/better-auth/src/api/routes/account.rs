//! Linked accounts: list, link, unlink, access tokens, provider info.

use serde_json::{Map, Value, json};

use super::social::check_additional_params;
use crate::api::oauth::{self, PurposeKey, decrypt_token, set_token};
use crate::api::session::{fresh_session_middleware, sensitive_session_middleware, session_middleware};
use crate::api::{Ctx, Endpoint, Reply};
use crate::crypto::symmetric_encrypt;
use crate::db::{Record, str_field};
use crate::error::{ApiError, Error, Result, codes};
use crate::oauth2::{Tokens, parse_string_boolean};
use crate::runtime::{self, boxed};
use crate::social::{AuthorizationRequest, supports_id_token_sign_in, verify_provider_id_token};
use crate::time;
use crate::validation::{self as v, Schema};

fn stored_scopes(scope: Option<&str>) -> Vec<String> {
	scope.unwrap_or_default().split(',').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect()
}

fn user_id() -> Schema {
	v::optional(v::describe(v::string(), "The user ID associated with the account"))
}

fn selection_schema() -> Schema {
	Schema::Union(vec![
		Schema::Strict(vec![("accountId", v::describe(v::string(), "The Better Auth account ID")), ("userId", user_id())]),
		Schema::Strict(vec![
			("useAccountCookie", v::describe(Schema::Literal(json!(true)), "Select the current OAuth account from its signed cookie")),
			("userId", user_id()),
		]),
	])
}

pub fn endpoints() -> Vec<Endpoint> {
	vec![
		Endpoint {
			middleware: &[session_middleware],
			openapi: Some(|| crate::api::openapi::metadata("core", "listUserAccounts")),
			..Endpoint::new("listUserAccounts", "/list-accounts", &["GET"], |ctx| boxed(list_accounts(ctx)))
		},
		Endpoint {
			require_headers: true,
			body: Some(|| {
				v::object(vec![
					("callbackURL", v::optional(v::describe(v::string(), "The URL to redirect to after the user has signed in"))),
					("provider", super::social::provider()),
					(
						"idToken",
						v::optional(v::object(vec![
							("token", v::string()),
							("nonce", v::optional(v::string())),
							("accessToken", v::optional(v::string())),
							("refreshToken", v::optional(v::string())),
						])),
					),
					("requestSignUp", v::optional(v::boolean())),
					("scopes", v::optional(v::describe(v::array(v::string()), "Additional scopes to request from the provider"))),
					(
						"errorCallbackURL",
						v::optional(v::describe(v::string(), "The URL to redirect to if there is an error during the link process")),
					),
					(
						"disableRedirect",
						v::optional(v::describe(
							v::boolean(),
							"Disable automatic redirection to the provider. Useful for handling the redirection yourself",
						)),
					),
					("loginHint", v::optional(v::describe(v::string(), "The login hint to use for the authorization code request"))),
					("additionalParams", super::social::additional_params()),
					("additionalData", v::optional(v::record(v::any()))),
				])
			}),
			middleware: &[sensitive_session_middleware],
			openapi: Some(|| crate::api::openapi::metadata("core", "linkSocialAccount")),
			..Endpoint::new("linkSocialAccount", "/link-social", &["POST"], |ctx| boxed(link_social(ctx)))
		},
		Endpoint {
			body: Some(|| v::object(vec![("accountId", v::describe(v::string(), "The Better Auth account ID to unlink"))])),
			middleware: &[fresh_session_middleware],
			openapi: Some(|| crate::api::openapi::metadata("core", "unlinkAccount")),
			..Endpoint::new("unlinkAccount", "/unlink-account", &["POST"], |ctx| boxed(unlink(ctx)))
		},
		Endpoint {
			body: Some(selection_schema),
			openapi: Some(|| crate::api::openapi::metadata("core", "getAccessToken")),
			..Endpoint::new("getAccessToken", "/get-access-token", &["POST"], |ctx| boxed(get_access_token(ctx)))
		},
		Endpoint {
			body: Some(selection_schema),
			openapi: Some(|| crate::api::openapi::metadata("core", "refreshToken")),
			..Endpoint::new("refreshToken", "/refresh-token", &["POST"], |ctx| boxed(refresh_token(ctx)))
		},
		Endpoint {
			query: Some(selection_schema),
			openapi: Some(|| crate::api::openapi::metadata("core", "accountInfo")),
			..Endpoint::new("accountInfo", "/account-info", &["GET"], |ctx| boxed(account_info(ctx)))
		},
	]
}

async fn list_accounts(ctx: &mut Ctx) -> Result<Reply> {
	let uid = str_field(&ctx.current_session().user, "id").unwrap_or_default().to_string();
	let scope = ctx.scope().clone();
	let accounts = ctx.internal().find_accounts(&scope, &uid).await?;
	let out: Vec<Value> = accounts
		.iter()
		.map(|a| {
			let mut parsed = ctx.auth.schema.account_output(a);
			let scope = crate::db::take(&mut parsed, "scope");
			parsed.insert("scopes".into(), json!(stored_scopes(scope.as_ref().and_then(Value::as_str))));
			Value::Object(parsed)
		})
		.collect();
	ctx.json(Value::Array(out))
}

async fn link_social(ctx: &mut Ctx) -> Result<Reply> {
	let additional = check_additional_params(ctx)?;
	let session = ctx.current_session().clone();
	let provider_id = ctx.body_str("provider").unwrap_or_default().to_string();
	let Some(provider) = ctx.auth.provider(&provider_id) else {
		ctx.auth.logger.error("Provider not found. Make sure to add the provider in your auth config");
		return Err(ApiError::from_code("NOT_FOUND", codes::PROVIDER_NOT_FOUND).into());
	};
	let uid = str_field(&session.user, "id").unwrap_or_default().to_string();
	let scope = ctx.scope().clone();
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
		let tokens = Tokens { id_token: Some(token.clone()), access_token: s("accessToken"), refresh_token: s("refreshToken"), ..Default::default() };
		let info = if provider.has_user_info_from_id_token() {
			provider.user_info_from_id_token(&token).await?
		} else {
			provider.get_user_info(&tokens, &Default::default()).await?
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
		let linked = ctx.internal().find_account_by_key(&scope, &provider_id, &account_id).await?;
		let account_fields = oauth::resolve_account_fields(ctx, provider.as_ref(), &tokens, &info.user).await?;
		let token_record = |ctx: &Ctx| -> Result<Record> {
			let mut r = Record::new();
			if let Some(t) = set_token(ctx, s("accessToken").as_deref())? {
				r.insert("accessToken".into(), json!(t));
			}
			r.insert("idToken".into(), json!(token));
			if let Some(t) = set_token(ctx, s("refreshToken").as_deref())? {
				r.insert("refreshToken".into(), json!(t));
			}
			Ok(r)
		};
		if let Some(linked) = &linked
			&& str_field(linked, "userId") == Some(uid.as_str())
		{
			let mut update = account_fields.clone().unwrap_or_default();
			update.insert("providerId".into(), json!(provider_id));
			update.extend(token_record(ctx)?);
			ctx.internal().update_account(&scope, str_field(linked, "id").unwrap_or_default(), update).await?;
			oauth::apply_update_user_info_on_link(ctx, &uid, &info.user).await;
			return ctx.json(json!({ "url": "", "status": true, "redirect": false }));
		}
		if linked.is_some() {
			return Err(ApiError::from_code("CONFLICT", codes::SOCIAL_ACCOUNT_ALREADY_LINKED).into());
		}
		let trusted = ctx.auth.trusted_providers.contains(&provider_id);
		let verified = info.user.get("emailVerified").and_then(parse_string_boolean).unwrap_or(false);
		if (!trusted && !verified) || ctx.auth.options.account.account_linking.enabled == Some(false) {
			return Err(ApiError::from_code("UNAUTHORIZED", codes::LINKING_NOT_ALLOWED).into());
		}
		let email = info.user.get("email").and_then(Value::as_str).unwrap_or_default().to_lowercase();
		if email != str_field(&session.user, "email").unwrap_or_default().to_lowercase()
			&& !ctx.auth.options.account.account_linking.allow_different_emails
		{
			return Err(ApiError::from_code("UNAUTHORIZED", codes::LINKING_DIFFERENT_EMAILS_NOT_ALLOWED).into());
		}
		let mut data = account_fields.unwrap_or_default();
		data.insert("userId".into(), json!(uid));
		data.insert("providerId".into(), json!(provider_id));
		data.insert("accountId".into(), json!(account_id));
		data.extend(token_record(ctx)?);
		if ctx.internal().create_account(&scope, data).await.is_err() {
			return Err(ApiError::from_code("EXPECTATION_FAILED", codes::LINKING_FAILED).into());
		}
		oauth::apply_update_user_info_on_link(ctx, &uid, &info.user).await;
		return ctx.json(json!({ "url": "", "status": true, "redirect": false }));
	}
	let nonce = oauth::id_token_nonce(provider.as_ref());
	let token = str_field(&session.session, "token").unwrap_or_default().to_string();
	let key = PurposeKey::new(ctx, "oauth-link-session-token");
	let encrypted = symmetric_encrypt(key.key(), &token)?;
	let link = json!({ "userId": uid, "email": session.user.get("email"), "encryptedSessionToken": encrypted });
	let (state, verifier) = oauth::generate_state(ctx, Some(link), ctx.body.get("additionalData").cloned(), nonce.clone()).await?;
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

async fn unlink(ctx: &mut Ctx) -> Result<Reply> {
	let account_id = ctx.body_str("accountId").unwrap_or_default().to_string();
	let uid = str_field(&ctx.current_session().user, "id").unwrap_or_default().to_string();
	let scope = ctx.scope().clone();
	let accounts = ctx.internal().find_accounts(&scope, &uid).await?;
	if accounts.len() == 1 && !ctx.auth.options.account.account_linking.allow_unlinking_all {
		return Err(ApiError::from_code("BAD_REQUEST", codes::FAILED_TO_UNLINK_LAST_ACCOUNT).into());
	}
	let Some(found) = accounts.iter().find(|a| str_field(a, "id") == Some(account_id.as_str())) else {
		return Err(ApiError::from_code("BAD_REQUEST", codes::ACCOUNT_NOT_FOUND).into());
	};
	ctx.internal().delete_account(&scope, str_field(found, "id").unwrap_or_default()).await?;
	ctx.json(json!({ "status": true }))
}

async fn resolve_user_id(ctx: &mut Ctx, user_id: Option<String>) -> Result<String> {
	let stateful = ctx.auth.stateful;
	let session = ctx.session_from_ctx(stateful, false).await?;
	if session.is_none() && (ctx.request.is_some() || ctx.headers.is_some()) {
		return Err(ApiError::new("UNAUTHORIZED", None).into());
	}
	let resolved = session.and_then(|s| str_field(&s.user, "id").map(String::from)).or(user_id).filter(|s| !s.is_empty());
	resolved.ok_or_else(|| ApiError::from_code("BAD_REQUEST", codes::USER_ID_OR_SESSION_REQUIRED).into())
}

enum Selection {
	Account(String),
	Cookie,
}

fn selection(v: &Value) -> Selection {
	match v.get("accountId").and_then(Value::as_str) {
		Some(id) => Selection::Account(id.to_string()),
		None => Selection::Cookie,
	}
}

fn matches_selection(ctx: &Ctx, account: &Record, user_id: &str, sel: &Selection) -> bool {
	let matches_user = !ctx.auth.has_database || str_field(account, "userId") == Some(user_id);
	matches_user
		&& match sel {
			Selection::Account(id) => str_field(account, "id") == Some(id.as_str()),
			Selection::Cookie => true,
		}
}

async fn resolve_account(ctx: &mut Ctx, user_id: &str, sel: &Selection) -> Result<(Record, Option<Record>)> {
	match sel {
		Selection::Account(id) => {
			let scope = ctx.scope().clone();
			let accounts = ctx.internal().find_accounts(&scope, user_id).await?;
			if let Some(a) = accounts.into_iter().find(|a| str_field(a, "id") == Some(id.as_str())) {
				return Ok((a, None));
			}
		}
		Selection::Cookie => {
			if ctx.auth.options.account.store_account_cookie
				&& let Some(c) = ctx.account_cookie()
				&& matches_selection(ctx, &c, user_id, sel)
			{
				return Ok((c.clone(), Some(c)));
			}
		}
	}
	Err(ApiError::from_code("BAD_REQUEST", codes::ACCOUNT_NOT_FOUND).into())
}

fn not_supported(provider_id: &str) -> Error {
	ApiError::coded("BAD_REQUEST", codes::PROVIDER_NOT_SUPPORTED.code, format!("Provider {provider_id} is not supported.")).into()
}

async fn valid_access_token(ctx: &mut Ctx, user_id: &str, sel: &Selection, account: Option<Record>) -> Result<Value> {
	let account = match account {
		Some(a) => a,
		None => resolve_account(ctx, user_id, sel).await?.0,
	};
	if !matches_selection(ctx, &account, user_id, sel) {
		return Err(ApiError::from_code("BAD_REQUEST", codes::ACCOUNT_NOT_FOUND).into());
	}
	let provider_id = str_field(&account, "providerId").unwrap_or_default().to_string();
	let Some(provider) = ctx.auth.provider(&provider_id) else { return Err(not_supported(&provider_id)) };
	let result: Result<Value> = async {
		let mut new_tokens: Option<Tokens> = None;
		let expired = account.get("accessTokenExpiresAt").and_then(time::to_ms).is_some_and(|e| e - runtime::now_ms() < 5_000);
		let refresh = str_field(&account, "refreshToken").filter(|s| !s.is_empty()).map(String::from);
		if let Some(refresh) = refresh.filter(|_| expired && provider.can_refresh()) {
			let decrypted = decrypt_token(ctx, &refresh)?;
			let t = provider.refresh_access_token(&decrypted, &ctx.view()).await?;
			let mut update = Record::new();
			update.insert("accessToken".into(), set_token(ctx, t.access_token.as_deref())?.map(Value::String).unwrap_or(Value::Null));
			update.insert("accessTokenExpiresAt".into(), t.access_token_expires_at.clone().map(Value::String).unwrap_or(Value::Null));
			let rt = match &t.refresh_token {
				Some(r) => json!(set_token(ctx, Some(r))?),
				None => account.get("refreshToken").cloned().unwrap_or(Value::Null),
			};
			update.insert("refreshToken".into(), rt);
			update.insert(
				"refreshTokenExpiresAt".into(),
				t.refresh_token_expires_at
					.clone()
					.map(Value::String)
					.or_else(|| account.get("refreshTokenExpiresAt").cloned())
					.unwrap_or(Value::Null),
			);
			update.insert(
				"idToken".into(),
				t.id_token.clone().filter(|s| !s.is_empty()).map(Value::String).or_else(|| account.get("idToken").cloned()).unwrap_or(Value::Null),
			);
			update.retain(|_, v| !v.is_null());
			let mut updated = None;
			if let Some(id) = str_field(&account, "id").filter(|s| !s.is_empty()) {
				let scope = ctx.scope().clone();
				updated = ctx.internal().update_account(&scope, id, update.clone()).await?;
			}
			if ctx.auth.options.account.store_account_cookie {
				let mut c = account.clone();
				c.extend(updated.unwrap_or(update));
				ctx.set_account_cookie(&Value::Object(c))?;
			}
			new_tokens = Some(t);
		}
		let expires = new_tokens
			.as_ref()
			.and_then(|t| t.access_token_expires_at.clone())
			.or_else(|| account.get("accessTokenExpiresAt").and_then(time::normalize));
		let access = match new_tokens.as_ref().and_then(|t| t.access_token.clone()) {
			Some(a) => a,
			None => decrypt_token(ctx, str_field(&account, "accessToken").unwrap_or_default())?,
		};
		let mut out = Map::new();
		out.insert("accessToken".into(), json!(access));
		if let Some(e) = expires {
			out.insert("accessTokenExpiresAt".into(), json!(e));
		}
		out.insert("scopes".into(), json!(stored_scopes(str_field(&account, "scope"))));
		if let Some(t) = new_tokens.as_ref().and_then(|t| t.id_token.clone()).or_else(|| str_field(&account, "idToken").map(String::from)) {
			out.insert("idToken".into(), json!(t));
		}
		Ok(Value::Object(out))
	}
	.await;
	result.map_err(|_| ApiError::from_code("BAD_REQUEST", codes::FAILED_TO_GET_ACCESS_TOKEN).into())
}

async fn get_access_token(ctx: &mut Ctx) -> Result<Reply> {
	let body = ctx.body.clone();
	let uid = resolve_user_id(ctx, body.get("userId").and_then(Value::as_str).map(String::from)).await?;
	let tokens = valid_access_token(ctx, &uid, &selection(&body), None).await?;
	ctx.json(tokens)
}

async fn refresh_token(ctx: &mut Ctx) -> Result<Reply> {
	let body = ctx.body.clone();
	let uid = resolve_user_id(ctx, body.get("userId").and_then(Value::as_str).map(String::from)).await?;
	let sel = selection(&body);
	let (account, cookie) = resolve_account(ctx, &uid, &sel).await?;
	let provider_id = str_field(&account, "providerId").unwrap_or_default().to_string();
	let Some(provider) = ctx.auth.provider(&provider_id) else { return Err(not_supported(&provider_id)) };
	if !provider.can_refresh() {
		return Err(ApiError::coded(
			"BAD_REQUEST",
			"TOKEN_REFRESH_NOT_SUPPORTED",
			format!("Provider {provider_id} does not support token refreshing."),
		)
		.into());
	}
	let Some(refresh) = str_field(&account, "refreshToken").filter(|s| !s.is_empty()).map(String::from) else {
		return Err(ApiError::from_code("BAD_REQUEST", codes::REFRESH_TOKEN_NOT_FOUND).into());
	};
	let result: Result<Value> = async {
		let decrypted = decrypt_token(ctx, &refresh)?;
		let t = provider.refresh_access_token(&decrypted, &ctx.view()).await?;
		let resolved_refresh = match &t.refresh_token {
			Some(r) => set_token(ctx, Some(r))?.unwrap_or_default(),
			None => refresh.clone(),
		};
		let refresh_expires = t.refresh_token_expires_at.clone().map(Value::String).or_else(|| account.get("refreshTokenExpiresAt").cloned());
		let id_token = t.id_token.clone().filter(|s| !s.is_empty()).map(Value::String).or_else(|| account.get("idToken").cloned());
		let mut update = Record::new();
		update.insert("accessToken".into(), set_token(ctx, t.access_token.as_deref())?.map(Value::String).unwrap_or(Value::Null));
		update.insert("refreshToken".into(), json!(resolved_refresh));
		update.insert("accessTokenExpiresAt".into(), t.access_token_expires_at.clone().map(Value::String).unwrap_or(Value::Null));
		update.insert("refreshTokenExpiresAt".into(), refresh_expires.clone().unwrap_or(Value::Null));
		update.insert("idToken".into(), id_token.clone().unwrap_or(Value::Null));
		update.retain(|_, v| !v.is_null());
		let mut updated = None;
		if let Some(id) = str_field(&account, "id").filter(|s| !s.is_empty()) {
			let scope = ctx.scope().clone();
			updated = ctx.internal().update_account(&scope, id, update.clone()).await?;
		}
		if let Some(c) = &cookie
			&& c.get("id") == account.get("id")
			&& ctx.auth.options.account.store_account_cookie
		{
			let mut data = c.clone();
			data.extend(updated.clone().unwrap_or(update));
			ctx.set_account_cookie(&Value::Object(data))?;
		}
		let scope_value = updated.as_ref().and_then(|u| u.get("scope").cloned()).or_else(|| account.get("scope").cloned());
		let mut out = Map::new();
		let mut put = |k: &str, v: Option<Value>| {
			if let Some(v) = v.filter(|v| !v.is_null()) {
				out.insert(k.into(), v);
			}
		};
		put("accessToken", t.access_token.clone().map(Value::String));
		put("refreshToken", Some(json!(t.refresh_token.clone().unwrap_or(decrypted))));
		put("accessTokenExpiresAt", t.access_token_expires_at.clone().map(Value::String));
		put("refreshTokenExpiresAt", refresh_expires);
		put("scope", scope_value);
		put("idToken", id_token);
		put("providerId", Some(json!(provider_id)));
		put("accountId", account.get("id").cloned());
		Ok(Value::Object(out))
	}
	.await;
	match result {
		Ok(v) => ctx.json(v),
		Err(_) => Err(ApiError::from_code("BAD_REQUEST", codes::FAILED_TO_REFRESH_ACCESS_TOKEN).into()),
	}
}

async fn account_info(ctx: &mut Ctx) -> Result<Reply> {
	let query = ctx.query.clone();
	let uid = resolve_user_id(ctx, query.get("userId").and_then(Value::as_str).map(String::from)).await?;
	let sel = selection(&query);
	let (account, _) = resolve_account(ctx, &uid, &sel).await?;
	let provider_id = str_field(&account, "providerId").unwrap_or_default().to_string();
	let Some(provider) = ctx.auth.provider(&provider_id) else {
		return Err(ApiError::coded("BAD_REQUEST", "PROVIDER_NOT_CONFIGURED", "Account is not associated with a configured social provider.").into());
	};
	let tokens = valid_access_token(ctx, &uid, &sel, Some(account.clone())).await?;
	let Some(access) = tokens.get("accessToken").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
		return Err(ApiError::from_code("BAD_REQUEST", codes::ACCESS_TOKEN_NOT_FOUND).into());
	};
	let mut t = Tokens::from_json(&tokens);
	t.access_token = Some(access.to_string());
	let Some(info) = provider.get_user_info(&t, &Default::default()).await? else {
		return Err(ApiError::from_code("UNAUTHORIZED", codes::FAILED_TO_GET_USER_INFO).into());
	};
	ctx.json(json!({
		"user": info.user,
		"data": info.data,
		"account": { "id": account.get("id"), "providerId": account.get("providerId"), "accountId": account.get("accountId") },
	}))
}
