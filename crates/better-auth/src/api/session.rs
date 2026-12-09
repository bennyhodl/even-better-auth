//! Session cookies and the session endpoints, `cookies/index.ts` and
//! `routes/session.ts` upstream.

use serde_json::{Value, json};

use super::{Ctx, Endpoint, Reply};
use crate::cookies::{chunk_store, read_chunked};
use crate::db::{Record, SessionWithUser, str_field};
use crate::error::{ApiError, Result, codes};
use crate::options::{CookieAttributes, StringOrFn};
use crate::runtime::{self, boxed};
use crate::time;
use crate::validation::{self as v, Schema};

fn unauthorized() -> crate::error::Error {
	ApiError::from_code("UNAUTHORIZED", codes::UNAUTHORIZED).into()
}

impl Ctx {
	/// `setSessionCookie`: the signed session token cookie, the
	/// don't-remember marker, and the cookie cache.
	pub async fn set_session_cookie(&mut self, session: &SessionWithUser, dont_remember: Option<bool>, overrides: CookieAttributes) -> Result<()> {
		let names = self.auth.cookies.clone();
		let marker = self.get_signed_cookie(&names.dont_remember.name);
		let had_marker = matches!(marker, Some(Ok(_)));
		let dont_remember = dont_remember.unwrap_or(had_marker);
		let max_age = if dont_remember { None } else { Some(self.auth.session_config.expires_in) };
		let mut attrs = CookieAttributes { max_age, ..names.session_token.attributes.clone() };
		if !dont_remember && max_age.is_none() {
			attrs.max_age = None;
		}
		attrs = attrs.merge(&overrides);
		if dont_remember && overrides.max_age.is_none() {
			attrs.max_age = None;
		}
		let token = str_field(&session.session, "token").unwrap_or_default().to_string();
		self.set_signed_cookie(&names.session_token.name, &token, &attrs)?;
		if dont_remember {
			self.set_signed_cookie(&names.dont_remember.name, "true", &names.dont_remember.attributes)?;
		} else if had_marker {
			self.expire_cookie(&names.dont_remember)?;
		}
		self.set_cookie_cache(session, dont_remember).await?;
		self.new_session = Some(session.clone());
		Ok(())
	}

	/// `deleteSessionCookie`: expires every session cookie.
	pub fn delete_session_cookie(&mut self, skip_dont_remember: bool) -> Result<()> {
		let names = self.auth.cookies.clone();
		self.expire_cookie(&names.session_token)?;
		self.expire_cookie(&names.session_data)?;
		if self.auth.options.account.store_account_cookie {
			self.expire_cookie(&names.account_data)?;
			self.clean_chunks(&names.account_data.name, &names.account_data.attributes)?;
		}
		if self.auth.oauth_config.store_state_strategy == "cookie" {
			let c = self.auth.create_cookie("oauth_state", CookieAttributes::default());
			self.expire_cookie(&c)?;
		}
		self.clean_chunks(&names.session_data.name, &names.session_data.attributes)?;
		if !skip_dont_remember {
			self.expire_cookie(&names.dont_remember)?;
		}
		Ok(())
	}

	/// Expires the request's chunks of a chunked cookie.
	pub fn clean_chunks(&mut self, name: &str, attrs: &CookieAttributes) -> Result<()> {
		let header = self.header("cookie").map(String::from);
		for w in chunk_store(name, header.as_deref(), None, attrs).writes {
			self.set_cookie(&w.name, &w.value, &w.attributes)?;
		}
		Ok(())
	}

	/// Writes a possibly chunked cookie value.
	pub fn write_chunked(&mut self, store: &str, name: &str, value: &str, attrs: &CookieAttributes) -> Result<()> {
		let header = self.header("cookie").map(String::from);
		let chunked = chunk_store(name, header.as_deref(), Some(value), attrs);
		if chunked.too_large {
			self.auth.logger.warn(&format!(
				"{store} cookie is too large to store even after chunking, so the cookie cache was skipped. Reduce the cached data size or avoid storing this data in cookies."
			));
		}
		for w in chunked.writes {
			self.set_cookie(&w.name, &w.value, &w.attributes)?;
		}
		Ok(())
	}

	async fn cache_version(&self, session: &Value, user: &Value) -> Result<String> {
		Ok(match &self.auth.options.session.cookie_cache.version {
			None => "1".into(),
			Some(StringOrFn::String(s)) if s.is_empty() => "1".into(),
			Some(StringOrFn::String(s)) => s.clone(),
			Some(StringOrFn::Fn(f)) => match f.call(vec![session.clone(), user.clone()]).await? {
				Value::String(s) => s,
				other => other.to_string(),
			},
		})
	}

	/// `setCookieCache`: the session and user, signed or encrypted, in the
	/// `session_data` cookie.
	pub async fn set_cookie_cache(&mut self, session: &SessionWithUser, dont_remember: bool) -> Result<()> {
		if !self.auth.options.session.cookie_cache.enabled {
			return Ok(());
		}
		let filtered_session = self.auth.schema.filter_output("session", &session.session);
		let filtered_user = self.auth.schema.filter_output("user", &session.user);
		let version = self.cache_version(&Value::Object(session.session.clone()), &Value::Object(session.user.clone())).await?;
		let data = json!({
			"session": filtered_session,
			"user": filtered_user,
			"updatedAt": runtime::now_ms(),
			"version": version,
		});
		let cookie = self.auth.cookies.session_data.clone();
		let mut attrs = cookie.attributes.clone();
		if dont_remember {
			attrs.max_age = None;
		}
		let max_age = attrs.max_age.filter(|m| *m != 0);
		let expires_at = runtime::now_ms() + max_age.unwrap_or(60) * 1000;
		let strategy = self.auth.options.session.cookie_cache.strategy.clone().unwrap_or_else(|| "compact".into());
		let value = match strategy.as_str() {
			"jwe" => crate::jwt::encrypt(&data, self.auth.symmetric_key(), "better-auth-session", max_age.unwrap_or(300))
				.ok_or_else(|| crate::error::Error::internal("failed to encrypt cookie cache"))?,
			"jwt" => match self.auth.session_config.cookie_cache_signer.clone() {
				Some(signer) => signer.sign(self, &data, max_age.unwrap_or(300)).await?,
				None => crate::jwt::sign(&data, &self.auth.secret, max_age.unwrap_or(300)),
			},
			_ => {
				let mut signed = data.as_object().cloned().unwrap_or_default();
				signed.insert("expiresAt".into(), json!(expires_at));
				let signature = crate::crypto::hmac_base64url(&self.auth.secret, &Value::Object(signed).to_string());
				let envelope = json!({ "session": data, "expiresAt": expires_at, "signature": signature });
				crate::crypto::b64url_encode(envelope.to_string().as_bytes())
			}
		};
		self.write_chunked("Session", &cookie.name, &value, &attrs)?;
		if self.auth.options.account.store_account_cookie {
			let account_name = self.auth.cookies.account_data.name.clone();
			if !self.has_pending_set_cookie(&account_name)
				&& let Some(account) = self.account_cookie()
			{
				let bind = self.auth.has_database;
				let user_id = str_field(&session.user, "id").unwrap_or_default();
				if !bind || account.get("userId").and_then(Value::as_str) == Some(user_id) {
					self.set_account_cookie(&Value::Object(account))?;
				} else {
					let ad = self.auth.cookies.account_data.clone();
					self.expire_cookie(&ad)?;
					self.clean_chunks(&ad.name, &ad.attributes)?;
				}
			}
		}
		Ok(())
	}

	/// `decodeCookieCache`: the payload and its expiry, or `None` when the
	/// value fails verification.
	pub async fn decode_cookie_cache(&self, value: &str) -> Result<Option<(Record, i64)>> {
		let strategy = self.auth.options.session.cookie_cache.strategy.clone().unwrap_or_else(|| "compact".into());
		if strategy == "jwt"
			&& let Some(signer) = self.auth.session_config.cookie_cache_signer.clone()
		{
			return signer.verify(self, value).await;
		}
		Ok(self.decode_builtin_cookie_cache(&strategy, value))
	}

	fn decode_builtin_cookie_cache(&self, strategy: &str, value: &str) -> Option<(Record, i64)> {
		match strategy {
			"jwe" => {
				let decoded = crate::jwt::decrypt(value, self.auth.symmetric_key(), "better-auth-session")?;
				let exp = decoded.get("exp").and_then(Value::as_i64).map(|e| e * 1000).unwrap_or_else(runtime::now_ms);
				Some((parse_cache_payload(&Value::Object(decoded))?, exp))
			}
			"jwt" => {
				let decoded = crate::jwt::verify(value, &self.auth.secret)?;
				let exp = decoded.get("exp").and_then(Value::as_i64).map(|e| e * 1000).unwrap_or_else(runtime::now_ms);
				Some((parse_cache_payload(&Value::Object(decoded))?, exp))
			}
			_ => {
				let raw = crate::crypto::b64_decode_lenient(value)?;
				let parsed: Value = serde_json::from_slice(&raw).ok()?;
				let session = parsed.get("session")?.as_object()?.clone();
				let expires_at = parsed.get("expiresAt")?.as_f64()? as i64;
				let signature = parsed.get("signature")?.as_str()?;
				let mut signed = session.clone();
				signed.insert("expiresAt".into(), parsed["expiresAt"].clone());
				if !crate::crypto::verify_hmac_base64url(&self.auth.secret, &Value::Object(signed).to_string(), signature) {
					return None;
				}
				Some((parse_cache_payload(&Value::Object(session))?, expires_at))
			}
		}
	}

	/// The decrypted `account_data` cookie.
	pub fn account_cookie(&mut self) -> Option<Record> {
		let name = self.auth.cookies.account_data.name.clone();
		let lenient = self.request_cookies();
		let raw = read_chunked(&name, &lenient, self.header("cookie"))?;
		crate::jwt::decrypt(&raw, self.auth.symmetric_key(), "better-auth-account")
	}

	/// `setAccountCookie`.
	pub fn set_account_cookie(&mut self, account: &Value) -> Result<()> {
		let cookie = self.auth.cookies.account_data.clone();
		let attrs = CookieAttributes { max_age: Some(60 * 5), ..Default::default() }.merge(&cookie.attributes);
		let max_age = attrs.max_age.unwrap_or(300);
		let value = crate::jwt::encrypt(account, self.auth.symmetric_key(), "better-auth-account", max_age)
			.ok_or_else(|| crate::error::Error::internal("failed to encrypt account cookie"))?;
		self.write_chunked("Account", &cookie.name, &value, &attrs)
	}

	/// `getSessionFromCtx`: the current session, from `ctx.context.session`
	/// or by running `getSession` against this request.
	pub async fn session_from_ctx(&mut self, disable_cookie_cache: bool, disable_refresh: bool) -> Result<Option<SessionWithUser>> {
		if let Some(s) = &self.session {
			return Ok(Some(s.clone()));
		}
		let mut query = self.query.as_object().cloned().unwrap_or_default();
		let dcc = disable_cookie_cache || self.query.get("disableCookieCache").is_some_and(crate::db::schema::truthy);
		let dr = disable_refresh || self.query.get("disableRefresh").is_some_and(crate::db::schema::truthy);
		query.insert("disableCookieCache".into(), json!(dcc));
		query.insert("disableRefresh".into(), json!(dr));
		let endpoint = get_session_endpoint();
		let mut sub = self.sub(&endpoint, "GET", Some(Value::Object(query)));
		let result = super::run_endpoint(&mut sub).await;
		let Ok(Reply::Json(value)) = result else {
			self.session = None;
			return Ok(None);
		};
		let Some(found) = as_session(&value) else {
			self.session = None;
			return Ok(None);
		};
		for (name, v) in &sub.response_headers {
			let lower = name.as_str();
			if lower == "cache-control" || lower == "pragma" {
				continue;
			}
			if name == http::header::SET_COOKIE {
				self.response_headers.append(name, v.clone());
			} else {
				self.response_headers.insert(name, v.clone());
			}
		}
		self.session = Some(found.clone());
		Ok(Some(found))
	}

	/// `getAuthoritativeSessionFromCtx`: bypasses the cookie cache when a
	/// server-side store exists.
	pub async fn authoritative_session(&mut self) -> Result<Option<SessionWithUser>> {
		if !self.auth.stateful {
			return self.session_from_ctx(false, false).await;
		}
		self.session = None;
		self.session_from_ctx(true, false).await
	}

	/// The session set by a session middleware.
	pub fn current_session(&self) -> &SessionWithUser {
		self.session.as_ref().expect("session middleware ran")
	}
}

fn as_session(v: &Value) -> Option<SessionWithUser> {
	Some(SessionWithUser { session: v.get("session")?.as_object()?.clone(), user: v.get("user")?.as_object()?.clone() })
}

/// `parseCookieCachePayload`: `{ session, user, updatedAt, version? }` with
/// the core session and user fields present.
/// `parseCookieCachePayload`: the payload when it has a valid session and user.
pub fn parse_cache_payload(v: &Value) -> Option<Record> {
	let o = v.as_object()?;
	let s = o.get("session")?.as_object()?;
	let u = o.get("user")?.as_object()?;
	o.get("updatedAt")?.as_f64()?;
	if o.get("version").is_some_and(|v| !v.is_string()) {
		return None;
	}
	let is_str = |r: &Record, k: &str| r.get(k).is_some_and(Value::is_string);
	let is_date = |r: &Record, k: &str| r.get(k).and_then(time::to_ms).is_some();
	let ok_session = is_str(s, "id")
		&& is_str(s, "token")
		&& s.get("userId").is_some_and(|v| v.is_string() || v.is_number())
		&& is_date(s, "expiresAt")
		&& (s.get("createdAt").is_none() || is_date(s, "createdAt"))
		&& (s.get("updatedAt").is_none() || is_date(s, "updatedAt"));
	let ok_user = is_str(u, "id")
		&& is_str(u, "email")
		&& is_str(u, "name")
		&& (u.get("emailVerified").is_none() || u.get("emailVerified").is_some_and(Value::is_boolean))
		&& (u.get("createdAt").is_none() || is_date(u, "createdAt"))
		&& (u.get("updatedAt").is_none() || is_date(u, "updatedAt"));
	if !ok_session || !ok_user {
		crate::logger::Logger::default().warn("Cookie cache payload failed schema validation");
		return None;
	}
	Some(o.clone())
}

fn normalize_dates(r: &mut Record, keys: &[&str]) {
	for k in keys {
		if let Some(d) = r.get(*k).and_then(time::normalize) {
			r.insert((*k).into(), json!(d));
		}
	}
}

fn get_session_query() -> Schema {
	v::optional(v::object(vec![
		("disableCookieCache", v::optional(v::describe(Schema::CoerceBoolean, "Disable cookie cache and fetch session from database"))),
		(
			"disableRefresh",
			v::optional(v::describe(
				Schema::CoerceBoolean,
				"Disable session refresh. Useful for checking session status, without updating the session",
			)),
		),
	]))
}

pub fn get_session_endpoint() -> Endpoint {
	Endpoint {
		operation_id: Some("getSession"),
		query: Some(get_session_query),
		require_headers: true,
		disable_body: true,
		openapi: Some(|| crate::api::openapi::metadata("core", "getSession")),
		..Endpoint::new("getSession", "/get-session", &["GET", "POST"], |ctx| boxed(get_session(ctx)))
	}
}

fn session_reply(ctx: &Ctx, session: &Record, user: &Record, extra: Option<(&str, Value)>) -> Reply {
	let mut out = json!({
		"session": ctx.auth.schema.filter_output("session", session),
		"user": ctx.auth.schema.filter_output("user", user),
	});
	if let Some((k, v)) = extra {
		out[k] = v;
	}
	Reply::Json(out)
}

async fn get_session(ctx: &mut Ctx) -> Result<Reply> {
	ctx.set_header("cache-control", "no-store");
	ctx.set_header("pragma", "no-cache");
	ctx.session = None;
	let defer = ctx.auth.options.session.defer_session_refresh;
	let is_post = ctx.method == "POST";
	if is_post && !defer {
		return Err(ApiError::from_code("METHOD_NOT_ALLOWED", codes::METHOD_NOT_ALLOWED_DEFER_SESSION_REQUIRED).into());
	}
	match get_session_inner(ctx, defer, is_post).await {
		Ok(r) => Ok(r),
		Err(e) => {
			ctx.session = None;
			if e.as_api().is_some() {
				return Err(e);
			}
			ctx.auth.logger.error_with("INTERNAL_SERVER_ERROR", &e);
			Err(ApiError::from_code("INTERNAL_SERVER_ERROR", codes::FAILED_TO_GET_SESSION).with_cause(&e).into())
		}
	}
}

async fn get_session_inner(ctx: &mut Ctx, defer: bool, is_post: bool) -> Result<Reply> {
	let names = ctx.auth.cookies.clone();
	let cache_enabled = ctx.auth.options.session.cookie_cache.enabled;
	let token = ctx.signed_cookie(&names.session_token.name);
	if token.is_none() && cache_enabled {
		return ctx.json(Value::Null);
	}
	let lenient = ctx.request_cookies();
	let data_cookie = read_chunked(&names.session_data.name, &lenient, ctx.header("cookie"));
	if data_cookie.is_some() && !cache_enabled {
		ctx.clean_chunks(&names.session_data.name, &names.session_data.attributes)?;
	}
	let Some(token) = token else { return ctx.json(Value::Null) };
	let use_cache = cache_enabled && !ctx.query.get("disableCookieCache").is_some_and(crate::db::schema::truthy);
	let payload = match (&data_cookie, use_cache) {
		(Some(c), true) => ctx.decode_cookie_cache(c).await?,
		_ => None,
	};
	if use_cache && data_cookie.is_some() && payload.is_none() {
		ctx.expire_cookie(&names.session_data)?;
	}
	let dont_remember = ctx.signed_cookie(&names.dont_remember.name);

	if let Some((payload, cache_expires)) = payload {
		let mut session = payload["session"].as_object().cloned().unwrap_or_default();
		let mut user = payload["user"].as_object().cloned().unwrap_or_default();
		let mut expire = str_field(&session, "token") != Some(token.as_str());
		if !expire {
			let expected = ctx.cache_version(&Value::Object(session.clone()), &Value::Object(user.clone())).await?;
			let got = payload.get("version").and_then(Value::as_str).filter(|v| !v.is_empty()).unwrap_or("1");
			expire = got != expected;
		}
		if !expire {
			let now = runtime::now_ms();
			let cached_exp = session.get("expiresAt").and_then(time::to_ms);
			expire = cache_expires < now || cached_exp.is_none_or(|e| e < now);
		}
		if expire {
			ctx.expire_cookie(&names.session_data)?;
		} else {
			normalize_dates(&mut session, &["expiresAt", "createdAt", "updatedAt"]);
			normalize_dates(&mut user, &["createdAt", "updatedAt"]);
			let refresh = ctx.auth.session_config.cookie_refresh_cache;
			let found = SessionWithUser { session: session.clone(), user: user.clone() };
			let Some(update_age) = refresh else {
				ctx.session = Some(found);
				return Ok(session_reply(ctx, &session, &user, None));
			};
			let until_expiry = cache_expires - runtime::now_ms();
			if until_expiry < update_age * 1000 && !ctx.skip_session_refresh {
				ctx.set_cookie_cache(&found, false).await?;
				let max_age = if dont_remember.is_some() { None } else { Some(ctx.auth.session_config.expires_in) };
				let attrs = CookieAttributes { max_age, ..names.session_token.attributes.clone() };
				let tok = str_field(&session, "token").unwrap_or_default().to_string();
				ctx.set_signed_cookie(&names.session_token.name, &tok, &attrs)?;
			}
			let out =
				SessionWithUser { session: ctx.auth.schema.filter_output("session", &session), user: ctx.auth.schema.filter_output("user", &user) };
			ctx.session = Some(out);
			return Ok(session_reply(ctx, &session, &user, None));
		}
	}

	let scope = ctx.scope().clone();
	let found = ctx.internal().find_session(&scope, &token).await?;
	let expired = found.as_ref().is_none_or(|s| s.session.get("expiresAt").and_then(time::to_ms).is_none_or(|e| e < runtime::now_ms()));
	if expired {
		ctx.delete_session_cookie(false)?;
		if let Some(s) = found
			&& (!defer || is_post)
		{
			let t = str_field(&s.session, "token").unwrap_or_default().to_string();
			ctx.internal().delete_session(&scope, &t).await?;
		}
		return ctx.json(Value::Null);
	}
	let found = found.unwrap();
	ctx.session = Some(found.clone());
	if dont_remember.is_some() || ctx.query.get("disableRefresh").is_some_and(crate::db::schema::truthy) {
		return Ok(session_reply(ctx, &found.session, &found.user, None));
	}
	let cfg = ctx.auth.session_config.clone();
	let expires_at = found.session.get("expiresAt").and_then(time::to_ms).unwrap_or(0);
	let due = expires_at - cfg.expires_in * 1000 + cfg.update_age * 1000;
	let should_update = due <= runtime::now_ms();
	let disable_refresh = ctx.query.get("disableRefresh").is_some_and(crate::db::schema::truthy) || ctx.auth.options.session.disable_session_refresh;
	let needs_refresh = should_update && !disable_refresh && !ctx.skip_session_refresh;
	if defer && !is_post {
		ctx.set_cookie_cache(&found, dont_remember.is_some()).await?;
		return Ok(session_reply(ctx, &found.session, &found.user, Some(("needsRefresh", json!(needs_refresh)))));
	}
	if needs_refresh {
		let mut update = Record::new();
		update.insert("expiresAt".into(), json!(time::iso_in(cfg.expires_in)));
		update.insert("updatedAt".into(), json!(time::now_iso()));
		let tok = str_field(&found.session, "token").unwrap_or_default().to_string();
		let updated = ctx.internal().update_session(&scope, &tok, update).await?;
		let Some(updated) = updated else {
			ctx.delete_session_cookie(false)?;
			return Err(ApiError::from_code("UNAUTHORIZED", codes::FAILED_TO_GET_SESSION).into());
		};
		let fresh = SessionWithUser { session: updated.clone(), user: found.user.clone() };
		ctx.set_session_cookie(&fresh, Some(false), CookieAttributes { max_age: Some(cfg.expires_in), ..Default::default() }).await?;
		return Ok(session_reply(ctx, &updated, &found.user, None));
	}
	ctx.set_cookie_cache(&found, dont_remember.is_some()).await?;
	Ok(session_reply(ctx, &found.session, &found.user, None))
}

// ---- middleware --------------------------------------------------------------

pub fn session_middleware(ctx: &mut Ctx) -> crate::runtime::BoxFuture<'_, Result<()>> {
	boxed(async move {
		let s = ctx.session_from_ctx(false, false).await?;
		if s.is_none() {
			return Err(unauthorized());
		}
		Ok(())
	})
}

pub fn sensitive_session_middleware(ctx: &mut Ctx) -> crate::runtime::BoxFuture<'_, Result<()>> {
	boxed(async move {
		let s = ctx.authoritative_session().await?;
		if s.is_none() {
			return Err(unauthorized());
		}
		Ok(())
	})
}

pub fn request_only_session_middleware(ctx: &mut Ctx) -> crate::runtime::BoxFuture<'_, Result<()>> {
	boxed(async move {
		let s = ctx.session_from_ctx(false, false).await?;
		if s.is_none() && (ctx.request.is_some() || ctx.headers.is_some()) {
			return Err(unauthorized());
		}
		Ok(())
	})
}

pub fn fresh_session_middleware(ctx: &mut Ctx) -> crate::runtime::BoxFuture<'_, Result<()>> {
	boxed(async move {
		let Some(s) = ctx.session_from_ctx(false, false).await? else { return Err(unauthorized()) };
		let fresh_age = ctx.auth.session_config.fresh_age;
		if fresh_age != 0 {
			let created = s.session.get("createdAt").and_then(time::to_ms).unwrap_or(0);
			if runtime::now_ms() - created >= fresh_age * 1000 {
				return Err(ApiError::from_code("FORBIDDEN", codes::SESSION_NOT_FRESH).into());
			}
		}
		Ok(())
	})
}

// ---- endpoints ---------------------------------------------------------------

pub fn list_sessions_endpoint() -> Endpoint {
	Endpoint {
		operation_id: Some("listUserSessions"),
		middleware: &[fresh_session_middleware],
		require_headers: true,
		openapi: Some(|| crate::api::openapi::metadata("core", "listSessions")),
		..Endpoint::new("listSessions", "/list-sessions", &["GET"], |ctx| {
			boxed(async move {
				let scope = ctx.scope().clone();
				let user_id = str_field(&ctx.current_session().user, "id").unwrap_or_default().to_string();
				let sessions = match ctx.internal().list_sessions(&scope, &user_id, true).await {
					Ok(s) => s,
					Err(e) => {
						ctx.auth.logger.error_with("", &e);
						return Err(ApiError::new("INTERNAL_SERVER_ERROR", None).into());
					}
				};
				let now = runtime::now_ms();
				let active: Vec<Value> = sessions
					.iter()
					.filter(|s| s.get("expiresAt").and_then(time::to_ms).is_some_and(|e| e > now))
					.map(|s| Value::Object(ctx.auth.schema.filter_output("session", s)))
					.collect();
				ctx.json(Value::Array(active))
			})
		})
	}
}

fn internal_error() -> crate::error::Error {
	ApiError::from_code("INTERNAL_SERVER_ERROR", codes::INTERNAL_SERVER_ERROR).into()
}

pub fn revoke_session_endpoint() -> Endpoint {
	Endpoint {
		body: Some(|| v::object(vec![("token", v::describe(v::string(), "The token to revoke"))])),
		middleware: &[sensitive_session_middleware],
		require_headers: true,
		openapi: Some(|| crate::api::openapi::metadata("core", "revokeSession")),
		..Endpoint::new("revokeSession", "/revoke-session", &["POST"], |ctx| {
			boxed(async move {
				let token = ctx.body_str("token").unwrap_or_default().to_string();
				let scope = ctx.scope().clone();
				let current = ctx.current_session().clone();
				let found = ctx.internal().find_session(&scope, &token).await?;
				let user_id = str_field(&current.user, "id");
				if found.as_ref().and_then(|s| str_field(&s.session, "userId")) == user_id
					&& found.is_some()
					&& let Err(e) = ctx.internal().delete_session(&scope, &token).await
				{
					ctx.auth.logger.error_with("", &e);
					return Err(internal_error());
				}
				if str_field(&current.session, "token") == Some(token.as_str()) {
					ctx.delete_session_cookie(false)?;
				}
				ctx.json(json!({ "status": true }))
			})
		})
	}
}

pub fn revoke_sessions_endpoint() -> Endpoint {
	Endpoint {
		middleware: &[sensitive_session_middleware],
		require_headers: true,
		openapi: Some(|| crate::api::openapi::metadata("core", "revokeSessions")),
		..Endpoint::new("revokeSessions", "/revoke-sessions", &["POST"], |ctx| {
			boxed(async move {
				let scope = ctx.scope().clone();
				let user_id = str_field(&ctx.current_session().user, "id").unwrap_or_default().to_string();
				if let Err(e) = ctx.internal().delete_user_sessions(&scope, &user_id).await {
					ctx.auth.logger.error_with("", &e);
					return Err(internal_error());
				}
				ctx.delete_session_cookie(false)?;
				ctx.json(json!({ "status": true }))
			})
		})
	}
}

pub fn revoke_other_sessions_endpoint() -> Endpoint {
	Endpoint {
		middleware: &[sensitive_session_middleware],
		require_headers: true,
		openapi: Some(|| crate::api::openapi::metadata("core", "revokeOtherSessions")),
		..Endpoint::new("revokeOtherSessions", "/revoke-other-sessions", &["POST"], |ctx| {
			boxed(async move {
				let scope = ctx.scope().clone();
				let current = ctx.current_session().clone();
				let user_id = str_field(&current.user, "id").unwrap_or_default().to_string();
				let sessions = ctx.internal().list_sessions(&scope, &user_id, false).await?;
				let now = runtime::now_ms();
				let current_token = str_field(&current.session, "token").unwrap_or_default().to_string();
				for s in sessions {
					let active = s.get("expiresAt").and_then(time::to_ms).is_some_and(|e| e > now);
					let token = str_field(&s, "token").unwrap_or_default().to_string();
					if active && token != current_token {
						ctx.internal().delete_session(&scope, &token).await?;
					}
				}
				ctx.json(json!({ "status": true }))
			})
		})
	}
}

pub fn update_session_endpoint() -> Endpoint {
	Endpoint {
		operation_id: Some("updateSession"),
		body: Some(|| v::keyed_record(v::describe(v::string(), "Field name must be a string"), v::any())),
		middleware: &[session_middleware],
		openapi: Some(|| crate::api::openapi::metadata("core", "updateSession")),
		..Endpoint::new("updateSession", "/update-session", &["POST"], |ctx| boxed(update_session(ctx)))
	}
}

async fn update_session(ctx: &mut Ctx) -> Result<Reply> {
	let Value::Object(body) = ctx.body.clone() else {
		return Err(ApiError::from_code("BAD_REQUEST", codes::BODY_MUST_BE_AN_OBJECT).into());
	};
	let session = ctx.current_session().clone();
	let fields = ctx.auth.schema.input_fields("session");
	let additional = crate::db::schema::parse_input(&body, &fields, crate::db::schema::Action::Update).await?;
	if additional.is_empty() {
		return Err(ApiError::msg("BAD_REQUEST", "No fields to update").into());
	}
	let mut update = additional.clone();
	update.insert("updatedAt".into(), json!(time::now_iso()));
	let scope = ctx.scope().clone();
	let token = str_field(&session.session, "token").unwrap_or_default().to_string();
	let updated = ctx.internal().update_session(&scope, &token, update.clone()).await?;
	if updated.is_none() && ctx.auth.stateful {
		ctx.delete_session_cookie(false)?;
		return Err(ApiError::from_code("UNAUTHORIZED", codes::FAILED_TO_GET_SESSION).into());
	}
	let new_session = updated.unwrap_or_else(|| {
		let mut s = session.session.clone();
		s.extend(update);
		s
	});
	ctx.set_session_cookie(&SessionWithUser { session: new_session.clone(), user: session.user }, None, CookieAttributes::default()).await?;
	ctx.json(json!({ "session": ctx.auth.schema.filter_output("session", &new_session) }))
}
