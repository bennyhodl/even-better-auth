//! The multi-session plugin: several signed-in accounts in one browser. Each
//! session also gets a signed `<session cookie>_multi-<token>` cookie; the
//! endpoints list them, switch the active one, and revoke one.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Hook, HookResult, Matcher, Plugin};
use crate::api::session::session_middleware;
use crate::api::{Ctx, Endpoint, Reply};
use crate::cookies::{self, AuthCookie};
use crate::db::{SessionWithUser, str_field};
use crate::error::{ApiError, Result};
use crate::options::{CookieAttributes, PluginOptions};
use crate::runtime::boxed;
use crate::validation as v;

crate::error::error_codes! {
	/// `MULTI_SESSION_ERROR_CODES` upstream.
	INVALID_SESSION_TOKEN = "Invalid session token",
}

const SECURE_COOKIE_PREFIX: &str = "__Secure-";

/// `multiSession({ ... })`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Options {
	/// How many sessions one browser may hold. Default 5.
	pub maximum_sessions: usize,
}

impl Default for Options {
	fn default() -> Self {
		Options { maximum_sessions: 5 }
	}
}

impl From<Options> for PluginOptions {
	fn from(o: Options) -> PluginOptions {
		let mut rest = indexmap::IndexMap::new();
		rest.insert("options".into(), serde_json::to_value(o).expect("options serialize"));
		PluginOptions { id: "multi-session".into(), rest, ..Default::default() }
	}
}

pub struct MultiSession {
	options: Options,
}

impl MultiSession {
	pub fn new(p: &PluginOptions) -> Self {
		let options = p.rest.get("options").and_then(|o| serde_json::from_value(o.clone()).ok()).unwrap_or_default();
		MultiSession { options }
	}
}

fn is_multi_session_cookie(key: &str) -> bool {
	key.contains("_multi-")
}

fn multi_cookie_name(ctx: &Ctx, token: &str) -> String {
	format!("{}_multi-{}", ctx.auth.cookies.session_token.name, token.to_lowercase())
}

/// The request's multi-session cookie names.
fn multi_cookie_keys(ctx: &Ctx) -> Vec<String> {
	cookies::parse_cookies(ctx.header("cookie").unwrap_or_default()).into_keys().filter(|k| is_multi_session_cookie(k)).collect()
}

/// The tokens the request's multi-session cookies carry, verified.
fn multi_session_tokens(ctx: &mut Ctx) -> Vec<String> {
	multi_cookie_keys(ctx).iter().filter_map(|k| ctx.signed_cookie(k)).collect()
}

fn expires_after_now(s: &SessionWithUser) -> bool {
	s.session.get("expiresAt").and_then(crate::time::to_ms).is_some_and(|e| e > crate::runtime::now_ms())
}

fn output(ctx: &Ctx, s: &SessionWithUser) -> Value {
	json!({
		"session": ctx.auth.schema.filter_output("session", &s.session),
		"user": ctx.auth.schema.filter_output("user", &s.user),
	})
}

fn invalid_token() -> crate::error::Error {
	ApiError::from_code("UNAUTHORIZED", codes::INVALID_SESSION_TOKEN).into()
}

fn session_token_cookie(ctx: &Ctx, name: String) -> AuthCookie {
	AuthCookie { name, attributes: ctx.auth.cookies.session_token.attributes.clone() }
}

async fn list_device_sessions(ctx: &mut Ctx) -> Result<Reply> {
	if ctx.header("cookie").is_none() {
		return ctx.json(json!([]));
	}
	let tokens = multi_session_tokens(ctx);
	if tokens.is_empty() {
		return ctx.json(json!([]));
	}
	let scope = ctx.scope().clone();
	let sessions = ctx.internal().find_sessions(&scope, &tokens, true).await?;
	let mut unique: Vec<SessionWithUser> = vec![];
	for s in sessions.into_iter().filter(expires_after_now) {
		if !unique.iter().any(|u| str_field(&u.user, "id") == str_field(&s.user, "id")) {
			unique.push(s);
		}
	}
	ctx.json(Value::Array(unique.iter().map(|s| output(ctx, s)).collect()))
}

async fn set_active_session(ctx: &mut Ctx) -> Result<Reply> {
	let token = ctx.body_str("sessionToken").unwrap_or_default().to_string();
	let name = multi_cookie_name(ctx, &token);
	let Some(cookie) = ctx.signed_cookie(&name) else { return Err(invalid_token()) };
	// The signed value is the token to act on: the signature covers the
	// value, not the name.
	let scope = ctx.scope().clone();
	let session = ctx.internal().find_session(&scope, &cookie).await?;
	let Some(session) = session.filter(|s| s.session.get("expiresAt").and_then(crate::time::to_ms).is_none_or(|e| e >= crate::runtime::now_ms()))
	else {
		let cookie = session_token_cookie(ctx, name);
		ctx.expire_cookie(&cookie)?;
		return Err(invalid_token());
	};
	ctx.set_session_cookie(&session, None, CookieAttributes::default()).await?;
	let out = output(ctx, &session);
	ctx.json(out)
}

async fn revoke_device_session(ctx: &mut Ctx) -> Result<Reply> {
	let token = ctx.body_str("sessionToken").unwrap_or_default().to_string();
	let name = multi_cookie_name(ctx, &token);
	let Some(cookie) = ctx.signed_cookie(&name) else { return Err(invalid_token()) };
	let scope = ctx.scope().clone();
	ctx.internal().delete_session(&scope, &cookie).await?;
	let expired = session_token_cookie(ctx, name);
	ctx.expire_cookie(&expired)?;
	let is_active = ctx.session.as_ref().is_some_and(|s| str_field(&s.session, "token") == Some(cookie.as_str()));
	if !is_active {
		return ctx.json(json!({ "status": true }));
	}
	let tokens = if ctx.header("cookie").is_some() { multi_session_tokens(ctx) } else { vec![] };
	let next = if tokens.is_empty() { None } else { ctx.internal().find_sessions(&scope, &tokens, false).await?.into_iter().find(expires_after_now) };
	match next {
		Some(s) => ctx.set_session_cookie(&s, None, CookieAttributes::default()).await?,
		None => ctx.delete_session_cookie(false)?,
	}
	ctx.json(json!({ "status": true }))
}

/// Gives a new session its multi-session cookie, replacing the user's
/// other ones, up to the maximum.
async fn track_new_session(ctx: &mut Ctx, maximum: usize) -> HookResult {
	let set_cookies = ctx.pending_set_cookies();
	if set_cookies.is_empty() {
		return Ok(None);
	}
	let Some(new_session) = ctx.new_session.clone() else { return Ok(None) };
	let config = ctx.auth.cookies.session_token.clone();
	let token = str_field(&new_session.session, "token").unwrap_or_default().to_string();
	let name = multi_cookie_name(ctx, &token);
	let cookie_string = set_cookies.join(", ");
	let request_cookies = cookies::parse_cookies(ctx.header("cookie").unwrap_or_default());
	if cookies::parse_set_cookie_header(&cookie_string).contains_key(&name) || request_cookies.contains_key(&name) {
		return Ok(None);
	}
	let keys: Vec<String> = request_cookies.into_keys().filter(|k| is_multi_session_cookie(k)).collect();
	let scope = ctx.scope().clone();
	let user_id = str_field(&new_session.user, "id").map(String::from);
	let mut to_delete = vec![];
	for key in &keys {
		let Some(t) = ctx.signed_cookie(key) else { continue };
		let session = ctx.internal().find_session(&scope, &t).await?;
		if session.is_some_and(|s| str_field(&s.user, "id").map(String::from) == user_id) {
			to_delete.push(t);
			ctx.set_cookie(key, "", &CookieAttributes { max_age: Some(0), ..config.attributes.clone() })?;
		}
	}
	if !to_delete.is_empty() {
		ctx.internal().delete_sessions(&scope, &to_delete).await?;
	}
	let count = keys.len() - to_delete.len() + usize::from(cookie_string.contains(&config.name));
	if count > maximum {
		return Ok(None);
	}
	ctx.set_signed_cookie(&name, &token, &config.attributes)?;
	Ok(None)
}

/// On sign-out, ends every session the browser holds.
async fn sign_out_all(ctx: &mut Ctx) -> HookResult {
	if ctx.header("cookie").is_none() {
		return Ok(None);
	}
	let mut verified = vec![];
	for key in multi_cookie_keys(ctx) {
		if let Some(t) = ctx.signed_cookie(&key) {
			let name = key.to_lowercase().replace(&SECURE_COOKIE_PREFIX.to_lowercase(), SECURE_COOKIE_PREFIX);
			let cookie = session_token_cookie(ctx, name);
			ctx.expire_cookie(&cookie)?;
			verified.push(t);
		}
	}
	if !verified.is_empty() {
		let scope = ctx.scope().clone();
		ctx.internal().delete_sessions(&scope, &verified).await?;
	}
	Ok(None)
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for MultiSession {
	fn id(&self) -> &str {
		"multi-session"
	}

	fn endpoints(&self) -> Vec<Endpoint> {
		vec![
			Endpoint {
				require_headers: true,
				..Endpoint::new("listDeviceSessions", "/multi-session/list-device-sessions", &["GET"], |ctx| boxed(list_device_sessions(ctx)))
			},
			Endpoint {
				require_headers: true,
				body: Some(|| v::object(vec![("sessionToken", v::describe(v::string(), "The session token to set as active"))])),
				openapi: Some(|| crate::api::openapi::metadata("multi-session", "setActiveSession")),
				..Endpoint::new("setActiveSession", "/multi-session/set-active", &["POST"], |ctx| boxed(set_active_session(ctx)))
			},
			Endpoint {
				require_headers: true,
				body: Some(|| v::object(vec![("sessionToken", v::describe(v::string(), "The session token to revoke"))])),
				middleware: &[session_middleware],
				openapi: Some(|| crate::api::openapi::metadata("multi-session", "revokeDeviceSession")),
				..Endpoint::new("revokeDeviceSession", "/multi-session/revoke", &["POST"], |ctx| boxed(revoke_device_session(ctx)))
			},
		]
	}

	fn after(&self) -> Vec<Hook> {
		let maximum = self.options.maximum_sessions;
		vec![
			Hook { matcher: Matcher::Always, handler: Arc::new(move |ctx| boxed(track_new_session(ctx, maximum))) },
			Hook { matcher: Matcher::Native(|ctx| ctx.path == "/sign-out"), handler: Arc::new(|ctx| boxed(sign_out_all(ctx))) },
		]
	}
}
