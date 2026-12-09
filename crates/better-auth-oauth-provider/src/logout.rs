//! Logout, `logout.ts` upstream: RP-Initiated Logout (`/oauth2/end-session`)
//! with its confirmation step, and what ending a session does for the
//! clients that hold tokens in it: revocation, and a Back-Channel Logout
//! Token to each that registered for one.

use better_auth::api::{Ctx, RawResponse, Reply};
use better_auth::context::AuthContext;
use better_auth::db::{FindMany, Operator, Record, Scope, Where};
use better_auth::hooks::{HookPoint, Model, Op, RawHooks, UserEvent, Write};
use better_auth::http_client::{Body, FetchRequest, FetchResult};
use better_auth::options::CookieAttributes;
use better_auth::plugins::jwt::{self, KeyOverrides, Keys, SignRequest};
use better_auth::runtime::{BoxFuture, boxed};
use better_auth::{ApiError, Error, Result};
use http::HeaderMap;
use serde_json::{Map, Value, json};

use crate::OAuthProvider;
use crate::authorize::{accepted_issuers, handle_redirect};
use crate::schema::{ACCESS_TOKEN, CLIENT, REFRESH_TOKEN};
use crate::utils::{decrypt_stored_client_secret, get_client, is_redirect_uri_transport_allowed, own_jwks, resolve_subject_identifier, str_list};
use crate::zod::INSECURE_REDIRECT_URI_MESSAGE;

const BACKCHANNEL_LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";
const LOGOUT_TOKEN_TYPE: &str = "logout+jwt";
/// At most two minutes, to limit replay (Back-Channel Logout §4).
const LOGOUT_TOKEN_LIFETIME_SECONDS: i64 = 120;
/// A slow client must not hold up the user's logout; one attempt (§2.5).
const BACKCHANNEL_DISPATCH_TIMEOUT_MS: u64 = 5_000;
const CONFIRMATION_TTL_SECONDS: i64 = 5 * 60;
const CONFIRMATION_COOKIE_SUFFIX: &str = ".oauth_logout_confirmation";

/// A client to send a Logout Token to.
#[derive(Debug, Clone)]
struct Target {
	client: Record,
	sub: String,
}

/// `BackchannelLogoutPlan`: what ending a session revokes and notifies,
/// read before the session goes (its tokens' `sessionId` is cleared with
/// it) and applied after the deletion succeeded.
#[derive(Debug, Clone)]
pub struct LogoutPlan {
	access_token_ids: Vec<Value>,
	refresh_token_ids: Vec<Value>,
	session_id: String,
	targets: Vec<Target>,
}

/// `prepareBackchannelLogoutPlan`: the session's unrevoked access tokens
/// and its refresh tokens without `offline_access` (§2.7), and the clients
/// with a `backchannel_logout_uri`. Reads only: a later hook may still
/// veto the deletion.
async fn prepare_plan(auth: &AuthContext, provider: &OAuthProvider, scope: &Scope, session_id: &str, user_id: &str) -> Option<LogoutPlan> {
	if user_id.is_empty() {
		return None;
	}
	let planned = async {
		let db = scope.adapter();
		let by_session = || FindMany { r#where: vec![Where::eq("sessionId", session_id)], ..Default::default() };
		let access = db.find_many(FindMany { model: ACCESS_TOKEN.into(), ..by_session() }).await?;
		let refresh = db.find_many(FindMany { model: REFRESH_TOKEN.into(), ..by_session() }).await?;
		let mut client_ids: Vec<String> = vec![];
		for token in access.iter().chain(&refresh) {
			if let Some(id) = token.get("clientId").and_then(Value::as_str)
				&& !client_ids.iter().any(|c| c == id)
			{
				client_ids.push(id.to_string());
			}
		}
		if client_ids.is_empty() {
			return Ok::<_, Error>(None);
		}
		let clients = db
			.find_many(FindMany { model: CLIENT.into(), r#where: vec![Where::op("clientId", Operator::In, json!(client_ids))], ..Default::default() })
			.await?;
		let revoked = |t: &Record| t.get("revoked").is_some_and(better_auth::db::schema::truthy);
		let access_token_ids = access.iter().filter(|t| !revoked(t)).filter_map(|t| t.get("id").cloned()).collect();
		let refresh_token_ids = refresh
			.iter()
			.filter(|t| !revoked(t) && !str_list(t.get("scopes")).iter().any(|s| s == "offline_access"))
			.filter_map(|t| t.get("id").cloned())
			.collect();
		// Logout Tokens are signed with the JWT plugin's keys.
		let mut targets = vec![];
		if !provider.options().disable_jwt_plugin {
			for client in clients {
				let eligible = client.get("backchannelLogoutUri").is_some_and(better_auth::db::schema::truthy)
					&& !client.get("disabled").is_some_and(better_auth::db::schema::truthy);
				if !eligible {
					continue;
				}
				match resolve_subject_identifier(user_id, &client, provider) {
					Ok(sub) => targets.push(Target { client, sub }),
					Err(e) => auth.logger.warn(&format!(
						"back-channel logout: unable to resolve subject for client {}: {e}",
						client.get("clientId").map(better_auth::js::string).unwrap_or_default()
					)),
				}
			}
		}
		Ok(Some(LogoutPlan { access_token_ids, refresh_token_ids, session_id: session_id.to_string(), targets }))
	};
	match planned.await {
		Ok(plan) => plan,
		Err(e) => {
			auth.logger.error_with("back-channel logout planning failed", e);
			None
		}
	}
}

/// `applyBackchannelLogoutPlan`: revokes the tokens, then notifies the
/// clients. Every failure is logged; none fails the logout.
async fn apply_plan(auth: &AuthContext, scope: &Scope, plan: LogoutPlan) {
	let revoked_at = better_auth::time::now_iso();
	let db = scope.adapter();
	for (model, ids) in [(ACCESS_TOKEN, &plan.access_token_ids), (REFRESH_TOKEN, &plan.refresh_token_ids)] {
		if ids.is_empty() {
			continue;
		}
		let mut update = Map::new();
		update.insert("revoked".into(), json!(revoked_at));
		if let Err(e) = db.update_many(model, &[Where::op("id", Operator::In, json!(ids))], update).await {
			auth.logger.error_with("back-channel logout: token revocation update failed", e);
		}
	}
	if !plan.targets.is_empty() {
		deliver_logout_tokens(auth, scope, &plan).await;
	}
}

/// `deliverBackchannelLogoutTokens`: a Logout Token (§2.4) to each target,
/// signed with the ID token key, posted once.
async fn deliver_logout_tokens(auth: &AuthContext, scope: &Scope, plan: &LogoutPlan) {
	let Some(config) = jwt::config(auth) else { return };
	let keys = Keys { auth, scope, config };
	let issuer = config.options.jwt.issuer.clone().unwrap_or_else(|| auth.base_url.clone());
	let iat = better_auth::runtime::now_ms().div_euclid(1000);
	let key = if config.options.sign.is_some() {
		None
	} else {
		match jwt::resolve_signing_key(&keys, &KeyOverrides::default()).await {
			Ok(key) => key,
			Err(e) => {
				auth.logger.warn(&format!("back-channel logout: no signing key: {e}"));
				return;
			}
		}
	};
	for Target { client, sub } in &plan.targets {
		let client_id = client.get("clientId").map(better_auth::js::string).unwrap_or_default();
		let uri = client.get("backchannelLogoutUri").map(better_auth::js::string).unwrap_or_default();
		let jti = better_auth::id::random_string(32, b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
		let claims = json!({
			"iss": issuer,
			"aud": client_id,
			"sub": sub,
			"sid": plan.session_id,
			"iat": iat,
			"exp": iat + LOGOUT_TOKEN_LIFETIME_SECONDS,
			"jti": jti,
			"events": { BACKCHANNEL_LOGOUT_EVENT: {} },
		});
		let mut header = Map::new();
		header.insert("typ".into(), json!(LOGOUT_TOKEN_TYPE));
		let request = SignRequest { payload: claims.as_object().cloned().unwrap_or_default(), header, key: key.clone(), ..Default::default() };
		let token = match jwt::sign_jwt(&keys, request).await {
			Ok(token) => token,
			Err(e) => {
				auth.logger.warn(&format!("back-channel logout to client {client_id} failed: {e}"));
				continue;
			}
		};
		let request = FetchRequest {
			manual_redirects: true,
			timeout_ms: Some(BACKCHANNEL_DISPATCH_TIMEOUT_MS),
			plain_fetch: true,
			..FetchRequest::post(&uri, Body::form(&[("logout_token", &token)]))
				.header("content-type", "application/x-www-form-urlencoded")
				.header("accept", "application/json")
		};
		match auth.http.fetch(request).await {
			Ok(FetchResult::Data(_)) => {}
			Ok(FetchResult::Error { status, .. }) | Ok(FetchResult::Redirect { status, .. }) => {
				if status != 200 && status != 204 {
					auth.logger.warn(&format!("back-channel logout to client {client_id} returned {status}"));
				}
			}
			Err(e) => auth.logger.warn(&format!("back-channel logout to client {client_id} failed: {e}")),
		}
	}
}

/// The provider's session hooks: a session's end plans its logout before
/// the row goes and applies it after.
pub struct SessionLogoutHooks;

impl RawHooks for SessionLogoutHooks {
	fn handles(&self, point: HookPoint) -> bool {
		matches!(point, HookPoint::Before(Model::Session, Op::Delete) | HookPoint::After(Model::Session, Op::Delete))
	}

	fn before_write(&self, model: Model, op: Op, data: Record, scope: &Scope) -> BoxFuture<'static, Result<Write>> {
		let scope = scope.clone();
		boxed(async move {
			if (model, op) != (Model::Session, Op::Delete) || !scope.has_endpoint() {
				return Ok(Write::Continue);
			}
			let Some(auth) = scope.server().cloned() else { return Ok(Write::Continue) };
			let Some(provider) = better_auth::plugins::find::<OAuthProvider>(&auth) else { return Ok(Write::Continue) };
			let session_id = data.get("id").map(better_auth::js::string).unwrap_or_default();
			let user_id = data.get("userId").map(better_auth::js::string).unwrap_or_default();
			if let Some(plan) = prepare_plan(&auth, provider, &scope, &session_id, &user_id).await {
				provider.logout_plans().lock().unwrap().insert(session_id, plan);
			}
			Ok(Write::Continue)
		})
	}

	fn after_write(&self, model: Model, op: Op, value: Value, scope: &Scope) -> BoxFuture<'static, Result<()>> {
		let scope = scope.clone();
		boxed(async move {
			if (model, op) != (Model::Session, Op::Delete) || !scope.has_endpoint() {
				return Ok(());
			}
			let Some(auth) = scope.server().cloned() else { return Ok(()) };
			let Some(provider) = better_auth::plugins::find::<OAuthProvider>(&auth) else { return Ok(()) };
			let session_id = value.get("id").map(better_auth::js::string).unwrap_or_default();
			let plan = provider.logout_plans().lock().unwrap().remove(&session_id);
			if let Some(plan) = plan {
				apply_plan(&auth, &scope, plan).await;
			}
			Ok(())
		})
	}

	fn user_event(&self, _event: UserEvent, _arg: Value, _request: Value) -> BoxFuture<'static, Result<()>> {
		boxed(async { Ok(()) })
	}

	fn validate_user_info(&self, _user: Value, _source: Value, _scope: &Scope) -> BoxFuture<'static, Result<Value>> {
		boxed(async { Ok(Value::Null) })
	}
}

// ---- RP-Initiated Logout ----------------------------------------------------

/// The logout request's parameters, from the query and the body.
#[derive(Debug, Clone, Default)]
struct LogoutRequest {
	id_token_hint: Option<String>,
	client_id: Option<String>,
	post_logout_redirect_uri: Option<String>,
	state: Option<String>,
}

/// The signed, short-lived state of a pending confirmation.
#[derive(Debug, Clone, Default)]
struct Confirmation {
	session_id: Option<String>,
	client_id: Option<String>,
	post_logout_redirect_uri: Option<String>,
	state: Option<String>,
	redirect_invalid: bool,
}

fn escape_html(value: &str) -> String {
	value.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

/// `isBrowserNavigation`: a page load, not a `fetch` or an API call.
fn is_browser_navigation(ctx: &Ctx) -> bool {
	let headers = ctx.request.as_ref().map(|r| &r.headers).or(ctx.headers.as_ref());
	let Some(headers) = headers else { return false };
	let get = |k: &str| headers.get(k).and_then(|v| v.to_str().ok()).unwrap_or_default();
	if get("sec-fetch-mode") == "cors" {
		return false;
	}
	let accept = get("accept");
	get("sec-fetch-mode") == "navigate" || accept.contains("text/html") || accept.contains("application/xhtml+xml")
}

fn page(title: &str, body: &str, status: u16) -> Reply {
	let mut headers = HeaderMap::new();
	for (k, v) in [
		("cache-control", "no-store"),
		("content-security-policy", "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
		("content-type", "text/html; charset=utf-8"),
		("pragma", "no-cache"),
		("x-content-type-options", "nosniff"),
	] {
		headers.insert(k, v.parse().unwrap());
	}
	let html = format!("<!doctype html><html><head><meta charset=\"utf-8\"><title>{}</title></head><body>{body}</body></html>", escape_html(title));
	Reply::Response(RawResponse::new(status, headers, html.into_bytes()))
}

fn confirmation_path(ctx: &Ctx) -> String {
	format!("{}/oauth2/end-session/confirm", ctx.auth.base_url.trim_end_matches('/'))
}

fn confirmation_page(ctx: &Ctx) -> Reply {
	let action = escape_html(&confirmation_path(ctx));
	page(
		"Confirm logout",
		&format!(
			"<main><h1>Confirm logout</h1><p>Do you want to log out of this account?</p><form method=\"post\" data-oidc-logout-confirmation action=\"{action}\"><button type=\"submit\" name=\"action\" value=\"confirm\">Confirm logout</button></form></main>"
		),
		200,
	)
}

fn success_page(note: Option<&str>) -> Reply {
	let message = match note {
		Some(note) => format!("Logged out. {}", escape_html(note)),
		None => "Logged out.".into(),
	};
	page("Logged out", &format!("<main><p data-oidc-logout-state=\"logged-out\">{message}</p></main>"), 200)
}

const UNREGISTERED_REDIRECT: &str = "The requested post-logout redirect was not registered.";

/// `logoutProtocolError`: an error page for a navigation, the OAuth error
/// for anything else.
fn protocol_error(ctx: &Ctx, status: &'static str, error: &str, description: &str) -> Result<Reply> {
	if is_browser_navigation(ctx) {
		let code = match status {
			"BAD_REQUEST" => 400,
			"UNAUTHORIZED" => 401,
			_ => 500,
		};
		return Ok(page(
			"Logout error",
			&format!("<main><h1>Logout error</h1><p data-oidc-logout-state=\"error\">{}</p></main>", escape_html(description)),
			code,
		));
	}
	Err(ApiError::new(status, Some(json!({ "error": error, "error_description": description }))).into())
}

fn server_error(description: &str) -> Error {
	ApiError::new("INTERNAL_SERVER_ERROR", Some(json!({ "error": "server_error", "error_description": description }))).into()
}

fn confirmation_cookie_name(ctx: &Ctx) -> String {
	format!("{}{CONFIRMATION_COOKIE_SUFFIX}", ctx.auth.cookies.session_token.name)
}

fn confirmation_cookie_attributes(ctx: &Ctx, max_age: i64) -> CookieAttributes {
	let path = url::Url::parse(&confirmation_path(ctx)).map(|u| u.path().to_string()).unwrap_or_else(|_| "/oauth2/end-session/confirm".into());
	CookieAttributes {
		http_only: Some(true),
		max_age: Some(max_age),
		path: Some(path),
		same_site: Some("lax".into()),
		..ctx.auth.cookies.session_token.attributes.clone()
	}
}

fn set_confirmation(ctx: &mut Ctx, session_id: Option<&str>, confirmation: &Confirmation) -> Result<()> {
	let mut state = Map::new();
	if let Some(id) = session_id {
		state.insert("sessionId".into(), json!(id));
	}
	if let Some(v) = &confirmation.client_id {
		state.insert("clientId".into(), json!(v));
	}
	if let Some(v) = &confirmation.post_logout_redirect_uri {
		state.insert("postLogoutRedirectUri".into(), json!(v));
	}
	if let Some(v) = &confirmation.state {
		state.insert("state".into(), json!(v));
	}
	if confirmation.redirect_invalid {
		state.insert("redirectInvalid".into(), json!(true));
	}
	state.insert("expiresAt".into(), json!(better_auth::runtime::now_ms() + CONFIRMATION_TTL_SECONDS * 1000));
	let name = confirmation_cookie_name(ctx);
	let attributes = confirmation_cookie_attributes(ctx, CONFIRMATION_TTL_SECONDS);
	ctx.set_signed_cookie(&name, &Value::Object(state).to_string(), &attributes)?;
	Ok(())
}

/// The pending confirmation, signed by this server and well formed.
fn get_confirmation(ctx: &mut Ctx) -> Option<(Confirmation, f64)> {
	let name = confirmation_cookie_name(ctx);
	let raw = ctx.signed_cookie(&name)?;
	let record: Map<String, Value> = serde_json::from_str::<Value>(&raw).ok()?.as_object().cloned()?;
	let non_empty = |k: &str| match record.get(k) {
		None => Some(None),
		Some(Value::String(s)) if !s.is_empty() => Some(Some(s.clone())),
		_ => None,
	};
	let session_id = non_empty("sessionId")?;
	let client_id = non_empty("clientId")?;
	let post_logout_redirect_uri = non_empty("postLogoutRedirectUri")?;
	let state = match record.get("state") {
		None => None,
		Some(Value::String(s)) => Some(s.clone()),
		_ => return None,
	};
	let redirect_invalid = match record.get("redirectInvalid") {
		None => false,
		Some(Value::Bool(b)) => *b,
		_ => return None,
	};
	if post_logout_redirect_uri.is_some() && client_id.is_none() {
		return None;
	}
	let expires_at = record.get("expiresAt").and_then(Value::as_f64).filter(|n| n.is_finite())?;
	Some((Confirmation { session_id, client_id, post_logout_redirect_uri, state, redirect_invalid }, expires_at))
}

fn clear_confirmation(ctx: &mut Ctx) -> Result<()> {
	let name = confirmation_cookie_name(ctx);
	let attributes = confirmation_cookie_attributes(ctx, 0);
	ctx.set_cookie(&name, "", &attributes)?;
	Ok(())
}

/// The browser's own session, from its signed session cookie.
async fn current_session(ctx: &mut Ctx) -> Result<Option<Record>> {
	let name = ctx.auth.cookies.session_token.name.clone();
	let Some(token) = ctx.signed_cookie(&name).filter(|t| !t.is_empty()) else { return Ok(None) };
	let scope = ctx.scope().clone();
	match ctx.internal().find_session(&scope, &token).await {
		Ok(found) => Ok(found.map(|s| s.session)),
		Err(e) => {
			ctx.auth.logger.error_with("Failed to read the current logout session", e);
			Err(server_error("Unable to read the current session"))
		}
	}
}

async fn delete_session(ctx: &Ctx, session: &Record) -> Result<()> {
	let Some(token) = session.get("token").and_then(Value::as_str).filter(|t| !t.is_empty()) else {
		return Err(server_error("Unable to complete logout"));
	};
	let scope = ctx.scope().clone();
	ctx.internal().delete_session(&scope, token).await.map_err(|e| {
		ctx.auth.logger.error_with("Failed to delete the logout session", e);
		server_error("Unable to complete logout")
	})
}

async fn logout_client(ctx: &mut Ctx, provider: &OAuthProvider, client_id: &str) -> Result<Option<Record>> {
	get_client(ctx, provider, client_id).await.map_err(|e| {
		ctx.auth.logger.error_with("Failed to resolve the logout client", e);
		server_error("Unable to resolve the logout client")
	})
}

fn audiences(aud: Option<&Value>) -> Vec<String> {
	match aud {
		Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(String::from).collect(),
		Some(Value::String(s)) => vec![s.clone()],
		_ => vec![],
	}
}

/// The client an unverified hint names: its `aud`, else its `azp`, else a
/// lone audience. At most one is looked up before the signature is checked.
async fn hint_client(ctx: &mut Ctx, provider: &OAuthProvider, hint: &str, client_id: Option<&str>) -> Result<Option<Record>> {
	if let Some(client_id) = client_id {
		return logout_client(ctx, provider, client_id).await;
	}
	let Some(payload) = better_auth::oauth2::decode_jwt(hint) else { return Ok(None) };
	let candidate = match payload.get("aud") {
		Some(Value::String(a)) if !a.is_empty() => Some(a.clone()),
		_ => payload.get("azp").and_then(Value::as_str).filter(|a| !a.is_empty()).map(String::from).or_else(|| {
			let auds = audiences(payload.get("aud"));
			(auds.len() == 1).then(|| auds[0].clone())
		}),
	};
	match candidate {
		Some(candidate) => logout_client(ctx, provider, &candidate).await,
		None => Ok(None),
	}
}

/// `verifyLogoutHint`: an ID token this server issued to `client`, with
/// `sid` and `sub`; its expiry does not matter.
async fn verify_hint(ctx: &Ctx, provider: &OAuthProvider, hint: &str, client: &Record) -> Option<Map<String, Value>> {
	let payload = if provider.options().disable_jwt_plugin {
		// Signed with the client secret (HS256 and kin).
		let stored = client.get("clientSecret").and_then(Value::as_str).filter(|s| !s.is_empty())?;
		let secret = decrypt_stored_client_secret(ctx, provider, stored).await.ok()?;
		let key = json!({ "kty": "oct", "k": better_auth::crypto::b64url_encode(secret.as_bytes()) });
		let alg = better_auth::jose::decode_header(hint)?.get("alg").and_then(Value::as_str).map(String::from)?;
		let parts: Vec<&str> = hint.split('.').collect();
		let [header, body, signature] = parts.as_slice() else { return None };
		let signature = better_auth::crypto::b64_decode_lenient(signature)?;
		if !alg.starts_with("HS") || !better_auth::oauth2::jwks::verify_with_jwk(&alg, &key, format!("{header}.{body}").as_bytes(), &signature) {
			return None;
		}
		better_auth::crypto::b64_decode_lenient(body)?
	} else {
		let jwks = own_jwks(ctx, hint).await.ok()?;
		better_auth::oauth2::jwks::compact_verify(hint, &jwks, &[]).ok()?.payload
	};
	let payload = serde_json::from_slice::<Value>(&payload).ok()?.as_object().cloned()?;
	let iss = payload.get("iss").and_then(Value::as_str)?;
	if !accepted_issuers(ctx, provider).iter().any(|i| i == iss) {
		return None;
	}
	let client_id = client.get("clientId").and_then(Value::as_str).unwrap_or_default();
	if !audiences(payload.get("aud")).iter().any(|a| a == client_id) {
		return None;
	}
	let present = |k: &str| payload.get(k).and_then(Value::as_str).is_some_and(|s| !s.is_empty());
	(present("sid") && present("sub")).then_some(payload)
}

/// The registered post-logout redirect, with `state`; `invalid` for one
/// the client did not register.
fn registered_redirect(client: &Record, requested: Option<&str>, state: Option<&str>) -> (Option<String>, bool) {
	let Some(requested) = requested else { return (None, false) };
	if !str_list(client.get("postLogoutRedirectUris")).iter().any(|u| u == requested) {
		return (None, true);
	}
	let Some(state) = state.filter(|s| !s.is_empty()) else { return (Some(requested.to_string()), false) };
	match url::Url::parse(requested) {
		Ok(mut url) => {
			better_auth::url::set_query_param(&mut url, "state", state);
			(Some(url.to_string()), false)
		}
		Err(_) => (None, true),
	}
}

fn confirmation_context(client: &Record, request: &LogoutRequest) -> Confirmation {
	let Some(uri) = &request.post_logout_redirect_uri else { return Confirmation::default() };
	let (_, invalid) = registered_redirect(client, Some(uri), request.state.as_deref());
	if invalid {
		return Confirmation { redirect_invalid: true, ..Default::default() };
	}
	Confirmation {
		client_id: client.get("clientId").and_then(Value::as_str).map(String::from),
		post_logout_redirect_uri: Some(uri.clone()),
		state: request.state.clone(),
		..Default::default()
	}
}

async fn confirmed_redirect(ctx: &mut Ctx, provider: &OAuthProvider, state: &Confirmation) -> Result<(Option<String>, bool)> {
	if state.redirect_invalid {
		return Ok((None, true));
	}
	let (Some(client_id), Some(uri)) = (&state.client_id, &state.post_logout_redirect_uri) else { return Ok((None, false)) };
	// The policy may have changed since the confirmation was issued.
	if !is_redirect_uri_transport_allowed(provider, uri, false).await {
		return Ok((None, true));
	}
	let client = logout_client(ctx, provider, client_id).await?;
	let usable = client.as_ref().is_some_and(|c| {
		!c.get("disabled").is_some_and(better_auth::db::schema::truthy) && c.get("enableEndSession").is_some_and(better_auth::db::schema::truthy)
	});
	match client.filter(|_| usable) {
		Some(client) => Ok(registered_redirect(&client, Some(uri), state.state.as_deref())),
		None => Ok((None, true)),
	}
}

async fn confirmation_required(ctx: &mut Ctx, session: Option<&Record>, confirmation: Confirmation) -> Result<Reply> {
	match session {
		None if is_browser_navigation(ctx) => {
			set_confirmation(ctx, None, &confirmation)?;
			Ok(confirmation_page(ctx))
		}
		None => protocol_error(ctx, "BAD_REQUEST", "invalid_request", "No active session is available for logout"),
		Some(_) if !is_browser_navigation(ctx) => {
			protocol_error(ctx, "BAD_REQUEST", "invalid_request", "User confirmation is required to complete logout")
		}
		Some(session) => {
			let id = session.get("id").map(better_auth::js::string);
			set_confirmation(ctx, id.as_deref(), &confirmation)?;
			Ok(confirmation_page(ctx))
		}
	}
}

/// The end of a logout: the redirect, a page for a navigation, else
/// nothing.
fn finish(ctx: &mut Ctx, redirect: (Option<String>, bool)) -> Result<Reply> {
	if let Some(uri) = redirect.0 {
		return handle_redirect(ctx, &uri);
	}
	if is_browser_navigation(ctx) {
		return Ok(success_page(redirect.1.then_some(UNREGISTERED_REDIRECT)));
	}
	ctx.json(Value::Null)
}

/// `POST /oauth2/end-session/confirm`: completes a confirmed logout, the
/// signed cookie its only context.
pub async fn end_session_confirmation_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let state = get_confirmation(ctx);
	let session = current_session(ctx).await?;
	let Some((state, _)) = state.filter(|(_, expires_at)| *expires_at > better_auth::runtime::now_ms() as f64) else {
		return protocol_error(ctx, "BAD_REQUEST", "invalid_request", "The logout confirmation is invalid or expired");
	};
	let redirect = confirmed_redirect(ctx, provider, &state).await?;
	let Some(session) = session else {
		clear_confirmation(ctx)?;
		if redirect.0.is_none() && !is_browser_navigation(ctx) {
			return protocol_error(ctx, "BAD_REQUEST", "invalid_request", "No active session is available for logout");
		}
		return finish(ctx, redirect);
	};
	if state.session_id.is_some() && state.session_id.as_deref() != session.get("id").and_then(Value::as_str) {
		return protocol_error(ctx, "BAD_REQUEST", "invalid_request", "The logout confirmation is invalid or expired");
	}
	delete_session(ctx, &session).await?;
	ctx.delete_session_cookie(false)?;
	clear_confirmation(ctx)?;
	finish(ctx, redirect)
}

/// `GET|POST /oauth2/end-session` (OIDC RP-Initiated Logout 1.0): a
/// verified `id_token_hint` for the browser's own session ends it at once;
/// anything else needs the user to confirm first.
pub async fn end_session_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let field = |k: &str| ctx.body.get(k).and_then(Value::as_str).or_else(|| ctx.query.get(k).and_then(Value::as_str)).map(String::from);
	let request = LogoutRequest {
		id_token_hint: field("id_token_hint"),
		client_id: field("client_id"),
		post_logout_redirect_uri: field("post_logout_redirect_uri"),
		state: field("state"),
	};
	if let Some(uri) = &request.post_logout_redirect_uri
		&& !uri.is_empty()
		&& !is_redirect_uri_transport_allowed(provider, uri, false).await
	{
		return protocol_error(ctx, "BAD_REQUEST", "invalid_request", INSECURE_REDIRECT_URI_MESSAGE);
	}
	let session = current_session(ctx).await?;
	let Some(hint) = request.id_token_hint.clone() else {
		let mut confirmation = Confirmation::default();
		if let Some(client_id) = request.client_id.as_deref().filter(|c| !c.is_empty()) {
			let Some(client) = logout_client(ctx, provider, client_id).await? else {
				return protocol_error(ctx, "BAD_REQUEST", "invalid_client", "The logout client does not exist");
			};
			if let Some(refused) = refuse_client(ctx, &client)? {
				return Ok(refused);
			}
			confirmation = confirmation_context(&client, &request);
		}
		return confirmation_required(ctx, session.as_ref(), confirmation).await;
	};
	let client = hint_client(ctx, provider, &hint, request.client_id.as_deref().filter(|c| !c.is_empty())).await?;
	let Some(client) = client else {
		if session.is_some() && is_browser_navigation(ctx) {
			return confirmation_required(ctx, session.as_ref(), Confirmation::default()).await;
		}
		return protocol_error(ctx, "BAD_REQUEST", "invalid_client", "The logout client does not exist");
	};
	if let Some(refused) = refuse_client(ctx, &client)? {
		return Ok(refused);
	}
	let Some(payload) = verify_hint(ctx, provider, &hint, &client).await else {
		if session.is_some() && is_browser_navigation(ctx) {
			let confirmation = if request.client_id.is_some() { confirmation_context(&client, &request) } else { Confirmation::default() };
			return confirmation_required(ctx, session.as_ref(), confirmation).await;
		}
		return protocol_error(ctx, "UNAUTHORIZED", "invalid_token", "The id_token_hint is invalid");
	};
	let sid = payload.get("sid").map(better_auth::js::string).unwrap_or_default();
	let hinted = ctx.scope().adapter().find_one("session", &[Where::eq("id", sid.as_str())], None).await.map_err(|e| {
		ctx.auth.logger.error_with("Failed to read the hinted logout session", e);
		server_error("Unable to read the hinted session")
	})?;
	let matches_current = session.as_ref().and_then(|s| s.get("id").and_then(Value::as_str)) == Some(sid.as_str());
	if session.is_some() && !matches_current {
		return confirmation_required(ctx, session.as_ref(), confirmation_context(&client, &request)).await;
	}
	let redirect = registered_redirect(&client, request.post_logout_redirect_uri.as_deref(), request.state.as_deref());
	let to_delete = hinted.or(if matches_current { session.clone() } else { None });
	if let Some(session) = &to_delete {
		delete_session(ctx, session).await?;
	}
	if matches_current {
		ctx.delete_session_cookie(false)?;
	}
	clear_confirmation(ctx)?;
	finish(ctx, redirect)
}

/// A client that may not end sessions: disabled, or without
/// `enable_end_session`.
fn refuse_client(ctx: &Ctx, client: &Record) -> Result<Option<Reply>> {
	if client.get("disabled").is_some_and(better_auth::db::schema::truthy) {
		return protocol_error(ctx, "BAD_REQUEST", "invalid_client", "The logout client is disabled").map(Some);
	}
	if !client.get("enableEndSession").is_some_and(better_auth::db::schema::truthy) {
		return protocol_error(ctx, "UNAUTHORIZED", "invalid_client", "The client is not allowed to initiate logout").map(Some);
	}
	Ok(None)
}
