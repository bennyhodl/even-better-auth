//! Provider registry for this group. Each provider lives in its own file
//! next to this one; add `mod <name>;` here and a match arm below.
//!
//! The helpers below are shared by the providers of this group: they port the
//! small JS idioms (`||`, `??`, template strings) and the token-request shapes
//! these upstream providers use, which differ from `Base`'s defaults.

use std::sync::Arc;

use serde_json::{Map, Value, json};

use super::super::{AuthorizationRequest, Base, Provider};
use crate::error::{Error, Result};
use crate::oauth2::{self, AuthorizationUrl, Client, TokenCall, TokenEndpointAuth, Tokens};

#[path = "notion.rs"]
mod notion;
#[path = "paybin.rs"]
mod paybin;
#[path = "paypal.rs"]
mod paypal;
#[path = "polar.rs"]
mod polar;
#[path = "railway.rs"]
mod railway;
#[path = "reddit.rs"]
mod reddit;
#[path = "roblox.rs"]
mod roblox;
#[path = "salesforce.rs"]
mod salesforce;
#[path = "slack.rs"]
mod slack;
#[path = "spotify.rs"]
mod spotify;
#[path = "tiktok.rs"]
mod tiktok;
#[path = "twitch.rs"]
mod twitch;
#[path = "twitter.rs"]
mod twitter;
#[path = "vercel.rs"]
mod vercel;
#[path = "vk.rs"]
mod vk;
#[path = "wechat.rs"]
mod wechat;
#[path = "zoom.rs"]
mod zoom;

pub fn create(id: &str, base: Base) -> Option<Arc<dyn Provider>> {
	Some(match id {
		"notion" => Arc::new(notion::Notion(base)),
		"paybin" => Arc::new(paybin::Paybin(base)),
		"paypal" => Arc::new(paypal::PayPal(base)),
		"polar" => Arc::new(polar::Polar(base)),
		"railway" => Arc::new(railway::Railway(base)),
		"reddit" => Arc::new(reddit::Reddit(base)),
		"roblox" => Arc::new(roblox::Roblox(base)),
		"salesforce" => Arc::new(salesforce::Salesforce(base)),
		"slack" => Arc::new(slack::Slack(base)),
		"spotify" => Arc::new(spotify::Spotify(base)),
		"tiktok" => Arc::new(tiktok::Tiktok(base)),
		"twitch" => Arc::new(twitch::Twitch(base)),
		"twitter" => Arc::new(twitter::Twitter(base)),
		"vercel" => Arc::new(vercel::Vercel(base)),
		"vk" => Arc::new(vk::Vk(base)),
		"wechat" => Arc::new(wechat::WeChat(base)),
		"zoom" => Arc::new(zoom::Zoom(base)),
		_ => return None,
	})
}

// ---- JS idioms ---------------------------------------------------------------

/// JS truthiness.
fn truthy(v: &Value) -> bool {
	match v {
		Value::Null => false,
		Value::Bool(b) => *b,
		Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
		Value::String(s) => !s.is_empty(),
		_ => true,
	}
}

/// `a || b || c`: the first truthy value, else the last.
fn or(vals: &[Value]) -> Value {
	vals.iter().find(|v| truthy(v)).or(vals.last()).cloned().unwrap_or(Value::Null)
}

/// `a ?? b ?? c`: the first value that is not null.
fn nullish(vals: &[Value]) -> Value {
	vals.iter().find(|v| !v.is_null()).cloned().unwrap_or(Value::Null)
}

/// `${value}`: a missing value prints as `undefined`.
fn js_str(v: &Value) -> String {
	match v {
		Value::Null => "undefined".into(),
		Value::String(s) => s.clone(),
		Value::Array(a) => a.iter().map(|x| if x.is_null() { String::new() } else { js_str(x) }).collect::<Vec<_>>().join(","),
		other => other.to_string(),
	}
}

/// `profile.key`, `Null` when absent.
fn field(v: &Value, key: &str) -> Value {
	v.get(key).cloned().unwrap_or(Value::Null)
}

/// `Bearer ${token.accessToken}`.
fn bearer(tokens: &Tokens) -> String {
	format!("Bearer {}", tokens.access_token.as_deref().unwrap_or("undefined"))
}

/// `createPlaceholderEmail`: `<identifier>@<namespace>.placeholder.invalid`,
/// rejected when `z.email()` would reject it.
pub(crate) fn placeholder_email(identifier: &Value, namespace: &str) -> Result<String> {
	let id = js_str(identifier);
	let segment_ok = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "_'+-".contains(c));
	let valid = id.split('.').all(segment_ok) && !id.ends_with('\'');
	if !valid {
		return Err(Error::Internal { name: "TypeError".into(), message: "Invalid placeholder email".into(), cause: None });
	}
	Ok(format!("{id}@{namespace}.placeholder.invalid"))
}

/// The value a JS `catch` would hand to the logger.
fn error_value(e: &Error) -> Value {
	match e {
		Error::Internal { cause: Some(c), .. } => (**c).clone(),
		Error::Internal { name, message, .. } => json!({ "name": name, "message": message }),
		other => json!({ "message": other.to_string() }),
	}
}

/// `decodeJwt`, which throws on a malformed token.
fn decode_id_token(token: &str) -> Result<Map<String, Value>> {
	oauth2::decode_jwt(token).ok_or_else(|| Error::Internal { name: "JWTInvalid".into(), message: "Invalid JWT".into(), cause: None })
}

/// `await options.mapProfileToUser?.(profile)`, as the object it spreads.
async fn map_profile(base: &Base, profile: &Value) -> Result<Map<String, Value>> {
	match &base.options.map_profile_to_user {
		Some(f) => Ok(match f.call(vec![profile.clone()]).await? {
			Value::Object(m) => m,
			_ => Map::new(),
		}),
		None => Ok(Map::new()),
	}
}

// ---- requests ----------------------------------------------------------------

/// `URLSearchParams.set`: replaces in place, else appends.
fn set_param(params: &mut Vec<(String, String)>, key: &str, value: &str) {
	match params.iter_mut().find(|(k, _)| k == key) {
		Some(e) => e.1 = value.to_string(),
		None => params.push((key.into(), value.into())),
	}
}

/// `url.searchParams.set(...)` over `endpoint`, which carries no query.
fn url_with_params(endpoint: &str, params: &[(String, String)]) -> Result<url::Url> {
	let mut u = url::Url::parse(endpoint).map_err(|e| Error::internal(format!("Invalid URL: {e}")))?;
	let pairs: Vec<(&str, &str)> = params.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
	u.set_query(Some(&crate::url::form_urlencode(&pairs)));
	Ok(u)
}

/// An authorization URL carrying only what the provider opts into. `Base`
/// preloads `prompt`, `login_hint` and the PKCE verifier; upstream sends each
/// only when the provider passes it, so providers set the ones they use.
fn auth_url<'a>(base: &'a Base, endpoint: &'a str, req: &'a AuthorizationRequest, scopes: Vec<String>) -> AuthorizationUrl<'a> {
	AuthorizationUrl { prompt: None, code_verifier: None, login_hint: None, ..base.auth_url(endpoint, req, scopes) }
}

/// `options.redirectURI || redirectURI`.
fn redirect(base: &Base, requested: &str) -> String {
	base.options.redirect_uri.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| requested.to_string())
}

/// The token request context. `full` passes `options` whole (with `clientKey`
/// and `redirectURI`); otherwise only `{ clientId, clientSecret }`. The auth
/// strategy is the provider's, not `options.tokenEndpointAuth`, which only
/// Vercel reads upstream.
fn token_call<'a>(base: &Base, endpoint: &'a str, auth: TokenEndpointAuth, full: bool) -> TokenCall<'a> {
	let o = &base.options;
	let client = if full {
		o.client()
	} else {
		Client { client_id: o.client_id.clone(), client_secret: o.client_secret.clone(), client_key: None, redirect_uri: None }
	};
	TokenCall { client, token_endpoint: endpoint, auth, ..Default::default() }
}

/// `refreshAccessToken`: the user's override, else the default grant with the
/// provider's client authentication.
async fn refresh(base: &Base, endpoint: &str, auth: TokenEndpointAuth, refresh_token: &str) -> Result<Tokens> {
	if let Some(f) = &base.options.refresh_access_token {
		return Ok(Tokens::from_json(&f.call(vec![json!(refresh_token)]).await?));
	}
	oauth2::refresh_access_token(base.http.as_ref(), &token_call(base, endpoint, auth, false), refresh_token).await
}
