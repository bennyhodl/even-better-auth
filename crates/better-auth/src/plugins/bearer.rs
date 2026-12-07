//! The bearer plugin: accept the session token in `Authorization: Bearer`
//! and return it in `set-auth-token`, for clients without cookies
//! (React Native, server-to-server).

use std::sync::Arc;

use http::{HeaderMap, HeaderValue};
use serde_json::Value;

use super::{Hook, HookResult, Plugin};
use crate::api::Ctx;
use crate::cookies;
use crate::crypto;
use crate::options::PluginOptions;
use crate::runtime::boxed;
use crate::url::try_decode;

pub struct Bearer {
	require_signature: bool,
}

impl Bearer {
	pub fn new(options: &PluginOptions) -> Self {
		let require_signature = options
			.rest
			.get("options")
			.and_then(|o| o.get("requireSignature"))
			.and_then(Value::as_bool)
			.unwrap_or(false);
		Bearer { require_signature }
	}
}

fn authorization(ctx: &Ctx) -> Option<String> {
	ctx.request_header("authorization").or_else(|| ctx.header("authorization")).map(String::from)
}

/// `setRequestCookie` on a header map.
fn set_request_cookie(headers: &mut HeaderMap, name: &str, value: &str) {
	let header = cookies::set_request_cookie(headers.get("cookie").and_then(|v| v.to_str().ok()), name, value);
	if let Ok(v) = HeaderValue::try_from(header) {
		headers.insert("cookie", v);
	}
}

fn before(ctx: &mut Ctx, require_signature: bool) -> HookResult {
	let Some(auth) = authorization(ctx) else { return Ok(None) };
	const SCHEME: &str = "bearer ";
	if auth.len() < SCHEME.len() || !auth[..SCHEME.len()].eq_ignore_ascii_case(SCHEME) {
		return Ok(None);
	}
	let token = auth[SCHEME.len()..].trim();
	if token.is_empty() {
		return Ok(None);
	}
	let decoded = if token.contains('.') {
		if token.contains('%') { try_decode(token) } else { token.to_string() }
	} else {
		if require_signature {
			return Ok(None);
		}
		try_decode(&crypto::sign_cookie_value(token, &ctx.auth.secret))
	};
	let mut parts = decoded.split('.');
	let (value, sig) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
	if !crypto::verify_hmac_base64url(&ctx.auth.secret, value, sig) {
		return Ok(None);
	}
	let mut headers = ctx
		.request
		.as_ref()
		.map(|r| r.headers.clone())
		.or_else(|| ctx.headers.clone())
		.unwrap_or_default();
	let name = ctx.auth.cookies.session_token.name.clone();
	set_request_cookie(&mut headers, &name, &decoded);
	ctx.set_headers(headers);
	Ok(None)
}

fn after(ctx: &mut Ctx) -> HookResult {
	let name = ctx.auth.cookies.session_token.name.clone();
	// `parseSetCookieHeader` keeps the last entry for a name.
	let Some(entry) = ctx.pending_set_cookies().into_iter().rfind(|e| cookies::set_cookie_name(e) == name) else {
		return Ok(None);
	};
	let token = cookies::set_cookie_value(&entry);
	if token.is_empty() || cookies::set_cookie_max_age(&entry) == Some(0) {
		return Ok(None);
	}
	let exposed = ctx
		.response_headers
		.get("access-control-expose-headers")
		.and_then(|v| v.to_str().ok())
		.unwrap_or_default()
		.to_string();
	let mut set: Vec<String> = exposed.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
	if !set.iter().any(|s| s == "set-auth-token") {
		set.push("set-auth-token".into());
	}
	ctx.set_header("set-auth-token", &token);
	ctx.set_header("Access-Control-Expose-Headers", &set.join(", "));
	Ok(None)
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for Bearer {
	fn id(&self) -> &str {
		"bearer"
	}

	fn before(&self) -> Vec<Hook> {
		let require_signature = self.require_signature;
		vec![Hook {
			matcher: super::Matcher::Native(|ctx| authorization(ctx).is_some_and(|a| !a.is_empty())),
			handler: Arc::new(move |ctx| boxed(async move { before(ctx, require_signature) })),
		}]
	}

	fn after(&self) -> Vec<Hook> {
		vec![Hook { matcher: super::Matcher::Always, handler: Arc::new(|ctx| boxed(async move { after(ctx) })) }]
	}
}
