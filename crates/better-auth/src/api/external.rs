//! Endpoints and hooks implemented outside Rust (JS plugins in the WASM
//! build, or any host-provided code).
//!
//! The host receives a JSON view of the request context and answers with a
//! reply envelope:
//!
//! - `{ "kind": "json", "value", "headers", "status" }`: a JSON reply;
//! - `{ "kind": "raw", "response": { status, headers, body }, "headers" }`:
//!   a raw response;
//! - `{ "kind": "continue", "headers" }`: a hook that let the call proceed;
//! - `{ "kind": "context", "context": {...}, "headers" }`: a before hook that
//!   amends the request (`headers`, `body`, `query`, `params`);
//! - an `APIError` thrown by the host surfaces as the call's error.
//!
//! Any envelope may carry `skipSessionRefresh` and `oauthServerContext`,
//! the request state the host code left.

use std::sync::Arc;

use http::HeaderMap;
use serde_json::{Map, Value, json};

use super::{Ctx, RawResponse, Reply, merge_response_headers};
use crate::callback::Callback;
use crate::error::Result;
use crate::plugins::open_api::SchemaDoc;
use crate::runtime::{BoxFuture, boxed};

/// An externally implemented endpoint handler with its validators and
/// middleware.
#[derive(Clone)]
pub struct ExternalEndpoint {
	pub handler: Callback,
	/// Standard-schema `validate` functions for body and query.
	pub body: Option<Callback>,
	pub query: Option<Callback>,
	/// Built-in middleware to run first, by name (`session`, `freshSession`,
	/// `sensitiveSession`, `requestOnlySession`).
	pub uses: Vec<String>,
	/// What the open-api plugin documents the endpoint from, as the host
	/// described it: the structure of the body and query schemas, and the
	/// endpoint's `metadata.openapi`.
	pub body_doc: Option<SchemaDoc>,
	pub query_doc: Option<SchemaDoc>,
	pub openapi: Option<Value>,
}

pub fn pairs_to_headers(v: &Value) -> HeaderMap {
	let mut h = HeaderMap::new();
	for p in v.as_array().into_iter().flatten() {
		let (Some(k), Some(val)) = (p.get(0).and_then(Value::as_str), p.get(1).and_then(Value::as_str)) else { continue };
		if let (Ok(k), Ok(val)) = (http::HeaderName::try_from(k), http::HeaderValue::try_from(val)) {
			h.append(k, val);
		}
	}
	h
}

impl Ctx {
	/// The context as external code sees it.
	pub fn external_view(&self) -> Value {
		let mut v = self.view()["$ctx"].clone();
		v["session"] = self.session.as_ref().map(|s| s.to_json()).unwrap_or(Value::Null);
		v["newSession"] = self.new_session.as_ref().map(|s| s.to_json()).unwrap_or(Value::Null);
		v["asResponse"] = json!(self.as_response);
		v["responseHeaders"] = super::ctx::headers_to_json(&self.response_headers);
		v["oauthState"] = self.oauth_state.clone().unwrap_or(Value::Null);
		v["skipSessionRefresh"] = json!(self.skip_session_refresh);
		let options_base = if self.auth.is_dynamic() { crate::url::get_origin(&self.auth.base_url) } else { None };
		v["authContext"] = json!({
			"optionsBaseURL": options_base,
			"cookieDomain": self.auth.cookies.session_token.attributes.domain,
			"baseURL": self.auth.base_url,
			"trustedOrigins": self.auth.trusted_origins,
			"trustedProviders": self.auth.trusted_providers,
		});
		v["returned"] = match &self.returned {
			None => Value::Null,
			Some(Ok(Reply::Json(j))) => json!({ "json": j }),
			Some(Ok(Reply::Response(r))) => json!({ "response": {
				"status": r.status,
				"headers": super::ctx::headers_to_json(&r.headers),
				"body": String::from_utf8_lossy(&r.body),
			} }),
			Some(Err(e)) => json!({ "error": {
				"status": e.status.to_json(),
				"statusCode": e.status_code(),
				"body": e.body,
				"headers": super::ctx::headers_to_json(&e.headers),
			} }),
		};
		json!({ "$ctx": v })
	}

	/// Applies the response headers and status of a reply envelope.
	fn apply_envelope_headers(&mut self, out: &Value) {
		if let Some(h) = out.get("headers") {
			let headers = pairs_to_headers(h);
			merge_response_headers(&mut self.response_headers, &headers);
		}
		if let Some(s) = out.get("status").and_then(Value::as_u64) {
			self.status = Some(s as u16);
		}
		if let Some(skip) = out.get("skipSessionRefresh").and_then(Value::as_bool) {
			self.skip_session_refresh = skip;
		}
		if let Some(added) = out.get("oauthServerContext").and_then(Value::as_object).filter(|c| !c.is_empty()) {
			super::oauth::add_oauth_server_context(self, added.clone());
		}
	}
}

fn raw_response(r: &Value) -> RawResponse {
	RawResponse {
		status: r.get("status").and_then(Value::as_u64).unwrap_or(200) as u16,
		status_text: r.get("statusText").and_then(Value::as_str).map(String::from),
		headers: pairs_to_headers(&r["headers"]),
		body: r.get("body").and_then(Value::as_str).unwrap_or_default().as_bytes().to_vec(),
	}
}

/// Runs an external endpoint: built-in middleware, validation, handler.
pub async fn run(ctx: &mut Ctx, ext: Arc<ExternalEndpoint>) -> Result<Reply> {
	for name in &ext.uses {
		match name.as_str() {
			"session" => super::session::session_middleware(ctx).await?,
			"sensitiveSession" => super::session::sensitive_session_middleware(ctx).await?,
			"freshSession" => super::session::fresh_session_middleware(ctx).await?,
			"requestOnlySession" => super::session::request_only_session_middleware(ctx).await?,
			_ => {}
		}
	}
	let out = ext.handler.call(vec![ctx.external_view()]).await?;
	ctx.apply_envelope_headers(&out);
	match out.get("kind").and_then(Value::as_str) {
		Some("raw") => Ok(Reply::Response(raw_response(&out["response"]))),
		_ => Ok(Reply::Json(out.get("value").cloned().unwrap_or(Value::Null))),
	}
}

/// Validates with an external standard-schema validator. Returns the
/// parsed value or better-call's message.
pub async fn validate(f: &Callback, value: Option<&Value>, validating: &str) -> Result<std::result::Result<Value, String>> {
	let out = f.call(vec![value.cloned().unwrap_or(json!({ "$undefined": true }))]).await?;
	match out.get("issues").and_then(Value::as_array) {
		Some(issues) if !issues.is_empty() => {
			let msg = issues
				.iter()
				.map(|i| {
					let path: Vec<String> = i
						.get("path")
						.and_then(Value::as_array)
						.map(|p| p.iter().map(|x| x.get("key").unwrap_or(x).as_str().map(String::from).unwrap_or_else(|| x.to_string())).collect())
						.unwrap_or_default();
					let at = if path.is_empty() { validating.to_string() } else { format!("{validating}.{}", path.join(".")) };
					format!("[{at}] {}", i.get("message").and_then(Value::as_str).unwrap_or_default())
				})
				.collect::<Vec<_>>()
				.join("; ");
			Ok(Err(msg))
		}
		_ => Ok(Ok(out.get("value").cloned().unwrap_or(Value::Null))),
	}
}

/// Runs an external hook and applies its result to `ctx`: the reply that
/// replaces the endpoint's, or `None` to continue.
pub async fn run_hook(ctx: &mut Ctx, handler: &Callback) -> Result<Option<Reply>> {
	let out = handler.call(vec![ctx.external_view()]).await?;
	ctx.apply_envelope_headers(&out);
	Ok(match out.get("kind").and_then(Value::as_str) {
		Some("context") => {
			let c = out.get("context").cloned().unwrap_or(Value::Null);
			if let Some(h) = c.get("headers").filter(|h| h.is_array()) {
				let mut headers = ctx.headers.clone().unwrap_or_default();
				for (k, v) in pairs_to_headers(h).iter() {
					headers.insert(k, v.clone());
				}
				ctx.set_headers(headers);
			}
			for key in ["body", "query", "params"] {
				let Some(new) = c.get(key) else { continue };
				let target = match key {
					"body" => &mut ctx.body,
					"query" => &mut ctx.query,
					_ => {
						if let Value::Object(m) = new {
							for (k, v) in m {
								ctx.params.insert(k.clone(), v.clone());
							}
						}
						continue;
					}
				};
				*target = defu_replace_arrays(new.clone(), target.clone());
			}
			None
		}
		Some("json") => Some(Reply::Json(out.get("value").cloned().unwrap_or(Value::Null))),
		Some("raw") => Some(Reply::Response(raw_response(&out["response"]))),
		_ => None,
	})
}

/// `defu` with arrays replaced instead of concatenated: `over` wins,
/// objects merge recursively.
pub fn defu_replace_arrays(over: Value, under: Value) -> Value {
	match (over, under) {
		(Value::Object(o), Value::Object(mut u)) => {
			let mut out: Map<String, Value> = Map::new();
			for (k, v) in o {
				let merged = match crate::db::take(&mut u, &k) {
					Some(uv) if !v.is_null() => defu_replace_arrays(v, uv),
					Some(uv) => uv,
					None => v,
				};
				out.insert(k, merged);
			}
			for (k, v) in u {
				out.insert(k, v);
			}
			Value::Object(out)
		}
		(o, _) => o,
	}
}

/// A [`super::Handler`] for endpoints with an external implementation.
pub fn handler(ctx: &mut Ctx) -> BoxFuture<'_, Result<Reply>> {
	boxed(async move {
		let ext = ctx.endpoint.external.clone().expect("external endpoint");
		run(ctx, ext).await
	})
}
