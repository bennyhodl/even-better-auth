//! Plugins implemented outside Rust, described by their exported shape:
//! `endpoints` (handlers with path, methods and validators) and `hooks`.

use std::borrow::Cow;
use std::sync::Arc;

use serde_json::Value;

use super::{Hook, Matcher, Plugin};
use crate::api::Endpoint;
use crate::api::external::{self, ExternalEndpoint};
use crate::callback::Callback;
use crate::options::{DatabaseHooks, HookPair, ModelHooks, PluginOptions};
use crate::runtime::boxed;

pub struct ExternalPlugin {
	id: String,
	on_request: Option<Callback>,
	on_response: Option<Callback>,
	endpoints: Vec<Endpoint>,
	before: Vec<Hook>,
	after: Vec<Hook>,
	database_hooks: Option<DatabaseHooks>,
	/// `rateLimit`: `(pathMatcher, rule)` in order.
	rate_limit: Vec<(Callback, super::RateLimitRule)>,
}

/// `rateLimit: [{ pathMatcher, window, max }]`.
fn rate_limit_rules(p: &PluginOptions) -> Vec<(Callback, super::RateLimitRule)> {
	p.rest
		.get("rateLimit")
		.and_then(Value::as_array)
		.into_iter()
		.flatten()
		.filter_map(|r| {
			let matcher = p.callback(r.get("pathMatcher")?)?;
			let n = |k: &str| r.get(k).and_then(Value::as_f64).map(|x| x as i64);
			Some((matcher, super::RateLimitRule { window: n("window")?, max: n("max")? }))
		})
		.collect()
}

const METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "*"];

fn methods(v: &Value) -> Vec<&'static str> {
	let names: Vec<String> = match v {
		Value::String(s) => vec![s.clone()],
		Value::Array(a) => a.iter().filter_map(|m| m.as_str().map(String::from)).collect(),
		_ => vec!["*".into()],
	};
	names.iter().filter_map(|n| METHODS.iter().find(|m| m.eq_ignore_ascii_case(n)).copied()).collect()
}

/// An endpoint described as `{ "$endpoint": { handler, path, options } }`.
/// `options.bodySchema` and `options.querySchema` describe the structure of
/// the schemas behind the `body` and `query` validators.
pub fn endpoint(p: &PluginOptions, key: &str, v: &Value) -> Option<Endpoint> {
	let callback = |v: &Value| p.callback(v);
	let e = v.get("$endpoint")?;
	let handler = callback(e.get("handler")?)?;
	let opts = e.get("options").cloned().unwrap_or(Value::Null);
	let meta = opts.get("metadata").cloned().unwrap_or(Value::Null);
	let flag = |v: &Value, k: &str| v.get(k).and_then(Value::as_bool).unwrap_or(false);
	let path = e.get("path").and_then(Value::as_str);
	let ext = ExternalEndpoint {
		handler,
		body: opts.get("body").and_then(callback),
		query: opts.get("query").and_then(callback),
		uses: opts.get("use").and_then(Value::as_array).map(|a| a.iter().filter_map(|u| u.as_str().map(String::from)).collect()).unwrap_or_default(),
		body_doc: opts.get("bodySchema").and_then(|d| serde_json::from_value(d.clone()).ok()),
		query_doc: opts.get("querySchema").and_then(|d| serde_json::from_value(d.clone()).ok()),
		openapi: meta.get("openapi").filter(|o| !o.is_null()).cloned(),
	};
	let mut endpoint = Endpoint::new("", "", &[], external::handler);
	endpoint.key = Cow::Owned(key.to_string());
	endpoint.path = Cow::Owned(path.unwrap_or_default().to_string());
	endpoint.methods = Cow::Owned(methods(opts.get("method").unwrap_or(&Value::Null)));
	endpoint.server_only = path.is_none() || flag(&meta, "SERVER_ONLY");
	endpoint.require_headers = flag(&opts, "requireHeaders");
	endpoint.require_request = flag(&opts, "requireRequest");
	endpoint.disable_body = flag(&opts, "disableBody");
	endpoint.clone_request = flag(&opts, "cloneRequest");
	endpoint.no_store = flag(&meta, "noStore");
	if let Some(types) = meta.get("allowedMediaTypes").and_then(Value::as_array) {
		let list: Vec<&'static str> = types.iter().filter_map(|t| t.as_str()).map(|t| &*Box::leak(t.to_string().into_boxed_str())).collect();
		endpoint.allowed_media_types = Some(Box::leak(list.into_boxed_slice()));
	}
	endpoint.external = Some(Arc::new(ext));
	Some(endpoint)
}

/// A hook from `{ matcher, handler }`.
fn plugin_hook(p: &PluginOptions, v: &Value) -> Option<Hook> {
	let matcher = v.get("matcher").and_then(|m| p.callback(m)).map(Matcher::External).unwrap_or(Matcher::Always);
	Some(hook(matcher, p.callback(v.get("handler")?)?))
}

/// A hook running an external middleware function.
pub fn hook(matcher: Matcher, handler: Callback) -> Hook {
	Hook {
		matcher,
		handler: Arc::new(move |ctx| {
			let handler = handler.clone();
			boxed(async move { Ok(external::run_hook(ctx, &handler).await?.map(Ok)) })
		}),
	}
}

impl ExternalPlugin {
	pub fn from_options(p: &PluginOptions) -> Option<ExternalPlugin> {
		let endpoints: Vec<Endpoint> =
			p.rest.get("endpoints").and_then(Value::as_object).map(|m| m.iter().filter_map(|(k, v)| endpoint(p, k, v)).collect()).unwrap_or_default();
		let hooks = |k: &str| -> Vec<Hook> {
			p.rest
				.get("hooks")
				.and_then(|h| h.get(k))
				.and_then(Value::as_array)
				.map(|a| a.iter().filter_map(|h| plugin_hook(p, h)).collect())
				.unwrap_or_default()
		};
		Some(ExternalPlugin {
			id: p.id.clone(),
			on_request: p.rest.get("onRequest").and_then(|v| p.callback(v)),
			on_response: p.rest.get("onResponse").and_then(|v| p.callback(v)),
			endpoints,
			before: hooks("before"),
			after: hooks("after"),
			database_hooks: database_hooks(p),
			rate_limit: rate_limit_rules(p),
		})
	}
}

impl ExternalPlugin {
	/// The endpoints of `p` not in `ported`, without its hooks: what a
	/// natively ported plugin leaves to its JavaScript side. `None` when
	/// none are left.
	pub fn endpoints_only(p: &PluginOptions, ported: &[String]) -> Option<ExternalPlugin> {
		let endpoints: Vec<Endpoint> = p
			.rest
			.get("endpoints")
			.and_then(Value::as_object)
			.map(|m| m.iter().filter(|(k, _)| !ported.contains(k)).filter_map(|(k, v)| endpoint(p, k, v)).collect())
			.unwrap_or_default();
		(!endpoints.is_empty()).then(|| ExternalPlugin {
			id: p.id.clone(),
			on_request: None,
			on_response: None,
			endpoints,
			before: vec![],
			after: vec![],
			database_hooks: None,
			rate_limit: vec![],
		})
	}
}

/// `databaseHooks` a plugin's `init` returned.
fn database_hooks(p: &PluginOptions) -> Option<DatabaseHooks> {
	let v = p.rest.get("databaseHooks")?;
	let f = |model: &str, op: &str, when: &str| v.get(model)?.get(op)?.get(when).and_then(|f| p.callback(f));
	let pair = |model: &str, op: &str| HookPair { before: f(model, op, "before"), after: f(model, op, "after") };
	let model = |m: &str| ModelHooks { create: pair(m, "create"), update: pair(m, "update"), delete: pair(m, "delete") };
	Some(DatabaseHooks { user: model("user"), session: model("session"), account: model("account"), verification: model("verification") })
}

fn raw(r: &Value) -> crate::api::RawResponse {
	crate::api::RawResponse {
		status: r.get("status").and_then(Value::as_u64).unwrap_or(200) as u16,
		status_text: r.get("statusText").and_then(Value::as_str).map(String::from),
		headers: crate::api::external::pairs_to_headers(&r["headers"]),
		body: r.get("body").and_then(Value::as_str).unwrap_or_default().as_bytes().to_vec(),
	}
}

fn response_json(r: &crate::api::RawResponse) -> Value {
	serde_json::json!({
		"status": r.status,
		"statusText": r.status_text,
		"headers": crate::api::ctx_headers_json(&r.headers),
		"body": String::from_utf8_lossy(&r.body),
	})
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for ExternalPlugin {
	fn id(&self) -> &str {
		&self.id
	}
	async fn on_request(
		&self,
		_auth: &crate::context::AuthContext,
		req: &crate::api::router::HttpRequest,
	) -> crate::error::Result<Option<super::OnRequest>> {
		let Some(f) = &self.on_request else { return Ok(None) };
		let view = serde_json::json!({ "url": req.url, "method": req.method, "headers": crate::api::ctx_headers_json(&req.headers), "body": String::from_utf8_lossy(&req.body) });
		let out = f.call(vec![view]).await?;
		if let Some(r) = out.get("response") {
			return Ok(Some(super::OnRequest::Respond(raw(r))));
		}
		if let Some(r) = out.get("request") {
			return Ok(Some(super::OnRequest::Replace(crate::api::router::HttpRequest {
				method: r["method"].as_str().unwrap_or("GET").to_string(),
				url: r["url"].as_str().unwrap_or_default().to_string(),
				headers: crate::api::external::pairs_to_headers(&r["headers"]),
				body: r["body"].as_str().unwrap_or_default().as_bytes().to_vec(),
			})));
		}
		Ok(None)
	}
	async fn on_response(&self, res: &crate::api::RawResponse) -> crate::error::Result<Option<crate::api::RawResponse>> {
		let Some(f) = &self.on_response else { return Ok(None) };
		let out = f.call(vec![response_json(res)]).await?;
		Ok(out.get("response").map(raw))
	}
	fn endpoints(&self) -> Vec<Endpoint> {
		self.endpoints.clone()
	}
	async fn rate_limit(&self, path: &str) -> crate::error::Result<Option<super::RateLimitRule>> {
		for (matcher, rule) in &self.rate_limit {
			if crate::db::schema::truthy(&matcher.call(vec![Value::String(path.into())]).await?) {
				return Ok(Some(*rule));
			}
		}
		Ok(None)
	}
	fn rate_limit_windows(&self) -> Vec<i64> {
		self.rate_limit.iter().map(|(_, r)| r.window).collect()
	}
	fn hooks(&self) -> Option<std::sync::Arc<dyn crate::hooks::RawHooks>> {
		let hooks = self.database_hooks.clone()?;
		Some(std::sync::Arc::new(crate::hooks::CallbackHooks::database(hooks)))
	}
	fn before(&self) -> Vec<Hook> {
		self.before.clone()
	}
	fn after(&self) -> Vec<Hook> {
		self.after.clone()
	}
}
