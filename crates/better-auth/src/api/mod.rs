//! Endpoints and the request pipeline.
//!
//! An [`Endpoint`] is a path, methods, input schemas, middleware and a
//! handler, `createAuthEndpoint` upstream. [`dispatch`] runs one through the
//! hook pipeline (`dispatchAuthEndpoint`); [`router`] maps HTTP requests onto
//! endpoints (better-call's router plus better-auth's `onRequest` steps).

mod ctx;
pub mod external;
pub mod middleware;
pub mod oauth;
pub mod openapi;
pub mod router;
pub mod routes;
pub mod session;

use std::borrow::Cow;
use std::sync::Arc;

use http::HeaderMap;
use serde_json::{Map, Value};

pub use ctx::{Ctx, RequestInfo};

use crate::context::AuthContext;
use crate::error::{ApiError, Error, Result};
use crate::plugins::Hook;
use crate::runtime::BoxFuture;
use crate::validation::{self, Schema};

/// What a handler returns: JSON (`ctx.json`), or a raw response.
#[derive(Debug, Clone)]
pub enum Reply {
	Json(Value),
	Response(RawResponse),
}

#[derive(Debug, Clone)]
pub struct RawResponse {
	pub status: u16,
	/// The status text, when it differs from the standard reason phrase
	/// (better-call sends the error status name, e.g. `UNAUTHORIZED`).
	pub status_text: Option<String>,
	pub headers: HeaderMap,
	pub body: Vec<u8>,
}

impl RawResponse {
	pub fn new(status: u16, headers: HeaderMap, body: Vec<u8>) -> Self {
		RawResponse { status, status_text: None, headers, body }
	}
}

pub type Handler = for<'a> fn(&'a mut Ctx) -> BoxFuture<'a, Result<Reply>>;

/// A `use` middleware: runs after validation, before the handler.
pub type Middleware = for<'a> fn(&'a mut Ctx) -> BoxFuture<'a, Result<()>>;

#[derive(Clone)]
pub struct Endpoint {
	/// The `auth.api` name, e.g. `signUpEmail`.
	pub key: Cow<'static, str>,
	pub path: Cow<'static, str>,
	/// Accepted methods; `["*"]` accepts any.
	pub methods: Cow<'static, [&'static str]>,
	pub operation_id: Option<&'static str>,
	pub body: Option<fn() -> Schema>,
	pub query: Option<fn() -> Schema>,
	pub require_headers: bool,
	pub require_request: bool,
	/// Not reachable over HTTP, only through `auth.api`.
	pub server_only: bool,
	pub disable_body: bool,
	pub clone_request: bool,
	pub no_store: bool,
	pub allowed_media_types: Option<&'static [&'static str]>,
	/// `metadata.openapi` upstream, as that JSON: `operationId`,
	/// `description`, `tags`, `parameters`, `requestBody`, `responses`. The
	/// open-api plugin documents the endpoint from it and from the schemas.
	pub openapi: Option<OpenApi>,
	/// better-call's `onValidationError`: the error a body or query that
	/// fails its schema throws, in place of `VALIDATION_ERROR`.
	pub on_validation_error: Option<fn(&[validation::Issue]) -> Error>,
	pub middleware: &'static [Middleware],
	pub handler: Handler,
	/// Set for endpoints implemented outside Rust; `handler` is then
	/// [`external::handler`].
	pub external: Option<Arc<external::ExternalEndpoint>>,
}

/// An endpoint's `metadata.openapi`, made when the open-api plugin documents
/// the endpoint. A function rather than a value: most endpoints read theirs
/// from upstream's table, and a plugin's may depend on how it was built (the
/// device-authorization grant's request fields).
#[derive(Clone)]
pub struct OpenApi(Arc<crate::dyn_send_sync!(Fn() -> Value)>);

impl OpenApi {
	pub fn new(f: impl Fn() -> Value + crate::runtime::MaybeSend + crate::runtime::MaybeSync + 'static) -> Self {
		OpenApi(Arc::new(f))
	}

	/// Upstream's `metadata.openapi` of endpoint `key`, which `owner` (`core`
	/// or a plugin's id) has.
	pub fn upstream(owner: &'static str, key: &'static str) -> Self {
		OpenApi::new(move || openapi::metadata(owner, key))
	}

	pub fn get(&self) -> Value {
		(self.0)()
	}
}

impl std::fmt::Debug for OpenApi {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str("OpenApi")
	}
}

impl Endpoint {
	pub const fn new(key: &'static str, path: &'static str, methods: &'static [&'static str], handler: Handler) -> Self {
		Endpoint {
			key: Cow::Borrowed(key),
			path: Cow::Borrowed(path),
			methods: Cow::Borrowed(methods),
			operation_id: None,
			body: None,
			query: None,
			require_headers: false,
			require_request: false,
			server_only: false,
			disable_body: false,
			clone_request: false,
			no_store: false,
			allowed_media_types: None,
			openapi: None,
			on_validation_error: None,
			middleware: &[],
			handler,
			external: None,
		}
	}

	fn default_method(&self) -> &'static str {
		match self.methods.first() {
			Some(&"*") | None => "GET",
			Some(m) => m,
		}
	}
}

/// The input to an endpoint call, from the router or `auth.api.*`.
#[derive(Debug, Clone, Default)]
pub struct Input {
	pub body: Option<Value>,
	pub query: Option<Value>,
	pub headers: Option<HeaderMap>,
	pub params: Map<String, Value>,
	pub request: Option<RequestInfo>,
	pub method: Option<String>,
	/// Return an HTTP response (router calls).
	pub as_response: bool,
	/// A transaction the caller already holds, to run the call in, like
	/// calling `auth.api` inside `runWithTransaction` upstream.
	pub transaction: Option<crate::db::Transaction>,
}

/// The result of a dispatch, before it is shaped into a response.
#[derive(Debug, Clone)]
pub struct Output {
	pub result: std::result::Result<Reply, ApiError>,
	pub headers: HeaderMap,
	pub status: Option<u16>,
}

impl Output {
	/// The response this output becomes on the wire, better-call's
	/// `toResponse`.
	pub fn into_response(self) -> RawResponse {
		let mut headers = HeaderMap::new();
		match self.result {
			Ok(Reply::Response(mut r)) => {
				let extra = strip_request_only(self.headers);
				merge_headers(&mut r.headers, &extra);
				r
			}
			Ok(Reply::Json(v)) => {
				merge_headers(&mut headers, &strip_request_only(self.headers));
				headers.insert(http::header::CONTENT_TYPE, "application/json".parse().unwrap());
				RawResponse::new(self.status.unwrap_or(200), headers, v.to_string().into_bytes())
			}
			Err(e) => {
				let src = if self.headers.is_empty() { e.headers.clone() } else { self.headers };
				merge_headers(&mut headers, &strip_request_only(src));
				let status = self.status.unwrap_or_else(|| e.status_code());
				let status_text = Some(match e.status {
					crate::error::Status::Named(n) => n.to_string(),
					crate::error::Status::Code(c) => c.to_string(),
				});
				headers.insert(http::header::CONTENT_TYPE, "application/json".parse().unwrap());
				let body = e.body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
				RawResponse { status, status_text, headers, body }
			}
		}
	}
}

const REQUEST_ONLY_HEADERS: [&str; 27] = [
	"host",
	"user-agent",
	"referer",
	"from",
	"expect",
	"authorization",
	"proxy-authorization",
	"cookie",
	"origin",
	"accept-charset",
	"accept-encoding",
	"accept-language",
	"if-match",
	"if-none-match",
	"if-modified-since",
	"if-unmodified-since",
	"if-range",
	"range",
	"max-forwards",
	"connection",
	"keep-alive",
	"transfer-encoding",
	"te",
	"upgrade",
	"trailer",
	"proxy-connection",
	"content-length",
];

fn strip_request_only(mut h: HeaderMap) -> HeaderMap {
	for name in REQUEST_ONLY_HEADERS {
		h.remove(name);
	}
	h
}

/// Copies `src` onto `target`: `set-cookie` appends, others replace.
pub fn merge_headers(target: &mut HeaderMap, src: &HeaderMap) {
	for name in src.keys() {
		if name == http::header::SET_COOKIE {
			for v in src.get_all(name) {
				target.append(name, v.clone());
			}
		} else if let Some(v) = src.get_all(name).iter().next_back() {
			target.insert(name, v.clone());
		}
	}
}

/// `mergeHeader` from dispatch: like [`merge_headers`], but
/// `access-control-expose-headers` accumulates names.
pub fn merge_response_headers(target: &mut HeaderMap, src: &HeaderMap) {
	for name in src.keys() {
		if name == http::header::SET_COOKIE {
			for v in src.get_all(name) {
				target.append(name, v.clone());
			}
			continue;
		}
		let value = src.get_all(name).iter().map(|v| v.to_str().unwrap_or_default()).collect::<Vec<_>>().join(", ");
		if name.as_str() == "access-control-expose-headers" {
			let mut exposed: Vec<String> = target
				.get(name)
				.and_then(|v| v.to_str().ok())
				.unwrap_or_default()
				.split(',')
				.map(|s| s.trim().to_string())
				.filter(|s| !s.is_empty())
				.collect();
			for h in value.split(',').map(str::trim) {
				if !h.is_empty() && !exposed.iter().any(|e| e.eq_ignore_ascii_case(h)) {
					exposed.push(h.to_string());
				}
			}
			if let Ok(v) = exposed.join(", ").parse() {
				target.insert(name, v);
			}
			continue;
		}
		if let Ok(v) = value.parse() {
			target.insert(name, v);
		}
	}
}

/// All endpoints for a context: the core set plus plugins'.
pub fn endpoints(auth: &AuthContext) -> Vec<Endpoint> {
	let mut out = routes::core_endpoints();
	for plugin in &auth.plugins {
		out.extend(plugin.endpoints());
	}
	out
}

pub fn find_endpoint(auth: &AuthContext, key: &str) -> Option<Endpoint> {
	endpoints(auth).into_iter().find(|e| e.key == key)
}

/// Runs `endpoint` through hooks, validation, middleware and its handler,
/// `dispatchAuthEndpoint` upstream. `Err` is a non-API failure, which the
/// router turns into a 500 and `auth.api` rethrows.
pub async fn dispatch(auth: Arc<AuthContext>, endpoint: &Endpoint, input: Input) -> Result<Output> {
	let method =
		input.method.clone().or_else(|| input.request.as_ref().map(|r| r.method.clone())).unwrap_or_else(|| endpoint.default_method().to_string());
	let headers = input.headers.clone().or_else(|| input.request.as_ref().map(|r| r.headers.clone()));
	dispatch_ctx(Ctx::new(auth, endpoint, method, headers, input)).await
}

/// [`dispatch`] for a context the caller prepared, such as one for another
/// endpoint in the same request (`dispatchAuthEndpoint(endpoint, ctx)`):
/// the plugins' hooks run around it as for any call.
pub async fn dispatch_ctx(mut ctx: Ctx) -> Result<Output> {
	let auth = ctx.auth.clone();
	let (before, after) = crate::plugins::hooks(&auth);
	for hook in &before {
		if !hook.matcher.matches(&ctx).await.map_err(|e| {
			auth.logger.error_with("An error occurred during hook matcher execution:", e);
			Error::from(ApiError::msg("INTERNAL_SERVER_ERROR", "An error occurred during hook matcher execution. Check the logs for more details."))
		})? {
			continue;
		}
		if let Some(reply) = run_hook(hook, &mut ctx).await? {
			let headers = std::mem::take(&mut ctx.response_headers);
			return Ok(Output { result: reply, headers, status: None });
		}
	}

	let result = run_endpoint(&mut ctx).await;
	let mut result = match result {
		Ok(r) => Ok(r),
		Err(Error::Api(e)) => Err(*e),
		Err(other) => return Err(other),
	};
	if let Err(e) = &result {
		let extra = e.headers.clone();
		merge_response_headers(&mut ctx.response_headers, &extra);
	}
	ctx.returned = Some(result.clone());

	for hook in &after {
		if !hook.matcher.matches(&ctx).await? {
			continue;
		}
		match run_hook(hook, &mut ctx).await {
			Ok(Some(reply)) => {
				result = reply;
				ctx.returned = Some(result.clone());
			}
			Ok(None) => {}
			Err(Error::Api(e)) => {
				let extra = e.headers.clone();
				merge_response_headers(&mut ctx.response_headers, &extra);
				result = Err(*e);
				ctx.returned = Some(result.clone());
			}
			Err(other) => return Err(other),
		}
	}
	let status = ctx.status;
	Ok(Output { result, headers: std::mem::take(&mut ctx.response_headers), status })
}

async fn run_hook(hook: &Hook, ctx: &mut Ctx) -> Result<Option<std::result::Result<Reply, ApiError>>> {
	(hook.handler)(ctx).await
}

/// better-call's endpoint handler: validate, run `use` middleware, run the
/// handler.
pub(crate) async fn run_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let endpoint = ctx.endpoint.clone();
	if let Some(ext) = &endpoint.external {
		if let Some(v) = &ext.body {
			match external::validate(v, ctx.body_opt(), "body").await? {
				Ok(b) => ctx.body = b,
				Err(m) => return Err(validation_error(&m)),
			}
		}
		if let Some(v) = &ext.query {
			match external::validate(v, ctx.query_opt(), "query").await? {
				Ok(q) => ctx.query = q,
				Err(m) => return Err(validation_error(&m)),
			}
		}
	}
	let failed = |issues: Vec<validation::Issue>, validating: &str| match endpoint.on_validation_error {
		Some(on_error) => on_error(&issues),
		None => validation_error(&validation::format_issues(&issues, validating)),
	};
	if let Some(schema) = endpoint.body {
		match validation::validate(&schema(), ctx.body_opt()) {
			Ok(v) => ctx.body = v.unwrap_or(Value::Null),
			Err(issues) => return Err(failed(issues, "body")),
		}
	}
	if let Some(schema) = endpoint.query {
		match validation::validate(&schema(), ctx.query_opt()) {
			Ok(v) => ctx.query = v.unwrap_or(Value::Null),
			Err(issues) => return Err(failed(issues, "query")),
		}
	}
	if endpoint.require_headers && ctx.headers.is_none() {
		return Err(validation_error("Headers is required"));
	}
	if endpoint.require_request && ctx.request.is_none() {
		return Err(validation_error("Request is required"));
	}
	for m in endpoint.middleware {
		m(ctx).await?;
	}
	if endpoint.no_store {
		ctx.set_header("Cache-Control", "no-store");
		ctx.set_header("Pragma", "no-cache");
	}
	(endpoint.handler)(ctx).await
}

pub fn validation_error(message: &str) -> Error {
	ApiError::with_code(400, Some(serde_json::json!({ "message": message, "code": "VALIDATION_ERROR" }))).into()
}

/// Headers as `[[name, value], ...]` JSON, for callbacks.
pub fn ctx_headers_json(h: &HeaderMap) -> Value {
	ctx::headers_to_json(h)
}
