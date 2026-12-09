//! HTTP routing: `auth.handler` upstream (`createBetterAuth` + `router` +
//! better-call's `createRouter`).

use std::sync::Arc;

use http::HeaderMap;
use serde_json::{Map, Value};

use super::{Endpoint, Input, RawResponse, RequestInfo, dispatch, endpoints};
use crate::context::AuthContext;
use crate::error::{ApiError, Error, Result};
use crate::options::BaseUrl;
use crate::url::{self, Source, get_base_url, get_origin, normalize_pathname};

/// A request as the router sees it.
#[derive(Debug, Clone)]
pub struct HttpRequest {
	pub method: String,
	pub url: String,
	pub headers: HeaderMap,
	pub body: Vec<u8>,
}

fn not_found() -> RawResponse {
	RawResponse { status: 404, status_text: Some("Not Found".into()), headers: HeaderMap::new(), body: vec![] }
}

fn text(status: u16, body: &str) -> RawResponse {
	let mut headers = HeaderMap::new();
	headers.insert("content-type", "text/plain;charset=UTF-8".parse().unwrap());
	RawResponse::new(status, headers, body.as_bytes().to_vec())
}

/// The context for one request: a dynamic base URL resolved from the
/// request, or a missing one derived from it, plus request-aware trusted
/// origins.
pub async fn request_context(base: &Arc<AuthContext>, req: &HttpRequest) -> Result<Arc<AuthContext>> {
	let mut ctx = (**base).clone();
	let trusted_proxy = ctx.options.advanced.trusted_proxy_headers.unwrap_or(false);
	let source = Source { headers: &req.headers, url: Some(&req.url) };
	let request_json = request_json(req);
	match &ctx.options.base_url {
		Some(BaseUrl::Dynamic(d)) => {
			let resolved = url::resolve_dynamic_base_url(d, source, &ctx.base_path, trusted_proxy)?;
			ctx.base_url = resolved.clone();
			ctx.trusted_origins = ctx.compute_trusted_origins(Some(request_json.clone())).await?;
			ctx.trusted_providers = ctx.compute_trusted_providers(Some(request_json)).await?;
			ctx.resolve_cookies_for(&resolved)?;
		}
		_ => {
			let has_base = matches!(&ctx.options.base_url, Some(BaseUrl::Static(s)) if !s.is_empty());
			if !has_base {
				let derived = get_base_url(None, Some(&ctx.base_path), Some(source), true, trusted_proxy)?
					.ok_or_else(|| Error::config("Could not get base URL from request. Please provide a valid base URL."))?;
				let mut opts = (*ctx.options).clone();
				opts.base_url = Some(BaseUrl::Static(get_origin(&derived).unwrap_or_default()));
				ctx.options = Arc::new(opts);
				ctx.base_url = derived;
			}
			ctx.trusted_origins = ctx.compute_trusted_origins(Some(request_json.clone())).await?;
			ctx.trusted_providers = ctx.compute_trusted_providers(Some(request_json)).await?;
		}
	}
	Ok(Arc::new(ctx))
}

pub fn request_json(req: &HttpRequest) -> Value {
	serde_json::json!({ "$request": { "url": req.url, "method": req.method, "headers": super::ctx::headers_to_json(&req.headers) } })
}

/// Matches a route pattern with `:param` segments.
fn match_path(pattern: &str, path: &str) -> Option<Map<String, Value>> {
	let p: Vec<&str> = pattern.trim_end_matches('/').split('/').collect();
	let s: Vec<&str> = path.trim_end_matches('/').split('/').collect();
	if p.len() != s.len() {
		return None;
	}
	let mut params = Map::new();
	for (a, b) in p.iter().zip(&s) {
		if let Some(name) = a.strip_prefix(':') {
			if b.is_empty() {
				return None;
			}
			params.insert(name.to_string(), Value::String(url::try_decode(b)));
		} else if a != b {
			return None;
		}
	}
	Some(params)
}

/// Parses the body by content type, better-call's `getBody`.
fn parse_body(req: &HttpRequest, endpoint: &Endpoint, default_types: &[&str]) -> Result<Option<Value>> {
	if req.body.is_empty() {
		// A sent but empty form is an empty object, as `formData()` reads it;
		// a request without a body has none.
		let form = req
			.headers
			.get("content-type")
			.and_then(|v| v.to_str().ok())
			.is_some_and(|t| t.to_lowercase().contains("application/x-www-form-urlencoded"));
		let sends_body = !matches!(req.method.as_str(), "GET" | "HEAD");
		return Ok((form && sends_body).then(|| Value::Object(Map::new())));
	}
	let content_type = req.headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
	let lower = content_type.to_lowercase();
	let allowed = endpoint.allowed_media_types.unwrap_or(default_types);
	if !allowed.is_empty() {
		let mime = lower.split(';').next().unwrap_or_default().trim();
		if !allowed.iter().any(|a| a.to_lowercase().trim() == mime) {
			let list = allowed.join(", ");
			let message = if lower.is_empty() {
				format!("Content-Type is required. Allowed types: {list}")
			} else {
				format!("Content-Type \"{content_type}\" is not allowed. Allowed types: {list}")
			};
			return Err(ApiError::with_code(415, Some(serde_json::json!({ "message": message, "code": "UNSUPPORTED_MEDIA_TYPE" }))).into());
		}
	}
	let mime = lower.split(';').next().unwrap_or_default().trim().to_string();
	let is_json = mime.starts_with("application/") && (mime == "application/json" || mime.ends_with("+json"));
	if is_json {
		return serde_json::from_slice(&req.body).map(Some).map_err(|_| {
			ApiError::with_code(400, Some(serde_json::json!({ "message": "Invalid JSON in request body", "code": "BAD_REQUEST" }))).into()
		});
	}
	if lower.contains("application/x-www-form-urlencoded") {
		let mut m = Map::new();
		for (k, v) in url::form_urlencoded_parse(&req.body) {
			m.insert(k, Value::String(v));
		}
		return Ok(Some(Value::Object(m)));
	}
	Ok(Some(Value::String(String::from_utf8_lossy(&req.body).into_owned())))
}

/// Handles one HTTP request: plugin `onRequest`, routing, plugin
/// `onResponse`.
pub async fn handle(base: Arc<AuthContext>, req: HttpRequest) -> Result<RawResponse> {
	let auth = request_context(&base, &req).await?;
	let res = route(&auth, req).await?;
	let mut res = res;
	for p in &auth.plugins {
		if let Some(r) = p.on_response(&res).await? {
			return Ok(r);
		}
		let _ = &mut res;
	}
	Ok(res)
}

async fn route(auth: &Arc<AuthContext>, req: HttpRequest) -> Result<RawResponse> {
	let auth = auth.clone();
	let base_path = ::url::Url::parse(&auth.base_url).map(|u| u.path().to_string()).unwrap_or_default();

	// onRequest: disabled paths, rate limiting.
	let normalized = normalize_pathname(&req.url, &base_path);
	if auth.options.disabled_paths.contains(&normalized) {
		return Ok(text(404, "Not Found"));
	}
	auth.adapter.check_schema().await?;
	if let Some(limited) = crate::rate_limit::on_request(&auth, &req).await? {
		return Ok(limited);
	}
	let mut req = req;
	for p in &auth.plugins {
		match p.on_request(&auth, &req).await? {
			Some(crate::plugins::OnRequest::Respond(r)) => return Ok(r),
			Some(crate::plugins::OnRequest::Replace(r)) => req = r,
			None => {}
		}
	}

	let parsed = ::url::Url::parse(&req.url).map_err(|e| Error::internal(e.to_string()))?;
	let pathname = parsed.path().to_string();
	let base = if base_path != "/" { base_path.trim_end_matches('/').to_string() } else { String::new() };
	let path = if base.is_empty() {
		pathname.clone()
	} else {
		match pathname.strip_prefix(&format!("{base}/")) {
			Some(rest) => format!("/{rest}"),
			None => return Ok(not_found()),
		}
	};
	if path.is_empty() || path.contains("//") {
		return Ok(not_found());
	}
	let all = endpoints(&auth);
	let candidate = all.iter().filter(|e| !e.server_only).find_map(|e| {
		let ok_method = e.methods.iter().any(|m| *m == "*" || m.eq_ignore_ascii_case(&req.method));
		if !ok_method {
			return None;
		}
		match_path(&e.path, &path).map(|p| (e.clone(), p))
	});
	let Some((endpoint, params)) = candidate else { return Ok(not_found()) };
	if path.ends_with('/') != endpoint.path.ends_with('/') && !auth.options.advanced.skip_trailing_slashes {
		return Ok(not_found());
	}

	let mut query = Map::new();
	for (k, v) in parsed.query_pairs() {
		let (k, v) = (k.into_owned(), Value::String(v.into_owned()));
		match query.get_mut(&k) {
			Some(Value::Array(a)) => a.push(v),
			Some(existing) => {
				let prev = existing.take();
				*existing = Value::Array(vec![prev, v]);
			}
			None => {
				query.insert(k, v);
			}
		}
	}

	let request = RequestInfo {
		url: req.url.clone(),
		method: req.method.clone(),
		headers: req.headers.clone(),
		body: endpoint.clone_request.then(|| Arc::new(req.body.clone())),
	};
	let run = async {
		let body = if endpoint.disable_body { None } else { parse_body(&req, &endpoint, &["application/json"])? };
		let input = Input {
			body,
			query: Some(Value::Object(query)),
			headers: Some(req.headers.clone()),
			params,
			request: Some(request),
			method: Some(req.method.clone()),
			as_response: true,
			transaction: None,
		};
		// Router middleware: the origin check runs on every path.
		let mut probe = super::Ctx::new(auth.clone(), &endpoint, req.method.clone(), Some(req.headers.clone()), input.clone());
		super::middleware::origin_check(&mut probe).await?;
		dispatch(auth.clone(), &endpoint, input).await
	};
	match run.await {
		Ok(out) => Ok(out.into_response()),
		Err(Error::Api(e)) => Ok(on_api_error(&auth, *e).await),
		Err(e) => {
			if auth.options.on_api_error.throw {
				return Err(e);
			}
			if let Some(f) = &auth.options.on_api_error.on_error {
				if let Err(hook_error) = f.call(vec![serde_json::json!({ "name": "Error", "message": e.to_string() })]).await {
					auth.logger.error_with("onAPIError.onError threw", &hook_error);
				}
			} else {
				auth.logger.error_with("", &e);
			}
			Ok(RawResponse { status: 500, status_text: Some("Internal Server Error".into()), headers: HeaderMap::new(), body: vec![] })
		}
	}
}

async fn on_api_error(auth: &AuthContext, e: ApiError) -> RawResponse {
	if !e.is_redirect() {
		if let Some(f) = &auth.options.on_api_error.on_error {
			let reported = f.call(vec![serde_json::json!({ "status": e.status.to_json(), "body": e.body, "message": e.message() })]).await;
			if let Err(hook_error) = reported {
				auth.logger.error_with("onAPIError.onError threw", &hook_error);
			}
		} else if e.status_code() == 500 {
			auth.logger.error(&e.message());
		}
	}
	super::Output { result: Err(e), headers: HeaderMap::new(), status: None }.into_response()
}
