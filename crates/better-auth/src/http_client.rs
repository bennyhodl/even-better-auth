//! Outbound HTTP, for OAuth token exchange, user info and JWKS fetches.
//!
//! The server never picks an HTTP library itself: hosts provide an
//! [`HttpClient`] with better-fetch semantics (JSON in, `{ data, error }`
//! out). In the WASM build it is better-fetch itself, so request mocks in
//! tests see our traffic.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::error::{Error, Result};
use crate::runtime::{MaybeSend, MaybeSync};

#[derive(Debug, Clone, PartialEq)]
pub enum Body {
	/// `application/x-www-form-urlencoded` (a `URLSearchParams` upstream).
	Form(Vec<(String, String)>),
	Json(Value),
	Text(String),
}

impl Body {
	pub fn form(pairs: &[(&str, &str)]) -> Body {
		Body::Form(pairs.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect())
	}
	pub fn get(&self, key: &str) -> Option<&str> {
		match self {
			Body::Form(p) => p.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str()),
			_ => None,
		}
	}
}

#[derive(Debug, Clone)]
pub struct FetchRequest {
	pub method: String,
	pub url: String,
	/// Query parameters appended to `url` (better-fetch's `query`).
	pub query: Vec<(String, String)>,
	pub headers: Vec<(String, String)>,
	pub body: Option<Body>,
	/// Treat an HTTP redirect as an error instead of following it
	/// (`fetchRefusingRedirects`).
	pub refuse_redirects: bool,
	/// Upstream makes this request with the platform `fetch` (jose's
	/// `createRemoteJWKSet`), not better-fetch. Only a JavaScript host can
	/// tell the two apart.
	pub plain_fetch: bool,
	/// Answer an HTTP redirect with [`FetchResult::Redirect`] instead of
	/// following or refusing it, for a caller that decides hop by hop
	/// (`redirect: "manual"`).
	pub manual_redirects: bool,
	/// Give up after this many milliseconds (an `AbortSignal.timeout`).
	pub timeout_ms: Option<u64>,
}

impl FetchRequest {
	pub fn get(url: impl Into<String>) -> Self {
		FetchRequest {
			method: "GET".into(),
			url: url.into(),
			query: vec![],
			headers: vec![],
			body: None,
			refuse_redirects: true,
			plain_fetch: false,
			manual_redirects: false,
			timeout_ms: None,
		}
	}
	pub fn post(url: impl Into<String>, body: Body) -> Self {
		FetchRequest { method: "POST".into(), body: Some(body), ..FetchRequest::get(url) }
	}
	pub fn header(mut self, k: &str, v: impl Into<String>) -> Self {
		let k = k.to_lowercase();
		self.headers.retain(|(n, _)| *n != k);
		self.headers.push((k, v.into()));
		self
	}
	pub fn headers(mut self, h: &[(String, String)]) -> Self {
		for (k, v) in h {
			self = self.header(k, v.clone());
		}
		self
	}
	pub fn query(mut self, pairs: &[(&str, &str)]) -> Self {
		self.query.extend(pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())));
		self
	}
	/// `url` with `query` appended.
	pub fn full_url(&self) -> String {
		if self.query.is_empty() {
			return self.url.clone();
		}
		let pairs: Vec<(&str, &str)> = self.query.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
		let sep = if self.url.contains('?') { '&' } else { '?' };
		// better-fetch encodes spaces as `%20`.
		format!("{}{sep}{}", self.url, crate::url::form_urlencode(&pairs).replace('+', "%20"))
	}
	pub fn follow_redirects(mut self) -> Self {
		self.refuse_redirects = false;
		self
	}
}

/// better-fetch's result: data on 2xx, an error object otherwise.
#[derive(Debug, Clone, PartialEq)]
pub enum FetchResult {
	Data(Value),
	Error {
		status: u16,
		status_text: String,
		body: Value,
	},
	/// A redirect the request asked to see
	/// ([`FetchRequest::manual_redirects`]), with its `Location`.
	Redirect {
		status: u16,
		location: Option<String>,
	},
}

impl FetchResult {
	pub fn data(self) -> Option<Value> {
		match self {
			FetchResult::Data(v) => Some(v),
			FetchResult::Error { .. } | FetchResult::Redirect { .. } => None,
		}
	}
	/// The error as better-fetch builds it: `{ status, statusText, ...body }`.
	pub fn error_json(&self) -> Option<Value> {
		match self {
			FetchResult::Data(_) => None,
			// better-fetch reports an unfollowed redirect as an error response.
			FetchResult::Redirect { status, .. } => Some(json!({ "status": status, "statusText": "" })),
			FetchResult::Error { status, status_text, body } => {
				let mut e = json!({ "status": status, "statusText": status_text });
				if let Value::Object(m) = body {
					for (k, v) in m {
						e[k] = v.clone();
					}
				}
				Some(e)
			}
		}
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait HttpClient: MaybeSend + MaybeSync {
	/// Performs the request. A refused redirect is an `Err` whose message
	/// names the endpoint, as upstream raises it.
	async fn fetch(&self, req: FetchRequest) -> Result<FetchResult>;
}

/// The error upstream raises for a refused redirect.
pub fn redirect_refused(url: &str) -> Error {
	Error::config(format!(
		"The OAuth endpoint \"{url}\" returned an HTTP redirect. Server-side OAuth fetches refuse redirects to prevent SSRF; configure the final endpoint URL."
	))
}

/// A client for hosts that make no outbound calls; every fetch fails.
pub struct NoHttp;

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl HttpClient for NoHttp {
	async fn fetch(&self, req: FetchRequest) -> Result<FetchResult> {
		Err(Error::internal(format!("no HTTP client configured to fetch {}", req.url)))
	}
}

pub type SharedHttp = Arc<dyn HttpClient>;

/// An [`HttpClient`] over reqwest, answering the way better-fetch does:
/// a 2xx body as data (JSON when it parses, text otherwise), any other
/// status as an error object.
#[cfg(feature = "reqwest")]
#[derive(Clone)]
pub struct ReqwestClient {
	following: reqwest::Client,
	refusing: reqwest::Client,
}

#[cfg(feature = "reqwest")]
impl ReqwestClient {
	pub fn new() -> Self {
		let refusing = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().expect("reqwest client");
		ReqwestClient { following: reqwest::Client::new(), refusing }
	}
}

#[cfg(feature = "reqwest")]
impl Default for ReqwestClient {
	fn default() -> Self {
		Self::new()
	}
}

#[cfg(feature = "reqwest")]
#[async_trait::async_trait]
impl HttpClient for ReqwestClient {
	async fn fetch(&self, req: FetchRequest) -> Result<FetchResult> {
		let client = if req.refuse_redirects || req.manual_redirects { &self.refusing } else { &self.following };
		let method = reqwest::Method::from_bytes(req.method.as_bytes()).map_err(|e| Error::internal(e.to_string()))?;
		let url = req.full_url();
		let mut builder = client.request(method, &url);
		let has = |name: &str| req.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name));
		for (k, v) in &req.headers {
			builder = builder.header(k, v);
		}
		builder = match req.body {
			None => builder,
			Some(Body::Form(pairs)) => {
				let body = crate::url::form_urlencode(&pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect::<Vec<_>>());
				let builder = if has("content-type") { builder } else { builder.header("content-type", "application/x-www-form-urlencoded") };
				builder.body(body)
			}
			Some(Body::Json(v)) => {
				let builder = if has("content-type") { builder } else { builder.header("content-type", "application/json") };
				builder.body(v.to_string())
			}
			Some(Body::Text(t)) => builder.body(t),
		};
		if let Some(ms) = req.timeout_ms {
			builder = builder.timeout(std::time::Duration::from_millis(ms));
		}
		let response = builder.send().await.map_err(|e| Error::internal(e.to_string()))?;
		let status = response.status();
		if req.manual_redirects && status.is_redirection() {
			let location = response.headers().get(reqwest::header::LOCATION).and_then(|v| v.to_str().ok()).map(String::from);
			return Ok(FetchResult::Redirect { status: status.as_u16(), location });
		}
		if req.refuse_redirects && status.is_redirection() {
			return Err(redirect_refused(&req.url));
		}
		let text = response.text().await.map_err(|e| Error::internal(e.to_string()))?;
		let body = if text.is_empty() { Value::Null } else { serde_json::from_str(&text).unwrap_or(Value::String(text)) };
		if status.is_success() {
			return Ok(FetchResult::Data(body));
		}
		Ok(FetchResult::Error { status: status.as_u16(), status_text: status.canonical_reason().unwrap_or_default().to_string(), body })
	}
}
