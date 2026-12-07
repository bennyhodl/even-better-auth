//! The server as a [`tower`](https://docs.rs/tower) `Service`, so it mounts
//! in axum, hyper, or anything else built on tower:
//!
//! ```ignore
//! let app = axum::Router::new().route_service("/api/auth/{*rest}", auth.service());
//! ```
//!
//! It accepts requests with or without the base path (`/api/auth`), so
//! `nest_service`, which strips the prefix, works too.

use std::convert::Infallible;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::Body;
use http_body_util::{BodyExt, Full, Limited};

use crate::hooks::Auth;
use crate::runtime::{BoxFuture, boxed};
use crate::{BetterAuth, HttpRequest};

/// Request bodies larger than this are refused with 413.
pub const DEFAULT_BODY_LIMIT: usize = 1024 * 1024;

/// See [`BetterAuth::service`].
pub struct AuthService<A: Auth> {
	auth: BetterAuth<A>,
	body_limit: usize,
}

impl<A: Auth> Clone for AuthService<A> {
	fn clone(&self) -> Self {
		AuthService { auth: self.auth.clone(), body_limit: self.body_limit }
	}
}

impl<A: Auth> AuthService<A> {
	/// Refuses request bodies over `bytes` (1 MiB by default).
	pub fn body_limit(mut self, bytes: usize) -> Self {
		self.body_limit = bytes;
		self
	}
}

impl<A: Auth> BetterAuth<A> {
	/// The HTTP handler as a tower `Service`.
	pub fn service(&self) -> AuthService<A> {
		AuthService { auth: self.clone(), body_limit: DEFAULT_BODY_LIMIT }
	}
}

fn response(status: u16, headers: http::HeaderMap, body: Vec<u8>) -> http::Response<Full<Bytes>> {
	let mut res = http::Response::new(Full::new(Bytes::from(body)));
	*res.status_mut() = http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);
	*res.headers_mut() = headers;
	res
}

impl<A: Auth> AuthService<A> {
	/// The absolute URL the router sees: the configured origin (or the
	/// `Host` the request came to, when the base URL is dynamic), and the
	/// path under the base path.
	fn url(&self, parts: &http::request::Parts) -> String {
		let ctx = self.auth.context();
		let path_and_query = parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
		let base_path = ctx.base_path.trim_end_matches('/');
		let path = if base_path.is_empty()
			|| path_and_query == base_path
			|| path_and_query.starts_with(&format!("{base_path}/"))
			|| path_and_query.starts_with(&format!("{base_path}?"))
		{
			path_and_query.to_string()
		} else {
			format!("{base_path}{path_and_query}")
		};
		let origin = match (parts.uri.scheme_str(), parts.uri.authority()) {
			(Some(scheme), Some(authority)) => format!("{scheme}://{authority}"),
			_ => match ::url::Url::parse(&ctx.base_url) {
				Ok(base) if !ctx.base_url.is_empty() => base.origin().ascii_serialization(),
				_ => {
					let host = parts.headers.get(http::header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("localhost");
					format!("http://{host}")
				}
			},
		};
		format!("{origin}{path}")
	}
}

impl<A, B> tower_service::Service<http::Request<B>> for AuthService<A>
where
	A: Auth,
	B: Body + Send + 'static,
	B::Data: Send,
	B::Error: std::error::Error + Send + Sync + 'static,
{
	type Response = http::Response<Full<Bytes>>;
	type Error = Infallible;
	type Future = BoxFuture<'static, Result<Self::Response, Infallible>>;

	fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
		Poll::Ready(Ok(()))
	}

	fn call(&mut self, req: http::Request<B>) -> Self::Future {
		let (parts, body) = req.into_parts();
		let url = self.url(&parts);
		let (auth, limit) = (self.auth.clone(), self.body_limit);
		boxed(async move {
			let body = match Limited::new(body, limit).collect().await {
				Ok(collected) => collected.to_bytes().to_vec(),
				Err(e) if e.downcast_ref::<http_body_util::LengthLimitError>().is_some() => {
					return Ok(response(413, http::HeaderMap::new(), vec![]));
				}
				Err(_) => return Ok(response(400, http::HeaderMap::new(), vec![])),
			};
			let request = HttpRequest { method: parts.method.to_string(), url, headers: parts.headers, body };
			Ok(match auth.handle(request).await {
				Ok(raw) => response(raw.status, raw.headers, raw.body),
				Err(e) => {
					auth.context().logger.error_with("Request failed:", &e);
					response(500, http::HeaderMap::new(), vec![])
				}
			})
		})
	}
}
