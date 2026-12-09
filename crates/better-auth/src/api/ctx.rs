//! The endpoint context: better-call's internal context merged with
//! better-auth's `ctx.context`.

use std::sync::Arc;

use http::{HeaderMap, HeaderName, HeaderValue};
use indexmap::IndexMap;
use serde_json::{Map, Value, json};

use super::{Endpoint, Input, Reply};
use crate::context::AuthContext;
use crate::cookies::{self, AuthCookie};
use crate::db::{InternalAdapter, Scope, SessionWithUser};
use crate::error::{ApiError, Result};
use crate::options::CookieAttributes;

/// The request behind a call, when there is one.
#[derive(Debug, Clone)]
pub struct RequestInfo {
	pub url: String,
	pub method: String,
	pub headers: HeaderMap,
	/// The body as sent, for an endpoint that reads it again
	/// (`cloneRequest`); `None` for any other endpoint and for a call
	/// through `auth.api`.
	pub body: Option<Arc<Vec<u8>>>,
}

pub struct Ctx {
	pub auth: Arc<AuthContext>,
	pub endpoint: Endpoint,
	pub path: String,
	pub method: String,
	pub body: Value,
	pub query: Value,
	pub params: Map<String, Value>,
	/// Request headers.
	pub headers: Option<HeaderMap>,
	pub request: Option<RequestInfo>,
	pub as_response: bool,
	pub response_headers: HeaderMap,
	pub status: Option<u16>,
	/// `ctx.context.session`.
	pub session: Option<SessionWithUser>,
	/// `ctx.context.newSession`, set by `setSessionCookie`.
	pub new_session: Option<SessionWithUser>,
	/// `ctx.context.returned`, what the handler produced (after hooks).
	pub returned: Option<std::result::Result<Reply, ApiError>>,
	pub scope: Scope,
	/// The OAuth state parsed for this request (`getOAuthState()`).
	pub oauth_state: Option<Value>,
	/// `setShouldSkipSessionRefresh`: a plugin asked this request not to
	/// refresh the session (e.g. a server component that cannot set cookies).
	pub skip_session_refresh: bool,
	/// Values a plugin keeps for the rest of the request, by key
	/// (`defineRequestState` upstream). A context for another endpoint in
	/// the same request ([`sub`](Ctx::sub)) starts with a copy.
	pub request_state: Map<String, Value>,
	cookies: Option<IndexMap<String, String>>,
	had_body: bool,
	had_query: bool,
}

impl Ctx {
	pub fn new(auth: Arc<AuthContext>, endpoint: &Endpoint, method: String, headers: Option<HeaderMap>, input: Input) -> Ctx {
		let had_body = input.body.is_some();
		let had_query = input.query.is_some();
		let scope = match &input.transaction {
			Some(tx) => Scope::within(tx),
			None => Scope::new(auth.adapter.clone()),
		};
		let mut ctx = Ctx {
			scope,
			auth,
			endpoint: endpoint.clone(),
			path: endpoint.path.to_string(),
			method,
			body: input.body.unwrap_or(Value::Null),
			query: input.query.unwrap_or(Value::Null),
			params: input.params,
			headers,
			request: input.request,
			as_response: input.as_response,
			response_headers: HeaderMap::new(),
			status: None,
			session: None,
			new_session: None,
			returned: None,
			oauth_state: None,
			skip_session_refresh: false,
			request_state: Map::new(),
			cookies: None,
			had_body,
			had_query,
		};
		ctx.refresh_scope();
		ctx
	}

	/// A context for calling another endpoint's handler from inside this
	/// one, sharing the request (`getSession()({...ctx})` upstream).
	pub fn sub(&self, endpoint: &Endpoint, method: &str, query: Option<Value>) -> Ctx {
		let mut c = Ctx::new(
			self.auth.clone(),
			endpoint,
			method.to_string(),
			self.headers.clone(),
			Input {
				body: None,
				query,
				headers: self.headers.clone(),
				params: self.params.clone(),
				request: self.request.clone(),
				method: Some(method.into()),
				as_response: false,
				transaction: None,
			},
		);
		c.scope = self.scope.clone();
		c.request_state = self.request_state.clone();
		c
	}

	/// A copy of this context for work that outlives a borrow of it, such as
	/// a function lent to a host while a handler runs: the same request,
	/// session, state and transaction; its response headers are its own.
	pub fn fork(&self) -> Ctx {
		let mut c = self.sub(&self.endpoint, &self.method, Some(self.query.clone()));
		c.path = self.path.clone();
		c.body = self.body.clone();
		c.had_body = self.had_body;
		c.had_query = self.had_query;
		c.session = self.session.clone();
		c.new_session = self.new_session.clone();
		c.oauth_state = self.oauth_state.clone();
		c.as_response = self.as_response;
		c
	}

	/// Rebuilds the database scope's endpoint view after headers change.
	pub fn refresh_scope(&mut self) {
		let view = self.view();
		let headers = self.headers.clone().or_else(|| self.request.as_ref().map(|r| r.headers.clone()));
		self.scope = self.scope.clone().with_endpoint(view, headers, self.auth.clone());
	}

	/// A JSON view of this context for user callbacks (database hooks,
	/// `validateUserInfo`), shaped like the JS endpoint context.
	pub fn view(&self) -> Value {
		let mut v = json!({
			"path": self.path,
			"method": self.method,
			"body": self.body,
			"query": self.query,
			"params": self.params,
		});
		if let Some(h) = &self.headers {
			v["headers"] = headers_to_json(h);
		}
		if let Some(r) = &self.request {
			v["request"] = json!({ "url": r.url, "method": r.method, "headers": headers_to_json(&r.headers) });
		}
		if let Some(tx) = self.scope.transaction_ref() {
			v["$tx"] = tx;
		}
		json!({ "$ctx": v })
	}

	pub fn body_opt(&self) -> Option<&Value> {
		(self.had_body || !self.body.is_null()).then_some(&self.body)
	}

	pub fn query_opt(&self) -> Option<&Value> {
		(self.had_query || !self.query.is_null()).then_some(&self.query)
	}

	pub fn internal(&self) -> &InternalAdapter {
		&self.auth.internal
	}

	/// A body field as a string.
	pub fn body_str(&self, key: &str) -> Option<&str> {
		self.body.get(key).and_then(Value::as_str)
	}

	pub fn query_str(&self, key: &str) -> Option<&str> {
		self.query.get(key).and_then(Value::as_str)
	}

	/// A request header.
	pub fn header(&self, name: &str) -> Option<&str> {
		self.headers.as_ref()?.get(name).and_then(|v| v.to_str().ok())
	}

	/// A header from `ctx.request` (not overridable by hooks).
	pub fn request_header(&self, name: &str) -> Option<&str> {
		self.request.as_ref()?.headers.get(name).and_then(|v| v.to_str().ok())
	}

	pub fn set_headers(&mut self, headers: HeaderMap) {
		self.headers = Some(headers);
		self.cookies = None;
		self.refresh_scope();
	}

	fn cookie_map(&mut self) -> &IndexMap<String, String> {
		if self.cookies.is_none() {
			let raw = self.header("cookie").map(String::from);
			self.cookies = Some(raw.map(|r| cookies::parse_cookies_lenient(&r)).unwrap_or_default());
		}
		self.cookies.as_ref().unwrap()
	}

	pub fn get_cookie(&mut self, name: &str) -> Option<String> {
		self.cookie_map().get(name).filter(|v| !v.is_empty()).cloned()
	}

	/// `ctx.getSignedCookie`: `None` when missing or unsigned, `Some(Err)`
	/// when the signature does not match (`false` upstream).
	pub fn get_signed_cookie(&mut self, name: &str) -> Option<std::result::Result<String, ()>> {
		let secret = self.auth.secret.clone();
		let value = self.cookie_map().get(name)?.clone();
		if value.is_empty() {
			return None;
		}
		crate::crypto::unsign_cookie_value(&value, &secret)
	}

	/// A signed cookie's value, treating a bad signature as absent.
	pub fn signed_cookie(&mut self, name: &str) -> Option<String> {
		self.get_signed_cookie(name).and_then(|r| r.ok())
	}

	/// All request cookies (better-call's parser).
	pub fn request_cookies(&mut self) -> IndexMap<String, String> {
		self.cookie_map().clone()
	}

	pub fn set_header(&mut self, name: &str, value: &str) {
		if let (Ok(n), Ok(v)) = (HeaderName::try_from(name), HeaderValue::try_from(value)) {
			self.response_headers.insert(n, v);
		}
	}

	pub fn set_cookie(&mut self, name: &str, value: &str, attrs: &CookieAttributes) -> Result<String> {
		let c = cookies::serialize_cookie(name, value, attrs)?;
		self.append_set_cookie(&c);
		Ok(c)
	}

	pub fn set_signed_cookie(&mut self, name: &str, value: &str, attrs: &CookieAttributes) -> Result<String> {
		let c = cookies::serialize_signed_cookie(name, value, &self.auth.secret.clone(), attrs)?;
		self.append_set_cookie(&c);
		Ok(c)
	}

	fn append_set_cookie(&mut self, c: &str) {
		if let Ok(v) = HeaderValue::try_from(c) {
			self.response_headers.append(http::header::SET_COOKIE, v);
		}
	}

	pub fn pending_set_cookies(&self) -> Vec<String> {
		self.response_headers.get_all(http::header::SET_COOKIE).iter().filter_map(|v| v.to_str().ok().map(String::from)).collect()
	}

	/// Drops queued `set-cookie` entries for `name` and its chunks.
	pub fn remove_set_cookie(&mut self, name: &str) {
		let keep: Vec<String> =
			self.pending_set_cookies().into_iter().filter(|e| !e.starts_with(&format!("{name}=")) && !e.starts_with(&format!("{name}."))).collect();
		self.response_headers.remove(http::header::SET_COOKIE);
		for e in keep {
			self.append_set_cookie(&e);
		}
	}

	pub fn has_pending_set_cookie(&self, name: &str) -> bool {
		self.pending_set_cookies().iter().any(|e| e.starts_with(&format!("{name}=")) || e.starts_with(&format!("{name}.")))
	}

	/// `expireCookie`: replaces any queued value with an expired one.
	pub fn expire_cookie(&mut self, cookie: &AuthCookie) -> Result<()> {
		self.remove_set_cookie(&cookie.name);
		let attrs = CookieAttributes { max_age: Some(0), ..cookie.attributes.clone() };
		self.set_cookie(&cookie.name, "", &attrs)?;
		Ok(())
	}

	/// `ctx.redirect(url)`: a 302 carrying the headers set so far.
	pub fn redirect(&mut self, url: &str) -> ApiError {
		self.set_header("location", url);
		ApiError::redirect(url, self.response_headers.clone())
	}

	pub fn json(&self, v: Value) -> Result<Reply> {
		Ok(Reply::Json(v))
	}

	/// Runs `f` inside a database transaction, `runWithTransaction`
	/// upstream: writes roll back on error and after-commit hooks wait.
	pub async fn in_transaction<T: crate::runtime::MaybeSend>(
		&mut self,
		f: impl for<'b> FnOnce(&'b mut Ctx) -> crate::runtime::BoxFuture<'b, Result<T>> + crate::runtime::MaybeSend,
	) -> Result<T> {
		let scope = self.scope.clone();
		scope
			.transaction(move |trx| async move {
				let outer = std::mem::replace(&mut self.scope, trx);
				let r = f(self).await;
				self.scope = outer;
				r
			})
			.await
	}

	/// The scope with this context's endpoint attached.
	pub fn scope(&self) -> &Scope {
		&self.scope
	}

	/// The request as a JSON value for user callbacks that receive one.
	pub fn request_json(&self) -> Value {
		match &self.request {
			Some(r) => json!({ "$request": { "url": r.url, "method": r.method, "headers": headers_to_json(&r.headers) } }),
			None => json!({ "$undefined": true }),
		}
	}
}

pub fn headers_to_json(h: &HeaderMap) -> Value {
	let mut out: Vec<Value> = vec![];
	for (k, v) in h {
		out.push(json!([k.as_str(), v.to_str().unwrap_or_default()]));
	}
	Value::Array(out)
}
