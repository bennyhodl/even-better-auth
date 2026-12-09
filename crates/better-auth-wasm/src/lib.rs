//! The WASM build of `better-auth`, driven from JS by the parity shim.
//!
//! Everything crosses the boundary as JSON text. JS provides a bridge
//! object with:
//!
//! - `invoke(id, argsJson)`: runs the user function behind a `{"$fn": id}`
//!   handle in the options and resolves to its JSON result;
//! - `adapter(method, argsJson)`: runs a database adapter method;
//! - `log(level, line, argsJson)`: the default log sink.
//!
//! This crate only implements `better-auth`'s public seams (`Adapter`,
//! `Callback`, the log sink) with those functions.

use std::cell::RefCell;
use std::future::Future;
use std::sync::Arc;

use better_auth::api::{Input, Output, Reply, RequestInfo};
use better_auth::db::{Adapter, FindMany, Join, Record, TransactionWork, Where};
use better_auth::error::{Error, Result};
use better_auth::runtime::boxed;
use better_auth::{BetterAuth, Callback, HttpRequest, Options};
use http::{HeaderMap, HeaderName, HeaderValue};
use js_sys::{Function, Promise};
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

thread_local! {
	static LOG: std::cell::RefCell<Option<Function>> = const { std::cell::RefCell::new(None) };
	/// Transactions with work waiting for JS to commit them, by id.
	static AFTER_COMMIT: std::cell::RefCell<std::collections::HashMap<u32, better_auth::db::Transaction>> = Default::default();
	static NEXT_AFTER_COMMIT: std::cell::Cell<u32> = const { std::cell::Cell::new(1) };
}

/// Keeps `tx` until JS runs its after-commit work ([`Auth::after_commit`]);
/// `None` when nothing waits.
fn defer_after_commit(tx: better_auth::db::Transaction) -> Option<u32> {
	if !tx.has_pending() {
		return None;
	}
	let id = NEXT_AFTER_COMMIT.with(|n| {
		let id = n.get();
		n.set(id + 1);
		id
	});
	AFTER_COMMIT.with(|m| m.borrow_mut().insert(id, tx));
	Some(id)
}

fn js_error(e: JsValue) -> Error {
	let message = js_sys::Reflect::get(&e, &"message".into()).ok().and_then(|m| m.as_string()).unwrap_or_else(|| format!("{e:?}"));
	let name = js_sys::Reflect::get(&e, &"name".into()).ok().and_then(|m| m.as_string()).unwrap_or_else(|| "Error".into());
	// A JS APIError keeps its status and body.
	if name == "APIError"
		&& let Some(json) = js_sys::Reflect::get(&e, &"__json".into()).ok().and_then(|v| v.as_string())
		&& let Ok(v) = serde_json::from_str::<Value>(&json)
	{
		return api_error_from_json(&v);
	}
	// A value JS stashed: the boundary rethrows the original object.
	if let Some(id) = js_sys::Reflect::get(&e, &"__thrown".into()).ok().and_then(|v| v.as_f64()) {
		let mut cause = json!({ "$thrown": id });
		// What identifies a database error (a driver's `code`, `errno`, ...).
		for key in better_auth::db::ERROR_IDENTIFIERS {
			match js_sys::Reflect::get(&e, &key.into()) {
				Ok(v) if v.as_string().is_some() => cause[key] = json!(v.as_string()),
				Ok(v) if v.as_f64().is_some() => cause[key] = json!(v.as_f64()),
				_ => {}
			}
		}
		// The codes down its cause chain, which classify a failed fetch.
		if let Some(chain) = js_sys::Reflect::get(&e, &"__causeChain".into()).ok().and_then(|v| v.as_string())
			&& let Ok(chain) = serde_json::from_str::<Value>(&chain)
		{
			cause["cause"] = chain;
		}
		return Error::Internal { name, message, cause: Some(Box::new(cause)) };
	}
	// Keep a thrown plain value (not an Error) as the cause, as JSON.
	let is_error = e.is_instance_of::<js_sys::Error>();
	let cause = if is_error {
		None
	} else {
		js_sys::JSON::stringify(&e).ok().and_then(|s| s.as_string()).and_then(|s| serde_json::from_str(&s).ok()).map(Box::new)
	};
	Error::Internal { name, message, cause }
}

fn api_error_from_json(v: &Value) -> Error {
	let status = v.get("status").cloned().unwrap_or(Value::Null);
	let body = v.get("body").cloned().filter(|b| !b.is_null());
	let mut err = match status {
		Value::Number(n) => better_auth::ApiError::with_code(n.as_u64().unwrap_or(500) as u16, body),
		Value::String(s) => {
			let name: &'static str = Box::leak(s.into_boxed_str());
			better_auth::ApiError::new(name, body)
		}
		_ => better_auth::ApiError::with_code(500, body),
	};
	// `mergeAPIErrorHeaders`: what the endpoint set before throwing, then the
	// error's own headers (cookies and exposed names accumulate).
	let mut headers = v.get("accumulatedHeaders").map(headers_from_json).unwrap_or_default();
	if let Some(own) = v.get("headers") {
		better_auth::api::merge_response_headers(&mut headers, &headers_from_json(own));
	}
	err.headers = headers;
	err.into()
}

async fn call_js(f: &Function, args: &[JsValue]) -> Result<Value> {
	let arr = js_sys::Array::new();
	for a in args {
		arr.push(a);
	}
	let ret = f.apply(&JsValue::NULL, &arr).map_err(js_error)?;
	let ret = JsFuture::from(Promise::resolve(&ret)).await.map_err(js_error)?;
	match ret.as_string() {
		Some(s) if !s.is_empty() => Ok(serde_json::from_str(&s)?),
		_ => Ok(Value::Null),
	}
}

fn headers_from_json(v: &Value) -> HeaderMap {
	let mut h = HeaderMap::new();
	for pair in v.as_array().into_iter().flatten() {
		let (Some(k), Some(val)) = (pair.get(0).and_then(Value::as_str), pair.get(1).and_then(Value::as_str)) else { continue };
		if let (Ok(k), Ok(val)) = (HeaderName::try_from(k), HeaderValue::try_from(val)) {
			h.append(k, val);
		}
	}
	h
}

fn headers_to_json(h: &HeaderMap) -> Value {
	Value::Array(h.iter().map(|(k, v)| json!([k.as_str(), v.to_str().unwrap_or_default()])).collect())
}

/// Resolves `{"$fn": id}` handles to callbacks that call `invoke(id, argsJson)`.
fn resolver(invoke: Function) -> impl Fn(u64) -> Callback + 'static {
	move |id| {
		let invoke = invoke.clone();
		Callback::new(move |args| {
			// Call now, await later: user code runs even if nobody awaits.
			let arr = js_sys::Array::new();
			arr.push(&JsValue::from_f64(id as f64));
			arr.push(&Value::Array(args).to_string().into());
			let started = invoke.apply(&JsValue::NULL, &arr);
			boxed(async move {
				let ret = started.map_err(js_error)?;
				let ret = JsFuture::from(Promise::resolve(&ret)).await.map_err(js_error)?;
				match ret.as_string() {
					Some(s) if !s.is_empty() => Ok(serde_json::from_str(&s)?),
					_ => Ok(Value::Null),
				}
			})
		})
	}
}

/// A provider's description for its JS facade.
fn describe_provider(p: &dyn better_auth::social::Provider) -> Value {
	json!({
		"id": p.id(),
		"name": p.name(),
		"issuer": p.issuer(),
		"canRefresh": p.can_refresh(),
		"canRevoke": p.supports_revoke(),
		"canEndSession": p.supports_end_session(),
		"hasIdToken": p.id_token().is_some(),
		"hasUserInfoFromIdToken": p.has_user_info_from_id_token(),
		"idToken": p.id_token().map(|c| {
			let one_or_many = |v: &Vec<String>| if v.len() == 1 { json!(v[0]) } else { json!(v) };
			json!({
				"issuer": one_or_many(&c.issuer),
				"audience": one_or_many(&c.audience),
				"algorithms": c.algorithms,
				"maxTokenAge": c.max_token_age,
				"allowOpaqueToken": c.allow_opaque_token,
				// Where keys come from: a URL, or keys supplied inline.
				"jwks": c.jwks_url.clone().map(Value::String).or(c.jwks.clone()),
				"hasVerifyClaims": c.verify_claims.is_some(),
			})
		}),
		"requiresIdTokenNonce": p.requires_id_token_nonce(),
		"callbackPath": p.callback_path(),
	})
}

/// A database adapter implemented by JS. `handle` addresses the
/// transaction adapter JS handed us, when inside one.
#[derive(Clone)]
struct JsAdapter {
	call: Function,
	txn: Function,
	id: String,
	handle: Option<f64>,
	/// The schema check registered for the JS adapter.
	schema_check: Option<Function>,
}

impl JsAdapter {
	async fn run(&self, method: &str, args: Value) -> Result<Value> {
		let handle = self.handle.map(JsValue::from_f64).unwrap_or(JsValue::UNDEFINED);
		call_js(&self.call, &[method.into(), args.to_string().into(), handle]).await
	}
}

fn record(v: Value) -> Option<Record> {
	match v {
		Value::Object(m) => Some(m),
		_ => None,
	}
}

#[async_trait::async_trait(?Send)]
impl Adapter for JsAdapter {
	fn id(&self) -> &str {
		&self.id
	}
	fn validates_schema(&self) -> bool {
		self.schema_check.is_some()
	}
	fn transaction_ref(&self) -> Option<Value> {
		self.handle.map(|h| json!(h))
	}
	async fn check_schema(&self) -> Result<()> {
		match &self.schema_check {
			Some(f) => call_js(f, &[]).await.map(|_| ()),
			None => Ok(()),
		}
	}
	async fn create(&self, model: &str, data: Record, force_allow_id: bool) -> Result<Record> {
		let v = self.run("create", json!({ "model": model, "data": data, "forceAllowId": force_allow_id })).await?;
		Ok(record(v).unwrap_or_default())
	}
	async fn find_one(&self, model: &str, r#where: &[Where], join: Option<&Join>) -> Result<Option<Record>> {
		let mut args = json!({ "model": model, "where": r#where });
		if let Some(j) = join.filter(|j| !j.is_empty()) {
			args["join"] = Value::Object(j.clone());
		}
		Ok(record(self.run("findOne", args).await?))
	}
	async fn find_many(&self, q: FindMany) -> Result<Vec<Record>> {
		let mut args = json!({ "model": q.model, "where": q.r#where });
		if let Some(l) = q.limit {
			args["limit"] = json!(l);
		}
		if let Some(o) = q.offset {
			args["offset"] = json!(o);
		}
		if let Some(s) = q.sort_by {
			args["sortBy"] = serde_json::to_value(s)?;
		}
		if let Some(j) = q.join.filter(|j| !j.is_empty()) {
			args["join"] = Value::Object(j);
		}
		let v = self.run("findMany", args).await?;
		Ok(v.as_array().map(|a| a.iter().filter_map(|r| record(r.clone())).collect()).unwrap_or_default())
	}
	async fn count(&self, model: &str, r#where: &[Where]) -> Result<i64> {
		Ok(self.run("count", json!({ "model": model, "where": r#where })).await?.as_f64().unwrap_or(0.0) as i64)
	}
	async fn update(&self, model: &str, r#where: &[Where], update: Record) -> Result<Option<Record>> {
		Ok(record(self.run("update", json!({ "model": model, "where": r#where, "update": update })).await?))
	}
	async fn update_many(&self, model: &str, r#where: &[Where], update: Record) -> Result<i64> {
		let v = self.run("updateMany", json!({ "model": model, "where": r#where, "update": update })).await?;
		Ok(v.as_f64().unwrap_or(0.0) as i64)
	}
	async fn delete(&self, model: &str, r#where: &[Where]) -> Result<()> {
		self.run("delete", json!({ "model": model, "where": r#where })).await?;
		Ok(())
	}
	async fn delete_many(&self, model: &str, r#where: &[Where]) -> Result<i64> {
		Ok(self.run("deleteMany", json!({ "model": model, "where": r#where })).await?.as_f64().unwrap_or(0.0) as i64)
	}
	async fn consume_one(&self, model: &str, r#where: &[Where]) -> Result<Option<Record>> {
		Ok(record(self.run("consumeOne", json!({ "model": model, "where": r#where })).await?))
	}
	async fn increment_one(&self, model: &str, r#where: &[Where], increment: serde_json::Map<String, Value>, set: Record) -> Result<Option<Record>> {
		Ok(record(self.run("incrementOne", json!({ "model": model, "where": r#where, "increment": increment, "set": set })).await?))
	}
	async fn transaction(&self, work: TransactionWork<'_>) -> Result<()> {
		if self.handle.is_some() {
			return work(Arc::new(self.clone())).await;
		}
		// SAFETY: JS calls `run` (or never does) before the promise awaited
		// below settles, and `run` is dropped right after, so `work` never
		// outlives the borrow it was created with.
		let work: TransactionWork<'static> = unsafe { std::mem::transmute(work) };
		let slot = std::rc::Rc::new(std::cell::RefCell::new(Some(work)));
		let base = self.clone();
		let run = Closure::wrap(Box::new(move |handle: JsValue| -> Promise {
			let work = slot.borrow_mut().take();
			let adapter = JsAdapter { handle: handle.as_f64(), ..base.clone() };
			wasm_bindgen_futures::future_to_promise(async move {
				match work {
					Some(w) => w(Arc::new(adapter)).await.map(|_| JsValue::UNDEFINED).map_err(to_js),
					None => Ok(JsValue::UNDEFINED),
				}
			})
		}) as Box<dyn FnMut(JsValue) -> Promise>);
		let started = self.txn.call1(&JsValue::NULL, run.as_ref()).map_err(js_error)?;
		let result = JsFuture::from(Promise::resolve(&started)).await;
		drop(run);
		result.map(|_| ()).map_err(js_error)
	}
}

/// Outbound HTTP through JS (better-fetch), so test mocks see it.
struct JsHttp {
	fetch: Function,
}

#[async_trait::async_trait(?Send)]
impl better_auth::http_client::HttpClient for JsHttp {
	async fn fetch(&self, req: better_auth::http_client::FetchRequest) -> Result<better_auth::http_client::FetchResult> {
		use better_auth::http_client::{Body, FetchResult};
		let body = match &req.body {
			None => Value::Null,
			Some(Body::Form(pairs)) => json!({ "form": pairs }),
			Some(Body::Json(v)) => json!({ "json": v }),
			Some(Body::Text(t)) => json!({ "text": t }),
		};
		let payload = json!({
			"method": req.method,
			"url": req.url,
			"query": req.query,
			"headers": req.headers,
			"body": body,
			"refuseRedirects": req.refuse_redirects,
			"plainFetch": req.plain_fetch,
			"manualRedirects": req.manual_redirects,
			"timeoutMs": req.timeout_ms,
		});
		let out = call_js(&self.fetch, &[payload.to_string().into()]).await?;
		if out.get("refused").and_then(Value::as_bool) == Some(true) {
			return Err(better_auth::http_client::redirect_refused(&req.url));
		}
		if let Some(r) = out.get("redirect").filter(|r| r.is_object()) {
			return Ok(FetchResult::Redirect {
				status: r.get("status").and_then(Value::as_u64).unwrap_or(0) as u16,
				location: r.get("location").and_then(Value::as_str).map(String::from),
			});
		}
		if let Some(e) = out.get("error").filter(|e| !e.is_null()) {
			let status = e.get("status").and_then(Value::as_u64).unwrap_or(0) as u16;
			let status_text = e.get("statusText").and_then(Value::as_str).unwrap_or_default().to_string();
			let mut body = e.as_object().cloned().unwrap_or_default();
			body.shift_remove("status");
			body.shift_remove("statusText");
			return Ok(FetchResult::Error { status, status_text, body: Value::Object(body) });
		}
		Ok(FetchResult::Data(out.get("data").cloned().unwrap_or(Value::Null)))
	}
}

/// A provider whose calls go through the JS object in
/// `$context.socialProviders`, which calls back into the Rust provider
/// unless test code replaced a method.
/// A provider whose operations run in JS, through the `$context.socialProviders`
/// object of the same id: the facade of a Rust provider (so a test or plugin
/// replacing a method takes effect), or a provider JS code supplied (a
/// plugin's `init`, e.g. generic OAuth).
struct JsProvider {
	meta: ProviderMeta,
	call: Function,
	/// Reads a property of the JS provider object: `(id, key) => value`.
	prop: Function,
}

/// Where a [`JsProvider`]'s description comes from.
enum ProviderMeta {
	Rust(Arc<dyn better_auth::social::Provider>),
	Host(Box<HostProvider>),
}

/// Context fields JS plugins' `init` replaced, the ones the server reads.
#[derive(Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct ContextOverrides {
	skip_origin_check: Option<Value>,
	#[serde(rename = "skipCSRFCheck")]
	skip_csrf_check: Option<Value>,
	session_config: Option<SessionConfigOverrides>,
}

#[derive(Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct SessionConfigOverrides {
	cookie_cache_signer: Option<CookieCacheSignerSpec>,
}

#[derive(serde::Deserialize)]
struct CookieCacheSignerSpec {
	sign: Callback,
	verify: Callback,
}

impl ContextOverrides {
	fn apply(self, ctx: &mut better_auth::AuthContext) {
		if let Some(v) = &self.skip_origin_check {
			ctx.skip_origin_check = better_auth::context::SkipOriginCheck::from_json(v);
		}
		if let Some(v) = &self.skip_csrf_check {
			ctx.skip_csrf_check = better_auth::db::schema::truthy(v);
		}
		// A plugin Rust runs natively (the JWT plugin) set its own in `init`;
		// its JavaScript side's is the same thing in JavaScript.
		if let Some(s) = self.session_config.and_then(|s| s.cookie_cache_signer)
			&& ctx.session_config.cookie_cache_signer.is_none()
		{
			ctx.session_config.cookie_cache_signer =
				Some(std::sync::Arc::new(better_auth::context::CallbackCookieCacheSigner { sign: s.sign, verify: s.verify }));
		}
	}
}

/// A provider JS supplied, as the bridge describes it.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct HostProviderSpec {
	id: String,
	name: String,
	#[serde(default)]
	options: better_auth::social::ProviderOptions,
	/// The methods the JS object has.
	methods: Vec<String>,
	#[serde(default)]
	requires_id_token_nonce: bool,
	issuer: Option<String>,
	#[serde(default)]
	allow_idp_initiated: bool,
}

struct HostProvider {
	spec: HostProviderSpec,
	http: better_auth::http_client::SharedHttp,
}

impl HostProvider {
	fn has(&self, method: &str) -> bool {
		self.spec.methods.iter().any(|m| m == method)
	}
}

impl JsProvider {
	/// A flag on the JS provider object (`a.b` paths), which code may change
	/// after startup; `None` when unset.
	fn flag(&self, path: &str) -> Option<bool> {
		let id: JsValue = better_auth::social::Provider::id(self).into();
		match self.prop.call2(&JsValue::NULL, &id, &path.into()) {
			Ok(v) if !v.is_undefined() && !v.is_null() => Some(v.is_truthy()),
			_ => None,
		}
	}

	async fn run(&self, method: &str, args: Vec<Value>) -> Result<Value> {
		call_js(&self.call, &[better_auth::social::Provider::id(self).into(), method.into(), Value::Array(args).to_string().into()]).await
	}
}

fn tokens_with(t: &better_auth::oauth2::Tokens, input: &better_auth::social::UserInfoInput) -> Value {
	let mut v = t.to_json();
	if let Some(n) = &input.expected_id_token_nonce {
		v["expectedIdTokenNonce"] = json!(n);
	}
	if let Some(u) = &input.user {
		v["user"] = u.clone();
	}
	v
}

#[async_trait::async_trait(?Send)]
impl better_auth::social::Provider for JsProvider {
	fn id(&self) -> &str {
		match &self.meta {
			ProviderMeta::Rust(p) => p.id(),
			ProviderMeta::Host(h) => &h.spec.id,
		}
	}
	fn name(&self) -> &str {
		match &self.meta {
			ProviderMeta::Rust(p) => p.name(),
			ProviderMeta::Host(h) => &h.spec.name,
		}
	}
	fn options(&self) -> &better_auth::social::ProviderOptions {
		match &self.meta {
			ProviderMeta::Rust(p) => p.options(),
			ProviderMeta::Host(h) => &h.spec.options,
		}
	}
	fn callback_path(&self) -> String {
		match &self.meta {
			ProviderMeta::Rust(p) => p.callback_path(),
			ProviderMeta::Host(h) => format!("/callback/{}", h.spec.id),
		}
	}
	fn requires_id_token_nonce(&self) -> bool {
		self.flag("requiresIdTokenNonce").unwrap_or_else(|| match &self.meta {
			ProviderMeta::Rust(p) => p.requires_id_token_nonce(),
			ProviderMeta::Host(h) => h.spec.requires_id_token_nonce,
		})
	}
	/// Set on the facade by JavaScript, or by the provider itself.
	fn disable_sign_up(&self) -> bool {
		self.flag("disableSignUp").unwrap_or(false) || self.flag("options.disableSignUp").unwrap_or(false) || self.options().disable_sign_up
	}
	fn disable_implicit_sign_up(&self) -> bool {
		self.flag("disableImplicitSignUp").unwrap_or(false)
			|| self.flag("options.disableImplicitSignUp").unwrap_or(false)
			|| self.options().disable_implicit_sign_up
	}
	fn issuer(&self) -> Option<String> {
		match &self.meta {
			ProviderMeta::Rust(p) => p.issuer(),
			ProviderMeta::Host(h) => h.spec.issuer.clone(),
		}
	}
	fn allow_idp_initiated(&self) -> bool {
		match &self.meta {
			ProviderMeta::Rust(p) => p.allow_idp_initiated(),
			ProviderMeta::Host(h) => h.spec.allow_idp_initiated,
		}
	}
	fn id_token(&self) -> Option<better_auth::social::IdTokenConfig> {
		match &self.meta {
			ProviderMeta::Rust(p) => p.id_token(),
			ProviderMeta::Host(_) => None,
		}
	}
	fn http(&self) -> &better_auth::http_client::SharedHttp {
		match &self.meta {
			ProviderMeta::Rust(p) => p.http(),
			ProviderMeta::Host(h) => &h.http,
		}
	}
	fn can_refresh(&self) -> bool {
		match &self.meta {
			ProviderMeta::Rust(p) => p.can_refresh(),
			ProviderMeta::Host(h) => h.has("refreshAccessToken"),
		}
	}
	fn supports_revoke(&self) -> bool {
		match &self.meta {
			ProviderMeta::Rust(p) => p.supports_revoke(),
			ProviderMeta::Host(h) => h.has("revokeToken"),
		}
	}
	fn supports_end_session(&self) -> bool {
		match &self.meta {
			ProviderMeta::Rust(p) => p.supports_end_session(),
			ProviderMeta::Host(h) => h.has("createEndSessionURL"),
		}
	}
	async fn create_authorization_url(&self, r: better_auth::social::AuthorizationRequest) -> Result<url::Url> {
		let mut data = json!({
			"state": r.state,
			"codeVerifier": r.code_verifier,
			"scopes": r.scopes,
			"redirectURI": r.redirect_uri,
		});
		if let Some(x) = &r.display {
			data["display"] = json!(x);
		}
		if let Some(x) = &r.login_hint {
			data["loginHint"] = json!(x);
		}
		if let Some(x) = &r.id_token_nonce {
			data["idTokenNonce"] = json!(x);
		}
		if !r.additional_params.is_empty() {
			data["additionalParams"] = Value::Object(r.additional_params.iter().map(|(k, v)| (k.clone(), json!(v))).collect());
		}
		let out = self.run("createAuthorizationURL", vec![data]).await?;
		url::Url::parse(out.as_str().unwrap_or_default()).map_err(|e| Error::internal(e.to_string()))
	}
	async fn validate_authorization_code(&self, r: better_auth::social::CodeExchange) -> Result<Option<better_auth::oauth2::Tokens>> {
		let mut data = json!({ "code": r.code, "redirectURI": r.redirect_uri });
		if let Some(x) = &r.code_verifier {
			data["codeVerifier"] = json!(x);
		}
		if let Some(x) = &r.device_id {
			data["deviceId"] = json!(x);
		}
		let out = self.run("validateAuthorizationCode", vec![data]).await?;
		Ok((!out.is_null()).then(|| better_auth::oauth2::Tokens::from_json(&out)))
	}
	async fn get_user_info(
		&self,
		t: &better_auth::oauth2::Tokens,
		input: &better_auth::social::UserInfoInput,
	) -> Result<Option<better_auth::social::UserInfo>> {
		let out = self.run("getUserInfo", vec![tokens_with(t, input)]).await?;
		Ok(better_auth::social::UserInfo::from_json(&out))
	}
	/// The Rust provider behind the facade decides; the facade then answers.
	fn has_user_info_from_id_token(&self) -> bool {
		matches!(&self.meta, ProviderMeta::Rust(p) if p.has_user_info_from_id_token())
	}
	async fn user_info_from_id_token(&self, id_token: &str) -> Result<Option<better_auth::social::UserInfo>> {
		Ok(better_auth::social::UserInfo::from_json(&self.run("getUserInfoFromIdToken", vec![json!(id_token)]).await?))
	}
	async fn refresh_access_token(&self, refresh_token: &str, ctx: &Value) -> Result<better_auth::oauth2::Tokens> {
		Ok(better_auth::oauth2::Tokens::from_json(&self.run("refreshAccessToken", vec![json!(refresh_token), ctx.clone()]).await?))
	}
	async fn revoke_token(&self, token: &str) -> Result<()> {
		self.run("revokeToken", vec![json!(token)]).await.map(|_| ())
	}
	async fn end_session_url(&self, id_token: Option<&str>, post: Option<&str>, state: Option<&str>) -> Result<Option<String>> {
		let out = self.run("createEndSessionURL", vec![json!({ "idToken": id_token, "postLogoutRedirectURI": post, "state": state })]).await?;
		Ok(out.as_str().map(String::from))
	}
	async fn account_subject(&self, t: &better_auth::oauth2::Tokens, profile: &Value) -> Result<Value> {
		self.run("accountSubject", vec![json!({ "tokens": t.to_json(), "profile": profile })]).await
	}
}

/// Calls the Rust provider directly, for the JS facade's default methods.
async fn provider_direct(p: &Arc<dyn better_auth::social::Provider>, method: &str, a: Vec<Value>) -> Result<Value> {
	use better_auth::social::{AuthorizationRequest, CodeExchange, UserInfoInput};
	let arg = a.first().cloned().unwrap_or(Value::Null);
	let s = |k: &str| arg.get(k).and_then(Value::as_str).map(String::from);
	Ok(match method {
		"createAuthorizationURL" => {
			let url = p
				.create_authorization_url(AuthorizationRequest {
					state: s("state").unwrap_or_default(),
					code_verifier: s("codeVerifier").unwrap_or_default(),
					scopes: arg.get("scopes").and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default(),
					redirect_uri: s("redirectURI").unwrap_or_default(),
					display: s("display"),
					login_hint: s("loginHint"),
					id_token_nonce: s("idTokenNonce"),
					additional_params: arg
						.get("additionalParams")
						.and_then(Value::as_object)
						.map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string())).collect())
						.unwrap_or_default(),
				})
				.await?;
			json!(url.as_str())
		}
		"validateAuthorizationCode" => p
			.validate_authorization_code(CodeExchange {
				code: s("code").unwrap_or_default(),
				redirect_uri: s("redirectURI").unwrap_or_default(),
				code_verifier: s("codeVerifier"),
				device_id: s("deviceId"),
			})
			.await?
			.map(|t| t.to_json())
			.unwrap_or(Value::Null),
		"getUserInfo" => {
			let t = better_auth::oauth2::Tokens::from_json(&arg);
			let input = UserInfoInput { expected_id_token_nonce: s("expectedIdTokenNonce"), user: arg.get("user").cloned() };
			p.get_user_info(&t, &input).await?.map(|i| json!({ "user": i.user, "data": i.data })).unwrap_or(Value::Null)
		}
		"getUserInfoFromIdToken" => p
			.user_info_from_id_token(arg.as_str().unwrap_or_default())
			.await?
			.map(|i| json!({ "user": i.user, "data": i.data }))
			.unwrap_or(Value::Null),
		// The facade hands back the endpoint context it was called with.
		"refreshAccessToken" => {
			let ctx = a.get(1).filter(|c| !c.is_null()).map(|c| json!({ "$ctx": c })).unwrap_or(Value::Null);
			p.refresh_access_token(arg.as_str().unwrap_or_default(), &ctx).await?.to_json()
		}
		"revokeToken" => {
			p.revoke_token(arg.as_str().unwrap_or_default()).await?;
			Value::Null
		}
		"createEndSessionURL" => p
			.end_session_url(s("idToken").as_deref(), s("postLogoutRedirectURI").as_deref(), s("state").as_deref())
			.await?
			.map(Value::String)
			.unwrap_or(Value::Null),
		"verifyIdToken" => {
			let nonce = a.get(1).and_then(Value::as_str);
			json!(better_auth::social::verify_provider_id_token(p.as_ref(), arg.as_str().unwrap_or_default(), nonce, Value::Null).await)
		}
		"accountSubject" => p.account_subject(&better_auth::oauth2::Tokens::from_json(&arg["tokens"]), &arg["profile"]).await?,
		other => return Err(Error::internal(format!("provider.{other} is not a function"))),
	})
}

fn log_sink(level: better_auth::logger::Level, line: &str, args: &[Value]) {
	LOG.with(|l| {
		if let Some(f) = l.borrow().as_ref() {
			let _ = f.call3(&JsValue::NULL, &level.as_str().into(), &line.into(), &Value::Array(args.to_vec()).to_string().into());
		}
	});
}

#[wasm_bindgen]
pub struct Auth {
	inner: BetterAuth,
	/// The Rust providers behind the JS facades.
	providers: RefCell<Vec<Arc<dyn better_auth::social::Provider>>>,
	/// The [`JsProvider`]s in the server's provider list. Anything else in
	/// the list was added since (see [`Auth::adopt_providers`]).
	facades: RefCell<Vec<Arc<dyn better_auth::social::Provider>>>,
	/// Wraps a Rust provider in the [`JsProvider`] calling its facade.
	wrap: Box<dyn Fn(ProviderMeta) -> Arc<dyn better_auth::social::Provider>>,
	js_adapter: JsAdapter,
}

fn to_js(e: Error) -> JsValue {
	let obj = js_sys::Object::new();
	let (name, message, api) = match &e {
		Error::Api(a) => ("APIError".to_string(), a.message(), Some(a)),
		Error::Internal { name, message, .. } => (name.clone(), message.clone(), None),
	};
	if let Error::Internal { cause: Some(c), .. } = &e
		&& let Some(id) = c.get("$thrown").and_then(Value::as_f64)
	{
		let _ = js_sys::Reflect::set(&obj, &"__thrown".into(), &JsValue::from_f64(id));
	}
	if let Some(v) = e.thrown_value() {
		let _ = js_sys::Reflect::set(&obj, &"__value".into(), &v.to_string().into());
	} else if let Error::Internal { cause: Some(c), .. } = &e
		&& c.get("$thrown").is_none()
	{
		// What a `jose` error carries (`claim`, `reason`).
		let _ = js_sys::Reflect::set(&obj, &"__cause".into(), &c.to_string().into());
	}
	let _ = js_sys::Reflect::set(&obj, &"name".into(), &name.into());
	let _ = js_sys::Reflect::set(&obj, &"message".into(), &message.into());
	if let Some(a) = api {
		let json = json!({
			"status": a.status.to_json(),
			"statusCode": a.status_code(),
			"body": a.body,
			"headers": headers_to_json(&a.headers),
			"cause": a.cause,
			"insufficientScope": better_auth::oauth2::verify::is_insufficient_scope_error(&e),
		});
		let _ = js_sys::Reflect::set(&obj, &"__json".into(), &json.to_string().into());
	}
	obj.into()
}

fn output_json(out: Output) -> Value {
	let headers = headers_to_json(&out.headers);
	match out.result {
		Ok(Reply::Json(v)) => json!({ "ok": true, "kind": "json", "response": v, "headers": headers, "status": out.status }),
		Ok(Reply::Response(r)) => json!({
			"ok": true,
			"kind": "raw",
			"response": { "status": r.status, "headers": headers_to_json(&r.headers), "body": String::from_utf8_lossy(&r.body) },
			"headers": headers,
			"status": out.status,
		}),
		Err(e) => json!({
			"ok": false,
			"error": { "status": e.status.to_json(), "statusCode": e.status_code(), "body": e.body, "headers": headers_to_json(&e.headers), "cause": e.cause },
			"headers": headers,
			"status": out.status,
		}),
	}
}

/// Runs the host's plugin objects that a plugin crate ports, natively:
/// nothing of their JavaScript side runs.
fn adopt_plugin_crates(options: &mut Options) {
	for p in &mut options.plugins {
		// `mcp(...)` is the provider plugin with the MCP resource, which the
		// shim marks.
		if p.id == better_auth_oauth_provider::PLUGIN_ID && p.rest.contains_key("mcpResource") {
			better_auth_mcp::adopt_host_plugin(p);
		} else if p.id == better_auth_oauth_provider::PLUGIN_ID {
			better_auth_oauth_provider::adopt_host_plugin(p);
		}
		// `cimd(...)`, which the shim gives the options its factory closes
		// over.
		if p.id == better_auth_cimd::PLUGIN_ID && p.rest.contains_key("options") {
			better_auth_cimd::adopt_host_plugin(p);
		}
		// `oauthDeviceAuthorization()`: the device-authorization plugin with
		// the provider's grant, which the shim marks.
		if p.id == "device-authorization" && p.rest.get("oauthProviderDeviceGrant") == Some(&Value::Bool(true)) {
			better_auth_oauth_provider::adopt_host_device_authorization(p);
		}
	}
}

#[wasm_bindgen]
impl Auth {
	/// Builds the server from the JS options (functions replaced by
	/// `{"$fn": id}` handles) and the bridge.
	pub async fn create(options_json: String, bridge: JsValue, has_database: bool) -> std::result::Result<Auth, JsValue> {
		let get = |k: &str| -> std::result::Result<Function, JsValue> { js_sys::Reflect::get(&bridge, &k.into())?.dyn_into::<Function>() };
		let invoke = get("invoke")?;
		let adapter_fn = get("adapter")?;
		let txn_fn = get("transaction")?;
		let fetch_fn = get("fetch")?;
		let adapter_id = js_sys::Reflect::get(&bridge, &"adapterId".into())?.as_string().unwrap_or_else(|| "js".into());
		if let Ok(log) = get("log") {
			LOG.with(|l| *l.borrow_mut() = Some(log));
			better_auth::logger::set_default_sink(log_sink);
		}
		let raw: Value = serde_json::from_str(&options_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
		// `$hostProviders`: providers JS supplied (see `JsProvider`);
		// `$contextOverrides`: context fields JS plugins' `init` replaced.
		let (mut options, host_providers, overrides): (Options, Vec<HostProviderSpec>, ContextOverrides) =
			better_auth::callback::with_resolver(resolver(invoke), || -> std::result::Result<_, serde_json::Error> {
				let hosts = raw.get("$hostProviders").cloned().map(serde_json::from_value).transpose()?.unwrap_or_default();
				let overrides = raw.get("$contextOverrides").cloned().map(serde_json::from_value).transpose()?.unwrap_or_default();
				Ok((serde_json::from_value::<Options>(raw)?, hosts, overrides))
			})
			.map_err(|e| JsValue::from_str(&format!("invalid options: {e}")))?;
		adopt_plugin_crates(&mut options);
		let schema_check = get("schemaCheck").ok();
		let js_adapter = JsAdapter { call: adapter_fn, txn: txn_fn, id: adapter_id, handle: None, schema_check };
		let adapter: Arc<dyn Adapter> = Arc::new(js_adapter.clone());
		let http: better_auth::http_client::SharedHttp = Arc::new(JsHttp { fetch: fetch_fn });
		let hooks = Arc::new(better_auth::hooks::CallbackHooks::from_options(&options));
		let mut ctx = better_auth::AuthContext::new(options, adapter, http.clone(), has_database, hooks).await.map_err(to_js)?;
		overrides.apply(&mut ctx);
		let providers = ctx.social_providers.list();
		let provider_call = get("provider")?;
		let provider_prop = get("providerProp")?;
		let wrap = Box::new(move |meta: ProviderMeta| {
			Arc::new(JsProvider { meta, call: provider_call.clone(), prop: provider_prop.clone() }) as Arc<dyn better_auth::social::Provider>
		});
		// Providers JS supplied come first, like `init`'s
		// `genericProviders.concat(ctx.socialProviders)`.
		let facades: Vec<_> = host_providers
			.into_iter()
			.map(|spec| ProviderMeta::Host(Box::new(HostProvider { spec, http: http.clone() })))
			.chain(providers.iter().map(|p| ProviderMeta::Rust(p.clone())))
			.map(&wrap)
			.collect();
		ctx.social_providers.replace(facades.clone());
		Ok(Auth { inner: BetterAuth::from_context(ctx), providers: RefCell::new(providers), facades: RefCell::new(facades), wrap, js_adapter })
	}

	/// Puts the providers the server gained while running (generic OAuth
	/// installs one when its discovery succeeds) behind facades like the
	/// rest. The caller creates the JS side of each from [`Auth::providers`].
	fn adopt_providers(&self) {
		let list = self.inner.context().social_providers.list();
		let mut facades = self.facades.borrow_mut();
		let is_new = |p: &Arc<dyn better_auth::social::Provider>| !facades.iter().any(|f| Arc::ptr_eq(f, p));
		if !list.iter().any(is_new) {
			return;
		}
		let mut providers = self.providers.borrow_mut();
		let mut adopted = vec![];
		let wrapped: Vec<_> = list
			.into_iter()
			.map(|p| {
				if !is_new(&p) {
					return p;
				}
				adopted.push(p.clone());
				(self.wrap)(ProviderMeta::Rust(p))
			})
			.collect();
		providers.splice(0..0, adopted);
		*facades = wrapped.clone();
		self.inner.context().social_providers.replace(wrapped);
	}

	/// The ids of the plugins the server runs whole, which need nothing of
	/// their JavaScript side: not its endpoints, not its `init`.
	/// `createAuthCookie(name, attributes)`: the cookie `name` as the server
	/// names it, with `attributes` laid under the configured ones.
	#[wasm_bindgen(js_name = createAuthCookie)]
	pub fn create_auth_cookie(&self, name: String, attributes_json: String) -> std::result::Result<String, JsValue> {
		let attributes = serde_json::from_str(&attributes_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
		Ok(cookie_json(&self.inner.context().cookie_factory.create(&name, attributes)).to_string())
	}

	#[wasm_bindgen(js_name = completePlugins)]
	pub fn complete_plugins(&self) -> String {
		json!(better_auth::plugins::complete(&self.inner.context().plugins)).to_string()
	}

	/// Handles `{ method, url, headers, body }`, resolving to
	/// `{ status, headers, body }`.
	pub async fn handle(&self, request_json: String) -> std::result::Result<String, JsValue> {
		let r: Value = serde_json::from_str(&request_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
		let req = HttpRequest {
			method: r["method"].as_str().unwrap_or("GET").to_string(),
			url: r["url"].as_str().unwrap_or_default().to_string(),
			headers: headers_from_json(&r["headers"]),
			body: r["body"].as_str().unwrap_or_default().as_bytes().to_vec(),
		};
		let res = self.inner.handle(req).await.map_err(to_js)?;
		Ok(json!({
			"status": res.status,
			"statusText": res.status_text,
			"headers": headers_to_json(&res.headers),
			"body": String::from_utf8_lossy(&res.body),
		})
		.to_string())
	}

	/// `auth.api[key](input)`: resolves to the raw output; the shim shapes
	/// it (`asResponse`, `returnHeaders`) and throws errors.
	pub async fn call(&self, key: String, input_json: String) -> std::result::Result<String, JsValue> {
		let v: Value = serde_json::from_str(&input_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
		let request = v.get("request").filter(|r| r.is_object()).map(|r| RequestInfo {
			url: r["url"].as_str().unwrap_or_default().to_string(),
			method: r["method"].as_str().unwrap_or("GET").to_string(),
			headers: headers_from_json(&r["headers"]),
			body: None,
		});
		let input = Input {
			body: v.get("body").cloned(),
			query: v.get("query").cloned(),
			headers: v.get("headers").filter(|h| h.is_array()).map(headers_from_json),
			params: v.get("params").and_then(Value::as_object).cloned().unwrap_or_default(),
			request,
			method: v.get("method").and_then(Value::as_str).map(String::from),
			as_response: v.get("asResponse").and_then(Value::as_bool).unwrap_or(false),
			// The caller's open transaction (`runWithTransaction` around the call).
			transaction: v.get("transaction").and_then(Value::as_f64).map(|handle| self.transaction(handle)),
		};
		let tx = input.transaction.clone();
		let out = self.inner.call(&key, input).await.map_err(to_js)?;
		let mut out = output_json(out);
		if let Some(id) = tx.and_then(defer_after_commit) {
			out["afterCommit"] = json!(id);
		}
		Ok(out.to_string())
	}

	/// The JS transaction `handle` as the server's [`Transaction`].
	fn transaction(&self, handle: f64) -> better_auth::db::Transaction {
		let base: Arc<dyn Adapter> = Arc::new(self.js_adapter.clone());
		better_auth::db::Transaction::new(Arc::new(JsAdapter { handle: Some(handle), ..self.js_adapter.clone() }), base)
	}

	/// Runs the work a call left for after the caller's transaction commits.
	#[wasm_bindgen(js_name = afterCommit)]
	pub async fn after_commit(&self, id: u32) -> std::result::Result<(), JsValue> {
		let Some(tx) = AFTER_COMMIT.with(|m| m.borrow_mut().remove(&id)) else { return Ok(()) };
		tx.committed().await.map_err(to_js)
	}

	/// `$context.internalAdapter[method](...args)`, with JSON arguments.
	/// `endpoint_json`: `{ view, headers }` of the JS endpoint context the
	/// call runs in (`runWithEndpointContext`), handed to hooks and validators.
	pub async fn internal(&self, method: String, args_json: String, endpoint_json: Option<String>) -> std::result::Result<String, JsValue> {
		let args: Vec<Value> = serde_json::from_str(&args_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
		let e = endpoint_json.and_then(|s| serde_json::from_str::<Value>(&s).ok());
		// Inside a JS transaction (a hook mid-transaction, or the caller's
		// `runWithTransaction`): work in it, deferring after-commit work.
		let tx = e.as_ref().and_then(|e| e.get("tx")).and_then(Value::as_f64).map(|handle| self.transaction(handle));
		let mut scope = match &tx {
			Some(tx) => better_auth::db::Scope::within(tx),
			None => better_auth::db::Scope::new(self.inner.context().adapter.clone()),
		};
		if let Some(e) = e.filter(|e| !e["view"].is_null()) {
			let headers = e.get("headers").filter(|h| h.is_array()).map(headers_from_json);
			scope = scope.with_endpoint(e["view"].clone(), headers, self.inner.context().clone());
		}
		let out = internal_call(&self.inner, &scope, &method, args).await.map_err(to_js)?;
		match tx.and_then(defer_after_commit) {
			Some(id) => Ok(json!({ "$afterCommit": id, "value": out }).to_string()),
			None => Ok(out.to_string()),
		}
	}

	/// `$context.password.hash` / `.verify`.
	pub async fn password(&self, op: String, args_json: String) -> std::result::Result<String, JsValue> {
		let args: Vec<Value> = serde_json::from_str(&args_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
		let p = &self.inner.context().password;
		let out = match op.as_str() {
			"hash" => json!(p.hash(args.first().and_then(Value::as_str).unwrap_or_default()).await.map_err(to_js)?),
			_ => {
				let a = args.first().cloned().unwrap_or(Value::Null);
				json!(p.verify(a["hash"].as_str().unwrap_or_default(), a["password"].as_str().unwrap_or_default()).await.map_err(to_js)?)
			}
		};
		Ok(out.to_string())
	}

	/// The configured providers: `[{ id, name, canRefresh, ... }]`.
	pub fn providers(&self) -> String {
		self.adopt_providers();
		Value::Array(self.providers.borrow().iter().map(|p| describe_provider(p.as_ref())).collect()).to_string()
	}

	/// Calls a Rust provider method directly.
	#[wasm_bindgen(js_name = providerCall)]
	pub async fn provider_call(&self, id: String, method: String, args_json: String) -> std::result::Result<String, JsValue> {
		let args: Vec<Value> = serde_json::from_str(&args_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
		let p = self.providers.borrow().iter().find(|p| p.id() == id).cloned().ok_or_else(|| JsValue::from_str("unknown provider"))?;
		Ok(provider_direct(&p, &method, args).await.map_err(to_js)?.to_string())
	}

	/// Endpoint metadata: `[{ key, path, methods, serverOnly }]`.
	pub fn endpoints(&self) -> String {
		let list: Vec<Value> = better_auth::api::endpoints(self.inner.context())
			.iter()
			.map(|e| json!({ "key": e.key, "path": e.path, "methods": e.methods, "serverOnly": e.server_only }))
			.collect();
		Value::Array(list).to_string()
	}

	/// The resolved context values tests read from `auth.$context`.
	pub fn context(&self) -> String {
		let c = self.inner.context();
		json!({
			"appName": c.app_name,
			"baseURL": c.base_url,
			"secret": c.secret,
			"secretConfig": match &c.secret_config {
				Some(s) => secret_config_json(s),
				None => json!(c.secret),
			},
			"trustedOrigins": c.trusted_origins,
			"trustedProviders": c.trusted_providers,
			"skipOriginCheck": c.skip_origin_check.to_json(),
			"skipCSRFCheck": c.skip_csrf_check,
			"oauthConfig": {
				"storeStateStrategy": c.oauth_config.store_state_strategy,
				"skipStateCookieCheck": c.oauth_config.skip_state_cookie_check,
			},
			"sessionConfig": {
				"updateAge": c.session_config.update_age,
				"expiresIn": c.session_config.expires_in,
				"freshAge": c.session_config.fresh_age,
				"cookieRefreshCache": match c.session_config.cookie_refresh_cache {
					Some(update_age) => json!({ "enabled": true, "updateAge": update_age }),
					None => json!(false),
				},
			},
			"authCookies": {
				"sessionToken": cookie_json(&c.cookies.session_token),
				"sessionData": cookie_json(&c.cookies.session_data),
				"dontRememberToken": cookie_json(&c.cookies.dont_remember),
				"accountData": cookie_json(&c.cookies.account_data),
			},
		})
		.to_string()
	}
}

fn rec(v: Option<&Value>) -> Record {
	v.and_then(Value::as_object).cloned().unwrap_or_default()
}

fn s(v: Option<&Value>) -> String {
	match v {
		Some(Value::String(s)) => s.clone(),
		Some(Value::Number(n)) => n.to_string(),
		_ => String::new(),
	}
}

fn opt_rec(r: Option<Record>) -> Value {
	r.map(Value::Object).unwrap_or(Value::Null)
}

fn wheres(v: Option<&Value>) -> Vec<Where> {
	v.and_then(|w| serde_json::from_value(w.clone()).ok()).unwrap_or_default()
}

/// Calls an `InternalAdapter` method by its JS name.
async fn internal_call(auth: &BetterAuth, scope: &better_auth::db::Scope, method: &str, a: Vec<Value>) -> Result<Value> {
	let ia = &auth.context().internal;
	let scope = scope.clone();
	let at = |i: usize| a.get(i);
	Ok(match method {
		"createUser" => opt_rec(ia.create_user(&scope, rec(at(0)), at(1).cloned().unwrap_or(json!({ "method": "admin" }))).await?),
		"createOAuthUser" => {
			let (u, acc) = ia.create_oauth_user(&scope, rec(at(0)), rec(at(1))).await?;
			json!({ "user": u, "account": acc })
		}
		"createAccount" => opt_rec(ia.create_account(&scope, rec(at(0))).await?),
		"linkAccount" => opt_rec(ia.link_account(&scope, rec(at(0))).await?),
		"listSessions" => {
			let only = at(1).and_then(|o| o.get("onlyActiveSessions")).and_then(Value::as_bool).unwrap_or(false);
			json!(ia.list_sessions(&scope, &s(at(0)), only).await?)
		}
		"listUsers" => {
			let sort = at(2).and_then(|v| serde_json::from_value(v.clone()).ok());
			json!(ia.list_users(&scope, at(0).and_then(Value::as_i64), at(1).and_then(Value::as_i64), sort, wheres(at(3))).await?)
		}
		"countTotalUsers" => json!(ia.count_total_users(&scope, wheres(at(0))).await?),
		"deleteUser" => {
			ia.delete_user(&scope, &s(at(0))).await?;
			Value::Null
		}
		"createSession" => {
			let dont = at(1).is_some_and(|v| v.as_bool() == Some(true));
			let over = at(2).and_then(Value::as_object).cloned();
			let all = at(3).is_some_and(|v| v.as_bool() == Some(true));
			let defer = at(4).and_then(|o| o.get("deferSecondaryStorageWrites")).and_then(Value::as_bool).unwrap_or(false);
			opt_rec(ia.create_session(&scope, &s(at(0)), dont, over, all, defer).await?)
		}
		"findSession" => ia.find_session(&scope, &s(at(0))).await?.map(|x| x.to_json()).unwrap_or(Value::Null),
		"findSessions" => {
			let tokens: Vec<String> = at(0).and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
			let only = at(1).and_then(|o| o.get("onlyActiveSessions")).and_then(Value::as_bool).unwrap_or(false);
			Value::Array(ia.find_sessions(&scope, &tokens, only).await?.iter().map(|x| x.to_json()).collect())
		}
		"updateSession" => opt_rec(ia.update_session(&scope, &s(at(0)), rec(at(1))).await?),
		"deleteSession" => {
			ia.delete_session(&scope, &s(at(0))).await?;
			Value::Null
		}
		"deleteSessions" => {
			let tokens: Vec<String> = at(0).and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
			ia.delete_sessions(&scope, &tokens).await?;
			Value::Null
		}
		"deleteUserSessions" => {
			ia.delete_user_sessions(&scope, &s(at(0))).await?;
			Value::Null
		}
		"deleteAccounts" => {
			ia.delete_accounts(&scope, &s(at(0))).await?;
			Value::Null
		}
		"deleteAccount" => {
			ia.delete_account(&scope, &s(at(0))).await?;
			Value::Null
		}
		"findAccountOwnerByKey" => {
			let k = at(0).cloned().unwrap_or(Value::Null);
			match ia.find_account_owner_by_key(&scope, &s(k.get("providerId")), &s(k.get("accountId"))).await? {
				None => Value::Null,
				Some(better_auth::db::AccountOwner::Owned { user, account }) => json!({ "kind": "owned", "user": user, "account": account }),
				Some(better_auth::db::AccountOwner::Orphaned { account }) => json!({ "kind": "orphaned", "account": account }),
			}
		}
		"findAccountByKey" => {
			let k = at(0).cloned().unwrap_or(Value::Null);
			opt_rec(ia.find_account_by_key(&scope, &s(k.get("providerId")), &s(k.get("accountId"))).await?)
		}
		"findUserByEmail" => {
			let include = at(1).and_then(|o| o.get("includeAccounts")).and_then(Value::as_bool).unwrap_or(false);
			match ia.find_user_by_email(&scope, &s(at(0)), include).await? {
				Some(f) => json!({ "user": f.user, "accounts": f.accounts }),
				None => Value::Null,
			}
		}
		"findUserById" => opt_rec(ia.find_user_by_id(&scope, &s(at(0))).await?),
		"updateUser" => opt_rec(ia.update_user(&scope, &s(at(0)), rec(at(1))).await?),
		"updateUserByEmail" => opt_rec(ia.update_user_by_email(&scope, &s(at(0)), rec(at(1))).await?),
		"updatePassword" => {
			ia.update_password(&scope, &s(at(0)), &s(at(1))).await?;
			Value::Null
		}
		"findAccounts" | "findAccountByUserId" => json!(ia.find_accounts(&scope, &s(at(0))).await?),
		"findCredentialAccount" => opt_rec(ia.find_credential_account(&scope, &s(at(0))).await?),
		"updateAccount" => opt_rec(ia.update_account(&scope, &s(at(0)), rec(at(1))).await?),
		"createVerificationValue" => opt_rec(ia.create_verification_value(&scope, rec(at(0))).await?),
		"findVerificationValue" => opt_rec(ia.find_verification_value(&scope, &s(at(0))).await?),
		"deleteVerificationByIdentifier" | "deleteVerificationValue" => {
			ia.delete_verification_by_identifier(&scope, &s(at(0))).await?;
			Value::Null
		}
		"consumeVerificationValue" => opt_rec(ia.consume_verification_value(&scope, &s(at(0))).await?),
		"reserveVerificationValue" => {
			let d = rec(at(0));
			let expires = d.get("expiresAt").and_then(better_auth::time::normalize).unwrap_or_default();
			json!(
				ia.reserve_verification_value(
					&scope,
					better_auth::db::str_field(&d, "identifier").unwrap_or_default(),
					better_auth::db::str_field(&d, "value").unwrap_or_default(),
					&expires
				)
				.await?
			)
		}
		"updateVerificationByIdentifier" | "updateVerificationValue" => {
			opt_rec(ia.update_verification_by_identifier(&scope, &s(at(0)), rec(at(1))).await?)
		}
		"refreshUserSessions" => {
			ia.refresh_user_sessions(&rec(at(0))).await?;
			Value::Null
		}
		other => return Err(Error::internal(format!("internalAdapter.{other} is not a function"))),
	})
}

fn cookie_json(c: &better_auth::cookies::AuthCookie) -> Value {
	let a = &c.attributes;
	let mut attrs = serde_json::Map::new();
	let mut put = |k: &str, v: Option<Value>| {
		if let Some(v) = v {
			attrs.insert(k.into(), v);
		}
	};
	put("secure", a.secure.map(Value::Bool));
	put("sameSite", a.same_site.clone().map(Value::String));
	put("path", a.path.clone().map(Value::String));
	put("httpOnly", a.http_only.map(Value::Bool));
	put("domain", a.domain.clone().map(Value::String));
	put("maxAge", a.max_age.map(|m| json!(m)));
	put("partitioned", a.partitioned.map(Value::Bool));
	json!({ "name": c.name, "attributes": attrs })
}

/// A helper argument as `T`.
fn parse<T: serde::de::DeserializeOwned>(v: Option<&Value>) -> Result<T> {
	serde_json::from_value(v.cloned().unwrap_or(Value::Null)).map_err(|e| Error::internal(e.to_string()))
}

fn arg_str(a: &[Value], i: usize) -> Option<String> {
	a.get(i).and_then(Value::as_str).map(String::from)
}

/// A request or headers passed from JS as `{ url?, headers }`.
fn source_parts(v: Option<&Value>) -> Option<(HeaderMap, Option<String>)> {
	let v = v.filter(|v| v.is_object())?;
	Some((headers_from_json(&v["headers"]), v.get("url").and_then(Value::as_str).map(String::from)))
}

fn opt_string(v: Option<String>) -> Value {
	v.map(Value::String).unwrap_or(Value::Null)
}

fn secret_config(v: &Value) -> Option<better_auth::crypto::SecretConfig> {
	let keys = v.get("keys")?.as_array()?;
	Some(better_auth::crypto::SecretConfig {
		current_version: v.get("currentVersion")?.as_u64()? as u32,
		keys: keys.iter().filter_map(|p| Some((p.get(0)?.as_u64()? as u32, p.get(1)?.as_str()?.to_string()))).collect(),
		legacy_secret: v.get("legacySecret").and_then(Value::as_str).map(String::from),
	})
}

fn secret_config_json(c: &better_auth::crypto::SecretConfig) -> Value {
	json!({
		"keys": c.keys.iter().map(|(v, k)| json!([v, k])).collect::<Vec<_>>(),
		"currentVersion": c.current_version,
		"legacySecret": c.legacy_secret,
	})
}

/// Calls `f` with a symmetric key passed as a string or a secret config.
fn with_key<T>(v: &Value, f: impl FnOnce(better_auth::crypto::SymmetricKey<'_>) -> T) -> T {
	match v {
		Value::String(s) => f(better_auth::crypto::SymmetricKey::Secret(s)),
		other => {
			let c = secret_config(other).unwrap_or(better_auth::crypto::SecretConfig { current_version: 0, keys: vec![], legacy_secret: None });
			f(better_auth::crypto::SymmetricKey::Config(&c))
		}
	}
}

fn helper_call(name: &str, a: &[Value]) -> Result<Value> {
	use better_auth::{host, ip, url as u};
	let s0 = || arg_str(a, 0).unwrap_or_default();
	Ok(match name {
		// core/utils/host
		"classifyHost" => {
			let c = host::classify_host(&s0());
			json!({ "kind": c.kind.as_str(), "literal": c.literal, "canonical": c.canonical })
		}
		"isLoopbackIP" => json!(host::is_loopback_ip(&s0())),
		"isLoopbackHost" => json!(host::is_loopback_host(&s0())),
		"isPublicRoutableHost" => json!(host::is_public_routable_host(&s0())),
		// core/utils/ip
		"isValidIP" => json!(ip::is_valid_ip(&s0())),
		"normalizeIP" => {
			let subnet = a.get(1).and_then(|o| o.get("ipv6Subnet")).and_then(Value::as_u64).map(|n| n as u32);
			json!(ip::normalize_ip(&s0(), subnet))
		}
		"findInvalidTrustedProxies" => {
			let list: Vec<String> = a.first().and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
			json!(ip::find_invalid_trusted_proxies(&list))
		}
		"getIPFromHeader" => {
			let o = a.get(1).cloned().unwrap_or(Value::Null);
			let subnet = o.get("ipv6Subnet").and_then(Value::as_u64).map(|n| n as u32);
			let trusted: Vec<String> = o.get("trustedProxies").and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
			opt_string(ip::ip_from_header(&s0(), subnet, &trusted))
		}
		"createRateLimitKey" => json!(ip::rate_limit_key(&s0(), &arg_str(a, 1).unwrap_or_default())),
		// core/utils/url
		"normalizePathname" => json!(u::normalize_pathname(&s0(), &arg_str(a, 1).unwrap_or_default())),
		"appendQueryParams" => {
			let pairs: Vec<(String, String)> = a.get(1).and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
			let refs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
			json!(u::append_query_params(&s0(), &refs).map_err(|e| match e {
				Error::Internal { message, .. } => Error::Internal { name: "TypeError".into(), message, cause: None },
				other => other,
			})?)
		}
		"isSafeUrlScheme" => json!(u::is_safe_url_scheme(&s0())),
		// plugins/access
		"authorize" => {
			let role = better_auth::plugins::access::Role { statements: parse(a.first())? };
			let connector = better_auth::plugins::access::Connector::parse(a.get(2));
			serde_json::to_value(role.authorize(a.get(1).unwrap_or(&Value::Null), connector)?)?
		}
		// core/oauth2/basic-credentials, core/oauth2/utils
		"encodeBasicCredentials" => json!(better_auth::oauth2::encode_basic_credentials(&s0(), &arg_str(a, 1).unwrap_or_default())),
		"decodeBasicCredentials" => {
			let (client_id, client_secret) = better_auth::oauth2::decode_basic_credentials(&s0())?;
			json!({ "clientId": client_id, "clientSecret": client_secret })
		}
		// core/oauth2/dpop
		"parseAccessTokenAuthorization" => match better_auth::oauth2::dpop::parse_authorization(a.first().and_then(Value::as_str)) {
			Some(auth) => json!({ "scheme": format!("{:?}", auth.scheme), "token": auth.token }),
			None => json!({ "$undefined": true }),
		},
		"normalizeDpopHtu" => json!(better_auth::oauth2::dpop::normalize_htu(&s0()).map_err(Error::internal)?),
		"deriveDpopAth" => json!(better_auth::oauth2::dpop::ath(&s0())),
		"deriveDpopJkt" => json!(better_auth::jose::thumbprint(a.first().unwrap_or(&Value::Null)).ok_or_else(|| Error::internal("Invalid JWK"))?),
		"getConfirmationJkt" => match better_auth::oauth2::dpop::confirmation_jkt(a.first()) {
			Some(j) => json!(j),
			None => json!({ "$undefined": true }),
		},
		// core/oauth2/verify
		"createInsufficientScopeError" => {
			let scopes: Vec<String> = parse(a.first())?;
			// Absent, the default; one that is not a string is as invalid
			// as a bad one.
			let description = match a.get(1) {
				None => None,
				Some(Value::String(d)) => Some(d.as_str()),
				Some(_) => Some(""),
			};
			let e = better_auth::oauth2::verify::insufficient_scope_error(&scopes, description)?;
			json!({ "status": e.status.to_json(), "body": e.body })
		}
		// The JS error stands for the one Rust built: rebuilt from its body,
		// it is recognized only if that body still validates.
		"isInsufficientScopeError" => {
			let (status, body) = (a.first().and_then(Value::as_str), a.get(1).unwrap_or(&Value::Null));
			let scopes: Vec<String> = body.get("scope").and_then(Value::as_str).map(|s| s.split(' ').map(String::from).collect()).unwrap_or_default();
			let rebuilt = better_auth::oauth2::verify::insufficient_scope_error(&scopes, None).ok().map(|mut e| {
				e.body = Some(body.clone());
				Error::from(e)
			});
			json!(status == Some("FORBIDDEN") && rebuilt.is_some_and(|e| better_auth::oauth2::verify::is_insufficient_scope_error(&e)))
		}
		"requestToResourceInput" => {
			let input = a.first().unwrap_or(&Value::Null);
			let headers = input.get("headers").map(headers_from_json).unwrap_or_default();
			let field = |k: &str| input.get(k).and_then(Value::as_str).unwrap_or_default();
			let r = better_auth::oauth2::verify::ResourceRequest::new(field("method"), field("url"), &headers);
			json!({ "authorizationHeader": r.authorization_header, "dpopProofJwt": r.dpop_proof_jwt, "method": r.method, "url": r.url })
		}
		// core/oauth2/client-assertion
		"validatePrivateKeyJwt" => json!(private_key_jwt(a.first().unwrap_or(&Value::Null)).algorithm()?),
		"signPrivateKeyJwtClientAssertion" => {
			let input = a.first().unwrap_or(&Value::Null);
			let field = |k: &str| input.get(k).and_then(Value::as_str).unwrap_or_default();
			json!(private_key_jwt(input).sign(field("clientId"), field("tokenEndpoint"))?)
		}
		"parseScopeField" => json!(better_auth::oauth2::parse_scope_field(a.first().unwrap_or(&Value::Null))),
		"mergeScopes" => {
			let incoming: Vec<String> = a.get(1).and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
			json!(better_auth::oauth2::merge_scopes(a.first().and_then(Value::as_str), &incoming))
		}
		"parseStringBoolean" => match better_auth::oauth2::parse_string_boolean(a.first().unwrap_or(&Value::Null)) {
			Some(b) => json!(b),
			None => json!({ "$undefined": true }),
		},
		"getPrimaryClientId" => match better_auth::oauth2::primary_client_id(a.first().unwrap_or(&Value::Null)) {
			Some(id) => json!(id),
			None => json!({ "$undefined": true }),
		},
		"getOAuth2Tokens" => better_auth::oauth2::get_oauth2_tokens(a.first().unwrap_or(&Value::Null)).to_json(),
		// better-auth/cookies
		"parseSetCookieHeader" => json!(better_auth::cookies::parse_set_cookie_header(&s0()).into_iter().collect::<Vec<_>>()),
		"parseCookies" => json!(better_auth::cookies::parse_cookies(&s0()).into_iter().collect::<Vec<_>>()),
		"splitSetCookieHeader" => json!(better_auth::cookies::split_set_cookie_header(&s0())),
		"stripSecureCookiePrefix" => json!(better_auth::cookies::strip_secure_prefix(&s0())),
		"setRequestCookie" => json!(better_auth::cookies::set_request_cookie(
			a.first().and_then(Value::as_str),
			&arg_str(a, 1).unwrap_or_default(),
			&arg_str(a, 2).unwrap_or_default()
		)),
		"applySetCookies" => {
			let values: Vec<String> = a.get(1).and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
			json!(better_auth::cookies::apply_set_cookies(a.first().and_then(Value::as_str), &values))
		}
		"getSessionCookie" => {
			json!(better_auth::cookies::get_session_cookie(&s0(), &arg_str(a, 1).unwrap_or_default(), &arg_str(a, 2).unwrap_or_default()))
		}
		// better-auth/context/secret-utils
		"parseSecretsEnv" => {
			let list = better_auth::context::parse_secrets_env(&s0())?;
			json!(list.iter().map(|s| json!({ "version": s.version, "value": s.value })).collect::<Vec<_>>())
		}
		"validateSecretsArray" => {
			let entries: Vec<better_auth::options::SecretEntry> =
				serde_json::from_value(a.first().cloned().unwrap_or(Value::Null)).map_err(|e| Error::internal(e.to_string()))?;
			// Warnings go back to the caller's logger.
			let warnings = std::rc::Rc::new(std::cell::RefCell::new(Vec::<Value>::new()));
			let sink = warnings.clone();
			let log = Callback::new(move |args| {
				sink.borrow_mut().push(args.get(1).cloned().unwrap_or(Value::Null));
				boxed(async { Ok(Value::Null) })
			});
			let logger = better_auth::logger::Logger::new(&better_auth::options::LoggerOptions {
				log: Some(log),
				level: Some("debug".into()),
				..Default::default()
			});
			better_auth::context::validate_secrets(&entries, &logger)?;
			let out = warnings.borrow().clone();
			json!({ "warnings": out })
		}
		"buildSecretConfig" => {
			let entries: Vec<better_auth::options::SecretEntry> =
				serde_json::from_value(a.first().cloned().unwrap_or(Value::Null)).map_err(|e| Error::internal(e.to_string()))?;
			let list: Vec<better_auth::options::VersionedSecret> = entries
				.iter()
				.map(|s| better_auth::options::VersionedSecret {
					version: better_auth::js::parse_int(&better_auth::js::string(&s.version)).and_then(|v| u32::try_from(v).ok()).unwrap_or(0),
					value: s.value.clone(),
				})
				.collect();
			let c = better_auth::context::build_secret_config(&list, &arg_str(a, 1).unwrap_or_default());
			json!({ "keys": c.keys, "currentVersion": c.current_version, "legacySecret": c.legacy_secret })
		}
		// better-auth/api: the message to log, or null
		"checkEndpointConflicts" => {
			let routes: Vec<better_auth::plugins::Route> =
				serde_json::from_value(a.first().cloned().unwrap_or(Value::Null)).map_err(|e| Error::internal(e.to_string()))?;
			json!(better_auth::plugins::endpoint_conflicts(&routes))
		}
		// oauth-provider/resources
		"oauthProvider.resetSeedStateForTests" => {
			better_auth_oauth_provider::reset_seed_state_for_tests();
			Value::Null
		}
		// core/env/logger
		"shouldPublishLog" => json!(better_auth::logger::should_publish(&s0(), &arg_str(a, 1).unwrap_or_default())),
		// core/db/database-index
		"getDatabaseIndexName" => {
			let index: better_auth::db::indexes::TableIndex = parse(a.get(1))?;
			json!(better_auth::db::indexes::index_name(&s0(), &index.fields, index.unique == Some(true), index.name.as_deref())?)
		}
		"getDatabaseFieldIndexName" => {
			json!(better_auth::db::indexes::field_index_name(
				&s0(),
				&arg_str(a, 1).unwrap_or_default(),
				a.get(2).and_then(Value::as_bool).unwrap_or(false)
			))
		}
		"resolveDatabaseTableIndexes" => {
			let o = a.first().cloned().unwrap_or(Value::Null);
			let fields: indexmap::IndexMap<String, better_auth::options::FieldAttribute> = parse(o.get("fields"))?;
			let indexes: Vec<better_auth::db::indexes::TableIndex> = parse(o.get("indexes").filter(|v| !v.is_null()).or(Some(&json!([]))))?;
			let table = o.get("tableName").and_then(Value::as_str).unwrap_or_default();
			json!(better_auth::db::indexes::resolve_table_indexes(table, &fields, &indexes)?)
		}
		"resolveDatabaseSchemaIndexes" => {
			let raw: Vec<Value> = parse(a.first())?;
			let mut owned = vec![];
			for s in &raw {
				let fields: indexmap::IndexMap<String, better_auth::options::FieldAttribute> = parse(s.get("fields"))?;
				let indexes: Vec<better_auth::db::indexes::TableIndex> = parse(s.get("indexes").filter(|v| !v.is_null()).or(Some(&json!([]))))?;
				owned.push((s.get("tableName").and_then(Value::as_str).unwrap_or_default().to_string(), fields, indexes));
			}
			let sources: Vec<_> = owned.iter().map(|(t, f, i)| better_auth::db::indexes::IndexSource { table: t, fields: f, indexes: i }).collect();
			json!(better_auth::db::indexes::resolve_schema_indexes(&sources)?.into_iter().collect::<Vec<_>>())
		}
		"getDatabaseIndexStringLength" => {
			let o = a.first().cloned().unwrap_or(Value::Null);
			let fields: indexmap::IndexMap<String, better_auth::options::FieldAttribute> = parse(o.get("fields"))?;
			let indexes: Vec<Value> = parse(o.get("indexes"))?;
			let resolved: Vec<better_auth::db::indexes::ResolvedIndex> = indexes
				.iter()
				.map(|i| better_auth::db::indexes::ResolvedIndex {
					columns: i.get("columns").and_then(|c| serde_json::from_value(c.clone()).ok()).unwrap_or_default(),
					name: i.get("name").and_then(Value::as_str).unwrap_or_default().to_string(),
					unique: i.get("unique").and_then(Value::as_bool),
				})
				.collect();
			let mysql = o.get("dialect").and_then(Value::as_str) == Some("mysql");
			match better_auth::db::indexes::index_string_length(
				o.get("columnName").and_then(Value::as_str).unwrap_or_default(),
				mysql,
				&fields,
				&resolved,
			) {
				Some(n) => json!(n),
				None => json!({ "$undefined": true }),
			}
		}
		// core/db/schema-diff
		"diffSchema" => {
			use better_auth::db::schema_check::*;
			let expected: indexmap::IndexMap<String, ExpectedTable> = parse(a.first())?;
			let actual: Vec<IntrospectedTable> = parse(a.get(1))?;
			json!(diff_schema(&expected, &actual).iter().map(SchemaFinding::to_json).collect::<Vec<_>>())
		}
		"formatSchemaFinding" => {
			use better_auth::db::schema_check::*;
			json!(format_finding(&parse::<SchemaFinding>(a.first())?, parse::<SchemaSource>(a.get(1))?))
		}
		"formatSchemaMismatch" => {
			use better_auth::db::schema_check::*;
			json!(format_mismatch(&parse::<Vec<SchemaFinding>>(a.first())?, parse::<SchemaSource>(a.get(1))?))
		}
		"getExpectedSchema" => {
			let options: Options = parse(a.first())?;
			let schema = better_auth::db::Schema::from_options(&options);
			let use_plural = a.get(1).and_then(|o| o.get("usePlural")).and_then(Value::as_bool).unwrap_or(false);
			let out: serde_json::Map<String, Value> = better_auth::db::schema_check::expected_schema(&schema)
				.into_iter()
				.map(|(name, t)| {
					let name = if use_plural { format!("{name}s") } else { name };
					let fields: serde_json::Map<String, Value> = t.fields.into_iter().map(|c| (c, json!({}))).collect();
					(name, json!({ "fields": fields, "disableMigrations": t.disable_migrations }))
				})
				.collect();
			Value::Object(out)
		}
		// better-auth/oauth2/account-key
		"oauthAccountId" => json!(better_auth::api::oauth::account_id_from_subject(a.first().unwrap_or(&Value::Null))?),
		// better-auth/utils/url
		"trimTrailingSlashes" => json!(u::trim_trailing_slashes(&s0())),
		"getBaseURL" => {
			let src = source_parts(a.get(2));
			let source = src.as_ref().map(|(h, url)| u::Source { headers: h, url: url.as_deref() });
			let load_env = a.get(3).and_then(Value::as_bool).unwrap_or(true);
			let trusted = a.get(4).and_then(Value::as_bool).unwrap_or(false);
			opt_string(u::get_base_url(arg_str(a, 0).as_deref(), arg_str(a, 1).as_deref(), source, load_env, trusted)?)
		}
		"getHostFromSource" => {
			let (h, url) = source_parts(a.first()).unwrap_or_default();
			let trusted = a.get(1).and_then(Value::as_bool).unwrap_or(false);
			opt_string(u::get_host_from_source(u::Source { headers: &h, url: url.as_deref() }, trusted))
		}
		"getProtocolFromSource" => {
			let (h, url) = source_parts(a.first()).unwrap_or_default();
			let trusted = a.get(2).and_then(Value::as_bool).unwrap_or(false);
			json!(u::get_protocol_from_source(u::Source { headers: &h, url: url.as_deref() }, arg_str(a, 1).as_deref(), trusted))
		}
		"matchesHostPattern" => json!(u::matches_host_pattern(&s0(), &arg_str(a, 1).unwrap_or_default())),
		"resolveDynamicBaseURL" | "resolveBaseURL" => {
			let config = a.first().cloned().unwrap_or(Value::Null);
			let base_path = arg_str(a, 1).unwrap_or_default();
			let src = source_parts(a.get(2));
			let source = src.as_ref().map(|(h, url)| u::Source { headers: h, url: url.as_deref() });
			let (load_env, trusted) = if name == "resolveBaseURL" {
				(a.get(3).and_then(Value::as_bool).unwrap_or(true), a.get(4).and_then(Value::as_bool).unwrap_or(false))
			} else {
				(true, a.get(3).and_then(Value::as_bool).unwrap_or(false))
			};
			match config.get("allowedHosts") {
				Some(_) => {
					let d: better_auth::options::DynamicBaseUrl = serde_json::from_value(config.clone())?;
					match source {
						Some(s) => json!(u::resolve_dynamic_base_url(&d, s, &base_path, trusted)?),
						None => match &d.fallback {
							Some(f) => json!(u::with_path(f, Some(&base_path))?),
							None => opt_string(u::get_base_url(None, Some(&base_path), None, load_env, trusted)?),
						},
					}
				}
				None => {
					let request = source.filter(|s| s.url.is_some());
					opt_string(u::get_base_url(config.as_str(), Some(&base_path), request, load_env, trusted)?)
				}
			}
		}
		"matchesOriginPattern" => {
			let allow = a.get(2).and_then(|o| o.get("allowRelativePaths")).and_then(Value::as_bool).unwrap_or(false);
			json!(u::matches_origin_pattern(&s0(), &arg_str(a, 1).unwrap_or_default(), allow))
		}
		"wildcardMatch" => json!(u::wildcard_match(&s0(), &arg_str(a, 1).unwrap_or_default())),
		// core/utils/email
		"createPlaceholderEmail" => {
			let o = a.first().cloned().unwrap_or(Value::Null);
			let email = format!(
				"{}@{}.placeholder.invalid",
				o.get("identifier").and_then(Value::as_str).unwrap_or_default(),
				o.get("namespace").and_then(Value::as_str).unwrap_or_default()
			);
			if !better_auth::validation::is_email(&email) {
				return Err(Error::Internal { name: "TypeError".into(), message: "Invalid placeholder email".into(), cause: None });
			}
			json!(email)
		}
		// crypto
		"hashPassword" => json!(better_auth::crypto::hash_password(&s0())?),
		"verifyPassword" => {
			let o = a.first().cloned().unwrap_or(Value::Null);
			json!(better_auth::crypto::verify_password(
				o.get("hash").and_then(Value::as_str).unwrap_or_default(),
				o.get("password").and_then(Value::as_str).unwrap_or_default()
			)?)
		}
		"symmetricEncrypt" | "symmetricDecrypt" => {
			let o = a.first().cloned().unwrap_or(Value::Null);
			let data = o.get("data").and_then(Value::as_str).unwrap_or_default().to_string();
			let key = o.get("key").cloned().unwrap_or(Value::Null);
			with_key(&key, |k| {
				if name == "symmetricEncrypt" {
					better_auth::crypto::symmetric_encrypt(k, &data)
				} else {
					better_auth::crypto::symmetric_decrypt(k, &data)
				}
			})
			.map(Value::String)?
		}
		// better-auth/oauth2/utils: (token, encrypt, secretConfig)
		"setTokenUtil" | "decryptOAuthToken" => {
			let encrypt = a.get(1).and_then(Value::as_bool).unwrap_or(false);
			let key = a.get(2).cloned().unwrap_or(Value::Null);
			let token = s0();
			with_key(&key, |k| {
				if name == "setTokenUtil" {
					better_auth::api::oauth::encrypt_oauth_token(Some(&token), encrypt, k).map(|t| t.unwrap_or_default())
				} else {
					better_auth::api::oauth::decrypt_oauth_token(&token, encrypt, k)
				}
			})
			.map(Value::String)?
		}
		"parseEnvelope" => match better_auth::crypto::parse_envelope(&s0()) {
			Some((v, c)) => json!({ "version": v, "ciphertext": c }),
			None => Value::Null,
		},
		"formatEnvelope" => json!(format!("$ba${}${}", a.first().and_then(Value::as_u64).unwrap_or(0), arg_str(a, 1).unwrap_or_default())),
		"symmetricEncodeJWT" => {
			let key = a.get(1).cloned().unwrap_or(Value::Null);
			let expires = a.get(3).and_then(Value::as_i64).unwrap_or(3600);
			let payload = a.first().cloned().unwrap_or(Value::Null);
			let salt = arg_str(a, 2).unwrap_or_default();
			with_key(&key, |k| better_auth::jwt::encrypt(&payload, k, &salt, expires)).map(Value::String).unwrap_or(Value::Null)
		}
		"symmetricDecodeJWT" => {
			let key = a.get(1).cloned().unwrap_or(Value::Null);
			let salt = arg_str(a, 2).unwrap_or_default();
			with_key(&key, |k| better_auth::jwt::decrypt(&s0(), k, &salt)).map(Value::Object).unwrap_or(Value::Null)
		}
		"signJWT" => json!(better_auth::jwt::sign(
			&a.first().cloned().unwrap_or(Value::Null),
			&arg_str(a, 1).unwrap_or_default(),
			a.get(2).and_then(Value::as_i64).unwrap_or(3600)
		)),
		"verifyJWT" => better_auth::jwt::verify(&s0(), &arg_str(a, 1).unwrap_or_default()).map(Value::Object).unwrap_or(Value::Null),
		other => return Err(Error::internal(format!("unknown helper {other}"))),
	})
}

/// `PrivateKeyJwtClientAssertionGetterOptions` from its JS object.
fn private_key_jwt(v: &Value) -> better_auth::oauth2::client_assertion::PrivateKeyJwt {
	let s = |k: &str| v.get(k).and_then(Value::as_str).map(String::from);
	better_auth::oauth2::client_assertion::PrivateKeyJwt {
		private_key_jwk: v.get("privateKeyJwk").filter(|j| !j.is_null()).cloned(),
		private_key_pem: s("privateKeyPem"),
		kid: s("kid"),
		algorithm: s("algorithm"),
		expires_in: v.get("expiresIn").and_then(Value::as_i64),
	}
}

/// Calls a Rust function lent to a JavaScript callback (`{"$lent": id}`)
/// while that callback runs.
#[wasm_bindgen(js_name = callLent)]
pub async fn call_lent(id: f64, args_json: String) -> std::result::Result<String, JsValue> {
	let args: Vec<Value> = serde_json::from_str(&args_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
	let Some(call) = better_auth::callback::call_lent(id as u64, args) else {
		return Err(to_js(Error::internal("the lent function was returned")));
	};
	Ok(call.await.map_err(to_js)?.to_string())
}

/// Runs a pure helper by its upstream name with JSON arguments.
#[wasm_bindgen]
pub fn helper(name: String, args_json: String) -> std::result::Result<String, JsValue> {
	let args: Vec<Value> = serde_json::from_str(&args_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
	// Pure helpers call no user code: functions in their arguments arrive as
	// `{"$fn": 0}` and stand in as callbacks that are never invoked.
	let inert = |_| Callback::new(|_| boxed(async { Err(Error::internal("a pure helper cannot call user code")) }));
	Ok(better_auth::callback::with_resolver(inert, || helper_call(&name, &args)).map_err(to_js)?.to_string())
}

/// Rust code used on its own, outside a server, with the bridge's HTTP client
/// and callbacks: providers behind upstream's factories (`google(options)`)
/// and the OAuth 2 helpers (`validateAuthorizationCode`, ...).
#[wasm_bindgen]
pub struct Standalone {
	invoke: Function,
	http: better_auth::http_client::SharedHttp,
	logger: better_auth::logger::Logger,
	built: Vec<Arc<dyn better_auth::social::Provider>>,
	/// Access-token verification with this instance's key set cache, as
	/// upstream's `verify` module has one per module instance.
	verifier: better_auth::oauth2::verify::AccessTokenVerifier,
	/// The caches behind JS `jwksCacheKey` objects, by the id the shim gave
	/// each object.
	cache_keys: std::cell::RefCell<std::collections::HashMap<u32, better_auth::oauth2::jwks::JwksCacheKey>>,
}

#[wasm_bindgen]
impl Standalone {
	/// `bridge`: `{ invoke, fetch, log }`; `log(argsJson)` receives
	/// `[level, message, ...args]` for the host's logger, which filters.
	#[wasm_bindgen(constructor)]
	pub fn new(bridge: JsValue) -> std::result::Result<Standalone, JsValue> {
		let get = |k: &str| -> std::result::Result<Function, JsValue> { js_sys::Reflect::get(&bridge, &k.into())?.dyn_into::<Function>() };
		let log = get("log")?;
		let sink = Callback::new(move |args| {
			let _ = log.call1(&JsValue::NULL, &Value::Array(args).to_string().into());
			boxed(async { Ok(Value::Null) })
		});
		let logger_options = better_auth::options::LoggerOptions { level: Some("debug".into()), log: Some(sink), ..Default::default() };
		let http: better_auth::http_client::SharedHttp = Arc::new(JsHttp { fetch: get("fetch")? });
		let logger = better_auth::logger::Logger::new(&logger_options);
		Ok(Standalone {
			invoke: get("invoke")?,
			verifier: better_auth::oauth2::verify::AccessTokenVerifier::new(http.clone(), logger.clone()),
			cache_keys: Default::default(),
			http,
			logger,
			built: vec![],
		})
	}

	/// Builds provider `id` from its options (functions as `{"$fn": id}`).
	/// Resolves to `{ handle, ...description }`; `null` for an unknown id.
	pub fn build(&mut self, id: String, options_json: String) -> std::result::Result<String, JsValue> {
		let raw: Value = serde_json::from_str(&options_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
		let options: better_auth::social::ProviderOptions =
			better_auth::callback::with_resolver(resolver(self.invoke.clone()), || serde_json::from_value(raw))
				.map_err(|e| JsValue::from_str(&format!("invalid provider options: {e}")))?;
		let base = better_auth::social::Base { options, http: self.http.clone(), logger: self.logger.clone(), jwks_cache: Default::default() };
		let Some(p) = better_auth::social::create_provider(&id, base).map_err(to_js)? else { return Ok("null".into()) };
		let mut out = describe_provider(p.as_ref());
		out["handle"] = json!(self.built.len());
		self.built.push(p);
		Ok(out.to_string())
	}

	/// Calls a method of a built provider, like `Auth::providerCall`.
	pub async fn call(&self, handle: usize, method: String, args_json: String) -> std::result::Result<String, JsValue> {
		let args: Vec<Value> = serde_json::from_str(&args_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
		let p = self.built.get(handle).ok_or_else(|| JsValue::from_str("unknown provider"))?.clone();
		Ok(provider_direct(&p, &method, args).await.map_err(to_js)?.to_string())
	}

	/// Calls an OAuth 2 helper by its upstream name with its upstream input
	/// object (`options` already resolved, functions as `{"$fn": id}`).
	pub async fn oauth2(&self, name: String, input_json: String) -> std::result::Result<String, JsValue> {
		let raw: Value = serde_json::from_str(&input_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
		let input: OAuth2Input = better_auth::callback::with_resolver(resolver(self.invoke.clone()), || serde_json::from_value(raw))
			.map_err(|e| JsValue::from_str(&format!("invalid input: {e}")))?;
		Ok(oauth2_call(self.http.as_ref(), &name, input).await.map_err(to_js)?.to_string())
	}

	/// `getTrustedOrigins` / `getTrustedProviders` (`which`) for `options`,
	/// with an optional `{"$request": ...}`.
	#[wasm_bindgen(js_name = trustedList)]
	pub async fn trusted_list(&self, which: String, options_json: String, request_json: String) -> std::result::Result<String, JsValue> {
		let raw: Value = serde_json::from_str(&options_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
		let options: Options = better_auth::callback::with_resolver(resolver(self.invoke.clone()), || serde_json::from_value(raw))
			.map_err(|e| JsValue::from_str(&format!("invalid options: {e}")))?;
		let request = serde_json::from_str::<Value>(&request_json).ok().filter(|r| !r.is_null());
		let list = match which.as_str() {
			"providers" => better_auth::context::trusted_providers(&options, request).await,
			_ => better_auth::context::trusted_origins(&options, request).await,
		}
		.map_err(to_js)?;
		Ok(json!(list).to_string())
	}

	/// `verifyDpopProof` / `enforceDpopBinding` of `core/oauth2/dpop`, with
	/// upstream's option names. Resolves to `{ ok }`, or `{ error: { code,
	/// message } }` for the shim to throw as upstream's DPoP errors.
	pub async fn dpop(&self, name: String, input_json: String) -> std::result::Result<String, JsValue> {
		let raw: Value = serde_json::from_str(&input_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
		let input: DpopInput = better_auth::callback::with_resolver(resolver(self.invoke.clone()), || serde_json::from_value(raw))
			.map_err(|e| JsValue::from_str(&format!("invalid input: {e}")))?;
		Ok(dpop_call(&name, input).await.map_err(to_js)?.to_string())
	}

	/// A helper of `core/oauth2/verify` by its upstream name, with its
	/// upstream options and the token or request beside them.
	pub fn verify(&self, name: String, input_json: String) -> Promise {
		let input = serde_json::from_str::<Value>(&input_json).map_err(|e| e.to_string()).and_then(|raw| {
			better_auth::callback::with_resolver(resolver(self.invoke.clone()), || serde_json::from_value::<VerifyInput>(raw))
				.map_err(|e| format!("invalid input: {e}"))
		});
		let input = match input {
			Ok(input) => input,
			Err(e) => return Promise::reject(&JsValue::from_str(&e)),
		};
		let cache_key = input.jwks_cache_key.map(|id| self.cache_keys.borrow_mut().entry(id).or_default().clone());
		let verifier = self.verifier.clone();
		eager(async move { verify_call(&verifier, &name, input, cache_key).await.map(|v| v.to_string().into()).map_err(to_js) })
	}

	/// The number of sources in the key set cache (`jwksCache.size`).
	#[wasm_bindgen(js_name = jwksCacheSize)]
	pub fn jwks_cache_size(&self) -> usize {
		self.verifier.jwks.cache.len()
	}

	/// `jwksCache.clear()`.
	#[wasm_bindgen(js_name = jwksCacheClear)]
	pub fn jwks_cache_clear(&self) {
		self.verifier.jwks.cache.clear();
	}

	/// Releases the cache of a `jwksCacheKey` object JS has collected.
	#[wasm_bindgen(js_name = dropJwksCacheKey)]
	pub fn drop_jwks_cache_key(&self, id: u32) {
		self.cache_keys.borrow_mut().remove(&id);
	}

	/// `provider.idToken.verifyClaims(claims)`; `true` without a check.
	#[wasm_bindgen(js_name = verifyClaims)]
	pub fn verify_claims(&self, handle: usize, claims_json: String) -> std::result::Result<bool, JsValue> {
		let claims: serde_json::Map<String, Value> = serde_json::from_str(&claims_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
		let p = self.built.get(handle).ok_or_else(|| JsValue::from_str("unknown provider"))?;
		Ok(p.id_token().and_then(|c| c.verify_claims).is_none_or(|check| check(&claims)))
	}
}

/// Runs `future` up to its first await before returning its promise, as a
/// JavaScript `async` function starts. Upstream's verification reads the
/// clock and starts its key set fetch in the caller's turn, and its tests
/// move the clock right after the call.
fn eager(future: impl Future<Output = std::result::Result<JsValue, JsValue>> + 'static) -> Promise {
	let mut future = Box::pin(future);
	match future.as_mut().poll(&mut std::task::Context::from_waker(std::task::Waker::noop())) {
		std::task::Poll::Ready(Ok(value)) => Promise::resolve(&value),
		std::task::Poll::Ready(Err(error)) => Promise::reject(&error),
		// Polled again from the start of the task, which leaves its own
		// waker with whatever the future waits on.
		std::task::Poll::Pending => wasm_bindgen_futures::future_to_promise(future),
	}
}

/// `jose`'s `JWTVerifyOptions` from its JS object.
#[derive(Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct JoseVerifyOptions {
	issuer: Option<Value>,
	audience: Option<Value>,
	algorithms: Option<Vec<String>>,
	max_token_age: Option<Value>,
	required_claims: Option<Vec<String>>,
	clock_tolerance: Option<Value>,
	typ: Option<String>,
	subject: Option<String>,
}

impl JoseVerifyOptions {
	fn into_options(self) -> Result<better_auth::oauth2::jwks::VerifyOptions> {
		let list = |v: Option<Value>| match v {
			Some(Value::String(s)) => vec![s],
			Some(Value::Array(a)) => a.into_iter().filter_map(|v| v.as_str().map(String::from)).collect(),
			_ => vec![],
		};
		// Seconds; `jose` also takes a time span ("2h"), which none of
		// upstream's callers of these helpers pass.
		let seconds = |v: Option<Value>, name: &str| match v {
			None | Some(Value::Null) => Ok(None),
			Some(Value::Number(n)) => Ok(n.as_f64().map(|f| f as i64)),
			Some(other) => Err(Error::internal(format!("{name} must be a number of seconds, got {other}"))),
		};
		Ok(better_auth::oauth2::jwks::VerifyOptions {
			issuer: list(self.issuer),
			audience: list(self.audience),
			algorithms: self.algorithms.unwrap_or_default(),
			max_token_age: seconds(self.max_token_age, "maxTokenAge")?,
			required_claims: self.required_claims.unwrap_or_default(),
			clock_tolerance: seconds(self.clock_tolerance, "clockTolerance")?.unwrap_or(0),
			typ: self.typ,
			subject: self.subject,
		})
	}
}

/// The arguments of upstream's access-token verification helpers: their
/// options, with the token or the request.
#[derive(Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct VerifyInput {
	token: String,
	request: Option<VerifyRequest>,
	jwks_fetch: Option<JwksFetch>,
	jwks_url: Option<String>,
	jwks_cache_key: Option<u32>,
	verify_options: JoseVerifyOptions,
	allow_stale_jwks: bool,
	required_scopes: Option<Vec<String>>,
	is_scope_satisfied: Option<Callback>,
	remote_verify: Option<VerifyRemote>,
	dpop: Option<VerifyDpop>,
}

/// `jwksFetch`: a URL or a function.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum JwksFetch {
	Url(String),
	Function(Callback),
}

#[derive(Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct VerifyRequest {
	authorization_header: Option<String>,
	dpop_proof_jwt: Option<String>,
	method: String,
	url: String,
}

#[derive(Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct VerifyRemote {
	introspect_url: String,
	client_id: String,
	client_secret: String,
	force: Option<bool>,
	allow_missing_audience: Option<bool>,
}

#[derive(Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct VerifyDpop {
	proof_max_age_seconds: Option<i64>,
	replay_store: Option<CallbackReplayStore>,
	signing_algorithms: Option<Vec<String>>,
}

async fn verify_call(
	verifier: &better_auth::oauth2::verify::AccessTokenVerifier,
	name: &str,
	i: VerifyInput,
	cache_key: Option<better_auth::oauth2::jwks::JwksCacheKey>,
) -> Result<Value> {
	use better_auth::oauth2::jwks::JwksSource;
	use better_auth::oauth2::verify as v;
	let source = match (i.jwks_fetch, i.jwks_url) {
		(Some(JwksFetch::Url(url)), _) => Some(JwksSource::Url(url)),
		(Some(JwksFetch::Function(fetch)), _) => Some(JwksSource::Function { fetch, cache_key }),
		(None, Some(url)) if !url.is_empty() => Some(JwksSource::Url(url)),
		(None, _) => None,
	};
	let required = || source.clone().ok_or_else(|| Error::internal("jwksFetch is required"));
	let verify = i.verify_options.into_options()?;
	let options = |jwks| v::AccessTokenOptions {
		verify: verify.clone(),
		required_scopes: i.required_scopes.clone(),
		is_scope_satisfied: i.is_scope_satisfied.clone(),
		jwks,
		remote_verify: i.remote_verify.as_ref().map(|r| v::RemoteVerify {
			introspect_url: r.introspect_url.clone(),
			client_id: r.client_id.clone(),
			client_secret: r.client_secret.clone(),
			force: r.force == Some(true),
			allow_missing_audience: r.allow_missing_audience == Some(true),
		}),
	};
	Ok(match name {
		"verifyJwsToken" => {
			let verified = verifier.jwks.verify_jws_token(&i.token, &required()?, &verify, i.allow_stale_jwks).await?;
			json!({ "payload": verified.payload, "protectedHeader": verified.protected_header })
		}
		"verifyJwsAccessToken" => Value::Object(verifier.verify_jws_access_token(&i.token, &required()?, &verify).await?),
		"getJwks" => (*verifier.jwks.get_jwks(&i.token, &required()?).await?).clone(),
		"verifyBearerToken" => Value::Object(verifier.verify_bearer_token(&i.token, &options(source.clone())).await?),
		"verifyAccessTokenRequest" => {
			let r = i.request.as_ref().ok_or_else(|| Error::internal("request is required"))?;
			let request = v::ResourceRequest {
				authorization_header: r.authorization_header.clone(),
				dpop_proof_jwt: r.dpop_proof_jwt.clone(),
				method: r.method.clone(),
				url: r.url.clone(),
			};
			let dpop = i.dpop.as_ref().map(|d| v::DpopOptions {
				proof_max_age: d.proof_max_age_seconds,
				replay_store: d.replay_store.as_ref().map(|s| s as &dyn better_auth::oauth2::dpop::ReplayStore),
				signing_algorithms: d.signing_algorithms.as_deref(),
			});
			Value::Object(verifier.verify_access_token_request(&request, &options(source.clone()), dpop.unwrap_or_default()).await?)
		}
		other => return Err(Error::internal(format!("unknown verify helper {other}"))),
	})
}

/// The options of upstream's DPoP helpers, all fields optional.
#[derive(Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct DpopInput {
	proof_jwt: Option<String>,
	method: String,
	url: String,
	access_token: Option<String>,
	expected_jkt: Option<String>,
	require_ath: bool,
	now_seconds: Option<i64>,
	proof_max_age_seconds: Option<i64>,
	signing_algorithms: Option<Vec<String>>,
	/// `{ reserve }`; the shim passes milliseconds.
	replay_store: Option<CallbackReplayStore>,
	payload: serde_json::Map<String, Value>,
	authorization: Option<DpopAuthorization>,
}

#[derive(serde::Deserialize)]
struct DpopAuthorization {
	scheme: String,
	token: String,
}

/// A JavaScript `DpopReplayStore`.
#[derive(serde::Deserialize)]
struct CallbackReplayStore {
	reserve: Callback,
}

#[async_trait::async_trait(?Send)]
impl better_auth::oauth2::dpop::ReplayStore for CallbackReplayStore {
	async fn reserve(&self, key: &str, expires_at: i64, now: i64) -> Result<bool> {
		let out = self.reserve.call(vec![json!({ "key": key, "expiresAt": expires_at, "now": now })]).await?;
		Ok(better_auth::db::schema::truthy(&out))
	}
}

async fn dpop_call(name: &str, i: DpopInput) -> Result<Value> {
	use better_auth::oauth2::dpop as d;
	let store = i.replay_store.as_ref().map(|s| s as &dyn d::ReplayStore);
	let out = match name {
		"verifyDpopProof" => d::verify_proof(d::ProofCheck {
			proof_jwt: i.proof_jwt.as_deref().unwrap_or_default(),
			method: &i.method,
			url: &i.url,
			access_token: i.access_token.as_deref(),
			expected_jkt: i.expected_jkt.as_deref(),
			require_ath: i.require_ath,
			now_seconds: i.now_seconds,
			proof_max_age: i.proof_max_age_seconds,
			signing_algorithms: i.signing_algorithms.as_deref(),
			replay_store: store,
		})
		.await
		.map(|p| {
			json!({ "jwk": p.jwk, "jkt": p.jkt, "jti": p.jti, "htm": p.htm, "htu": p.htu, "iat": p.iat, "ath": p.ath, "replayKey": p.replay_key, "expiresAt": p.expires_at })
		}),
		"enforceDpopBinding" => {
			let a = i.authorization.as_ref().map(|a| d::Authorization {
				scheme: match a.scheme.as_str() {
					"Bearer" => d::Scheme::Bearer,
					"DPoP" => d::Scheme::DPoP,
					_ => d::Scheme::Unknown,
				},
				token: a.token.clone(),
			});
			let a = a.unwrap_or(d::Authorization { scheme: d::Scheme::Unknown, token: String::new() });
			d::enforce_binding(d::Binding {
				payload: &i.payload,
				authorization: &a,
				proof_jwt: i.proof_jwt.as_deref(),
				method: &i.method,
				url: &i.url,
				replay_store: store,
				proof_max_age: i.proof_max_age_seconds,
				signing_algorithms: i.signing_algorithms.as_deref(),
			})
			.await
			.map(|()| Value::Null)
		}
		_ => return Err(Error::internal(format!("unknown DPoP helper {name}"))),
	};
	Ok(match out {
		Ok(v) => json!({ "ok": v }),
		Err(d::DpopError::Server(e)) => return Err(e),
		Err(e) => json!({ "error": { "code": e.code(), "message": e.message() } }),
	})
}

/// The input object of upstream's OAuth 2 helpers, all fields optional.
#[derive(Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct OAuth2Input {
	options: better_auth::social::ProviderOptions,
	authorization_endpoint: Option<String>,
	token_endpoint: Option<String>,
	#[serde(rename = "redirectURI")]
	redirect_uri: Option<String>,
	state: Option<String>,
	code: Option<String>,
	code_verifier: Option<String>,
	refresh_token: Option<String>,
	device_id: Option<String>,
	scope: Option<String>,
	scopes: Option<Vec<String>>,
	claims: Option<Vec<String>>,
	duration: Option<String>,
	prompt: Option<String>,
	access_type: Option<String>,
	response_type: Option<String>,
	display: Option<String>,
	login_hint: Option<String>,
	nonce: Option<String>,
	hd: Option<String>,
	response_mode: Option<String>,
	scope_joiner: Option<String>,
	additional_params: serde_json::Map<String, Value>,
	extra_params: serde_json::Map<String, Value>,
	headers: serde_json::Map<String, Value>,
	resource: Option<Value>,
	authentication: Option<String>,
	token_endpoint_auth: Option<better_auth::social::TokenEndpointAuthOption>,
}

fn pairs(m: &serde_json::Map<String, Value>) -> Vec<(String, String)> {
	m.iter().map(|(k, v)| (k.clone(), v.as_str().map(String::from).unwrap_or_else(|| v.to_string()))).collect()
}

impl OAuth2Input {
	fn token_call(&self) -> better_auth::oauth2::TokenCall<'_> {
		let auth = match (&self.token_endpoint_auth, self.authentication.as_deref()) {
			(Some(a), _) => {
				let o = better_auth::social::ProviderOptions { token_endpoint_auth: Some(a.clone()), ..Default::default() };
				o.token_auth()
			}
			(None, Some("basic")) => better_auth::oauth2::TokenEndpointAuth::Basic,
			_ => better_auth::oauth2::TokenEndpointAuth::Default,
		};
		better_auth::oauth2::TokenCall {
			client: self.options.client(),
			token_endpoint: self.token_endpoint.as_deref().unwrap_or_default(),
			auth,
			headers: pairs(&self.headers),
			additional_params: if self.extra_params.is_empty() { pairs(&self.additional_params) } else { pairs(&self.extra_params) },
			resource: match &self.resource {
				Some(Value::String(s)) => vec![s.clone()],
				Some(Value::Array(a)) => a.iter().filter_map(|v| v.as_str().map(String::from)).collect(),
				_ => vec![],
			},
		}
	}
}

fn token_request_json(r: better_auth::oauth2::TokenRequest) -> Value {
	json!({ "body": r.body, "headers": serde_json::Map::from_iter(r.headers.into_iter().map(|(k, v)| (k, json!(v)))) })
}

async fn oauth2_call(http: &dyn better_auth::http_client::HttpClient, name: &str, i: OAuth2Input) -> Result<Value> {
	use better_auth::oauth2 as o;
	Ok(match name {
		"createAuthorizationURL" => {
			let url = o::create_authorization_url(o::AuthorizationUrl {
				client_id: i.options.primary_client_id(),
				configured_redirect_uri: i.options.redirect_uri.as_deref(),
				configured_authorization_endpoint: i.options.authorization_endpoint.as_deref(),
				redirect_uri: i.redirect_uri.as_deref().unwrap_or_default(),
				authorization_endpoint: i.authorization_endpoint.as_deref().unwrap_or_default(),
				state: i.state.as_deref().unwrap_or_default(),
				code_verifier: i.code_verifier.as_deref(),
				scopes: i.scopes.clone().unwrap_or_default(),
				claims: i.claims.clone(),
				duration: i.duration.as_deref(),
				prompt: i.prompt.as_deref(),
				access_type: i.access_type.as_deref(),
				response_type: i.response_type.as_deref(),
				display: i.display.as_deref(),
				login_hint: i.login_hint.as_deref(),
				nonce: i.nonce.as_deref(),
				hd: i.hd.as_deref(),
				response_mode: i.response_mode.as_deref(),
				additional_params: pairs(&i.additional_params),
				scope_joiner: i.scope_joiner.as_deref(),
			})?;
			json!(url.as_str())
		}
		"authorizationCodeRequest" => {
			let call = i.token_call();
			let r = o::authorization_code_request(
				&call,
				i.code.as_deref().unwrap_or_default(),
				i.code_verifier.as_deref(),
				i.redirect_uri.as_deref().unwrap_or_default(),
				i.device_id.as_deref(),
			)
			.await?;
			token_request_json(r)
		}
		"validateAuthorizationCode" => {
			let call = i.token_call();
			o::validate_authorization_code(
				http,
				&call,
				i.code.as_deref().unwrap_or_default(),
				i.code_verifier.as_deref(),
				i.redirect_uri.as_deref().unwrap_or_default(),
				i.device_id.as_deref(),
			)
			.await?
			.to_json()
		}
		"refreshAccessTokenRequest" => {
			let call = i.token_call();
			token_request_json(o::refresh_access_token_request(&call, i.refresh_token.as_deref().unwrap_or_default()).await?)
		}
		"refreshAccessToken" => {
			let call = i.token_call();
			o::refresh_access_token(http, &call, i.refresh_token.as_deref().unwrap_or_default()).await?.to_json()
		}
		"clientCredentialsTokenRequest" => {
			let call = i.token_call();
			token_request_json(o::client_credentials_token_request(&call, i.scope.as_deref()).await?)
		}
		"clientCredentialsToken" => {
			let call = i.token_call();
			o::client_credentials_token(http, &call, i.scope.as_deref().unwrap_or_default()).await?.to_json()
		}
		other => return Err(Error::internal(format!("unknown oauth2 helper {other}"))),
	})
}

/// The core endpoints, `[{ key, path, methods, serverOnly }]`, for building
/// `auth.api` before a server exists.
#[wasm_bindgen(js_name = coreEndpoints)]
pub fn core_endpoints() -> String {
	let list: Vec<Value> = better_auth::api::routes::core_endpoints()
		.iter()
		.map(|e| json!({ "key": e.key, "path": e.path, "methods": e.methods, "serverOnly": e.server_only }))
		.collect();
	Value::Array(list).to_string()
}
