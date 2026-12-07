//! A Rust port of [better-auth](https://better-auth.com)'s server.
//!
//! It speaks better-auth's HTTP protocol and stores data in its schema, so
//! the official better-auth clients (web, React, React Native/Expo) work
//! against it unchanged, and it can share a database with a TypeScript
//! better-auth server.
//!
//! ```ignore
//! use better_auth::{Auth, BetterAuth, Result};
//! use better_auth::hooks::{Email, EmailKind, Emails, HookContext, HookRequest};
//! use better_auth::models::{Fields, User};
//!
//! #[derive(Debug, Clone, Serialize, Deserialize, Fields)]
//! struct UserExt {
//!     #[field(default = "member", input = false)]
//!     role: String,
//! }
//!
//! // Your application: its extra columns, and the hooks it overrides.
//! struct App { audit: AuditLog }
//!
//! impl Auth for App {
//!     type User = UserExt;
//!     type Session = ();
//!
//!     async fn after_user_create(&self, user: User<UserExt>, _: Option<&HookContext>) -> Result<()> {
//!         self.audit.record("sign-up", &user.id).await
//!     }
//! }
//!
//! // The emails it sends; each kind turns its flow on.
//! impl Emails<UserExt> for Mailer {
//!     fn sends(&self, kind: EmailKind) -> bool { true }
//!     async fn send(&self, email: Email<UserExt>, _: Option<HookRequest>) -> Result<()> {
//!         match email { /* one arm per kind */ }
//!     }
//! }
//!
//! let auth = BetterAuth::builder(options, App { audit })
//!     .database(pg_pool)
//!     .emails(mailer)
//!     .social_provider("github", ProviderOptions::new(client_id, client_secret))
//!     .build()
//!     .await?;
//! auth.migrate().await?;
//!
//! // Serve the protocol the better-auth clients speak (feature `tower`).
//! let app = axum::Router::new().route_service("/api/auth/{*rest}", auth.service());
//!
//! // Call endpoints from your own handlers, typed.
//! if let Some(session) = auth.api().get_session(&headers).await? {
//!     println!("{} is a {}", session.user.email, session.user.extra.role);
//! }
//! ```
//!
//! Features: `sqlx-postgres`, `sqlx-mysql`, `sqlx-sqlite` (databases),
//! `reqwest` (HTTP client for social sign-in), `tower` (the `Service`),
//! `tracing` (log through `tracing`), `js-json` (JSON byte-identical to
//! JavaScript's: keys in insertion order, numbers as written; it turns on
//! serde_json's `preserve_order` and `arbitrary_precision` for the whole
//! build, so leave it off unless you compare bytes with a TypeScript server).

extern crate self as better_auth;

pub mod api;
mod builder;
pub mod callback;
pub mod context;
pub mod cookies;
pub mod crypto;
pub mod db;
pub mod endpoints;
pub mod env;
pub mod error;
pub mod hooks;
pub mod host;
pub mod http_client;
pub mod id;
pub mod ip;
pub mod jose;
pub mod js;
pub mod jwt;
pub mod logger;
pub mod models;
pub mod oauth2;
pub mod options;
pub mod plugins;
pub mod rate_limit;
pub mod runtime;
#[cfg(feature = "tower")]
pub mod service;
pub mod social;
pub mod time;
pub mod url;
pub mod validate;
pub mod validation;

use std::marker::PhantomData;
use std::sync::Arc;

pub use api::router::HttpRequest;
pub use api::{Input, Output, RawResponse, Reply};
pub use builder::Builder;
pub use callback::Callback;
pub use context::AuthContext;
pub use db::{Adapter, Transaction};
pub use error::{ApiError, Error, Result};
pub use hooks::{Auth, Dynamic};
pub use options::Options;

use crate::options::BaseUrl;

/// A configured better-auth server, typed by the schema `A` of your
/// models' extra columns ([`Dynamic`] when they are only
/// known at runtime).
pub struct BetterAuth<A: Auth = Dynamic> {
	ctx: Arc<AuthContext>,
	_schema: PhantomData<fn() -> A>,
}

impl<A: Auth> Clone for BetterAuth<A> {
	fn clone(&self) -> Self {
		BetterAuth { ctx: self.ctx.clone(), _schema: PhantomData }
	}
}

impl<A: Auth> BetterAuth<A> {
	/// Starts configuring a server from `options` (the `betterAuth({...})`
	/// object upstream) and your application `app`.
	pub fn builder(options: Options, app: A) -> Builder<A> {
		Builder::new(options, app)
	}

	/// Builds the server from options and an adapter as they are. `adapter`
	/// is the database (pass `has_database = false` for a stateless,
	/// cookie-only setup); `http` makes OAuth calls. [`builder`](Self::builder)
	/// is the typed way in.
	pub async fn new(options: Options, adapter: Arc<dyn Adapter>, http: http_client::SharedHttp, has_database: bool) -> Result<Self> {
		let hooks = Arc::new(hooks::CallbackHooks::from_options(&options));
		Ok(Self::from_context(AuthContext::new(options, adapter, http, has_database, hooks).await?))
	}

	/// A server from an already built context (e.g. with providers swapped).
	pub fn from_context(ctx: AuthContext) -> Self {
		Self::from_shared(Arc::new(ctx))
	}

	pub(crate) fn from_shared(ctx: Arc<AuthContext>) -> Self {
		BetterAuth { ctx, _schema: PhantomData }
	}

	pub fn context(&self) -> &Arc<AuthContext> {
		&self.ctx
	}

	/// Handles an HTTP request, `auth.handler` upstream.
	pub async fn handle(&self, req: HttpRequest) -> Result<RawResponse> {
		api::router::handle(self.ctx.clone(), req).await
	}

	/// The endpoints, called directly with typed input and output,
	/// `auth.api` upstream.
	pub fn api(&self) -> endpoints::Api<'_, A> {
		endpoints::Api::new(self)
	}

	/// Creates or updates the tables better-auth needs, as
	/// `npx auth migrate` does.
	pub async fn migrate(&self) -> Result<()> {
		self.ctx.adapter.migrate().await
	}

	/// Runs `work` in a database transaction. Pass the [`Transaction`] to
	/// calls with [`in_transaction`](endpoints::Call::in_transaction) so they
	/// commit or roll back together; work they defer until the commit (such
	/// as hooks) runs once it commits.
	pub async fn transaction<T, F, Fut>(&self, work: F) -> Result<T>
	where
		T: runtime::MaybeSend + 'static,
		F: FnOnce(Transaction) -> Fut + runtime::MaybeSend + 'static,
		Fut: std::future::Future<Output = Result<T>> + runtime::MaybeSend + 'static,
	{
		let root = self.ctx.adapter.clone();
		let slot: Arc<std::sync::Mutex<Option<(T, Transaction)>>> = Default::default();
		let out = slot.clone();
		self.ctx
			.adapter
			.transaction(Box::new(move |trx| {
				runtime::boxed(async move {
					let tx = Transaction::new(trx, root);
					let value = work(tx.clone()).await?;
					*out.lock().unwrap() = Some((value, tx));
					Ok(())
				})
			}))
			.await?;
		let (value, tx) = slot.lock().unwrap().take().expect("transaction work produced a value");
		tx.committed().await?;
		Ok(value)
	}

	/// Calls an endpoint by its `auth.api` name with JSON input. The typed
	/// [`api`](Self::api) covers the core endpoints; this reaches the rest
	/// (plugins).
	pub async fn call(&self, key: &str, input: Input) -> Result<Output> {
		let endpoint = api::find_endpoint(&self.ctx, key).ok_or_else(|| Error::internal(format!("auth.api.{key} is not a function")))?;
		// Inside a transaction, through it: the pool may have no other
		// connection to spare.
		input.transaction.as_ref().map_or(&self.ctx.adapter, Transaction::adapter).check_schema().await?;
		let ctx = self.api_context(&input).await?;
		api::dispatch(ctx, &endpoint, input).await
	}

	/// The context for a direct call: a dynamic base URL is resolved from
	/// the call's request or headers, or its fallback.
	async fn api_context(&self, input: &Input) -> Result<Arc<AuthContext>> {
		let Some(BaseUrl::Dynamic(d)) = &self.ctx.options.base_url else {
			return Ok(self.ctx.clone());
		};
		let source_headers = match (&input.request, &input.headers) {
			(Some(r), _) => Some((r.headers.clone(), Some(r.url.clone()))),
			(None, Some(h)) if h.contains_key("host") || h.contains_key("x-forwarded-host") => Some((h.clone(), None)),
			_ => None,
		};
		if source_headers.is_none() && d.fallback.is_none() {
			return Err(ApiError::msg(
				"INTERNAL_SERVER_ERROR",
				"Dynamic baseURL could not be resolved for this direct auth.api call. Pass `headers: request.headers` (or `request`) to the call, or add `fallback` to your baseURL config.",
			)
			.into());
		}
		let trusted_proxy = self.ctx.options.advanced.trusted_proxy_headers.unwrap_or(false);
		let resolved = match &source_headers {
			Some((h, u)) => url::resolve_dynamic_base_url(d, url::Source { headers: h, url: u.as_deref() }, &self.ctx.base_path, trusted_proxy),
			None => url::with_path(d.fallback.as_deref().unwrap_or_default(), Some(&self.ctx.base_path)),
		}
		.map_err(|e| match e {
			Error::Internal { message, .. } => ApiError::msg("INTERNAL_SERVER_ERROR", message).into(),
			other => other,
		})?;
		let mut ctx = (*self.ctx).clone();
		ctx.resolve_cookies_for(&resolved)?;
		ctx.base_url = resolved;
		// The request user callbacks see: the call's, or one at the resolved
		// base URL carrying the call's headers.
		let request = match (&input.request, &source_headers) {
			(Some(r), _) => Some((r.url.clone(), r.method.clone(), r.headers.clone())),
			(None, Some((h, _))) => Some((ctx.base_url.clone(), "GET".to_string(), h.clone())),
			(None, None) => None,
		}
		.map(
			|(url, method, headers)| serde_json::json!({ "$request": { "url": url, "method": method, "headers": api::ctx_headers_json(&headers) } }),
		);
		ctx.trusted_origins = ctx.compute_trusted_origins(request.clone()).await?;
		ctx.trusted_providers = ctx.compute_trusted_providers(request).await?;
		Ok(Arc::new(ctx))
	}
}

#[doc(hidden)]
pub mod __private {
	pub use serde_json;
}
