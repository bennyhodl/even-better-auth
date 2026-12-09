//! Your code in the server: what runs when users sign up, sessions start,
//! rows are written, and the services better-auth needs from you.
//!
//! Behavior is one trait, [`Auth`], implemented on your application type.
//! Every method has a default that changes nothing, so you implement only
//! the ones you need, and your type's fields (a database pool, a mailer)
//! are there through `&self`:
//!
//! ```ignore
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
//! ```
//!
//! Services whose presence turns a feature on are given to the
//! [`Builder`](crate::Builder) instead: [`Emails`] (each email it sends
//! enables its flow), [`PasswordHasher`], [`SecondaryStorage`].
//!
//! The server sees hooks through [`RawHooks`], at the level of JSON
//! records. [`CallbackHooks`] implements it for the functions in the
//! options (a JavaScript host's); your [`Auth`] impl is adapted onto it.

mod dispatch;
mod raw;

use std::future::Future;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use http::HeaderMap;
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

pub(crate) use raw::Typed;
pub use raw::{CallbackHooks, HookPoint, Model, Op, RawHooks, UserEvent, Write};

use crate::callback::Callback;
use crate::context::AuthContext;
use crate::db::{Scope, Transaction};
use crate::error::Result;
use crate::models::{Account, Extra, Fields, Session, User, Verification, js_date};
use crate::options::Options;
pub use crate::plugins::email_otp::{Otp, OtpType};
use crate::runtime::{BoxFuture, MaybeSend, MaybeSync, boxed};

/// A Rust function usable as a callback taking `Args`.
pub(crate) trait HookFn<Args, Out>: MaybeSend + MaybeSync + 'static {
	#[doc(hidden)]
	fn call_json(&self, args: Vec<Value>) -> BoxFuture<'static, Result<Value>>;
}

/// The argument at `i`, with JS `undefined` (missing, or the host's
/// `{"$undefined": true}`) read as `null`.
fn arg<T: DeserializeOwned>(args: &mut [Value], i: usize) -> Result<T> {
	let v = args.get_mut(i).map(std::mem::take).unwrap_or(Value::Null);
	let v = if v.get("$undefined").is_some() { Value::Null } else { v };
	Ok(serde_json::from_value(v)?)
}

macro_rules! hook_fn {
	($($a:ident $i:tt),+) => {
		impl<F, Fut, Out, $($a),+> HookFn<($($a,)+), Out> for F
		where
			F: Fn($($a),+) -> Fut + MaybeSend + MaybeSync + 'static,
			Fut: Future<Output = Result<Out>> + MaybeSend + 'static,
			Out: Serialize,
			$($a: DeserializeOwned,)+
		{
			#[allow(non_snake_case)]
			fn call_json(&self, mut args: Vec<Value>) -> BoxFuture<'static, Result<Value>> {
				let decoded = (|| Ok::<_, crate::Error>(($(arg::<$a>(&mut args, $i)?,)+)))();
				match decoded {
					Ok(($($a,)+)) => {
						#[allow(non_snake_case)]
						let fut = self($($a),+);
						boxed(async move { Ok(serde_json::to_value(fut.await?)?) })
					}
					Err(e) => boxed(async move { Err(e) }),
				}
			}
		}
	};
}

hook_fn!(A1 0);
hook_fn!(A1 0, A2 1);
hook_fn!(A1 0, A2 1, A3 2);

/// A typed function as the JSON callback the server calls.
pub(crate) fn callback<Args, Out>(f: impl HookFn<Args, Out>) -> Callback {
	let f = Arc::new(f);
	Callback::new(move |args| f.call_json(args))
}

/// The request behind a call, when there is one.
#[derive(Debug, Clone)]
pub struct HookRequest {
	pub url: String,
	pub method: String,
	pub headers: HeaderMap,
}

fn headers_from(v: &Value) -> HeaderMap {
	let mut out = HeaderMap::new();
	for pair in v.as_array().into_iter().flatten() {
		if let (Some(k), Some(val)) = (pair.get(0).and_then(Value::as_str), pair.get(1).and_then(Value::as_str))
			&& let (Ok(k), Ok(val)) = (k.parse::<http::HeaderName>(), val.parse())
		{
			out.append(k, val);
		}
	}
	out
}

fn request_from(v: &Value) -> Option<HookRequest> {
	Some(HookRequest {
		url: v.get("url")?.as_str()?.to_string(),
		method: v.get("method").and_then(Value::as_str).unwrap_or("GET").to_string(),
		headers: headers_from(v.get("headers").unwrap_or(&Value::Null)),
	})
}

impl<'de> Deserialize<'de> for HookRequest {
	fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
		let v = Value::deserialize(d)?;
		request_from(v.get("$request").unwrap_or(&v)).ok_or_else(|| D::Error::custom("expected a request"))
	}
}

/// The endpoint a database hook runs under: what was called, and with
/// what, and the server and transaction running it.
#[derive(Clone)]
pub struct HookContext {
	pub path: String,
	pub method: String,
	pub body: Value,
	pub query: Value,
	pub params: Map<String, Value>,
	pub headers: Option<HeaderMap>,
	pub request: Option<HookRequest>,
	server: Arc<AuthContext>,
	transaction: Option<Transaction>,
}

impl HookContext {
	/// The context of the endpoint `scope` runs under; `None` outside one.
	pub(crate) fn of(scope: &Scope) -> Option<HookContext> {
		let server = scope.server()?.clone();
		let view = scope.endpoint();
		let v = view.get("$ctx").unwrap_or(&view);
		let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
		Some(HookContext {
			path: s("path"),
			method: s("method"),
			body: v.get("body").cloned().unwrap_or(Value::Null),
			query: v.get("query").cloned().unwrap_or(Value::Null),
			params: v.get("params").and_then(Value::as_object).cloned().unwrap_or_default(),
			headers: v.get("headers").map(headers_from),
			request: v.get("request").and_then(request_from),
			server,
			transaction: scope.current_transaction(),
		})
	}

	/// The server running this endpoint, to call back into it from a hook.
	/// Pass [`transaction`](Self::transaction) to those calls.
	pub fn auth<A: Auth>(&self) -> crate::BetterAuth<A> {
		crate::BetterAuth::from_shared(self.server.clone())
	}

	/// The transaction the write runs in, when it runs in one. A call made
	/// from a `before` hook joins it with
	/// [`in_transaction`](crate::endpoints::Call::in_transaction): another
	/// connection would not see its uncommitted rows. `after` hooks run once
	/// it committed, outside it.
	pub fn transaction(&self) -> Option<&Transaction> {
		self.transaction.as_ref()
	}
}

impl std::fmt::Debug for HookContext {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("HookContext")
			.field("path", &self.path)
			.field("method", &self.method)
			.field("body", &self.body)
			.field("query", &self.query)
			.field("params", &self.params)
			.field("headers", &self.headers)
			.field("request", &self.request)
			.field("transaction", &self.transaction.is_some())
			.finish()
	}
}

/// What a `before` hook decides about a write.
#[derive(Debug, Clone, PartialEq)]
pub enum Before<T> {
	/// Write the data as it is.
	Continue,
	/// Skip the write.
	Cancel,
	/// Write with these fields changed.
	Change(T),
}

impl<T: Serialize> Serialize for Before<T> {
	fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
		match self {
			Before::Continue => s.serialize_unit(),
			Before::Cancel => s.serialize_bool(false),
			Before::Change(data) => {
				#[derive(Serialize)]
				struct Data<'a, T> {
					data: &'a T,
				}
				Data { data }.serialize(s)
			}
		}
	}
}

/// Whether a delete goes ahead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
	Continue,
	Cancel,
}

impl Serialize for Gate {
	fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
		match self {
			Gate::Continue => s.serialize_unit(),
			Gate::Cancel => s.serialize_bool(false),
		}
	}
}

/// An email with a link to act on: verification, password reset, account
/// deletion.
#[derive(Debug, Clone, Deserialize)]
pub struct EmailLink<U = Extra> {
	pub user: User<U>,
	pub url: String,
	pub token: String,
}

/// The confirmation sent to a user's current address before their email
/// changes.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeEmailConfirmation<U = Extra> {
	pub user: User<U>,
	pub new_email: String,
	pub url: String,
	pub token: String,
}

/// A user about to be created: every field but the id the database assigns.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewUser<X = Extra> {
	pub email: String,
	/// A create may leave it out; the column then defaults to `false`.
	#[serde(default)]
	pub email_verified: bool,
	pub name: String,
	#[serde(default)]
	pub image: Option<String>,
	#[serde(with = "js_date")]
	pub created_at: DateTime<Utc>,
	#[serde(with = "js_date")]
	pub updated_at: DateTime<Utc>,
	#[serde(flatten)]
	pub extra: X,
}

/// A session about to be created.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewSession<X = Extra> {
	pub token: String,
	pub user_id: String,
	#[serde(with = "js_date")]
	pub expires_at: DateTime<Utc>,
	#[serde(default)]
	pub ip_address: Option<String>,
	#[serde(default)]
	pub user_agent: Option<String>,
	#[serde(with = "js_date")]
	pub created_at: DateTime<Utc>,
	#[serde(with = "js_date")]
	pub updated_at: DateTime<Utc>,
	#[serde(flatten)]
	pub extra: X,
}

/// An account about to be created.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewAccount {
	pub account_id: String,
	pub provider_id: String,
	pub user_id: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub access_token: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub refresh_token: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub id_token: Option<String>,
	#[serde(default, with = "js_date::option", skip_serializing_if = "Option::is_none")]
	pub access_token_expires_at: Option<DateTime<Utc>>,
	#[serde(default, with = "js_date::option", skip_serializing_if = "Option::is_none")]
	pub refresh_token_expires_at: Option<DateTime<Utc>>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub scope: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub password: Option<String>,
	#[serde(default, with = "js_date::option", skip_serializing_if = "Option::is_none")]
	pub created_at: Option<DateTime<Utc>>,
	#[serde(default, with = "js_date::option", skip_serializing_if = "Option::is_none")]
	pub updated_at: Option<DateTime<Utc>>,
	#[serde(flatten)]
	pub extra: Extra,
}

/// A verification about to be created.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewVerification {
	pub identifier: String,
	pub value: String,
	#[serde(with = "js_date")]
	pub expires_at: DateTime<Utc>,
	#[serde(default, with = "js_date::option", skip_serializing_if = "Option::is_none")]
	pub created_at: Option<DateTime<Utc>>,
	#[serde(default, with = "js_date::option", skip_serializing_if = "Option::is_none")]
	pub updated_at: Option<DateTime<Utc>>,
	#[serde(flatten)]
	pub extra: Extra,
}

/// `null` stays `Some(None)`; a missing field stays `None`.
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> std::result::Result<Option<Option<T>>, D::Error> {
	Option::<T>::deserialize(d).map(Some)
}

/// The fields an update changes. A field left `None` is untouched; for a
/// nullable field, `Some(None)` sets it to null.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserPatch {
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub email: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub email_verified: Option<bool>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub name: Option<String>,
	#[serde(default, deserialize_with = "nullable", skip_serializing_if = "Option::is_none")]
	pub image: Option<Option<String>>,
	#[serde(default, with = "js_date::option", skip_serializing_if = "Option::is_none")]
	pub updated_at: Option<DateTime<Utc>>,
	/// Other columns changed: your extra fields, plugin fields.
	#[serde(flatten)]
	pub extra: Extra,
}

/// The fields a session update changes.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionPatch {
	#[serde(default, with = "js_date::option", skip_serializing_if = "Option::is_none")]
	pub expires_at: Option<DateTime<Utc>>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub token: Option<String>,
	#[serde(default, with = "js_date::option", skip_serializing_if = "Option::is_none")]
	pub updated_at: Option<DateTime<Utc>>,
	#[serde(flatten)]
	pub extra: Extra,
}

/// The fields an account update changes (tokens on refresh or sign-in,
/// a new password hash).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountPatch {
	#[serde(default, deserialize_with = "nullable", skip_serializing_if = "Option::is_none")]
	pub access_token: Option<Option<String>>,
	#[serde(default, deserialize_with = "nullable", skip_serializing_if = "Option::is_none")]
	pub refresh_token: Option<Option<String>>,
	#[serde(default, deserialize_with = "nullable", skip_serializing_if = "Option::is_none")]
	pub id_token: Option<Option<String>>,
	#[serde(default, deserialize_with = "nullable", skip_serializing_if = "Option::is_none")]
	pub scope: Option<Option<String>>,
	#[serde(default, deserialize_with = "nullable", skip_serializing_if = "Option::is_none")]
	pub password: Option<Option<String>>,
	#[serde(default, with = "js_date::option", skip_serializing_if = "Option::is_none")]
	pub updated_at: Option<DateTime<Utc>>,
	#[serde(flatten)]
	pub extra: Extra,
}

/// The fields a verification update changes.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationPatch {
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub value: Option<String>,
	#[serde(default, with = "js_date::option", skip_serializing_if = "Option::is_none")]
	pub expires_at: Option<DateTime<Utc>>,
	#[serde(flatten)]
	pub extra: Extra,
}

/// Your application, as better-auth sees it: the extra columns of its
/// models, and what it does when things happen. Every method defaults to
/// changing nothing.
///
/// `before_*` hooks run inside the write's transaction and may cancel or
/// change it; `after_*` hooks run once it commits. Returning an error from
/// any hook fails the request with it.
#[allow(unused_variables)]
pub trait Auth: MaybeSend + MaybeSync + 'static {
	/// Extra columns on the user table (`()` for none).
	type User: Fields;
	/// Extra columns on the session table (`()` for none).
	type Session: Fields;

	fn before_user_create(
		&self,
		user: NewUser<Self::User>,
		ctx: Option<&HookContext>,
	) -> impl Future<Output = Result<Before<NewUser<Self::User>>>> + MaybeSend {
		async { Ok(Before::Continue) }
	}
	fn after_user_create(&self, user: User<Self::User>, ctx: Option<&HookContext>) -> impl Future<Output = Result<()>> + MaybeSend {
		async { Ok(()) }
	}
	fn before_user_update(&self, update: UserPatch, ctx: Option<&HookContext>) -> impl Future<Output = Result<Before<UserPatch>>> + MaybeSend {
		async { Ok(Before::Continue) }
	}
	fn after_user_update(&self, user: User<Self::User>, ctx: Option<&HookContext>) -> impl Future<Output = Result<()>> + MaybeSend {
		async { Ok(()) }
	}
	fn before_user_delete(&self, user: User<Self::User>, ctx: Option<&HookContext>) -> impl Future<Output = Result<Gate>> + MaybeSend {
		async { Ok(Gate::Continue) }
	}
	fn after_user_delete(&self, user: User<Self::User>, ctx: Option<&HookContext>) -> impl Future<Output = Result<()>> + MaybeSend {
		async { Ok(()) }
	}

	fn before_session_create(
		&self,
		session: NewSession<Self::Session>,
		ctx: Option<&HookContext>,
	) -> impl Future<Output = Result<Before<NewSession<Self::Session>>>> + MaybeSend {
		async { Ok(Before::Continue) }
	}
	fn after_session_create(&self, session: Session<Self::Session>, ctx: Option<&HookContext>) -> impl Future<Output = Result<()>> + MaybeSend {
		async { Ok(()) }
	}
	fn before_session_update(
		&self,
		update: SessionPatch,
		ctx: Option<&HookContext>,
	) -> impl Future<Output = Result<Before<SessionPatch>>> + MaybeSend {
		async { Ok(Before::Continue) }
	}
	fn after_session_update(&self, session: Session<Self::Session>, ctx: Option<&HookContext>) -> impl Future<Output = Result<()>> + MaybeSend {
		async { Ok(()) }
	}
	fn before_session_delete(&self, session: Session<Self::Session>, ctx: Option<&HookContext>) -> impl Future<Output = Result<Gate>> + MaybeSend {
		async { Ok(Gate::Continue) }
	}
	fn after_session_delete(&self, session: Session<Self::Session>, ctx: Option<&HookContext>) -> impl Future<Output = Result<()>> + MaybeSend {
		async { Ok(()) }
	}

	fn before_account_create(&self, account: NewAccount, ctx: Option<&HookContext>) -> impl Future<Output = Result<Before<NewAccount>>> + MaybeSend {
		async { Ok(Before::Continue) }
	}
	fn after_account_create(&self, account: Account, ctx: Option<&HookContext>) -> impl Future<Output = Result<()>> + MaybeSend {
		async { Ok(()) }
	}
	fn before_account_update(
		&self,
		update: AccountPatch,
		ctx: Option<&HookContext>,
	) -> impl Future<Output = Result<Before<AccountPatch>>> + MaybeSend {
		async { Ok(Before::Continue) }
	}
	fn after_account_update(&self, account: Account, ctx: Option<&HookContext>) -> impl Future<Output = Result<()>> + MaybeSend {
		async { Ok(()) }
	}
	fn before_account_delete(&self, account: Account, ctx: Option<&HookContext>) -> impl Future<Output = Result<Gate>> + MaybeSend {
		async { Ok(Gate::Continue) }
	}
	fn after_account_delete(&self, account: Account, ctx: Option<&HookContext>) -> impl Future<Output = Result<()>> + MaybeSend {
		async { Ok(()) }
	}

	fn before_verification_create(
		&self,
		verification: NewVerification,
		ctx: Option<&HookContext>,
	) -> impl Future<Output = Result<Before<NewVerification>>> + MaybeSend {
		async { Ok(Before::Continue) }
	}
	fn after_verification_create(&self, verification: Verification, ctx: Option<&HookContext>) -> impl Future<Output = Result<()>> + MaybeSend {
		async { Ok(()) }
	}
	fn before_verification_update(
		&self,
		update: VerificationPatch,
		ctx: Option<&HookContext>,
	) -> impl Future<Output = Result<Before<VerificationPatch>>> + MaybeSend {
		async { Ok(Before::Continue) }
	}
	fn after_verification_update(&self, verification: Verification, ctx: Option<&HookContext>) -> impl Future<Output = Result<()>> + MaybeSend {
		async { Ok(()) }
	}
	fn before_verification_delete(&self, verification: Verification, ctx: Option<&HookContext>) -> impl Future<Output = Result<Gate>> + MaybeSend {
		async { Ok(Gate::Continue) }
	}
	fn after_verification_delete(&self, verification: Verification, ctx: Option<&HookContext>) -> impl Future<Output = Result<()>> + MaybeSend {
		async { Ok(()) }
	}

	/// Before a user's email is marked verified.
	fn before_email_verification(&self, user: User<Self::User>, request: Option<HookRequest>) -> impl Future<Output = Result<()>> + MaybeSend {
		async { Ok(()) }
	}
	/// After a user's email is marked verified.
	fn after_email_verification(&self, user: User<Self::User>, request: Option<HookRequest>) -> impl Future<Output = Result<()>> + MaybeSend {
		async { Ok(()) }
	}
	/// After a user reset their password.
	fn on_password_reset(&self, user: User<Self::User>, request: Option<HookRequest>) -> impl Future<Output = Result<()>> + MaybeSend {
		async { Ok(()) }
	}
	/// Someone signed up with an email that already has an account. With
	/// email verification required, sign-up answers as if it worked, so
	/// this is where you tell the owner.
	fn on_existing_user_sign_up(&self, user: User<Self::User>, request: Option<HookRequest>) -> impl Future<Output = Result<()>> + MaybeSend {
		async { Ok(()) }
	}
	/// Before a user deletes their account; an error stops it.
	fn before_delete_user(&self, user: User<Self::User>, request: Option<HookRequest>) -> impl Future<Output = Result<()>> + MaybeSend {
		async { Ok(()) }
	}
	/// After a user deleted their account.
	fn after_delete_user(&self, user: User<Self::User>, request: Option<HookRequest>) -> impl Future<Output = Result<()>> + MaybeSend {
		async { Ok(()) }
	}
	/// Whether a user may be created, linked or signed in with this
	/// information (`user.validateUserInfo`).
	fn validate_user_info(
		&self,
		user: UserInfo,
		source: UserInfoSource,
		ctx: Option<&HookContext>,
	) -> impl Future<Output = Result<Validation>> + MaybeSend {
		async { Ok(Validation::Valid) }
	}
}

/// A server configured at runtime (JSON options): extra columns are maps,
/// and there are no typed hooks.
pub struct Dynamic;

impl Auth for Dynamic {
	type User = Extra;
	type Session = Extra;
}

/// User information being validated: a new user's fields, or a provider's
/// profile.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserInfo {
	#[serde(default)]
	pub id: Option<String>,
	#[serde(default)]
	pub email: Option<String>,
	#[serde(default)]
	pub name: Option<String>,
	#[serde(default)]
	pub image: Option<String>,
	#[serde(default)]
	pub email_verified: Option<bool>,
	#[serde(flatten)]
	pub extra: Extra,
}

/// How the user information arrived.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct UserInfoSource {
	/// `"email-password"`, `"oauth"`, `"sso-oidc"`, `"sso-saml"`, ...
	pub method: String,
	/// `"create-user"`, `"link-account"`, `"sign-in"`, ...
	#[serde(default)]
	pub action: Option<String>,
	/// The provider, for OAuth and SSO.
	#[serde(default)]
	pub oauth: Option<ProviderRef>,
	#[serde(default)]
	pub sso: Option<ProviderRef>,
	#[serde(flatten)]
	pub extra: Extra,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderRef {
	pub provider_id: String,
}

/// The answer of [`Auth::validate_user_info`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Validation {
	Valid,
	/// Refused with a 403 carrying `error` as its code.
	Invalid {
		error: String,
		description: Option<String>,
	},
}

impl Serialize for Validation {
	fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
		match self {
			Validation::Valid => Map::new().serialize(s),
			Validation::Invalid { error, description } => {
				let mut m = Map::new();
				m.insert("error".into(), Value::String(error.clone()));
				if let Some(d) = description {
					m.insert("errorDescription".into(), Value::String(d.clone()));
				}
				m.serialize(s)
			}
		}
	}
}

/// An email better-auth asks you to send.
#[derive(Debug, Clone)]
pub enum Email<U = Extra> {
	/// The link that verifies the user's email address.
	Verification(EmailLink<U>),
	/// The password reset link.
	ResetPassword(EmailLink<U>),
	/// Sent to the current address before the email changes.
	ChangeEmailConfirmation(ChangeEmailConfirmation<U>),
	/// The link that confirms deleting the account.
	DeleteAccount(EmailLink<U>),
	/// A one-time code, with the email OTP plugin.
	Otp(Otp),
}

/// The kinds of [`Email`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailKind {
	Verification,
	ResetPassword,
	ChangeEmailConfirmation,
	DeleteAccount,
	/// Codes of one [`OtpType`].
	Otp(OtpType),
}

impl EmailKind {
	pub const ALL: [EmailKind; 8] = [
		EmailKind::Verification,
		EmailKind::ResetPassword,
		EmailKind::ChangeEmailConfirmation,
		EmailKind::DeleteAccount,
		EmailKind::Otp(OtpType::EmailVerification),
		EmailKind::Otp(OtpType::SignIn),
		EmailKind::Otp(OtpType::ForgetPassword),
		EmailKind::Otp(OtpType::ChangeEmail),
	];
}

impl<U> Email<U> {
	pub fn kind(&self) -> EmailKind {
		match self {
			Email::Verification(_) => EmailKind::Verification,
			Email::ResetPassword(_) => EmailKind::ResetPassword,
			Email::ChangeEmailConfirmation(_) => EmailKind::ChangeEmailConfirmation,
			Email::DeleteAccount(_) => EmailKind::DeleteAccount,
			Email::Otp(otp) => EmailKind::Otp(otp.kind),
		}
	}
}

/// Sends the emails better-auth needs. Sending a kind turns its flow on,
/// as configuring its function does upstream:
///
/// - `Verification`: `/send-verification-email`, and the email on sign-up
///   when verification is required.
/// - `ResetPassword`: `/request-password-reset`.
/// - `ChangeEmailConfirmation`: a verified user confirms from their current
///   address before their email changes.
/// - `DeleteAccount`: deleting an account takes a link from email.
/// - `Otp(type)`: with the email OTP plugin, codes of that type. The
///   plugin's endpoints exist with or without it; a code of a type this
///   doesn't send is not sent.
pub trait Emails<U>: MaybeSend + MaybeSync + 'static {
	/// Whether this sends `kind`.
	fn sends(&self, kind: EmailKind) -> bool;
	fn send(&self, email: Email<U>, request: Option<HookRequest>) -> impl Future<Output = Result<()>> + MaybeSend;
}

/// Sets the options' email functions to `emails`; returns the email OTP
/// plugin's `sendVerificationOTP`.
pub(crate) fn install_emails<U: Fields>(options: &mut Options, emails: impl Emails<U>) -> Callback {
	let emails = Arc::new(emails);
	for kind in [EmailKind::Verification, EmailKind::ResetPassword, EmailKind::ChangeEmailConfirmation, EmailKind::DeleteAccount] {
		let slot = match kind {
			EmailKind::Verification => &mut options.email_verification.send_verification_email,
			EmailKind::ResetPassword => &mut options.email_and_password.send_reset_password,
			EmailKind::ChangeEmailConfirmation => &mut options.user.change_email.send_change_email_confirmation,
			_ => &mut options.user.delete_user.send_delete_account_verification,
		};
		if !emails.sends(kind) {
			continue;
		}
		let e = emails.clone();
		*slot = Some(match kind {
			EmailKind::ChangeEmailConfirmation => callback(move |c: ChangeEmailConfirmation<U>, req: Option<HookRequest>| {
				let e = e.clone();
				async move { e.send(Email::ChangeEmailConfirmation(c), req).await }
			}),
			_ => callback(move |link: EmailLink<U>, req: Option<HookRequest>| {
				let e = e.clone();
				async move {
					let email = match kind {
						EmailKind::Verification => Email::Verification(link),
						EmailKind::ResetPassword => Email::ResetPassword(link),
						_ => Email::DeleteAccount(link),
					};
					e.send(email, req).await
				}
			}),
		});
	}
	// `(data, ctx)`: the request is the endpoint context's.
	callback(move |otp: Otp, ctx: Value| {
		let e = emails.clone();
		async move {
			if !e.sends(EmailKind::Otp(otp.kind)) {
				return Ok(());
			}
			let request = ctx.get("$ctx").unwrap_or(&ctx).get("request").and_then(request_from);
			e.send(Email::Otp(otp), request).await
		}
	})
}

/// How passwords are hashed and checked (`emailAndPassword.password`).
/// The default is scrypt, compatible with TypeScript better-auth.
pub trait PasswordHasher: MaybeSend + MaybeSync + 'static {
	fn hash(&self, password: &str) -> impl Future<Output = Result<String>> + MaybeSend;
	fn verify(&self, hash: &str, password: &str) -> impl Future<Output = Result<bool>> + MaybeSend;
}

#[derive(Deserialize)]
struct VerifyArgs {
	hash: String,
	password: String,
}

pub(crate) fn install_password_hasher(options: &mut Options, hasher: impl PasswordHasher) {
	let hasher = Arc::new(hasher);
	let h = hasher.clone();
	options.email_and_password.password.hash = Some(callback(move |password: String| {
		let h = h.clone();
		async move { h.hash(&password).await }
	}));
	options.email_and_password.password.verify = Some(callback(move |args: VerifyArgs| {
		let h = hasher.clone();
		async move { h.verify(&args.hash, &args.password).await }
	}));
}

/// A key-value store for sessions and rate limits (`secondaryStorage`),
/// such as Redis.
pub trait SecondaryStorage: MaybeSend + MaybeSync + 'static {
	fn get(&self, key: &str) -> impl Future<Output = Result<Option<String>>> + MaybeSend;
	/// Stores `value`, expiring after `ttl_seconds` when given.
	fn set(&self, key: &str, value: &str, ttl_seconds: Option<i64>) -> impl Future<Output = Result<()>> + MaybeSend;
	fn delete(&self, key: &str) -> impl Future<Output = Result<()>> + MaybeSend;
}

pub(crate) fn install_secondary_storage(options: &mut Options, storage: impl SecondaryStorage) {
	let storage = Arc::new(storage);
	let (s1, s2, s3) = (storage.clone(), storage.clone(), storage);
	options.secondary_storage = Some(crate::options::SecondaryStorageOptions {
		get: callback(move |key: String| {
			let s = s1.clone();
			async move { s.get(&key).await }
		}),
		set: callback(move |key: String, value: String, ttl: Option<i64>| {
			let s = s2.clone();
			async move { s.set(&key, &value, ttl).await }
		}),
		delete: callback(move |key: String| {
			let s = s3.clone();
			async move { s.delete(&key).await }
		}),
		get_and_delete: None,
		increment: None,
	});
}

/// The model an id is generated for, and its requested length.
#[derive(Debug, Clone, Deserialize)]
pub struct IdRequest {
	pub model: String,
	#[serde(default)]
	pub size: Option<usize>,
}

pub(crate) fn install_id_generator<F>(options: &mut Options, f: F)
where
	F: Fn(IdRequest) -> String + MaybeSend + MaybeSync + 'static,
{
	options.advanced.database.generate_id = Some(crate::options::GenerateId::Fn(callback(move |req: IdRequest| {
		let id = f(req);
		async move { Ok(id) }
	})));
}

#[cfg(test)]
mod tests {
	use super::*;
	use serde_json::json;

	#[test]
	fn before_hooks_answer_as_js_does() {
		assert_eq!(serde_json::to_value(Before::<UserPatch>::Continue).unwrap(), Value::Null);
		assert_eq!(serde_json::to_value(Before::<UserPatch>::Cancel).unwrap(), json!(false));
		let change = UserPatch { name: Some("B".into()), image: Some(None), ..Default::default() };
		assert_eq!(serde_json::to_value(Before::Change(change)).unwrap(), json!({ "data": { "name": "B", "image": null } }));
	}

	struct Mailer;
	impl Emails<Extra> for Mailer {
		fn sends(&self, kind: EmailKind) -> bool {
			kind == EmailKind::ResetPassword
		}
		async fn send(&self, email: Email, request: Option<HookRequest>) -> Result<()> {
			let Email::ResetPassword(link) = email else { panic!("only reset emails") };
			assert_eq!(link.user.email, "a@example.com");
			assert_eq!(request.unwrap().headers["x-test"], "1");
			Ok(())
		}
	}

	#[tokio::test]
	async fn emails_enable_only_the_flows_they_send() {
		let mut options = Options::default();
		install_emails(&mut options, Mailer);
		assert!(options.email_verification.send_verification_email.is_none());
		assert!(options.user.delete_user.send_delete_account_verification.is_none());
		let f = options.email_and_password.send_reset_password.unwrap();
		let user = json!({ "id": "u", "email": "a@example.com", "emailVerified": false, "name": "A", "createdAt": 0, "updatedAt": 0 });
		let request = json!({ "$request": { "url": "http://x/", "method": "POST", "headers": [["x-test", "1"]] } });
		let out = f.call(vec![json!({ "user": user, "url": "http://x/reset", "token": "t" }), request]).await.unwrap();
		assert_eq!(out, Value::Null);
	}
}
