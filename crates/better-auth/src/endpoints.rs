//! The core endpoints as typed calls, `auth.api` upstream.
//!
//! Each method returns a [`Call`]: await it for the result, or set headers,
//! a transaction, or ask for the response headers (the `Set-Cookie` a
//! sign-in produces) first:
//!
//! ```ignore
//! let session = auth.api().get_session(&headers).await?;
//!
//! let signed_in = auth.api()
//!     .sign_in_email(SignInEmail::new("a@example.com", "password1234"))
//!     .with_response()
//!     .await?;
//! let cookies = signed_in.headers.get_all("set-cookie");
//! ```
//!
//! A call runs exactly as the same request over HTTP does (hooks,
//! validation, middleware), so results and errors match the wire.

use std::future::IntoFuture;
use std::marker::PhantomData;

use chrono::{DateTime, Utc};
use http::HeaderMap;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::api::{Input, Reply, RequestInfo};
use crate::db::Transaction;
use crate::error::{Error, Result};
use crate::hooks::Auth;
use crate::models::{Extra, Session, SessionOf, User, js_date};
use crate::runtime::{BoxFuture, boxed};
use crate::{BetterAuth, HttpRequest};

/// A result with the response metadata a call produced.
#[derive(Debug, Clone)]
pub struct Response<T> {
	pub value: T,
	pub status: u16,
	/// Response headers, such as the `Set-Cookie` of a new session.
	pub headers: HeaderMap,
}

/// One endpoint call, ready to send.
#[must_use = "a call does nothing until awaited"]
pub struct Call<'a, A: Auth, T> {
	auth: &'a BetterAuth<A>,
	key: &'static str,
	input: Input,
	_out: PhantomData<fn() -> T>,
}

impl<'a, A: Auth, T: DeserializeOwned + 'a> Call<'a, A, T> {
	pub(crate) fn new(auth: &'a BetterAuth<A>, key: &'static str) -> Self {
		Call { auth, key, input: Input::default(), _out: PhantomData }
	}

	pub(crate) fn body(mut self, body: impl Serialize) -> Self {
		self.input.body = Some(serde_json::to_value(body).expect("request bodies serialize"));
		self
	}

	pub(crate) fn query(mut self, query: impl Serialize) -> Self {
		self.input.query = Some(serde_json::to_value(query).expect("queries serialize"));
		self
	}

	/// The request's headers: the session cookie, `origin`, `user-agent`.
	pub fn headers(mut self, headers: &HeaderMap) -> Self {
		self.input.headers = Some(headers.clone());
		self
	}

	/// The request this call serves, for callbacks and origin checks that
	/// read it.
	pub fn request(mut self, request: &HttpRequest) -> Self {
		self.input.request =
			Some(RequestInfo { url: request.url.clone(), method: request.method.clone(), headers: request.headers.clone(), body: None });
		self
	}

	/// Runs the call in `tx`: its writes commit or roll back with the
	/// transaction, and its after-commit work waits for the commit. `None`
	/// runs it on its own, as without this.
	pub fn in_transaction<'t>(mut self, tx: impl Into<Option<&'t Transaction>>) -> Self {
		self.input.transaction = tx.into().cloned();
		self
	}

	/// Sends the call, keeping its status and response headers.
	pub async fn with_response(self) -> Result<Response<T>> {
		let key = self.key;
		let out = self.auth.call(key, self.input).await?;
		let status = out.status.unwrap_or(200);
		let value = match out.result.map_err(|e| Error::Api(Box::new(e)))? {
			Reply::Json(v) => v,
			Reply::Response(raw) => serde_json::from_slice(&raw.body).unwrap_or(Value::Null),
		};
		let value = serde_json::from_value(value).map_err(|e| Error::internal(format!("auth.api.{key} returned an unexpected shape: {e}")))?;
		Ok(Response { value, status, headers: out.headers })
	}

	/// Sends the call.
	pub async fn send(self) -> Result<T> {
		Ok(self.with_response().await?.value)
	}
}

impl<'a, A: Auth, T: DeserializeOwned + crate::runtime::MaybeSend + 'a> IntoFuture for Call<'a, A, T> {
	type Output = Result<T>;
	type IntoFuture = BoxFuture<'a, Result<T>>;

	fn into_future(self) -> Self::IntoFuture {
		boxed(self.send())
	}
}

/// The typed endpoints of one server; see [`BetterAuth::api`].
pub struct Api<'a, A: Auth> {
	auth: &'a BetterAuth<A>,
}

impl<'a, A: Auth> Api<'a, A> {
	pub(crate) fn new(auth: &'a BetterAuth<A>) -> Self {
		Api { auth }
	}

	fn call<T: DeserializeOwned + 'a>(&self, key: &'static str) -> Call<'a, A, T> {
		Call::new(self.auth, key)
	}

	fn authed<T: DeserializeOwned + 'a>(&self, key: &'static str, headers: &HeaderMap) -> Call<'a, A, T> {
		self.call(key).headers(headers)
	}

	/// `POST /sign-up/email`. `X` is the user's extra columns to set (often
	/// your schema's user type; `()` for none).
	pub fn sign_up_email<X: Serialize>(&self, body: SignUpEmail<X>) -> Call<'a, A, SignUpResponse<A::User>> {
		self.call("signUpEmail").body(body)
	}

	/// `POST /sign-in/email`.
	pub fn sign_in_email(&self, body: SignInEmail) -> Call<'a, A, SignInResponse<A::User>> {
		self.call("signInEmail").body(body)
	}

	/// `POST /sign-in/social`: the provider's authorization URL, or with an
	/// ID token, a session straight away.
	pub fn sign_in_social(&self, body: SignInSocial) -> Call<'a, A, SignInSocialResponse<A::User>> {
		self.call("signInSocial").body(body)
	}

	/// `POST /sign-out`.
	pub fn sign_out(&self, headers: &HeaderMap) -> Call<'a, A, SignOutResponse> {
		self.authed("signOut", headers)
	}

	/// `GET /get-session`: the session the headers carry, if it is valid.
	pub fn get_session(&self, headers: &HeaderMap) -> Call<'a, A, Option<SessionOf<A>>> {
		self.authed("getSession", headers)
	}

	/// `GET /get-session` with its query options.
	pub fn get_session_with(&self, headers: &HeaderMap, query: GetSession) -> Call<'a, A, Option<SessionOf<A>>> {
		self.authed("getSession", headers).query(query)
	}

	/// `GET /list-sessions`: the user's active sessions.
	pub fn list_sessions(&self, headers: &HeaderMap) -> Call<'a, A, Vec<Session<A::Session>>> {
		self.authed("listSessions", headers)
	}

	/// `POST /revoke-session`: ends one of the user's sessions.
	pub fn revoke_session(&self, headers: &HeaderMap, token: &str) -> Call<'a, A, Status> {
		self.authed("revokeSession", headers).body(serde_json::json!({ "token": token }))
	}

	/// `POST /revoke-sessions`: ends all of the user's sessions.
	pub fn revoke_sessions(&self, headers: &HeaderMap) -> Call<'a, A, Status> {
		self.authed("revokeSessions", headers)
	}

	/// `POST /revoke-other-sessions`: ends all but the current session.
	pub fn revoke_other_sessions(&self, headers: &HeaderMap) -> Call<'a, A, Status> {
		self.authed("revokeOtherSessions", headers)
	}

	/// `POST /update-session`: sets the session's extra columns.
	pub fn update_session<X: Serialize>(&self, headers: &HeaderMap, fields: X) -> Call<'a, A, UpdateSessionResponse<A::Session>> {
		self.authed("updateSession", headers).body(fields)
	}

	/// `POST /update-user`.
	pub fn update_user<X: Serialize>(&self, headers: &HeaderMap, body: UpdateUser<X>) -> Call<'a, A, Status> {
		self.authed("updateUser", headers).body(body)
	}

	/// `POST /change-email`.
	pub fn change_email(&self, headers: &HeaderMap, body: ChangeEmail) -> Call<'a, A, Status> {
		self.authed("changeEmail", headers).body(body)
	}

	/// `POST /change-password`.
	pub fn change_password(&self, headers: &HeaderMap, body: ChangePassword) -> Call<'a, A, ChangePasswordResponse<A::User>> {
		self.authed("changePassword", headers).body(body)
	}

	/// Sets a password for a user who signed up without one (server only).
	pub fn set_password(&self, headers: &HeaderMap, new_password: &str) -> Call<'a, A, Status> {
		self.authed("setPassword", headers).body(serde_json::json!({ "newPassword": new_password }))
	}

	/// `POST /verify-password`: checks the user's password (server only).
	pub fn verify_password(&self, headers: &HeaderMap, password: &str) -> Call<'a, A, Status> {
		self.authed("verifyPassword", headers).body(serde_json::json!({ "password": password }))
	}

	/// `POST /request-password-reset`: sends the reset link, when the email
	/// has an account (the answer is the same either way).
	pub fn request_password_reset(&self, body: RequestPasswordReset) -> Call<'a, A, MessageResponse> {
		self.call("requestPasswordReset").body(body)
	}

	/// `POST /reset-password`.
	pub fn reset_password(&self, body: ResetPassword) -> Call<'a, A, Status> {
		self.call("resetPassword").body(body)
	}

	/// `POST /send-verification-email`.
	pub fn send_verification_email(&self, body: SendVerificationEmail) -> Call<'a, A, Status> {
		self.call("sendVerificationEmail").body(body)
	}

	/// `GET /verify-email`: verifies the email a token was issued for.
	pub fn verify_email(&self, token: &str) -> Call<'a, A, VerifyEmailResponse<A::User>> {
		self.call("verifyEmail").query(serde_json::json!({ "token": token }))
	}

	/// `POST /delete-user`.
	pub fn delete_user(&self, headers: &HeaderMap, body: DeleteUser) -> Call<'a, A, DeleteUserResponse> {
		self.authed("deleteUser", headers).body(body)
	}

	/// `GET /delete-user/callback`: deletes the user a verification token
	/// was issued for.
	pub fn delete_user_callback(&self, headers: &HeaderMap, token: &str) -> Call<'a, A, DeleteUserResponse> {
		self.authed("deleteUserCallback", headers).query(serde_json::json!({ "token": token }))
	}

	/// `GET /list-accounts`: the user's sign-in methods.
	pub fn list_user_accounts(&self, headers: &HeaderMap) -> Call<'a, A, Vec<LinkedAccount>> {
		self.authed("listUserAccounts", headers)
	}

	/// `POST /link-social`: links a social account to the signed-in user.
	pub fn link_social_account(&self, headers: &HeaderMap, body: LinkSocial) -> Call<'a, A, LinkSocialResponse> {
		self.authed("linkSocialAccount", headers).body(body)
	}

	/// `POST /unlink-account`. `account_id` is the account row's id.
	pub fn unlink_account(&self, headers: &HeaderMap, account_id: &str) -> Call<'a, A, Status> {
		self.authed("unlinkAccount", headers).body(serde_json::json!({ "accountId": account_id }))
	}

	/// `POST /get-access-token`: a valid access token for a linked account,
	/// refreshed when it is about to expire. Pass the user's headers, or
	/// name the user in `account`.
	pub fn get_access_token(&self, account: AccountRef) -> Call<'a, A, AccessToken> {
		self.call("getAccessToken").body(account)
	}

	/// `POST /refresh-token`: refreshes a linked account's tokens now.
	pub fn refresh_token(&self, account: AccountRef) -> Call<'a, A, RefreshedTokens> {
		self.call("refreshToken").body(account)
	}

	/// `GET /account-info`: the provider's profile for a linked account.
	pub fn account_info(&self, account: AccountRef) -> Call<'a, A, AccountInfo> {
		self.call("accountInfo").query(account)
	}

	/// `GET /ok`.
	pub fn ok(&self) -> Call<'a, A, Ok> {
		self.call("ok")
	}
}

fn is_false(b: &bool) -> bool {
	!*b
}

/// `{ status: true }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct Status {
	pub status: bool,
}

/// `{ status, message }`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MessageResponse {
	pub status: bool,
	pub message: String,
}

/// `{ ok: true }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct Ok {
	pub ok: bool,
}

/// The body of [`Api::sign_up_email`].
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignUpEmail<X = ()> {
	pub name: String,
	pub email: String,
	pub password: String,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub image: Option<String>,
	/// Where the email verification link lands.
	#[serde(rename = "callbackURL", skip_serializing_if = "Option::is_none")]
	pub callback_url: Option<String>,
	/// `false` makes the session cookie end with the browser session.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub remember_me: Option<bool>,
	/// Extra user columns to set.
	#[serde(flatten)]
	pub extra: X,
}

impl SignUpEmail {
	pub fn new(name: impl Into<String>, email: impl Into<String>, password: impl Into<String>) -> Self {
		SignUpEmail {
			name: name.into(),
			email: email.into(),
			password: password.into(),
			image: None,
			callback_url: None,
			remember_me: None,
			extra: (),
		}
	}
}

impl<X> SignUpEmail<X> {
	/// Sets the user's extra columns.
	pub fn extra<Y: Serialize>(self, extra: Y) -> SignUpEmail<Y> {
		let SignUpEmail { name, email, password, image, callback_url, remember_me, .. } = self;
		SignUpEmail { name, email, password, image, callback_url, remember_me, extra }
	}
}

/// What sign-up returns. `token` is `None` when the user must verify their
/// email (or `autoSignIn` is off) before a session starts.
#[derive(Debug, Clone, Deserialize)]
pub struct SignUpResponse<U = Extra> {
	pub token: Option<String>,
	pub user: User<U>,
}

/// The body of [`Api::sign_in_email`].
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignInEmail {
	pub email: String,
	pub password: String,
	#[serde(rename = "callbackURL", skip_serializing_if = "Option::is_none")]
	pub callback_url: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub remember_me: Option<bool>,
}

impl SignInEmail {
	pub fn new(email: impl Into<String>, password: impl Into<String>) -> Self {
		SignInEmail { email: email.into(), password: password.into(), callback_url: None, remember_me: None }
	}
}

#[derive(Debug, Clone, Deserialize)]
pub struct SignInResponse<U = Extra> {
	/// Whether the client should follow `url`.
	pub redirect: bool,
	pub token: String,
	#[serde(default)]
	pub url: Option<String>,
	pub user: User<U>,
}

/// An ID token from the provider's own SDK (Google One Tap, Sign in with
/// Apple on device), to sign in without a redirect.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdToken {
	pub token: String,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub nonce: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub access_token: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub refresh_token: Option<String>,
	/// Seconds since the epoch.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub expires_at: Option<i64>,
	/// The name and email Apple sends only on first sign-in.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub user: Option<IdTokenUser>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct IdTokenUser {
	#[serde(skip_serializing_if = "Option::is_none")]
	pub name: Option<IdTokenName>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub email: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdTokenName {
	#[serde(skip_serializing_if = "Option::is_none")]
	pub first_name: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub last_name: Option<String>,
}

/// The body of [`Api::sign_in_social`].
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignInSocial {
	pub provider: String,
	#[serde(rename = "callbackURL", skip_serializing_if = "Option::is_none")]
	pub callback_url: Option<String>,
	#[serde(rename = "newUserCallbackURL", skip_serializing_if = "Option::is_none")]
	pub new_user_callback_url: Option<String>,
	#[serde(rename = "errorCallbackURL", skip_serializing_if = "Option::is_none")]
	pub error_callback_url: Option<String>,
	#[serde(skip_serializing_if = "is_false")]
	pub disable_redirect: bool,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub id_token: Option<IdToken>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub scopes: Option<Vec<String>>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub request_sign_up: Option<bool>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub login_hint: Option<String>,
	/// Extra authorization URL parameters.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub additional_params: Option<Map<String, Value>>,
	/// Data kept in the OAuth state and handed back after the callback.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub additional_data: Option<Map<String, Value>>,
}

impl SignInSocial {
	pub fn new(provider: impl Into<String>) -> Self {
		SignInSocial { provider: provider.into(), ..Default::default() }
	}
}

/// What social sign-in returns: where to send the user, or (given an ID
/// token) the new session.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum SignInSocialResponse<U = Extra> {
	SignedIn { token: String, user: User<U> },
	Redirect { url: String, redirect: bool },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SignOutResponse {
	pub success: bool,
	/// The provider's logout URL, when it has one.
	#[serde(default)]
	pub url: Option<String>,
	#[serde(default)]
	pub redirect: Option<bool>,
}

/// The query options of [`Api::get_session_with`].
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GetSession {
	/// Read the database even when the cookie cache is fresh.
	#[serde(skip_serializing_if = "is_false")]
	pub disable_cookie_cache: bool,
	/// Don't extend the session's expiry.
	#[serde(skip_serializing_if = "is_false")]
	pub disable_refresh: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateSessionResponse<S = Extra> {
	pub session: Session<S>,
}

/// The body of [`Api::update_user`]. Fields left `None` are unchanged;
/// `image: Some(None)` removes the image.
#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdateUser<X = ()> {
	#[serde(skip_serializing_if = "Option::is_none")]
	pub name: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub image: Option<Option<String>>,
	/// Extra user columns to change.
	#[serde(flatten)]
	pub extra: X,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeEmail {
	pub new_email: String,
	#[serde(rename = "callbackURL", skip_serializing_if = "Option::is_none")]
	pub callback_url: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangePassword {
	pub new_password: String,
	pub current_password: String,
	/// Ends the user's other sessions, returning a new session token.
	#[serde(skip_serializing_if = "is_false")]
	pub revoke_other_sessions: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChangePasswordResponse<U = Extra> {
	/// The new session's token, when other sessions were revoked.
	pub token: Option<String>,
	pub user: User<U>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestPasswordReset {
	pub email: String,
	/// Where the reset link lands, with the token appended.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub redirect_to: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResetPassword {
	pub new_password: String,
	pub token: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SendVerificationEmail {
	pub email: String,
	#[serde(rename = "callbackURL", skip_serializing_if = "Option::is_none")]
	pub callback_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VerifyEmailResponse<U = Extra> {
	pub status: bool,
	/// The user, when verification changed their email.
	pub user: Option<User<U>>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DeleteUser {
	#[serde(rename = "callbackURL", skip_serializing_if = "Option::is_none")]
	pub callback_url: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub password: Option<String>,
	/// A deletion verification token.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DeleteUserResponse {
	pub success: bool,
	/// `"User deleted"`, or `"Verification email sent"`.
	pub message: String,
}

/// A sign-in method on [`Api::list_user_accounts`]: the account without
/// its tokens.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkedAccount {
	pub id: String,
	pub provider_id: String,
	pub account_id: String,
	pub user_id: String,
	pub scopes: Vec<String>,
	#[serde(with = "js_date")]
	pub created_at: DateTime<Utc>,
	#[serde(with = "js_date")]
	pub updated_at: DateTime<Utc>,
	#[serde(flatten)]
	pub extra: Extra,
}

/// The body of [`Api::link_social_account`].
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkSocial {
	pub provider: String,
	#[serde(rename = "callbackURL", skip_serializing_if = "Option::is_none")]
	pub callback_url: Option<String>,
	#[serde(rename = "errorCallbackURL", skip_serializing_if = "Option::is_none")]
	pub error_callback_url: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub id_token: Option<IdToken>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub request_sign_up: Option<bool>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub scopes: Option<Vec<String>>,
	#[serde(skip_serializing_if = "is_false")]
	pub disable_redirect: bool,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub login_hint: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub additional_params: Option<Map<String, Value>>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub additional_data: Option<Map<String, Value>>,
}

impl LinkSocial {
	pub fn new(provider: impl Into<String>) -> Self {
		LinkSocial { provider: provider.into(), ..Default::default() }
	}
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LinkSocialResponse {
	/// The provider's authorization URL; empty when an ID token linked the
	/// account directly.
	pub url: String,
	pub redirect: bool,
	#[serde(default)]
	pub status: Option<bool>,
}

/// Which linked account a token call is for.
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum AccountRef {
	/// The account row's id, for the signed-in user or `user_id`.
	Account {
		#[serde(rename = "accountId")]
		account_id: String,
		#[serde(rename = "userId", skip_serializing_if = "Option::is_none")]
		user_id: Option<String>,
	},
	/// The account the account cookie names.
	Cookie {
		#[serde(rename = "useAccountCookie")]
		use_account_cookie: True,
		#[serde(rename = "userId", skip_serializing_if = "Option::is_none")]
		user_id: Option<String>,
	},
}

impl AccountRef {
	/// The account with this row id, for the user `user_id`.
	pub fn of_user(account_id: impl Into<String>, user_id: impl Into<String>) -> Self {
		AccountRef::Account { account_id: account_id.into(), user_id: Some(user_id.into()) }
	}
}

/// The literal `true`.
#[derive(Debug, Clone, Copy, Default)]
pub struct True;

impl Serialize for True {
	fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
		s.serialize_bool(true)
	}
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessToken {
	pub access_token: String,
	#[serde(default, with = "js_date::option")]
	pub access_token_expires_at: Option<DateTime<Utc>>,
	pub scopes: Vec<String>,
	#[serde(default)]
	pub id_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshedTokens {
	pub access_token: String,
	pub refresh_token: String,
	#[serde(default, with = "js_date::option")]
	pub access_token_expires_at: Option<DateTime<Utc>>,
	#[serde(default, with = "js_date::option")]
	pub refresh_token_expires_at: Option<DateTime<Utc>>,
	/// Granted scopes, comma-separated.
	#[serde(default)]
	pub scope: Option<String>,
	#[serde(default)]
	pub id_token: Option<String>,
	pub provider_id: String,
	/// The account row's id.
	pub account_id: String,
}

/// A linked account's profile at its provider.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct AccountInfo {
	pub user: ProviderUser,
	/// The provider's raw profile.
	pub data: Value,
	pub account: AccountKey,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderUser {
	#[serde(default)]
	pub id: Option<Value>,
	#[serde(default)]
	pub name: Option<String>,
	#[serde(default)]
	pub email: Option<String>,
	#[serde(default)]
	pub image: Option<String>,
	#[serde(default)]
	pub email_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountKey {
	pub id: String,
	pub provider_id: String,
	pub account_id: String,
}
