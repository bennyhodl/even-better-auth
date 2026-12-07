//! The typed Rust surface end to end over SQLite: an `Auth` impl with
//! extra columns and hooks, emails, typed endpoint calls, transactions,
//! error codes, and the tower service a web framework mounts.

use std::sync::{Arc, Mutex};

use better_auth::endpoints::{RequestPasswordReset, ResetPassword, SignInEmail, SignInSocial, SignInSocialResponse, SignUpEmail, UpdateUser};
use better_auth::error::codes;
use better_auth::hooks::{Before, Email, EmailKind, Emails, HookContext, HookRequest, NewUser};
use better_auth::models::{Fields, Session, User};
use better_auth::options::{BaseUrl, EmailAndPasswordOptions};
use better_auth::social::ProviderOptions;
use better_auth::{Auth, BetterAuth, Options, Result};
use bytes::Bytes;
use http::HeaderMap;
use http_body_util::{BodyExt, Full};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tower_service::Service;

const BASE: &str = "http://localhost:3000";

#[derive(Debug, Clone, Serialize, Deserialize, Fields)]
struct UserExt {
	/// Set by the server, never by sign-up.
	#[field(default = "member", input = false)]
	role: String,
	nickname: Option<String>,
}

/// What a client may set at sign-up and in profile updates.
#[derive(Serialize)]
struct UserInput {
	nickname: String,
}

#[derive(Default)]
struct Seen {
	reset_tokens: Vec<String>,
	created: Vec<String>,
	sessions: usize,
}

/// The application: its state is what the hooks see.
struct App {
	seen: Arc<Mutex<Seen>>,
}

impl Auth for App {
	type User = UserExt;
	type Session = ();

	async fn before_user_create(&self, mut user: NewUser<UserExt>, _: Option<&HookContext>) -> Result<Before<NewUser<UserExt>>> {
		if user.name == "Blocked" {
			return Ok(Before::Cancel);
		}
		if user.extra.nickname.is_none() {
			user.extra.nickname = Some(user.name.to_lowercase());
			return Ok(Before::Change(user));
		}
		Ok(Before::Continue)
	}

	async fn after_user_create(&self, user: User<UserExt>, _: Option<&HookContext>) -> Result<()> {
		self.seen.lock().unwrap().created.push(user.email);
		Ok(())
	}

	async fn after_session_create(&self, _: Session<()>, _: Option<&HookContext>) -> Result<()> {
		self.seen.lock().unwrap().sessions += 1;
		Ok(())
	}
}

struct Mailer {
	seen: Arc<Mutex<Seen>>,
}

impl Emails<UserExt> for Mailer {
	fn sends(&self, kind: EmailKind) -> bool {
		kind == EmailKind::ResetPassword
	}

	async fn send(&self, email: Email<UserExt>, _: Option<HookRequest>) -> Result<()> {
		let Email::ResetPassword(link) = email else { unreachable!("only reset emails are sent") };
		assert_eq!(link.user.extra.role, "member");
		self.seen.lock().unwrap().reset_tokens.push(link.token);
		Ok(())
	}
}

async fn server(seen: Arc<Mutex<Seen>>) -> BetterAuth<App> {
	let options = Options {
		base_url: Some(BaseUrl::Static(BASE.into())),
		secret: Some("a-test-secret-that-is-long-enough-for-better-auth".into()),
		email_and_password: EmailAndPasswordOptions { enabled: true, ..Default::default() },
		..Default::default()
	};
	let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
	let auth = BetterAuth::builder(options, App { seen: seen.clone() })
		.database(pool)
		.emails(Mailer { seen })
		.social_provider("github", ProviderOptions::new("client-id", "client-secret"))
		.build()
		.await
		.unwrap();
	auth.migrate().await.unwrap();
	auth
}

fn cookie_headers(set_cookie: &HeaderMap) -> HeaderMap {
	let cookie = set_cookie
		.get_all("set-cookie")
		.iter()
		.filter_map(|v| v.to_str().ok())
		.map(|c| c.split(';').next().unwrap().to_string())
		.collect::<Vec<_>>()
		.join("; ");
	let mut h = HeaderMap::new();
	h.insert("cookie", cookie.parse().unwrap());
	h.insert("origin", BASE.parse().unwrap());
	h
}

#[tokio::test]
async fn typed_calls_hooks_and_extra_columns() {
	let seen = Arc::new(Mutex::new(Seen::default()));
	let auth = server(seen.clone()).await;
	let api = auth.api();

	// Sign-up sets the client's extra column; the server's default and
	// before-hook fill the rest.
	let signed_up = api
		.sign_up_email(SignUpEmail::new("Ada", "ada@example.com", "password1234").extra(UserInput { nickname: "countess".into() }))
		.await
		.unwrap();
	assert_eq!(signed_up.user.extra.role, "member");
	assert_eq!(signed_up.user.extra.nickname.as_deref(), Some("countess"));
	let grace = api.sign_up_email(SignUpEmail::new("Grace", "grace@example.com", "password1234")).await.unwrap();
	assert_eq!(grace.user.extra.nickname.as_deref(), Some("grace"), "the before-hook's change");
	assert_eq!(seen.lock().unwrap().created, ["ada@example.com", "grace@example.com"]);
	assert_eq!(seen.lock().unwrap().sessions, 2, "each sign-up signs in");

	// A before-hook can refuse a write.
	let err = api.sign_up_email(SignUpEmail::new("Blocked", "blocked@example.com", "password1234")).await.unwrap_err();
	assert_eq!(err.error_code(), Some(codes::FAILED_TO_CREATE_USER), "{err}");


	// A client can't set a server-only column: it keeps its default.
	let eve = api
		.sign_up_email(SignUpEmail::new("Eve", "eve@example.com", "password1234").extra(json!({ "role": "admin" })))
		.await
		.unwrap();
	assert_eq!(eve.user.extra.role, "member");

	// Errors carry their code.
	let err = api.sign_in_email(SignInEmail::new("ada@example.com", "wrong-password")).await.unwrap_err();
	assert!(matches!(err.error_code(), Some(codes::INVALID_EMAIL_OR_PASSWORD)));

	// Sign in, then use the session cookie it sets.
	let signed_in = api.sign_in_email(SignInEmail::new("ada@example.com", "password1234")).with_response().await.unwrap();
	assert_eq!(signed_in.value.user.id, signed_up.user.id);
	let headers = cookie_headers(&signed_in.headers);
	let session = api.get_session(&headers).await.unwrap().expect("signed in");
	assert_eq!(session.user.extra.nickname.as_deref(), Some("countess"));
	assert_eq!(session.session.user_id, signed_up.user.id);

	api.update_user(&headers, UpdateUser { name: Some("Ada L.".into()), image: None, extra: UserInput { nickname: "enchantress".into() } })
		.await
		.unwrap();
	let session = api.get_session(&headers).await.unwrap().unwrap();
	assert_eq!((session.user.name.as_str(), session.user.extra.nickname.as_deref()), ("Ada L.", Some("enchantress")));
	assert_eq!(api.list_sessions(&headers).await.unwrap().len(), 2);

	// Password reset through the typed hook.
	api.request_password_reset(RequestPasswordReset { email: "ada@example.com".into(), redirect_to: None }).await.unwrap();
	let token = seen.lock().unwrap().reset_tokens.pop().expect("reset email sent");
	api.reset_password(ResetPassword { new_password: "new-password-5678".into(), token }).await.unwrap();
	api.sign_in_email(SignInEmail::new("ada@example.com", "new-password-5678")).await.unwrap();

	api.sign_out(&headers).await.unwrap();
	assert!(api.get_session(&headers).await.unwrap().is_none());

	// Social sign-in starts at the provider.
	let start = api.sign_in_social(SignInSocial { callback_url: Some("/dashboard".into()), ..SignInSocial::new("github") }).await.unwrap();
	let SignInSocialResponse::Redirect { url, redirect } = start else { panic!("expected a redirect: {start:?}") };
	assert!(redirect && url.starts_with("https://github.com/login/oauth/authorize?"), "{url}");
	assert!(url.contains("client_id=client-id"), "{url}");
}

#[tokio::test]
async fn calls_in_a_transaction_roll_back_together() {
	let seen = Arc::new(Mutex::new(Seen::default()));
	let auth = server(seen.clone()).await;

	let inner = auth.clone();
	let failed: better_auth::Result<()> = auth
		.transaction(move |tx| async move {
			inner.api().sign_up_email(SignUpEmail::new("Tx", "tx@example.com", "password1234")).in_transaction(&tx).await?;
			Err(better_auth::Error::internal("abort"))
		})
		.await;
	assert!(matches!(&failed, Err(better_auth::Error::Internal { message, .. }) if message == "abort"), "{failed:?}");
	assert!(seen.lock().unwrap().created.is_empty(), "after-commit hooks don't run on rollback");
	let err = auth.api().sign_in_email(SignInEmail::new("tx@example.com", "password1234")).await.unwrap_err();
	assert_eq!(err.error_code(), Some(codes::INVALID_EMAIL_OR_PASSWORD), "the user was rolled back");

	let inner = auth.clone();
	let user = auth
		.transaction(move |tx| async move {
			let r = inner.api().sign_up_email(SignUpEmail::new("Tx", "tx@example.com", "password1234")).in_transaction(&tx).await?;
			Ok(r.user)
		})
		.await
		.unwrap();
	assert_eq!(seen.lock().unwrap().created, [user.email.as_str()], "after-commit hooks run once it commits");
	auth.api().sign_in_email(SignInEmail::new("tx@example.com", "password1234")).await.unwrap();
}

async fn send(svc: &mut better_auth::service::AuthService<App>, method: &str, uri: &str, cookie: Option<&str>, body: Option<serde_json::Value>) -> http::Response<Full<Bytes>> {
	let mut req = http::Request::builder().method(method).uri(uri).header("origin", BASE).header("host", "localhost:3000");
	if let Some(c) = cookie {
		req = req.header("cookie", c);
	}
	if body.is_some() {
		req = req.header("content-type", "application/json");
	}
	let body = body.map(|b| Bytes::from(b.to_string())).unwrap_or_default();
	svc.call(req.body(Full::new(body)).unwrap()).await.unwrap()
}

async fn json_of(res: http::Response<Full<Bytes>>) -> serde_json::Value {
	let bytes = res.into_body().collect().await.unwrap().to_bytes();
	serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

/// What the official clients do, through the tower service a framework
/// mounts, at the full path and with the prefix stripped (`nest_service`).
#[tokio::test]
async fn the_tower_service_serves_the_wire_protocol() {
	let auth = server(Default::default()).await;
	let mut svc = auth.service();

	let res = send(&mut svc, "POST", "/api/auth/sign-up/email", None, Some(json!({ "email": "web@example.com", "password": "password1234", "name": "Web" }))).await;
	assert_eq!(res.status(), 200);
	let cookie = res
		.headers()
		.get_all("set-cookie")
		.iter()
		.map(|v| v.to_str().unwrap().split(';').next().unwrap().to_string())
		.collect::<Vec<_>>()
		.join("; ");
	assert!(cookie.contains("better-auth.session_token="), "{cookie}");

	let res = send(&mut svc, "GET", "/get-session", Some(&cookie), None).await;
	assert_eq!(res.status(), 200);
	let session = json_of(res).await;
	assert_eq!(session["user"]["email"], "web@example.com");
	assert_eq!(session["user"]["role"], "member");

	let res = send(&mut svc, "GET", "/api/auth/nope", None, None).await;
	assert_eq!(res.status(), 404);

	let mut small = auth.service().body_limit(16);
	let res = send(&mut small, "POST", "/api/auth/sign-in/email", None, Some(json!({ "email": "web@example.com", "password": "password1234" }))).await;
	assert_eq!(res.status(), 413);
}
