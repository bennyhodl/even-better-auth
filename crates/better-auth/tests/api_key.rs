//! The API key plugin natively over SQLite, configured the way a server
//! that mints keys for its users does: default permissions, a per-key rate
//! limit, metadata, and the key endpoints kept off the wire.

use std::collections::BTreeMap;

use better_auth::endpoints::{SignInEmail, SignUpEmail};
use better_auth::options::{BaseUrl, EmailAndPasswordOptions};
use better_auth::plugins::api_key::{self, Configuration, CreateApiKey, ListApiKeys, RateLimit, UpdateApiKey, VerifyApiKey};
use better_auth::{Auth, BetterAuth, Options};
use bytes::Bytes;
use http_body_util::Full;
use serde_json::json;
use tower_service::Service;

const BASE: &str = "http://localhost:3000";

struct App;

impl Auth for App {
	type User = ();
	type Session = ();
}

fn permissions(resource: &str, actions: &[&str]) -> BTreeMap<String, Vec<String>> {
	BTreeMap::from([(resource.to_string(), actions.iter().map(|a| a.to_string()).collect())])
}

async fn server() -> BetterAuth<App> {
	let options = Options {
		base_url: Some(BaseUrl::Static(BASE.into())),
		secret: Some("a-test-secret-that-is-long-enough-for-better-auth".into()),
		email_and_password: EmailAndPasswordOptions { enabled: true, ..Default::default() },
		disabled_paths: ["/api-key/create", "/api-key/delete", "/api-key/get", "/api-key/list", "/api-key/update"].map(String::from).to_vec(),
		..Default::default()
	};
	let keys = api_key::Options {
		configurations: vec![Configuration {
			enable_metadata: Some(true),
			rate_limit: Some(RateLimit { enabled: Some(true), time_window: Some(60_000), max_requests: Some(2) }),
			permissions: Some(api_key::Permissions { default_permissions: Some(json!({ "projects": ["read"] })) }),
			..Default::default()
		}],
		..Default::default()
	};
	let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
	let auth = BetterAuth::builder(options, App).database(pool).plugin(keys).build().await.unwrap();
	auth.migrate().await.unwrap();
	auth
}

#[tokio::test]
async fn keys_are_minted_verified_limited_and_revoked() {
	let auth = server().await;
	let user = auth.api().sign_up_email(SignUpEmail::new("Ada", "ada@example.com", "password1234")).await.unwrap().user;
	let keys = auth.api_key();

	let created = keys
		.create(CreateApiKey {
			user_id: Some(user.id.clone()),
			name: Some("ci".into()),
			metadata: Some(json!({ "plan": "pro" })),
			rate_limit_max: Some(1),
			rate_limit_time_window: Some(60_000),
			..Default::default()
		})
		.await
		.unwrap();
	assert_eq!(created.api_key.reference_id, user.id);
	assert_eq!(created.api_key.metadata, Some(json!({ "plan": "pro" })));
	assert_eq!(created.api_key.permissions, Some(permissions("projects", &["read"])), "the configured default");
	assert_eq!(created.api_key.rate_limit_max, Some(1), "a flat rateLimit field is honored");

	// The secret is stored hashed; the key verifies, with the permissions it was given.
	let verified =
		keys.verify(VerifyApiKey { permissions: Some(permissions("projects", &["read"])), ..VerifyApiKey::new(created.key.clone()) }).await.unwrap();
	assert!(verified.valid, "{verified:?}");
	let seen = verified.key.unwrap();
	assert_eq!(seen.metadata, Some(json!({ "plan": "pro" })), "metadata comes back an object");
	assert_eq!(seen.request_count, 1);

	// One request per window: the second is limited.
	let limited = keys.verify(VerifyApiKey::new(created.key.clone())).await.unwrap();
	assert!(!limited.valid);
	assert_eq!(limited.error.as_ref().and_then(|e| e.code.as_deref()), Some("RATE_LIMITED"));

	// What the key does not allow is refused, as is a key that was never minted.
	let other = keys.create(CreateApiKey { user_id: Some(user.id.clone()), ..Default::default() }).await.unwrap();
	let denied =
		keys.verify(VerifyApiKey { permissions: Some(permissions("projects", &["write"])), ..VerifyApiKey::new(other.key.clone()) }).await.unwrap();
	assert_eq!(denied.error.as_ref().and_then(|e| e.code.as_deref()), Some("KEY_NOT_FOUND"));
	let unknown = keys.verify(VerifyApiKey::new("not-a-key")).await.unwrap();
	assert_eq!(unknown.error.as_ref().and_then(|e| e.code.as_deref()), Some("INVALID_API_KEY"));

	// The owner disables it; it no longer verifies.
	let updated = keys
		.update(UpdateApiKey { user_id: Some(user.id.clone()), enabled: Some(false), ..UpdateApiKey::new(other.api_key.id.clone()) })
		.await
		.unwrap();
	assert!(!updated.enabled);
	let disabled = keys.verify(VerifyApiKey::new(other.key.clone())).await.unwrap();
	assert_eq!(disabled.error.as_ref().and_then(|e| e.code.as_deref()), Some("KEY_DISABLED"));

	// Client-side calls need the owner's session, and list and delete follow it.
	let signed_in = auth.api().sign_in_email(SignInEmail::new("ada@example.com", "password1234")).with_response().await.unwrap();
	let cookie: String = signed_in
		.headers
		.get_all("set-cookie")
		.iter()
		.map(|v| v.to_str().unwrap().split(';').next().unwrap().to_string())
		.collect::<Vec<_>>()
		.join("; ");
	let mut headers = http::HeaderMap::new();
	headers.insert("cookie", cookie.parse().unwrap());
	let list = keys.list(&headers, ListApiKeys::default()).await.unwrap();
	assert_eq!(list.total, 2);
	assert!(list.api_keys.iter().all(|k| k.reference_id == user.id));
	assert_eq!(keys.get(&headers, &created.api_key.id).await.unwrap().name.as_deref(), Some("ci"));
	assert!(keys.delete(&headers, &created.api_key.id).await.unwrap().success);
	assert_eq!(keys.list(&headers, ListApiKeys::default()).await.unwrap().total, 1);
	let gone = keys.verify(VerifyApiKey::new(created.key)).await.unwrap();
	assert_eq!(gone.error.as_ref().and_then(|e| e.code.as_deref()), Some("INVALID_API_KEY"));
}

#[tokio::test]
async fn disabled_paths_stay_off_the_wire_but_open_to_the_server() {
	let auth = server().await;
	let user = auth.api().sign_up_email(SignUpEmail::new("Ada", "ada@example.com", "password1234")).await.unwrap().user;
	let mut svc = auth.service();
	for (method, path) in
		[("POST", "/api-key/create"), ("POST", "/api-key/delete"), ("GET", "/api-key/get"), ("GET", "/api-key/list"), ("POST", "/api-key/update")]
	{
		let req = http::Request::builder()
			.method(method)
			.uri(format!("/api/auth{path}"))
			.header("origin", BASE)
			.header("host", "localhost:3000")
			.header("content-type", "application/json")
			.body(Full::new(Bytes::from("{}")))
			.unwrap();
		assert_eq!(svc.call(req).await.unwrap().status(), 404, "{path}");
	}
	let created = auth.api_key().create(CreateApiKey { user_id: Some(user.id), ..Default::default() }).await.unwrap();
	assert!(!created.key.is_empty());
}
