//! Social sign-in with a provider ID token, natively over SQLite: Kakao
//! verifies the token against its key set and builds the user from the
//! token's claims, and `getAccountFields` stores extra account columns
//! without being able to touch the ones Better Auth owns.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use better_auth::callback::Callback;
use better_auth::http_client::{FetchRequest, FetchResult, HttpClient};
use better_auth::options::{BaseUrl, FieldAttribute};
use better_auth::runtime::boxed;
use better_auth::social::ProviderOptions;
use better_auth::{Auth, BetterAuth, Options};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use serde_json::{Map, Value, json};
use tower_service::Service;

const BASE: &str = "http://localhost:3000";
const APP_KEY: &str = "kakao-app-key";
const JWKS_URL: &str = "https://kauth.kakao.com/.well-known/jwks.json";

struct App;

impl Auth for App {
	type User = ();
	type Session = ();
}

/// Serves Kakao's key set; any other request is unexpected.
struct KakaoKeys {
	jwks: Value,
	requests: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl HttpClient for KakaoKeys {
	async fn fetch(&self, req: FetchRequest) -> better_auth::error::Result<FetchResult> {
		self.requests.fetch_add(1, Ordering::SeqCst);
		assert_eq!(req.url, JWKS_URL, "only the key set is fetched: the user comes from the ID token");
		Ok(FetchResult::Data(self.jwks.clone()))
	}
}

fn field(v: Value) -> FieldAttribute {
	serde_json::from_value(v).unwrap()
}

struct Kakao {
	private: Value,
}

impl Kakao {
	fn id_token(&self, email: &str) -> String {
		let now = better_auth::runtime::now_ms() / 1000;
		let mut header = Map::new();
		header.insert("kid".into(), json!("kakao-key"));
		let claims = json!({ "iss": "https://kauth.kakao.com", "aud": APP_KEY, "sub": "4242", "email": email, "nickname": "Ada", "iat": now, "exp": now + 600 });
		better_auth::jose::sign_compact(header, &claims, "RS256", &self.private).unwrap()
	}
}

/// A server with Kakao and the account fields the hook may write:
/// `providerEmail` (with `validator`, when given) and `plan` (`input: false`).
async fn server(hook: Callback, validator: Option<Callback>) -> (BetterAuth<App>, sqlx::SqlitePool, Kakao, Arc<AtomicUsize>) {
	let pair = better_auth::jose::generate("RS256", None).unwrap();
	let mut public = pair.public.clone();
	public["kid"] = json!("kakao-key");
	public["alg"] = json!("RS256");
	let requests = Arc::new(AtomicUsize::new(0));
	let mut options = Options {
		base_url: Some(BaseUrl::Static(BASE.into())),
		secret: Some("a-test-secret-that-is-long-enough-for-better-auth".into()),
		..Default::default()
	};
	let mut provider_email = field(json!({ "type": "string", "required": false }));
	provider_email.validator.input = validator;
	let extra = &mut options.account.table.additional_fields;
	extra.insert("providerEmail".into(), provider_email);
	extra.insert("plan".into(), field(json!({ "type": "string", "required": false, "input": false })));
	let kakao =
		ProviderOptions { client_id: json!(APP_KEY), client_secret: Some("secret".into()), get_account_fields: Some(hook), ..Default::default() };
	let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
	let auth = BetterAuth::builder(options, App)
		.database(pool.clone())
		.http(KakaoKeys { jwks: json!({ "keys": [public] }), requests: requests.clone() })
		.social_provider("kakao", kakao)
		.build()
		.await
		.unwrap();
	auth.migrate().await.unwrap();
	(auth, pool, Kakao { private: pair.private }, requests)
}

async fn sign_in(auth: &BetterAuth<App>, token: &str) -> (u16, Value) {
	let body = json!({ "provider": "kakao", "idToken": { "token": token } }).to_string();
	let req = http::Request::builder()
		.method("POST")
		.uri("/api/auth/sign-in/social")
		.header("origin", BASE)
		.header("host", "localhost:3000")
		.header("content-type", "application/json")
		.body(Full::new(Bytes::from(body)))
		.unwrap();
	let res = auth.service().call(req).await.unwrap();
	let status = res.status().as_u16();
	let bytes = res.into_body().collect().await.unwrap().to_bytes();
	(status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

type Row = (String, Option<String>, Option<String>, Option<String>, Option<String>);

async fn account(pool: &sqlx::SqlitePool) -> Row {
	sqlx::query_as("SELECT accountId, providerEmail, plan, accessToken, idToken FROM account WHERE providerId = 'kakao'")
		.fetch_one(pool)
		.await
		.unwrap()
}

#[tokio::test]
async fn an_id_token_signs_in_and_the_hook_stores_only_fields_it_may_set() {
	let seen = Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
	let log = seen.clone();
	// Tries to set a column Better Auth owns, a field marked `input: false`,
	// and an undeclared key, along with one it may set.
	let hook = Callback::new(move |args| {
		log.lock().unwrap().push(Value::Array(args.clone()));
		let email = args[1]["email"].clone();
		boxed(async move { Ok(json!({ "providerEmail": email, "accessToken": "replaced", "plan": "pro", "undeclared": 1 })) })
	});
	let (auth, pool, kakao, requests) = server(hook, None).await;

	let (status, body) = sign_in(&auth, &kakao.id_token("ada@example.com")).await;
	assert_eq!(status, 200, "{body}");
	assert_eq!(body["user"]["name"], json!("Ada"), "the user comes from the ID token's claims");
	assert_eq!(body["user"]["emailVerified"], json!(false), "the ID token carries no verification status");
	let (account_id, provider_email, plan, access_token, id_token) = account(&pool).await;
	assert_eq!(account_id, "4242", "the same account ID as the user info API's `id`");
	assert_eq!(provider_email.as_deref(), Some("ada@example.com"));
	assert_eq!(plan, None, "`input: false` stays server-owned");
	assert_eq!(access_token, None, "a column Better Auth owns is never written by the hook");
	assert!(id_token.is_some());
	let calls = seen.lock().unwrap().clone();
	assert!(calls[0][0]["idToken"].is_string(), "the hook gets the provider tokens");
	assert_eq!(calls[0][1]["email"], json!("ada@example.com"), "the hook sees the normalized user info");

	// Signing in again updates the stored field.
	let (status, _) = sign_in(&auth, &kakao.id_token("ada@kakao.example")).await;
	assert_eq!(status, 200);
	assert_eq!(account(&pool).await.1.as_deref(), Some("ada@kakao.example"));
	assert!(requests.load(Ordering::SeqCst) >= 1);
}

#[tokio::test]
async fn a_value_failing_its_validator_rejects_the_sign_in() {
	let validator = Callback::new(|args| {
		let ok = args[0].as_str().is_some_and(|s| s.contains('@'));
		boxed(async move { Ok(if ok { json!({ "value": args[0] }) } else { json!({ "issues": [{ "message": "not an email" }] }) }) })
	});
	let hook = Callback::new(|_| boxed(async { Ok(json!({ "providerEmail": "rejected" })) }));
	let (auth, pool, kakao, _) = server(hook, Some(validator)).await;
	let (status, body) = sign_in(&auth, &kakao.id_token("ada@example.com")).await;
	assert_eq!(status, 400, "{body}");
	assert_eq!(body["code"], json!("VALIDATION_ERROR"));
	let users: (i64,) = sqlx::query_as("SELECT count(*) FROM user").fetch_one(&pool).await.unwrap();
	assert_eq!(users.0, 0, "nothing is created");
}
