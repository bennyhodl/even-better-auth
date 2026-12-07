//! The JWT plugin natively over SQLite, end to end over HTTP: a signed-in
//! user gets a JWT that verifies against the published key set, and the key
//! is stored the way the TypeScript server stores it.

use better_auth::options::{BaseUrl, EmailAndPasswordOptions};
use better_auth::plugins::jwt::{self, KeyPairConfig};
use better_auth::{Auth, BetterAuth, Options};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use serde_json::{Value, json};
use tower_service::Service;

const BASE: &str = "http://localhost:3000";

struct App;

impl Auth for App {
	type User = ();
	type Session = ();
}

async fn server(plugin: jwt::Options) -> (BetterAuth<App>, sqlx::SqlitePool) {
	let options = Options {
		base_url: Some(BaseUrl::Static(BASE.into())),
		secret: Some("a-test-secret-that-is-long-enough-for-better-auth".into()),
		email_and_password: EmailAndPasswordOptions { enabled: true, ..Default::default() },
		..Default::default()
	};
	let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
	let auth = BetterAuth::builder(options, App).database(pool.clone()).plugin(plugin).build().await.unwrap();
	auth.migrate().await.unwrap();
	(auth, pool)
}

/// One request through the tower service: status, headers and JSON body.
async fn call(auth: &BetterAuth<App>, method: &str, path: &str, cookie: Option<&str>, body: Option<Value>) -> (u16, http::HeaderMap, Value) {
	let mut req = http::Request::builder()
		.method(method)
		.uri(format!("/api/auth{path}"))
		.header("origin", BASE)
		.header("host", "localhost:3000")
		.header("content-type", "application/json");
	if let Some(c) = cookie {
		req = req.header("cookie", c);
	}
	let body = body.map(|b| b.to_string()).unwrap_or_default();
	let res = auth.service().call(req.body(Full::new(Bytes::from(body))).unwrap()).await.unwrap();
	let (parts, body) = res.into_parts();
	let bytes = body.collect().await.unwrap().to_bytes();
	(parts.status.as_u16(), parts.headers, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn sign_up(auth: &BetterAuth<App>) -> (String, String) {
	let (status, headers, body) =
		call(auth, "POST", "/sign-up/email", None, Some(json!({ "name": "Ada", "email": "ada@example.com", "password": "password1234" }))).await;
	assert_eq!(status, 200, "{body}");
	let cookie =
		headers.get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()?.split(';').next().map(String::from)).collect::<Vec<_>>().join("; ");
	(cookie, body["user"]["id"].as_str().unwrap().to_string())
}

fn verify(token: &str, jwks: &Value) -> serde_json::Map<String, Value> {
	let checks = better_auth::oauth2::jwks::VerifyOptions { issuer: vec![BASE.into()], audience: vec![BASE.into()], ..Default::default() };
	better_auth::oauth2::jwks::verify_with_jwks(token, jwks, &checks).unwrap().payload
}

#[tokio::test]
async fn a_session_token_verifies_against_the_published_keys() {
	let (auth, pool) = server(jwt::Options::default()).await;
	let (cookie, user_id) = sign_up(&auth).await;

	let (status, _, body) = call(&auth, "GET", "/token", Some(&cookie), None).await;
	assert_eq!(status, 200, "{body}");
	let token = body["token"].as_str().unwrap();

	let (status, _, jwks) = call(&auth, "GET", "/jwks", None, None).await;
	assert_eq!(status, 200);
	let key = &jwks["keys"][0];
	assert_eq!((key["alg"].as_str(), key["crv"].as_str(), key["kty"].as_str()), (Some("EdDSA"), Some("Ed25519"), Some("OKP")));
	assert!(key.get("d").is_none(), "the key set is public");

	let claims = verify(token, &jwks);
	assert_eq!(claims["sub"], json!(user_id));
	assert_eq!(claims["email"], json!("ada@example.com"), "the payload is the user by default");
	assert!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap() == 15 * 60, "15 minutes by default");

	// `/get-session` carries the same kind of token in `set-auth-jwt`.
	let (_, headers, _) = call(&auth, "GET", "/get-session", Some(&cookie), None).await;
	let from_header = headers.get("set-auth-jwt").unwrap().to_str().unwrap();
	assert_eq!(verify(from_header, &jwks)["sub"], json!(user_id));
	assert!(headers.get("access-control-expose-headers").unwrap().to_str().unwrap().contains("set-auth-jwt"));

	// Stored as upstream stores it: one row, the private JWK encrypted
	// (a JSON string, not a JWK object).
	let rows: Vec<(String, String, Option<String>)> = sqlx::query_as("SELECT publicKey, privateKey, alg FROM jwks").fetch_all(&pool).await.unwrap();
	assert_eq!(rows.len(), 1, "the key minted by /token is reused");
	let (public, private, alg) = &rows[0];
	assert_eq!(alg.as_deref(), Some("EdDSA"));
	assert!(serde_json::from_str::<Value>(public).unwrap()["x"].is_string());
	assert!(serde_json::from_str::<Value>(private).unwrap().is_string(), "{private}");
}

#[tokio::test]
async fn a_configured_algorithm_and_path_are_used() {
	let plugin = jwt::Options {
		jwks: jwt::JwksOptions {
			key_pair_config: Some(KeyPairConfig { alg: "ES256".into(), ..Default::default() }),
			jwks_path: Some("/.well-known/jwks.json".into()),
			..Default::default()
		},
		..Default::default()
	};
	let (auth, _) = server(plugin).await;
	let (cookie, user_id) = sign_up(&auth).await;
	let (_, _, body) = call(&auth, "GET", "/token", Some(&cookie), None).await;
	assert_eq!(call(&auth, "GET", "/jwks", None, None).await.0, 404, "the default path is gone");
	let (status, _, jwks) = call(&auth, "GET", "/.well-known/jwks.json", None, None).await;
	assert_eq!(status, 200);
	assert_eq!(jwks["keys"][0]["crv"], json!("P-256"));
	assert_eq!(verify(body["token"].as_str().unwrap(), &jwks)["sub"], json!(user_id));
}

#[tokio::test]
async fn a_token_needs_a_session() {
	let (auth, _) = server(jwt::Options::default()).await;
	assert_eq!(call(&auth, "GET", "/token", None, None).await.0, 401);
}
