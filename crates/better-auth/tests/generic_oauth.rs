//! The generic OAuth plugin natively over SQLite, end to end over HTTP: a
//! provider known only by its discovery document signs a user in through
//! the core social endpoints, and a provider whose discovery failed at
//! startup is built once the provider answers.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use better_auth::http_client::{FetchRequest, FetchResult, HttpClient};
use better_auth::options::{BaseUrl, PluginOptions};
use better_auth::plugins::generic_oauth::{self, Config};
use better_auth::{Auth, BetterAuth, Options};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use serde_json::{Value, json};
use tower_service::Service;

const BASE: &str = "http://localhost:3000";
const IDP: &str = "https://idp.example";

struct App;

impl Auth for App {
	type User = ();
	type Session = ();
}

/// An OpenID Connect provider: discovery (once `up`), a token endpoint that
/// trades the code `good-code`, and user info for the token it issued.
#[derive(Clone, Default)]
struct Idp {
	up: Arc<AtomicBool>,
	discoveries: Arc<AtomicUsize>,
	token_requests: Arc<Mutex<Vec<FetchRequest>>>,
}

#[async_trait::async_trait]
impl HttpClient for Idp {
	async fn fetch(&self, req: FetchRequest) -> better_auth::error::Result<FetchResult> {
		let unavailable = FetchResult::Error { status: 503, status_text: "Service Unavailable".into(), body: Value::Null };
		Ok(match (req.method.as_str(), req.url.strip_prefix(IDP).unwrap_or_default()) {
			("GET", "/.well-known/openid-configuration") => {
				self.discoveries.fetch_add(1, Ordering::SeqCst);
				if !self.up.load(Ordering::SeqCst) {
					return Ok(unavailable);
				}
				FetchResult::Data(json!({
					"issuer": IDP,
					"authorization_endpoint": format!("{IDP}/authorize"),
					"token_endpoint": format!("{IDP}/token"),
					"userinfo_endpoint": format!("{IDP}/userinfo"),
					"id_token_signing_alg_values_supported": ["RS256"],
				}))
			}
			("POST", "/token") => {
				let granted = req.body.as_ref().and_then(|b| b.get("code")) == Some("good-code");
				self.token_requests.lock().unwrap().push(req);
				if !granted {
					return Ok(FetchResult::Error { status: 400, status_text: "Bad Request".into(), body: json!({ "error": "invalid_grant" }) });
				}
				FetchResult::Data(json!({ "access_token": "idp-access-token", "token_type": "Bearer", "expires_in": 3600 }))
			}
			("GET", "/userinfo") => {
				assert_eq!(req.headers.iter().find(|(k, _)| k == "authorization").map(|(_, v)| v.as_str()), Some("Bearer idp-access-token"));
				FetchResult::Data(json!({ "sub": "idp-user-1", "email": "ada@example.com", "name": "Ada", "email_verified": true }))
			}
			other => panic!("unexpected request {other:?}"),
		})
	}
}

async fn server(idp: Idp) -> (BetterAuth<App>, sqlx::SqlitePool) {
	let options = Options {
		base_url: Some(BaseUrl::Static(BASE.into())),
		secret: Some("a-test-secret-that-is-long-enough-for-better-auth".into()),
		..Default::default()
	};
	let plugin = generic_oauth::Options {
		config: vec![Config {
			provider_id: "idp".into(),
			discovery_url: Some(format!("{IDP}/.well-known/openid-configuration")),
			client_id: "client-1".into(),
			client_secret: Some("secret-1".into()),
			scopes: Some(vec!["email".into()]),
			..Default::default()
		}],
	};
	let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
	let auth = BetterAuth::builder(options, App).database(pool.clone()).http(idp).plugin(plugin).build().await.unwrap();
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

fn cookies(headers: &http::HeaderMap) -> String {
	headers.get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()?.split(';').next().map(String::from)).collect::<Vec<_>>().join("; ")
}

fn sign_in_body() -> Option<Value> {
	Some(json!({ "provider": "idp", "callbackURL": "/dashboard" }))
}

#[tokio::test]
async fn a_discovered_provider_signs_a_user_in() {
	let idp = Idp::default();
	idp.up.store(true, Ordering::SeqCst);
	let (auth, pool) = server(idp.clone()).await;
	assert_eq!(idp.discoveries.load(Ordering::SeqCst), 1, "discovery runs once, at startup");

	// The authorization redirect goes to the discovered endpoint.
	let (status, headers, body) = call(&auth, "POST", "/sign-in/social", None, sign_in_body()).await;
	assert_eq!(status, 200, "{body}");
	let url = url::Url::parse(body["url"].as_str().unwrap()).unwrap();
	assert_eq!(headers.get("location").and_then(|l| l.to_str().ok()), Some(url.as_str()));
	assert!(url.as_str().starts_with(&format!("{IDP}/authorize?")), "{url}");
	let param = |k: &str| url.query_pairs().find(|(name, _)| name == k).map(|(_, v)| v.into_owned());
	assert_eq!(param("client_id").as_deref(), Some("client-1"));
	assert_eq!(param("redirect_uri"), Some(format!("{BASE}/api/auth/callback/idp")));
	assert_eq!(param("scope").as_deref(), Some("openid email"), "an OpenID Connect provider is always asked for `openid`");
	assert_eq!(param("code_challenge_method").as_deref(), Some("S256"), "PKCE is on unless turned off");
	let state = param("state").unwrap();
	let state_cookie = cookies(&headers);

	// The callback exchanges the code, reads the user and starts a session.
	let (status, headers, _) = call(&auth, "GET", &format!("/callback/idp?code=good-code&state={state}"), Some(&state_cookie), None).await;
	assert_eq!(status, 302);
	assert_eq!(headers.get("location").and_then(|l| l.to_str().ok()), Some("/dashboard"));
	let exchange = idp.token_requests.lock().unwrap()[0].clone();
	let sent = |k: &str| exchange.body.as_ref().and_then(|b| b.get(k)).map(String::from);
	assert_eq!(sent("grant_type").as_deref(), Some("authorization_code"));
	assert_eq!((sent("client_id").as_deref(), sent("client_secret").as_deref()), (Some("client-1"), Some("secret-1")));
	assert_eq!(sent("redirect_uri"), Some(format!("{BASE}/api/auth/callback/idp")));
	assert!(sent("code_verifier").is_some_and(|v| !v.is_empty()), "the PKCE verifier goes with the code");

	let (status, _, session) = call(&auth, "GET", "/get-session", Some(&cookies(&headers)), None).await;
	assert_eq!(status, 200);
	assert_eq!(session["user"]["email"], json!("ada@example.com"));
	assert_eq!(session["user"]["emailVerified"], json!(true));
	let (provider, account, access_token): (String, String, Option<String>) =
		sqlx::query_as("SELECT providerId, accountId, accessToken FROM account").fetch_one(&pool).await.unwrap();
	assert_eq!((provider.as_str(), account.as_str()), ("idp", "idp-user-1"), "the OpenID Connect subject is the account");
	assert_eq!(access_token.as_deref(), Some("idp-access-token"));
}

#[tokio::test]
async fn a_bad_code_ends_on_the_error_page_without_a_session() {
	let idp = Idp::default();
	idp.up.store(true, Ordering::SeqCst);
	let (auth, pool) = server(idp).await;
	let (_, headers, body) = call(&auth, "POST", "/sign-in/social", None, sign_in_body()).await;
	let url = url::Url::parse(body["url"].as_str().unwrap()).unwrap();
	let state = url.query_pairs().find(|(k, _)| k == "state").unwrap().1.into_owned();

	let (status, headers, _) = call(&auth, "GET", &format!("/callback/idp?code=bad-code&state={state}"), Some(&cookies(&headers)), None).await;
	assert_eq!(status, 302);
	let location = headers.get("location").and_then(|l| l.to_str().ok()).unwrap();
	assert!(location.contains("error=invalid_code"), "{location}");
	let (users,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM user").fetch_one(&pool).await.unwrap();
	assert_eq!(users, 0);
}

#[tokio::test]
async fn a_provider_whose_discovery_failed_is_built_once_it_answers() {
	let idp = Idp::default();
	let (auth, _) = server(idp.clone()).await;
	assert_eq!(idp.discoveries.load(Ordering::SeqCst), 1);

	// Still down: the request retries discovery and finds no provider.
	let (status, _, body) = call(&auth, "POST", "/sign-in/social", None, sign_in_body()).await;
	assert_eq!((status, body["code"].as_str()), (404, Some("PROVIDER_NOT_FOUND")), "{body}");
	assert_eq!(idp.discoveries.load(Ordering::SeqCst), 2);

	idp.up.store(true, Ordering::SeqCst);
	let (status, _, body) = call(&auth, "POST", "/sign-in/social", None, sign_in_body()).await;
	assert_eq!(status, 200, "{body}");
	assert!(body["url"].as_str().unwrap().starts_with(&format!("{IDP}/authorize?")));
	assert_eq!(idp.discoveries.load(Ordering::SeqCst), 3);

	// Installed: later requests do not ask again.
	let (status, _, _) = call(&auth, "POST", "/sign-in/social", None, sign_in_body()).await;
	assert_eq!(status, 200);
	assert_eq!(idp.discoveries.load(Ordering::SeqCst), 3);
}

/// The plugin as a JavaScript host hands it over runs whole in Rust: there
/// is nothing of its JavaScript side left to run.
#[test]
fn a_host_plugin_object_needs_none_of_its_javascript() {
	let plugin: PluginOptions = serde_json::from_value(json!({
		"id": "generic-oauth",
		"options": { "config": [{ "providerId": "idp", "clientId": "client-1", "authorizationUrl": format!("{IDP}/authorize") }] },
	}))
	.unwrap();
	let built = better_auth::plugins::build(&Options { plugins: vec![plugin], ..Default::default() });
	assert_eq!(better_auth::plugins::complete(&built), vec!["generic-oauth"]);
}
