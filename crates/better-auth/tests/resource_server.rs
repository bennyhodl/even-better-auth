//! A resource server's side of OAuth, end to end over HTTP: access tokens
//! issued by the JWT plugin are verified against the key set the server
//! publishes, with scopes and DPoP binding, and a client authenticates to a
//! token endpoint with `private_key_jwt`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use better_auth::http_client::{FetchRequest, FetchResult, HttpClient, ReqwestClient};
use better_auth::oauth2::client_assertion::PrivateKeyJwt;
use better_auth::oauth2::jwks::{JwksSource, VerifyOptions, verify_with_jwks};
use better_auth::oauth2::verify::{AccessTokenOptions, AccessTokenVerifier, DpopOptions, ResourceRequest, is_insufficient_scope_error};
use better_auth::oauth2::{self, Client, TokenCall, dpop};
use better_auth::options::{BaseUrl, EmailAndPasswordOptions};
use better_auth::plugins::jwt;
use better_auth::runtime::boxed;
use better_auth::{Auth, BetterAuth, Callback, Error, Options};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower_service::Service;

const RESOURCE: &str = "https://api.example.com/files";

struct App;

impl Auth for App {
	type User = ();
	type Session = ();
}

/// The reqwest client, counting the requests that go out.
#[derive(Default)]
struct Counting {
	inner: ReqwestClient,
	requests: AtomicUsize,
}

#[async_trait::async_trait]
impl HttpClient for Counting {
	async fn fetch(&self, req: FetchRequest) -> better_auth::Result<FetchResult> {
		self.requests.fetch_add(1, Ordering::SeqCst);
		self.inner.fetch(req).await
	}
}

/// An authorization server listening on a local port: its origin, and the
/// access token of a signed-in user. `claims` is what the token carries
/// besides the registered claims.
async fn issue(claims: Value) -> (String, String, String) {
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let origin = format!("http://{}", listener.local_addr().unwrap());
	let options = Options {
		base_url: Some(BaseUrl::Static(origin.clone())),
		secret: Some("a-test-secret-that-is-long-enough-for-better-auth".into()),
		email_and_password: EmailAndPasswordOptions { enabled: true, ..Default::default() },
		..Default::default()
	};
	let plugin = jwt::Options {
		jwt: jwt::JwtClaims { audience: Some(json!(RESOURCE)), ..Default::default() },
		define_payload: Some(Callback::new(move |_| {
			let claims = claims.clone();
			boxed(async move { Ok(claims) })
		})),
		..Default::default()
	};
	let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
	let auth = BetterAuth::builder(options, App).database(pool).plugin(plugin).build().await.unwrap();
	auth.migrate().await.unwrap();

	let request = |method: &str, path: &str, cookie: Option<&str>, body: Value| {
		let mut req = http::Request::builder()
			.method(method)
			.uri(format!("/api/auth{path}"))
			.header("origin", &origin)
			.header("content-type", "application/json");
		if let Some(cookie) = cookie {
			req = req.header("cookie", cookie);
		}
		req.body(Full::new(Bytes::from(if body.is_null() { String::new() } else { body.to_string() }))).unwrap()
	};
	let signed_up = auth
		.service()
		.call(request("POST", "/sign-up/email", None, json!({ "name": "Ada", "email": "ada@example.com", "password": "password1234" })))
		.await
		.unwrap();
	assert_eq!(signed_up.status(), 200);
	let cookie = signed_up
		.headers()
		.get_all("set-cookie")
		.iter()
		.filter_map(|v| v.to_str().ok()?.split(';').next().map(String::from))
		.collect::<Vec<_>>()
		.join("; ");
	let user: Value = serde_json::from_slice(&signed_up.into_body().collect().await.unwrap().to_bytes()).unwrap();
	let token = auth.service().call(request("GET", "/token", Some(&cookie), Value::Null)).await.unwrap();
	let token: Value = serde_json::from_slice(&token.into_body().collect().await.unwrap().to_bytes()).unwrap();

	tokio::spawn(async move {
		loop {
			let (stream, _) = listener.accept().await.unwrap();
			let service = TowerToHyperService::new(auth.service());
			tokio::spawn(hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), service));
		}
	});
	(origin, token["token"].as_str().unwrap().to_string(), user["user"]["id"].as_str().unwrap().to_string())
}

fn options(origin: &str, required_scopes: &[&str]) -> AccessTokenOptions {
	AccessTokenOptions {
		verify: VerifyOptions { issuer: vec![origin.into()], audience: vec![RESOURCE.into()], ..Default::default() },
		required_scopes: Some(required_scopes.iter().map(|s| s.to_string()).collect()),
		jwks: Some(JwksSource::Url(format!("{origin}/api/auth/jwks"))),
		..Default::default()
	}
}

fn request(authorization: &str, proof: Option<&str>) -> ResourceRequest {
	ResourceRequest {
		authorization_header: Some(authorization.into()),
		dpop_proof_jwt: proof.map(String::from),
		method: "GET".into(),
		url: RESOURCE.into(),
	}
}

/// The status and body of the API error a verification ended with.
fn refusal(result: better_auth::Result<Map<String, Value>>) -> (u16, Value) {
	match result {
		Err(Error::Api(e)) => (e.status_code(), e.body.unwrap_or_default()),
		other => panic!("expected an API error, got {other:?}"),
	}
}

#[tokio::test]
async fn a_bearer_token_is_verified_against_the_served_keys_and_its_scopes() {
	let (origin, token, user_id) = issue(json!({ "scope": "files:read" })).await;
	let http = Arc::new(Counting::default());
	let verifier = AccessTokenVerifier::new(http.clone(), Default::default());
	let bearer = request(&format!("Bearer {token}"), None);

	let claims = verifier.verify_access_token_request(&bearer, &options(&origin, &["files:read"]), DpopOptions::default()).await.unwrap();
	assert_eq!(claims["sub"], json!(user_id));
	assert_eq!(claims["iss"], json!(origin));

	// A valid token that lacks scopes: 403, naming every missing scope.
	let missing = verifier
		.verify_access_token_request(&bearer, &options(&origin, &["files:read", "files:write", "files:delete"]), DpopOptions::default())
		.await;
	assert!(is_insufficient_scope_error(missing.as_ref().unwrap_err()));
	let (status, body) = refusal(missing);
	assert_eq!(status, 403);
	assert_eq!(body["error"], json!("insufficient_scope"));
	assert_eq!(body["scope"], json!("files:write files:delete"));

	// A token for another resource: 401 `invalid_token`.
	let mut elsewhere = options(&origin, &[]);
	elsewhere.verify.audience = vec!["https://api.example.com/other".into()];
	let (status, body) = refusal(verifier.verify_bearer_token(&token, &elsewhere).await);
	assert_eq!((status, &body["error"], &body["message"]), (401, &json!("invalid_token"), &json!("invalid access token")));

	// A request without a token is not an invalid token.
	let anonymous = ResourceRequest { method: "GET".into(), url: RESOURCE.into(), ..Default::default() };
	let (status, body) = refusal(verifier.verify_access_token_request(&anonymous, &options(&origin, &[]), DpopOptions::default()).await);
	assert_eq!((status, body), (401, json!({ "message": "missing authorization header" })));

	assert_eq!(http.requests.load(Ordering::SeqCst), 1, "the key set is fetched once and cached");
}

#[tokio::test]
async fn a_dpop_bound_token_is_accepted_only_with_its_proof() {
	let key = better_auth::jose::generate("ES256", None).unwrap();
	let jkt = better_auth::jose::thumbprint(&key.public).unwrap();
	let (origin, token, user_id) = issue(json!({ "scope": "files:read", "cnf": { "jkt": jkt } })).await;
	let verifier = AccessTokenVerifier::new(Arc::new(ReqwestClient::new()), Default::default());
	let opts = options(&origin, &["files:read"]);
	let verify = |request: ResourceRequest| {
		let (verifier, opts) = (&verifier, &opts);
		async move { verifier.verify_access_token_request(&request, opts, DpopOptions::default()).await }
	};
	let proof = |url: &str| {
		let mut header = Map::new();
		header.insert("typ".into(), json!(dpop::PROOF_TYPE));
		header.insert("jwk".into(), key.public.clone());
		let claims = json!({
			"htm": "GET",
			"htu": url,
			"jti": better_auth::id::generate_id(16),
			"iat": better_auth::runtime::now_ms() / 1000,
			"ath": dpop::ath(&token),
		});
		better_auth::jose::sign_compact(header, &claims, "ES256", &key.private).unwrap()
	};

	// Presented as a bearer token, a bound token is refused.
	let (status, body) = refusal(verify(request(&format!("Bearer {token}"), None)).await);
	assert_eq!((status, &body["error"]), (401, &json!("invalid_token")), "{body}");
	let (status, body) = refusal(verifier.verify_bearer_token(&token, &opts).await);
	assert_eq!((status, &body["message"]), (401, &json!("DPoP-bound access token requires verifyAccessTokenRequest")));

	// With the DPoP scheme it needs a proof, for this request.
	let (status, body) = refusal(verify(request(&format!("DPoP {token}"), None)).await);
	assert_eq!((status, &body["error"]), (401, &json!("invalid_dpop_proof")), "{body}");
	let (_, body) = refusal(verify(request(&format!("DPoP {token}"), Some(&proof("https://api.example.com/other")))).await);
	assert_eq!(body["message"], json!("DPoP proof htu does not match the request URL"));

	let fresh = proof(RESOURCE);
	let claims = verify(request(&format!("DPoP {token}"), Some(&fresh))).await.unwrap();
	assert_eq!(claims["sub"], json!(user_id));

	// The verifier remembers the proof: it cannot be used twice.
	let (status, body) = refusal(verify(request(&format!("DPoP {token}"), Some(&fresh))).await);
	assert_eq!((status, &body["message"]), (401, &json!("DPoP proof jti has already been used")));
}

/// A token endpoint that answers every request with a token and keeps the
/// form it was sent.
async fn token_endpoint() -> (String, Arc<Mutex<Vec<(String, String)>>>) {
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let endpoint = format!("http://{}/token", listener.local_addr().unwrap());
	let form = Arc::new(Mutex::new(vec![]));
	let received = form.clone();
	tokio::spawn(async move {
		loop {
			let (mut socket, _) = listener.accept().await.unwrap();
			let mut request = vec![];
			let mut buf = [0; 4096];
			// Headers, then as much body as `content-length` says.
			let body = loop {
				let n = socket.read(&mut buf).await.unwrap();
				request.extend_from_slice(&buf[..n]);
				let text = String::from_utf8_lossy(&request).to_string();
				let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
				let length = head
					.lines()
					.find_map(|l| l.to_lowercase().strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok()))
					.unwrap_or(0);
				if body.len() >= length {
					break body.to_string();
				}
			};
			*received.lock().unwrap() = url::form_urlencoded::parse(body.as_bytes()).into_owned().collect();
			let json = r#"{"access_token":"client-token","token_type":"Bearer","expires_in":3600,"scope":"files:read files:write"}"#;
			let response =
				format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{json}", json.len());
			socket.write_all(response.as_bytes()).await.unwrap();
		}
	});
	(endpoint, form)
}

#[tokio::test]
async fn a_client_gets_its_own_token_with_a_private_key_assertion() {
	let (endpoint, form) = token_endpoint().await;
	let key = better_auth::jose::generate("ES384", None).unwrap();
	let auth = PrivateKeyJwt {
		private_key_jwk: Some(key.private.clone()),
		algorithm: Some("ES384".into()),
		kid: Some("key-1".into()),
		..Default::default()
	}
	.token_endpoint_auth()
	.unwrap();
	let call =
		TokenCall { client: Client { client_id: json!("service-a"), ..Default::default() }, token_endpoint: &endpoint, auth, ..Default::default() };

	let tokens = oauth2::client_credentials_token(&ReqwestClient::new(), &call, "files:read files:write").await.unwrap();
	assert_eq!(tokens.access_token.as_deref(), Some("client-token"));
	assert_eq!(tokens.scopes, ["files:read", "files:write"]);
	assert!(tokens.access_token_expires_at.is_some());

	let form = form.lock().unwrap().clone();
	let field = |name: &str| form.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
	assert_eq!(field("grant_type"), Some("client_credentials"));
	assert_eq!(field("scope"), Some("files:read files:write"));
	assert_eq!(field("client_id"), Some("service-a"));
	assert_eq!(field("client_secret"), None);
	assert_eq!(field("client_assertion_type"), Some("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"));

	// What the token endpoint checks: the client signed for this endpoint.
	let mut public = key.public;
	public["kid"] = json!("key-1");
	let checks = VerifyOptions {
		issuer: vec!["service-a".into()],
		subject: Some("service-a".into()),
		audience: vec![endpoint.clone()],
		algorithms: vec!["ES384".into()],
		required_claims: vec!["jti".into(), "exp".into()],
		..Default::default()
	};
	verify_with_jwks(field("client_assertion").unwrap(), &json!({ "keys": [public] }), &checks).unwrap();
}
