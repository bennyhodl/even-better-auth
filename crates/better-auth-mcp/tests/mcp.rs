//! An MCP server natively over HTTP and SQLite, configured the way Centinel
//! runs one: a client registers itself with a loopback callback, the user
//! signs in and consents, the client redeems the code with PKCE and
//! refreshes, and the MCP endpoint checks each token with the server's own
//! keys, read in process.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use better_auth::api::RawResponse;
use better_auth::http_client::{FetchRequest, FetchResult, HttpClient};
use better_auth::oauth2::verify::RemoteVerify;
use better_auth::options::{BaseUrl, EmailAndPasswordOptions, FieldAttribute};
use better_auth::{Auth, BetterAuth, HttpRequest, Options};
use better_auth_mcp::provider as oauth;
use better_auth_mcp::{Rejection, ResourceOptions, ResourceServer, ServerOptions};
use http::HeaderMap;
use serde_json::{Value, json};

const ORIGIN: &str = "http://localhost:3000";
const AUTH: &str = "http://localhost:3000/api/auth";
const RESOURCE: &str = "http://localhost:3000/mcp";
const CALLBACK: &str = "http://127.0.0.1:19451/callback";
const PASSWORD: &str = "twelve-or-more-characters";

struct App;

impl Auth for App {
	type User = ();
	type Session = ();
}

/// The outside network: nothing in these tests may reach it, so every
/// request is counted and refused.
#[derive(Clone, Default)]
struct NoNetwork(Arc<AtomicUsize>);

#[async_trait::async_trait]
impl HttpClient for NoNetwork {
	async fn fetch(&self, req: FetchRequest) -> better_auth::Result<FetchResult> {
		self.0.fetch_add(1, Ordering::SeqCst);
		Err(better_auth::Error::internal(format!("no network in tests: {}", req.url)))
	}
}

fn strings(values: &[&str]) -> Option<Vec<String>> {
	Some(values.iter().map(|v| v.to_string()).collect())
}

fn field(v: Value) -> FieldAttribute {
	serde_json::from_value(v).unwrap()
}

/// Centinel's configuration: email and password with long passwords, the
/// user's role and access set only by the server, the client address from
/// its own header, the JWT plugin, and `mcp(...)` with open registration.
async fn server(network: NoNetwork) -> (BetterAuth<App>, sqlx::SqlitePool) {
	let mut options = Options {
		base_url: Some(BaseUrl::Static(ORIGIN.into())),
		secret: Some("a-test-secret-that-is-long-enough-for-better-auth".into()),
		trusted_origins: Some(better_auth::options::StringsOrFn::List(vec![Some(ORIGIN.into())])),
		email_and_password: EmailAndPasswordOptions { enabled: true, min_password_length: Some(12), ..Default::default() },
		..Default::default()
	};
	options.advanced.ip_address.ip_address_headers = strings(&["x-centinel-client-ip"]);
	let fields = &mut options.user.table.additional_fields;
	fields.insert("role".into(), field(json!({ "type": "string", "required": true, "defaultValue": "user", "input": false })));
	fields.insert("access".into(), field(json!({ "type": "string", "required": true, "defaultValue": "pending", "input": false })));
	let mcp = better_auth_mcp::Options {
		resource: RESOURCE.into(),
		provider: oauth::Options {
			login_page: "/web/login".into(),
			consent_page: "/web/consent".into(),
			scopes: strings(&["openid", "profile", "offline_access", "mcp:tools"]),
			allow_dynamic_client_registration: true,
			allow_unauthenticated_client_registration: true,
			client_registration_default_application_type: Some("infer".into()),
			grant_types: strings(&["authorization_code", "refresh_token"]),
			..Default::default()
		},
	};
	let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
	let auth = BetterAuth::builder(options, App)
		.database(pool.clone())
		.http(network)
		.plugin(better_auth::plugins::jwt::Options::default())
		.plugin(mcp)
		.build()
		.await
		.unwrap();
	auth.migrate().await.unwrap();
	(auth, pool)
}

/// The MCP endpoint's check: tokens for this resource, with `mcp:tools`.
fn mcp_endpoint(auth: &BetterAuth<App>) -> ResourceServer {
	ResourceServer::for_server(
		auth,
		ServerOptions { resource: Some(RESOURCE.into()), required_scopes: strings(&["mcp:tools"]), ..Default::default() },
	)
	.unwrap()
}

struct Response {
	status: u16,
	headers: HeaderMap,
	body: Value,
}

impl Response {
	fn header(&self, name: &str) -> String {
		self.headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string()
	}
	fn cookies(&self) -> String {
		let cookies = self.headers.get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()?.split(';').next().map(String::from));
		cookies.collect::<Vec<_>>().join("; ")
	}
}

async fn request(auth: &BetterAuth<App>, method: &str, path: &str, headers: &[(&str, &str)], body: Option<(&str, String)>) -> Response {
	let mut map = HeaderMap::new();
	map.insert("origin", ORIGIN.parse().unwrap());
	for (name, value) in headers {
		map.append(http::HeaderName::from_bytes(name.as_bytes()).unwrap(), value.parse().unwrap());
	}
	let mut bytes = vec![];
	if let Some((content_type, body)) = body {
		map.insert("content-type", content_type.parse().unwrap());
		bytes = body.into_bytes();
	}
	let url = if path.starts_with("http") { path.to_string() } else { format!("{AUTH}{path}") };
	let res: RawResponse = auth.handle(HttpRequest { method: method.into(), url, headers: map, body: bytes }).await.unwrap();
	Response { status: res.status, headers: res.headers, body: serde_json::from_slice(&res.body).unwrap_or(Value::Null) }
}

fn form(pairs: &[(&str, &str)]) -> Option<(&'static str, String)> {
	let mut out = url::form_urlencoded::Serializer::new(String::new());
	for (k, v) in pairs {
		out.append_pair(k, v);
	}
	Some(("application/x-www-form-urlencoded", out.finish()))
}

fn json_body(v: Value) -> Option<(&'static str, String)> {
	Some(("application/json", v.to_string()))
}

fn query_param(url: &str, name: &str) -> Option<String> {
	url::Url::parse(url).ok()?.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned())
}

fn bearer(token: &str) -> HeaderMap {
	let mut headers = HeaderMap::new();
	headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
	headers
}

/// A call to the MCP endpoint: the response it sends.
async fn call_mcp(endpoint: &ResourceServer, headers: &HeaderMap) -> (u16, HeaderMap, Value) {
	match endpoint.verify("POST", RESOURCE, headers).await {
		Ok(claims) => (200, HeaderMap::new(), json!({ "sub": claims.subject() })),
		Err(rejection) => {
			let response = rejection.into_response();
			(response.status().as_u16(), response.headers().clone(), serde_json::from_str(response.body()).unwrap())
		}
	}
}

async fn sign_up(auth: &BetterAuth<App>, email: &str) -> String {
	let body = json!({ "email": email, "name": "Reader", "password": PASSWORD, "role": "admin", "access": "approved" });
	let res = request(auth, "POST", "/sign-up/email", &[], json_body(body)).await;
	assert_eq!(res.status, 200, "{}", res.body);
	assert_eq!((res.body["user"]["role"].as_str(), res.body["user"]["access"].as_str()), (Some("user"), Some("pending")), "the server sets them");
	res.cookies()
}

/// What an MCP client registers: a loopback callback, no secret, no
/// `application_type`.
async fn register(auth: &BetterAuth<App>) -> String {
	let body = json!({
		"client_name": "Integration test",
		"redirect_uris": [CALLBACK],
		"token_endpoint_auth_method": "none",
		"grant_types": ["authorization_code", "refresh_token"],
		"response_types": ["code"],
		"scope": "openid mcp:tools offline_access",
	});
	let registered = request(auth, "POST", "/oauth2/register", &[], json_body(body)).await;
	assert_eq!(registered.status, 201, "{}", registered.body);
	assert_eq!(registered.body["application_type"], "native");
	assert_eq!(registered.body["resources"], json!([RESOURCE]), "a new client is linked to the MCP resource");
	registered.body["client_id"].as_str().unwrap().to_string()
}

/// Authorization with PKCE through consent: the code.
async fn authorize(auth: &BetterAuth<App>, client_id: &str, cookie: &str, verifier: &str, resource: Option<&str>) -> String {
	let mut url = url::Url::parse(&format!("{AUTH}/oauth2/authorize")).unwrap();
	url.query_pairs_mut()
		.append_pair("response_type", "code")
		.append_pair("client_id", client_id)
		.append_pair("redirect_uri", CALLBACK)
		.append_pair("scope", "openid mcp:tools offline_access")
		.append_pair("state", "test-state")
		.append_pair("code_challenge", &better_auth::oauth2::code_challenge(verifier))
		.append_pair("code_challenge_method", "S256");
	if let Some(resource) = resource {
		url.query_pairs_mut().append_pair("resource", resource);
	}
	let authorized = request(auth, "GET", url.as_str(), &[("cookie", cookie), ("accept", "text/html")], None).await;
	assert_eq!(authorized.status, 302, "{}", authorized.body);
	let location = authorized.header("location");
	if let Some(code) = query_param(&location, "code") {
		return code;
	}
	assert!(location.starts_with("/web/consent?"), "{location}");
	let oauth_query = location.split_once('?').unwrap().1;
	let consent =
		request(auth, "POST", "/oauth2/consent", &[("cookie", cookie)], json_body(json!({ "accept": true, "oauth_query": oauth_query }))).await;
	assert_eq!(consent.status, 200, "{}", consent.body);
	let callback = consent.body["url"].as_str().unwrap();
	assert_eq!(query_param(callback, "state").as_deref(), Some("test-state"));
	query_param(callback, "code").unwrap()
}

async fn token(auth: &BetterAuth<App>, pairs: &[(&str, &str)]) -> Response {
	request(auth, "POST", "/oauth2/token", &[], form(pairs)).await
}

/// The authorization server's endpoints, reached over its HTTP handler, for
/// a resource server that introspects.
struct AuthorizationServer(BetterAuth<App>);

#[async_trait::async_trait]
impl HttpClient for AuthorizationServer {
	async fn fetch(&self, req: FetchRequest) -> better_auth::Result<FetchResult> {
		let Some(better_auth::http_client::Body::Form(pairs)) = &req.body else { panic!("unexpected request {}", req.url) };
		let pairs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
		let res = request(&self.0, &req.method, &req.url, &[], form(&pairs)).await;
		Ok(match res.status {
			200 => FetchResult::Data(res.body),
			status => FetchResult::Error { status, status_text: String::new(), body: res.body },
		})
	}
}

#[tokio::test]
async fn an_mcp_client_reaches_the_mcp_server_until_its_grant_is_revoked() {
	let network = NoNetwork::default();
	let (auth, _) = server(network.clone()).await;
	let endpoint = mcp_endpoint(&auth);

	// Without a token the client is told where to start (RFC 9728).
	let (status, headers, body) = call_mcp(&endpoint, &HeaderMap::new()).await;
	assert_eq!(status, 401);
	assert_eq!(
		headers.get("www-authenticate").unwrap(),
		"Bearer resource_metadata=\"http://localhost:3000/.well-known/oauth-protected-resource/mcp\", scope=\"mcp:tools\""
	);
	assert_eq!(body, json!({ "jsonrpc": "2.0", "error": { "code": -32000, "message": "missing authorization header" }, "id": null }));

	// The document the challenge points at, and the authorization server it
	// names.
	let metadata = request(&auth, "GET", &format!("{ORIGIN}/.well-known/oauth-protected-resource/mcp"), &[], None).await;
	assert_eq!(metadata.status, 200, "{}", metadata.body);
	assert_eq!(
		metadata.body,
		json!({
			"resource": RESOURCE,
			"authorization_servers": [AUTH],
			"bearer_methods_supported": ["header"],
			"dpop_signing_alg_values_supported": better_auth::oauth2::dpop::SIGNING_ALGORITHMS,
			"scopes_supported": ["mcp:tools"],
		})
	);
	let discovery = request(&auth, "GET", &format!("{ORIGIN}/.well-known/oauth-authorization-server/api/auth"), &[], None).await;
	assert_eq!(discovery.status, 200, "{}", discovery.body);
	assert_eq!(discovery.body["token_endpoint"], format!("{AUTH}/oauth2/token"));

	let client_id = register(&auth).await;
	let cookie = sign_up(&auth, "reader@example.com").await;
	let verifier = "a-pkce-code-verifier-that-is-long-enough-for-s256-0123456789";
	let code = authorize(&auth, &client_id, &cookie, verifier, Some(RESOURCE)).await;
	let issued = token(
		&auth,
		&[
			("grant_type", "authorization_code"),
			("code", &code),
			("client_id", &client_id),
			("redirect_uri", CALLBACK),
			("code_verifier", verifier),
			("resource", RESOURCE),
		],
	)
	.await;
	assert_eq!(issued.status, 200, "{}", issued.body);
	let access_token = issued.body["access_token"].as_str().unwrap().to_string();
	let refresh_token = issued.body["refresh_token"].as_str().unwrap().to_string();

	// The token is checked with the server's own keys, read in process:
	// nothing goes over the network, its own `/jwks` included.
	let claims = endpoint.verify("POST", RESOURCE, &bearer(&access_token)).await.unwrap();
	assert_eq!(claims.client_id(), Some(client_id.as_str()));
	assert_eq!(claims.scopes(), vec!["openid", "mcp:tools", "offline_access"]);
	let user_id = claims.subject().unwrap().to_string();
	assert_eq!(call_mcp(&endpoint, &bearer(&access_token)).await.0, 200);
	assert_eq!(network.0.load(Ordering::SeqCst), 0, "the keys were never fetched");

	// The same claims under a signature that is not the server's are the
	// client's 401.
	let parts: Vec<&str> = access_token.split('.').collect();
	let forged = format!("{}.{}.{}", parts[0], parts[1], "A".repeat(86));
	let (status, headers, _) = call_mcp(&endpoint, &bearer(&forged)).await;
	assert_eq!(status, 401);
	assert!(headers.get("www-authenticate").unwrap().to_str().unwrap().starts_with("Bearer error=\"invalid_token\""));

	// A token without a scope the endpoint needs is a step-up, not a
	// sign-in.
	let tools_admin = ResourceServer::for_server(
		&auth,
		ServerOptions { resource: Some(RESOURCE.into()), required_scopes: strings(&["mcp:tools", "mcp:admin"]), ..Default::default() },
	)
	.unwrap();
	let (status, headers, body) = call_mcp(&tools_admin, &bearer(&access_token)).await;
	assert_eq!(status, 403);
	assert_eq!(
		headers.get("www-authenticate").unwrap(),
		"Bearer error=\"insufficient_scope\", scope=\"mcp:admin\", resource_metadata=\"http://localhost:3000/.well-known/oauth-protected-resource/mcp\", error_description=\"access token is missing required scope: mcp:admin\""
	);
	assert_eq!(body["error"]["message"], "access token is missing required scope: mcp:admin");

	// A token for another resource is not this server's.
	let other =
		ResourceServer::for_server(&auth, ServerOptions { resource: Some("http://localhost:3000/other".into()), ..Default::default() }).unwrap();
	assert_eq!(call_mcp(&other, &bearer(&access_token)).await.0, 401);

	// A JWT access token is self-contained: a resource that must see the
	// grant end at once introspects it, with credentials of its own.
	let resource_server = request(
		&auth,
		"POST",
		"/oauth2/register",
		&[("cookie", &cookie)],
		json_body(
			json!({ "client_name": "MCP server", "redirect_uris": ["https://mcp.example.com/callback"], "token_endpoint_auth_method": "client_secret_post" }),
		),
	)
	.await;
	assert_eq!(resource_server.status, 201, "{}", resource_server.body);
	let introspecting = ResourceServer::new(
		ResourceOptions {
			issuer: AUTH.into(),
			audience: RESOURCE.into(),
			remote_verify: Some(RemoteVerify {
				introspect_url: format!("{AUTH}/oauth2/introspect"),
				client_id: resource_server.body["client_id"].as_str().unwrap().into(),
				client_secret: resource_server.body["client_secret"].as_str().unwrap().into(),
				force: true,
				..Default::default()
			}),
			required_scopes: strings(&["mcp:tools"]),
			..Default::default()
		},
		Arc::new(AuthorizationServer(auth.clone())),
	)
	.unwrap();
	let claims = introspecting.verify("POST", RESOURCE, &bearer(&access_token)).await.unwrap();
	assert_eq!(claims.subject(), Some(user_id.as_str()));

	// The browser session the grant came from ends. The introspecting
	// resource refuses its token at once; the token itself stays valid
	// until it expires.
	assert_eq!(request(&auth, "POST", "/sign-out", &[("cookie", &cookie)], json_body(json!({}))).await.status, 200);
	let (status, headers, _) = call_mcp(&introspecting, &bearer(&access_token)).await;
	assert_eq!(status, 401, "an ended grant is refused");
	assert!(headers.get("www-authenticate").unwrap().to_str().unwrap().starts_with("Bearer error=\"invalid_token\""));
	assert_eq!(call_mcp(&endpoint, &bearer(&access_token)).await.0, 200);

	// Signing in once is enough: the client trades its refresh token for a
	// working access token.
	let refreshed =
		token(&auth, &[("grant_type", "refresh_token"), ("refresh_token", &refresh_token), ("client_id", &client_id), ("resource", RESOURCE)]).await;
	assert_eq!(refreshed.status, 200, "{}", refreshed.body);
	let renewed = refreshed.body["access_token"].as_str().unwrap().to_string();
	let rotated = refreshed.body["refresh_token"].as_str().unwrap().to_string();
	assert_ne!(renewed, access_token);
	let claims = endpoint.verify("POST", RESOURCE, &bearer(&renewed)).await.unwrap();
	assert_eq!(claims.subject(), Some(user_id.as_str()));

	// The client revokes its grant: the refresh token is gone.
	let revoked = request(&auth, "POST", "/oauth2/revoke", &[], form(&[("token", &rotated), ("client_id", &client_id)])).await;
	assert_eq!(revoked.status, 200, "{}", revoked.body);
	let refused = token(&auth, &[("grant_type", "refresh_token"), ("refresh_token", &rotated), ("client_id", &client_id)]).await;
	assert_eq!((refused.status, refused.body["error"].as_str()), (400, Some("invalid_grant")));
	assert_eq!(network.0.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_token_the_server_cannot_check_is_unavailable_not_a_challenge() {
	let (auth, pool) = server(NoNetwork::default()).await;
	let endpoint = mcp_endpoint(&auth);
	sqlx::query("DROP TABLE jwks").execute(&pool).await.unwrap();
	let part = |v: Value| better_auth::crypto::b64url_encode(v.to_string().as_bytes());
	let token = format!("{}.{}.{}", part(json!({ "alg": "EdDSA", "kid": "any" })), part(json!({ "sub": "anyone" })), part(json!({})));
	let rejection = endpoint.verify("POST", RESOURCE, &bearer(&token)).await.unwrap_err();
	assert!(matches!(rejection, Rejection::Unavailable(_)), "{rejection:?}");
	let response = rejection.into_response();
	assert_eq!(response.status(), 503);
	assert_eq!(response.headers().get("retry-after").unwrap(), "30");
	assert!(response.headers().get("www-authenticate").is_none(), "nothing sends the client to sign in again");
	let body: Value = serde_json::from_str(response.body()).unwrap();
	assert_eq!(body["error"]["message"], "This server could not check the access token");
}

#[tokio::test]
async fn the_protected_resource_metadata_answers_get_and_head_only() {
	let (auth, _) = server(NoNetwork::default()).await;
	for path in ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"] {
		let head = request(&auth, "HEAD", &format!("{ORIGIN}{path}"), &[], None).await;
		assert_eq!((head.status, head.body.clone()), (200, Value::Null));
		assert_eq!(head.header("content-type"), "application/json");
		let post = request(&auth, "POST", &format!("{ORIGIN}{path}"), &[], None).await;
		assert_eq!((post.status, post.header("allow")), (405, "GET, HEAD".to_string()));
	}
	assert_eq!(request(&auth, "GET", &format!("{ORIGIN}/.well-known/oauth-protected-resource/other"), &[], None).await.status, 404);
}

#[tokio::test]
async fn a_resource_that_is_not_a_canonical_mcp_url_is_refused() {
	for resource in [
		"urn:example:mcp",
		"http://api.example.com/mcp",
		"http://127.example.com/mcp",
		"https://user:pass@api.example.com/mcp",
		"https://api.example.com/mcp#fragment",
		"https://api.example.com/mcp?tenant=a",
	] {
		let error = better_auth_mcp::validate_resource(resource).unwrap_err();
		assert!(error.to_string().contains("MCP resource"), "{resource}: {error}");
		let server = BetterAuth::builder(Options { base_url: Some(BaseUrl::Static(ORIGIN.into())), ..Default::default() }, App)
			.plugin(better_auth::plugins::jwt::Options::default())
			.plugin(better_auth_mcp::Options { resource: resource.into(), ..Default::default() })
			.build()
			.await;
		assert!(server.is_err(), "{resource}");
	}
	for resource in [
		"https://api.example.com/mcp",
		"http://localhost:3000/mcp",
		"http://my-branch.api.localhost/mcp",
		"http://127.42.0.1/mcp",
		"http://[::1]:3000/mcp",
	] {
		assert_eq!(better_auth_mcp::validate_resource(resource).unwrap(), resource);
	}
}
