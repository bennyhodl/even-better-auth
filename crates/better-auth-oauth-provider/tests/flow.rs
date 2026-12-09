//! The authorization code flow end to end, natively over HTTP and SQLite,
//! with the configuration an MCP server runs: a client registers itself
//! with a loopback callback, the user signs in and approves, the client
//! redeems the code with PKCE and refreshes, a resource server verifies
//! the access token against the published key set, and revocation and
//! logout end what was issued.

use std::sync::Arc;

use better_auth::api::RawResponse;
use better_auth::endpoints::SignUpEmail;
use better_auth::http_client::{FetchRequest, FetchResult, HttpClient};
use better_auth::oauth2::jwks::{JwksSource, VerifyOptions};
use better_auth::oauth2::verify::{AccessTokenOptions, AccessTokenVerifier, DpopOptions, RemoteVerify, ResourceRequest};
use better_auth::options::{BaseUrl, EmailAndPasswordOptions};
use better_auth::{Auth, BetterAuth, HttpRequest, Options};
use better_auth_oauth_provider as oauth;
use http::HeaderMap;
use serde_json::{Value, json};

const BASE: &str = "http://localhost:3000";
const AUTH: &str = "http://localhost:3000/api/auth";
const RESOURCE: &str = "https://mcp.example.com/mcp";
/// The client registers one loopback port and comes back on another, as a
/// native app picks a free port each run (RFC 8252 §7.3).
const REGISTERED_CALLBACK: &str = "http://127.0.0.1:33418/callback";
const CALLBACK: &str = "http://127.0.0.1:51234/callback";

struct App;

impl Auth for App {
	type User = ();
	type Session = ();
}

fn strings(values: &[&str]) -> Option<Vec<String>> {
	Some(values.iter().map(|v| v.to_string()).collect())
}

/// An identity provider users sign in with: discovery, a token endpoint
/// that trades the code `good-code`, and user info for its token.
struct Idp;

#[async_trait::async_trait]
impl HttpClient for Idp {
	async fn fetch(&self, req: FetchRequest) -> better_auth::Result<FetchResult> {
		Ok(match (req.method.as_str(), req.url.strip_prefix(IDP).unwrap_or_default()) {
			("GET", "/.well-known/openid-configuration") => FetchResult::Data(json!({
				"issuer": IDP,
				"authorization_endpoint": format!("{IDP}/authorize"),
				"token_endpoint": format!("{IDP}/token"),
				"userinfo_endpoint": format!("{IDP}/userinfo"),
				"id_token_signing_alg_values_supported": ["RS256"],
			})),
			("POST", "/token") if req.body.as_ref().and_then(|b| b.get("code")) == Some("good-code") => {
				FetchResult::Data(json!({ "access_token": "idp-access-token", "token_type": "Bearer", "expires_in": 3600 }))
			}
			("GET", "/userinfo") => {
				FetchResult::Data(json!({ "sub": "idp-user-1", "email": "grace@example.com", "name": "Grace Hopper", "email_verified": true }))
			}
			other => panic!("unexpected request {other:?}"),
		})
	}
}

const IDP: &str = "https://idp.example";

/// The consumer's configuration: the JWT plugin, and the provider with
/// open registration, the application type inferred, and its MCP resource
/// so access tokens are JWTs for it.
async fn server() -> BetterAuth<App> {
	server_with(|builder| builder).await
}

/// [`server`] whose users also sign in with [`Idp`].
async fn server_with_social_sign_in() -> BetterAuth<App> {
	server_with(|builder| {
		let idp = better_auth::plugins::generic_oauth::Options {
			config: vec![better_auth::plugins::generic_oauth::Config {
				provider_id: "idp".into(),
				discovery_url: Some(format!("{IDP}/.well-known/openid-configuration")),
				client_id: "client-1".into(),
				client_secret: Some("secret-1".into()),
				scopes: Some(vec!["email".into()]),
				..Default::default()
			}],
		};
		builder.http(Idp).plugin(idp)
	})
	.await
}

async fn server_with(extend: impl FnOnce(better_auth::Builder<App>) -> better_auth::Builder<App>) -> BetterAuth<App> {
	let options = Options {
		base_url: Some(BaseUrl::Static(BASE.into())),
		secret: Some("a-test-secret-that-is-long-enough-for-better-auth".into()),
		email_and_password: EmailAndPasswordOptions { enabled: true, ..Default::default() },
		..Default::default()
	};
	let provider = oauth::Options {
		login_page: "/web/login".into(),
		consent_page: "/web/consent".into(),
		scopes: strings(&["openid", "profile", "offline_access", "mcp:tools"]),
		allow_dynamic_client_registration: true,
		allow_unauthenticated_client_registration: true,
		client_registration_default_application_type: Some("infer".into()),
		grant_types: strings(&["authorization_code", "refresh_token"]),
		resources: vec![oauth::ResourceInput::Identifier(RESOURCE.into())],
		client_registration_default_resources: strings(&[RESOURCE]),
		..Default::default()
	};
	let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
	let builder = BetterAuth::builder(options, App).database(pool).plugin(better_auth::plugins::jwt::Options::default()).plugin(provider);
	let auth = extend(builder).build().await.unwrap();
	auth.migrate().await.unwrap();
	auth
}

/// A response: status, headers, and the body as JSON (`null` when it is
/// not).
struct Response {
	status: u16,
	headers: HeaderMap,
	body: Value,
}

impl Response {
	fn location(&self) -> String {
		self.headers.get("location").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string()
	}
}

async fn request(auth: &BetterAuth<App>, method: &str, path: &str, headers: &[(&str, &str)], body: Option<(&str, String)>) -> Response {
	let mut map = HeaderMap::new();
	map.insert("origin", BASE.parse().unwrap());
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

/// A signed-up user's session cookie.
async fn sign_up(auth: &BetterAuth<App>) -> String {
	let res = auth.api().sign_up_email(SignUpEmail::new("Ada Lovelace", "ada@example.com", "password1234")).with_response().await.unwrap();
	res.headers.get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()?.split(';').next().map(String::from)).collect::<Vec<_>>().join("; ")
}

/// The resource server's view of the authorization server: its published
/// key set and its introspection endpoint, reached over its HTTP handler.
struct AuthorizationServer(BetterAuth<App>);

#[async_trait::async_trait]
impl HttpClient for AuthorizationServer {
	async fn fetch(&self, req: FetchRequest) -> better_auth::Result<FetchResult> {
		let body = match &req.body {
			Some(better_auth::http_client::Body::Form(pairs)) => {
				let pairs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
				form(&pairs)
			}
			_ => None,
		};
		let headers: Vec<(&str, &str)> = req.headers.iter().filter(|(k, _)| k != "content-type").map(|(k, v)| (k.as_str(), v.as_str())).collect();
		let res = request(&self.0, &req.method, &req.url, &headers, body).await;
		Ok(match res.status {
			200 => FetchResult::Data(res.body),
			status => FetchResult::Error { status, status_text: String::new(), body: res.body },
		})
	}
}

/// What the MCP server checks of a token: signed by the authorization
/// server's published keys, for this resource, with `mcp:tools`; an
/// opaque one through introspection with the resource server's own
/// credentials.
async fn call_resource(
	verifier: &AccessTokenVerifier,
	remote: Option<RemoteVerify>,
	token: &str,
) -> better_auth::Result<serde_json::Map<String, Value>> {
	let options = AccessTokenOptions {
		verify: VerifyOptions { issuer: vec![AUTH.into()], audience: vec![RESOURCE.into()], ..Default::default() },
		required_scopes: strings(&["mcp:tools"]),
		jwks: Some(JwksSource::Url(format!("{AUTH}/jwks"))),
		remote_verify: remote,
		..Default::default()
	};
	let mut headers = HeaderMap::new();
	headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
	let request = ResourceRequest::new("POST", RESOURCE, &headers);
	verifier.verify_access_token_request(&request, &options, DpopOptions::default()).await
}

/// `S256` of a verifier: the PKCE challenge.
fn challenge(verifier: &str) -> String {
	better_auth::oauth2::code_challenge(verifier)
}

/// Registers the MCP client the way an MCP host does: no credentials, a
/// loopback callback, no `application_type`.
async fn register(auth: &BetterAuth<App>) -> String {
	let registered = request(
		auth,
		"POST",
		"/oauth2/register",
		&[],
		json_body(json!({
			"client_name": "Claude Code",
			"redirect_uris": [REGISTERED_CALLBACK],
			"token_endpoint_auth_method": "none",
			"grant_types": ["authorization_code", "refresh_token"],
			"response_types": ["code"],
		})),
	)
	.await;
	assert_eq!(registered.status, 201, "{}", registered.body);
	assert_eq!(registered.body["application_type"], "native", "a loopback redirect makes the client native");
	assert!(registered.body.get("client_secret").is_none(), "a public client gets no secret");
	assert_eq!(registered.body["resources"], json!([RESOURCE]));
	registered.body["client_id"].as_str().unwrap().to_string()
}

/// `/oauth2/authorize` with PKCE for `client_id`, as the user's browser
/// sends it.
async fn authorize(auth: &BetterAuth<App>, client_id: &str, cookie: &str, verifier: &str, state: &str) -> Response {
	let mut url = url::Url::parse(&format!("{AUTH}/oauth2/authorize")).unwrap();
	url.query_pairs_mut()
		.append_pair("response_type", "code")
		.append_pair("client_id", client_id)
		.append_pair("redirect_uri", CALLBACK)
		.append_pair("scope", "openid profile offline_access mcp:tools")
		.append_pair("state", state)
		.append_pair("code_challenge", &challenge(verifier))
		.append_pair("code_challenge_method", "S256")
		.append_pair("resource", RESOURCE);
	request(auth, "GET", url.as_str(), &[("cookie", cookie), ("accept", "text/html")], None).await
}

/// The consent page's answer, with the signed query it was sent.
async fn consent(auth: &BetterAuth<App>, cookie: &str, consent_location: &str, accept: bool) -> Response {
	let oauth_query = consent_location.split_once('?').map(|(_, q)| q).unwrap_or_default();
	request(auth, "POST", "/oauth2/consent", &[("cookie", cookie)], json_body(json!({ "accept": accept, "oauth_query": oauth_query }))).await
}

async fn token(auth: &BetterAuth<App>, pairs: &[(&str, &str)]) -> Response {
	request(auth, "POST", "/oauth2/token", &[], form(pairs)).await
}

#[tokio::test]
async fn an_mcp_client_gets_tokens_a_resource_server_accepts_until_they_are_revoked() {
	let auth = server().await;
	let client_id = register(&auth).await;
	let cookie = sign_up(&auth).await;

	// The first authorization asks the user for consent.
	let verifier = "a-pkce-code-verifier-that-is-long-enough-for-s256-0123456789";
	let authorized = authorize(&auth, &client_id, &cookie, verifier, "state-1").await;
	assert_eq!(authorized.status, 302, "{}", authorized.body);
	let consent_page = authorized.location();
	assert!(consent_page.starts_with("/web/consent?"), "{consent_page}");
	assert!(consent_page.contains("sig="), "the consent page gets a signed query");

	let approved = consent(&auth, &cookie, &consent_page, true).await;
	assert_eq!(approved.status, 200, "{}", approved.body);
	let callback = approved.body["url"].as_str().unwrap().to_string();
	assert!(callback.starts_with(CALLBACK), "the code goes to the loopback port the client used: {callback}");
	assert_eq!(query_param(&callback, "state").as_deref(), Some("state-1"));
	assert_eq!(query_param(&callback, "iss").as_deref(), Some(AUTH));
	let code = query_param(&callback, "code").unwrap();

	// A wrong verifier spends nothing; the right one redeems the code.
	let wrong = token(
		&auth,
		&[
			("grant_type", "authorization_code"),
			("client_id", &client_id),
			("code", &code),
			("code_verifier", "not-the-verifier-not-the-verifier-not-the-verifier"),
			("redirect_uri", CALLBACK),
		],
	)
	.await;
	assert_eq!((wrong.status, wrong.body["error"].as_str()), (400, Some("invalid_grant")));
	let issued = token(
		&auth,
		&[
			("grant_type", "authorization_code"),
			("client_id", &client_id),
			("code", &code),
			("code_verifier", verifier),
			("redirect_uri", CALLBACK),
			("resource", RESOURCE),
		],
	)
	.await;
	assert_eq!(issued.status, 200, "{}", issued.body);
	assert_eq!(issued.headers.get("cache-control").and_then(|v| v.to_str().ok()), Some("no-store"));
	assert_eq!(issued.body["token_type"], "Bearer");
	assert_eq!(issued.body["scope"], "openid profile offline_access mcp:tools");
	let access_token = issued.body["access_token"].as_str().unwrap().to_string();
	let refresh_token = issued.body["refresh_token"].as_str().unwrap().to_string();
	assert!(issued.body["id_token"].is_string());
	assert_eq!(access_token.split('.').count(), 3, "a token for a resource is a JWT");

	// The resource server verifies the token with the published keys.
	let verifier_client = AccessTokenVerifier::new(Arc::new(AuthorizationServer(auth.clone())), better_auth::logger::Logger::default());
	let claims = call_resource(&verifier_client, None, &access_token).await.unwrap();
	assert_eq!(claims["azp"], json!(client_id));
	assert_eq!(claims["aud"], json!([RESOURCE, format!("{AUTH}/oauth2/userinfo")]));
	let user_id = claims["sub"].as_str().unwrap().to_string();

	// UserInfo answers for the token's scopes.
	let user_info = request(&auth, "GET", "/oauth2/userinfo", &[("authorization", &format!("Bearer {access_token}"))], None).await;
	assert_eq!(user_info.status, 200, "{}", user_info.body);
	assert_eq!(user_info.body, json!({ "sub": user_id, "name": "Ada Lovelace", "given_name": "Ada", "family_name": "Lovelace" }));

	// Refreshing rotates the refresh token; presenting the old one again is
	// a replay, which ends the whole family.
	let refreshed = token(&auth, &[("grant_type", "refresh_token"), ("client_id", &client_id), ("refresh_token", &refresh_token)]).await;
	assert_eq!(refreshed.status, 200, "{}", refreshed.body);
	let rotated = refreshed.body["refresh_token"].as_str().unwrap().to_string();
	assert_ne!(rotated, refresh_token);
	let reused = token(&auth, &[("grant_type", "refresh_token"), ("client_id", &client_id), ("refresh_token", &refresh_token)]).await;
	assert_eq!((reused.status, reused.body["error"].as_str()), (400, Some("invalid_grant")));
	let after_reuse = token(&auth, &[("grant_type", "refresh_token"), ("client_id", &client_id), ("refresh_token", &rotated)]).await;
	assert_eq!((after_reuse.status, after_reuse.body["error"].as_str()), (400, Some("invalid_grant")), "the rotated token went with its family");

	// The code is spent: presenting it again is refused (and revokes what it
	// issued, RFC 6749 §4.1.2).
	let replayed = token(
		&auth,
		&[("grant_type", "authorization_code"), ("client_id", &client_id), ("code", &code), ("code_verifier", verifier), ("redirect_uri", CALLBACK)],
	)
	.await;
	assert_eq!((replayed.status, replayed.body["error"].as_str()), (400, Some("invalid_grant")));

	// A second authorization needs no consent; its token is opaque (no
	// resource), which the resource server checks by introspection.
	let verifier = "a-second-pkce-code-verifier-that-is-long-enough-0123456789";
	let mut url = url::Url::parse(&format!("{AUTH}/oauth2/authorize")).unwrap();
	url.query_pairs_mut()
		.append_pair("response_type", "code")
		.append_pair("client_id", &client_id)
		.append_pair("redirect_uri", CALLBACK)
		.append_pair("scope", "openid mcp:tools")
		.append_pair("code_challenge", &challenge(verifier))
		.append_pair("code_challenge_method", "S256");
	let again = request(&auth, "GET", url.as_str(), &[("cookie", &cookie)], None).await;
	assert_eq!(again.status, 302, "{}", again.body);
	let code = query_param(&again.location(), "code").expect("consent was remembered");
	let issued = token(
		&auth,
		&[("grant_type", "authorization_code"), ("client_id", &client_id), ("code", &code), ("code_verifier", verifier), ("redirect_uri", CALLBACK)],
	)
	.await;
	assert_eq!(issued.status, 200, "{}", issued.body);
	let opaque = issued.body["access_token"].as_str().unwrap().to_string();
	assert_eq!(opaque.split('.').count(), 1);

	// The resource server introspects with credentials of its own.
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
	let remote = RemoteVerify {
		introspect_url: format!("{AUTH}/oauth2/introspect"),
		client_id: resource_server.body["client_id"].as_str().unwrap().into(),
		client_secret: resource_server.body["client_secret"].as_str().unwrap().into(),
		allow_missing_audience: true,
		..Default::default()
	};
	let introspect = |token: String| {
		let remote = remote.clone();
		let auth = auth.clone();
		async move {
			let pairs = [("token", token.as_str()), ("client_id", remote.client_id.as_str()), ("client_secret", remote.client_secret.as_str())];
			request(&auth, "POST", "/oauth2/introspect", &[], form(&pairs)).await
		}
	};
	// The opaque token was issued to the MCP client, not the resource
	// server: introspection by another client sees it inactive.
	assert_eq!(introspect(opaque.clone()).await.body, json!({ "active": false }));

	// The client revokes its token; it introspects inactive for the client
	// itself too.
	let revoked = request(&auth, "POST", "/oauth2/revoke", &[], form(&[("token", &opaque), ("client_id", &client_id)])).await;
	assert_eq!(revoked.status, 200, "{}", revoked.body);
	let user_info = request(&auth, "GET", "/oauth2/userinfo", &[("authorization", &format!("Bearer {opaque}"))], None).await;
	assert_eq!((user_info.status, user_info.body["error"].as_str()), (401, Some("invalid_token")), "a revoked token is refused");
	let error = call_resource(&verifier_client, Some(remote.clone()), &opaque).await.unwrap_err();
	assert_eq!(error.as_api().map(|e| e.status_code()), Some(401), "{error}");

	// A JWT access token is not stored: revoking it is unsupported, and it
	// ends with the session that issued it instead.
	let unsupported = request(&auth, "POST", "/oauth2/revoke", &[], form(&[("token", &access_token), ("client_id", &client_id)])).await;
	assert_eq!((unsupported.status, unsupported.body["error"].as_str()), (400, Some("unsupported_token_type")));
}

#[tokio::test]
async fn a_denied_consent_goes_back_to_the_client_as_access_denied() {
	let auth = server().await;
	let client_id = register(&auth).await;
	let cookie = sign_up(&auth).await;
	let verifier = "a-pkce-code-verifier-that-is-long-enough-for-s256-0123456789";
	let authorized = authorize(&auth, &client_id, &cookie, verifier, "state-2").await;
	let denied = consent(&auth, &cookie, &authorized.location(), false).await;
	assert_eq!(denied.status, 200, "{}", denied.body);
	let url = denied.body["url"].as_str().unwrap();
	assert!(url.starts_with(CALLBACK), "{url}");
	assert_eq!(query_param(url, "error").as_deref(), Some("access_denied"));
	assert_eq!(query_param(url, "state").as_deref(), Some("state-2"));
	assert!(query_param(url, "code").is_none());
}

#[tokio::test]
async fn end_session_with_an_id_token_hint_logs_the_user_out_and_ends_their_tokens() {
	let auth = server().await;
	let cookie = sign_up(&auth).await;
	// A client allowed to end sessions, with a post-logout redirect.
	let created = request(
		&auth,
		"POST",
		"/oauth2/create-client",
		&[("cookie", &cookie)],
		json_body(json!({
			"client_name": "Web app",
			"redirect_uris": ["https://app.example.com/callback"],
			"post_logout_redirect_uris": ["https://app.example.com/logged-out"],
			"token_endpoint_auth_method": "none",
		})),
	)
	.await;
	assert_eq!(created.status, 201, "{}", created.body);
	let client_id = created.body["client_id"].as_str().unwrap().to_string();
	let mut headers = HeaderMap::new();
	headers.insert("cookie", cookie.parse().unwrap());
	let update = json!({ "client_id": client_id, "update": { "enable_end_session": true, "skip_consent": true } });
	let enabled = auth
		.call("adminUpdateOAuthClient", better_auth::api::Input { body: Some(update), headers: Some(headers), ..Default::default() })
		.await
		.unwrap();
	assert!(enabled.result.is_ok(), "{:?}", enabled.result.err());

	let verifier = "a-pkce-code-verifier-that-is-long-enough-for-s256-0123456789";
	let mut url = url::Url::parse(&format!("{AUTH}/oauth2/authorize")).unwrap();
	url.query_pairs_mut()
		.append_pair("response_type", "code")
		.append_pair("client_id", &client_id)
		.append_pair("redirect_uri", "https://app.example.com/callback")
		.append_pair("scope", "openid profile offline_access")
		.append_pair("code_challenge", &challenge(verifier))
		.append_pair("code_challenge_method", "S256");
	let authorized = request(&auth, "GET", url.as_str(), &[("cookie", &cookie)], None).await;
	let code = query_param(&authorized.location(), "code").expect("skip_consent issues a code");
	let issued = token(
		&auth,
		&[
			("grant_type", "authorization_code"),
			("client_id", &client_id),
			("code", &code),
			("code_verifier", verifier),
			("redirect_uri", "https://app.example.com/callback"),
		],
	)
	.await;
	assert_eq!(issued.status, 200, "{}", issued.body);
	let id_token = issued.body["id_token"].as_str().unwrap().to_string();
	let access_token = issued.body["access_token"].as_str().unwrap().to_string();

	let mut logout = url::Url::parse(&format!("{AUTH}/oauth2/end-session")).unwrap();
	logout
		.query_pairs_mut()
		.append_pair("id_token_hint", &id_token)
		.append_pair("post_logout_redirect_uri", "https://app.example.com/logged-out")
		.append_pair("state", "bye");
	let ended = request(&auth, "GET", logout.as_str(), &[("cookie", &cookie)], None).await;
	assert_eq!(ended.status, 302, "{}", ended.body);
	assert_eq!(ended.location(), "https://app.example.com/logged-out?state=bye");

	// The session is gone, and with it the tokens issued in it.
	let session = request(&auth, "GET", "/get-session", &[("cookie", &cookie)], None).await;
	assert_eq!(session.body, Value::Null);
	let user_info = request(&auth, "GET", "/oauth2/userinfo", &[("authorization", &format!("Bearer {access_token}"))], None).await;
	assert_eq!(user_info.status, 401, "{}", user_info.body);
}

/// An authorization that sends the user to log in, who signs in with a
/// social provider: once the provider calls back, the authorization
/// resumes and the client gets its code.
#[tokio::test]
async fn an_authorization_resumes_after_a_social_sign_in() {
	let auth = server_with_social_sign_in().await;
	// A first-party native client its owner lets skip consent, so the
	// resumed authorization ends in a code.
	let owner = sign_up(&auth).await;
	let created = request(
		&auth,
		"POST",
		"/oauth2/create-client",
		&[("cookie", &owner)],
		json_body(
			json!({ "client_name": "CLI", "redirect_uris": [REGISTERED_CALLBACK], "token_endpoint_auth_method": "none", "application_type": "native" }),
		),
	)
	.await;
	assert_eq!(created.status, 201, "{}", created.body);
	let client_id = created.body["client_id"].as_str().unwrap().to_string();
	let mut headers = HeaderMap::new();
	headers.insert("cookie", owner.parse().unwrap());
	let update = json!({ "client_id": client_id, "update": { "skip_consent": true } });
	let updated = auth
		.call("adminUpdateOAuthClient", better_auth::api::Input { body: Some(update), headers: Some(headers), ..Default::default() })
		.await
		.unwrap();
	assert!(updated.result.is_ok(), "{:?}", updated.result.err());

	let verifier = "a-pkce-code-verifier-that-is-long-enough-for-s256-0123456789";
	let authorized = authorize(&auth, &client_id, "", verifier, "state-3").await;
	assert_eq!(authorized.status, 302, "{}", authorized.body);
	let login = authorized.location();
	assert!(login.starts_with("/web/login?"), "{login}");
	let oauth_query = login.split_once('?').unwrap().1;

	// The login page signs the user in with the provider, handing back the
	// signed query.
	let signed_in = request(
		&auth,
		"POST",
		"/sign-in/social",
		&[],
		json_body(json!({ "provider": "idp", "callbackURL": "/dashboard", "oauth_query": oauth_query })),
	)
	.await;
	assert_eq!(signed_in.status, 200, "{}", signed_in.body);
	let to_idp = signed_in.body["url"].as_str().unwrap().to_string();
	assert!(to_idp.starts_with(&format!("{IDP}/authorize?")), "{to_idp}");
	let state = query_param(&to_idp, "state").unwrap();
	let state_cookie: String = signed_in
		.headers
		.get_all("set-cookie")
		.iter()
		.filter_map(|v| v.to_str().ok()?.split(';').next().map(String::from))
		.collect::<Vec<_>>()
		.join("; ");

	// The provider calls back in the user's browser.
	let callback = format!("/callback/idp?code=good-code&state={state}");
	let back = request(&auth, "GET", &callback, &[("cookie", &state_cookie), ("accept", "text/html")], None).await;
	assert_eq!(back.status, 302, "{}", back.body);
	let to_client = back.location();
	assert!(to_client.starts_with(CALLBACK), "the authorization resumed to the client: {to_client}");
	assert_eq!(query_param(&to_client, "state").as_deref(), Some("state-3"));
	let code = query_param(&to_client, "code").expect("a code");
	assert!(back.headers.get_all("set-cookie").iter().any(|c| c.to_str().unwrap_or_default().contains("session_token")), "the user is signed in");

	let issued = token(
		&auth,
		&[("grant_type", "authorization_code"), ("client_id", &client_id), ("code", &code), ("code_verifier", verifier), ("redirect_uri", CALLBACK)],
	)
	.await;
	assert_eq!(issued.status, 200, "{}", issued.body);
	let user_info =
		request(&auth, "GET", "/oauth2/userinfo", &[("authorization", &format!("Bearer {}", issued.body["access_token"].as_str().unwrap()))], None)
			.await;
	assert_eq!(user_info.body["name"], "Grace Hopper", "the token is the social user's");
}
