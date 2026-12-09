//! The provider natively over SQLite and HTTP: registering clients the way
//! an MCP client and a signed-in user do, managing them, the discovery
//! documents, and a database the TypeScript server created.

use std::sync::Arc;

use better_auth::api::{Input, Reply};
use better_auth::db::Adapter;
use better_auth::db::sql::SqlAdapter;
use better_auth::db::sql::sqlx::SqlxExecutor;
use better_auth::endpoints::SignUpEmail;
use better_auth::options::{BaseUrl, EmailAndPasswordOptions};
use better_auth::runtime::boxed;
use better_auth::{Auth, BetterAuth, Callback, HttpRequest, Options};
use better_auth_oauth_provider as oauth;
use bytes::Bytes;
use http::HeaderMap;
use http_body_util::{BodyExt, Full};
use serde_json::{Value, json};
use tower_service::Service;

const BASE: &str = "http://localhost:3000";

struct App;

impl Auth for App {
	type User = ();
	type Session = ();
}

fn options() -> Options {
	Options {
		base_url: Some(BaseUrl::Static(BASE.into())),
		secret: Some("a-test-secret-that-is-long-enough-for-better-auth".into()),
		email_and_password: EmailAndPasswordOptions { enabled: true, ..Default::default() },
		..Default::default()
	}
}

fn strings(values: &[&str]) -> Option<Vec<String>> {
	Some(values.iter().map(|v| v.to_string()).collect())
}

/// The provider as an MCP server configures it: open registration, the
/// application type inferred from the redirect URIs.
fn mcp() -> oauth::Options {
	oauth::Options {
		login_page: "/web/login".into(),
		consent_page: "/web/consent".into(),
		scopes: strings(&["openid", "profile", "offline_access", "mcp:tools"]),
		allow_dynamic_client_registration: true,
		allow_unauthenticated_client_registration: true,
		client_registration_default_application_type: Some("infer".into()),
		grant_types: strings(&["authorization_code", "refresh_token"]),
		..Default::default()
	}
}

async fn server(plugin: oauth::Options) -> (BetterAuth<App>, sqlx::SqlitePool) {
	let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
	let auth = BetterAuth::builder(options(), App)
		.database(pool.clone())
		.plugin(better_auth::plugins::jwt::Options::default())
		.plugin(plugin)
		.build()
		.await
		.unwrap();
	auth.migrate().await.unwrap();
	(auth, pool)
}

/// One request through the tower service: status, headers and JSON body.
async fn call(auth: &BetterAuth<App>, method: &str, path: &str, headers: &[(&str, &str)], body: Option<Value>) -> (u16, HeaderMap, Value) {
	let mut req = http::Request::builder()
		.method(method)
		.uri(path)
		.header("origin", BASE)
		.header("host", "localhost:3000")
		.header("content-type", "application/json");
	for (name, value) in headers {
		req = req.header(*name, *value);
	}
	let body = body.map(|b| b.to_string()).unwrap_or_default();
	let res = auth.service().call(req.body(Full::new(Bytes::from(body))).unwrap()).await.unwrap();
	let (parts, body) = res.into_parts();
	let bytes = body.collect().await.unwrap().to_bytes();
	(parts.status.as_u16(), parts.headers, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn post(auth: &BetterAuth<App>, path: &str, cookie: Option<&str>, body: Value) -> (u16, HeaderMap, Value) {
	let headers: Vec<(&str, &str)> = cookie.map(|c| ("cookie", c)).into_iter().collect();
	call(auth, "POST", &format!("/api/auth{path}"), &headers, Some(body)).await
}

async fn get(auth: &BetterAuth<App>, path: &str, cookie: &str) -> (u16, Value) {
	let (status, _, body) = call(auth, "GET", &format!("/api/auth{path}"), &[("cookie", cookie)], None).await;
	(status, body)
}

/// A new user's session cookie.
async fn sign_up(auth: &BetterAuth<App>, name: &str) -> String {
	let email = format!("{}@example.com", name.to_lowercase());
	let res = auth.api().sign_up_email(SignUpEmail::new(name, email, "password1234")).with_response().await.unwrap();
	res.headers.get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()?.split(';').next().map(String::from)).collect::<Vec<_>>().join("; ")
}

/// A server-only endpoint, as `auth.api` calls it.
async fn server_call(auth: &BetterAuth<App>, key: &str, cookie: &str, body: Value) -> Result<Value, (u16, Value)> {
	let mut headers = HeaderMap::new();
	headers.insert("cookie", cookie.parse().unwrap());
	let input = Input { body: Some(body), headers: Some(headers), ..Default::default() };
	match auth.call(key, input).await.unwrap().result {
		Ok(Reply::Json(value)) => Ok(value),
		Ok(Reply::Response(r)) => Ok(serde_json::from_slice(&r.body).unwrap_or(Value::Null)),
		Err(e) => Err((e.status_code(), e.body.unwrap_or(Value::Null))),
	}
}

#[tokio::test]
async fn an_mcp_client_registers_itself_without_credentials() {
	let (auth, _) = server(mcp()).await;
	// A desktop client: a loopback redirect, no secret. `infer` makes it
	// native, and it gets every scope a registered client may hold.
	let (status, headers, client) = post(
		&auth,
		"/oauth2/register",
		None,
		json!({ "client_name": "Desktop", "redirect_uris": ["http://127.0.0.1:33418/callback"], "token_endpoint_auth_method": "none" }),
	)
	.await;
	assert_eq!(status, 201, "{client}");
	assert_eq!(headers.get("cache-control").unwrap(), "no-store");
	assert_eq!(client["application_type"], "native");
	assert_eq!(client["token_endpoint_auth_method"], "none");
	assert_eq!(client["grant_types"], json!(["authorization_code"]));
	assert_eq!(client["response_types"], json!(["code"]));
	assert_eq!(client["scope"], "openid profile offline_access mcp:tools");
	assert_eq!(client.get("client_secret"), None);
	assert_eq!(client.get("user_id"), None);
	assert_eq!(client["client_id"].as_str().unwrap().len(), 32);

	// A custom scheme with a host, as Cursor registers.
	let (status, _, client) = post(
		&auth,
		"/oauth2/register",
		None,
		json!({ "redirect_uris": ["cursor://anysphere.cursor-mcp/oauth/callback"], "token_endpoint_auth_method": "none" }),
	)
	.await;
	assert_eq!((status, &client["application_type"]), (201, &json!("native")), "{client}");

	// An https redirect makes a web client. The grants a connector asks for
	// everywhere are cut to the ones this server issues.
	let (status, _, client) = post(
		&auth,
		"/oauth2/register",
		None,
		json!({ "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"], "token_endpoint_auth_method": "none", "grant_types": ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code"] }),
	)
	.await;
	assert_eq!(status, 201, "{client}");
	assert_eq!(client["application_type"], "web");
	assert_eq!(client["grant_types"], json!(["authorization_code", "refresh_token"]));

	// Without credentials a client gets no secret to keep, and cannot act
	// for itself.
	let (status, _, error) =
		post(&auth, "/oauth2/register", None, json!({ "redirect_uris": ["https://rp.example.com/cb"], "grant_types": ["client_credentials"] })).await;
	assert_eq!((status, &error["error"]), (400, &json!("invalid_client_metadata")), "{error}");
}

#[tokio::test]
async fn registration_refuses_what_upstream_refuses() {
	let (auth, _) = server(oauth::Options { allow_unauthenticated_client_registration: false, ..mcp() }).await;
	let web = json!({ "redirect_uris": ["https://rp.example.com/callback"] });

	// No credentials: a bare Bearer challenge a browser client can read.
	let (status, headers, body) = post(&auth, "/oauth2/register", None, web.clone()).await;
	assert_eq!(status, 401);
	assert_eq!(body, json!({ "error_description": "Authentication required for client registration" }));
	assert_eq!(headers.get("www-authenticate").unwrap(), "Bearer");
	assert_eq!(headers.get("access-control-expose-headers").unwrap(), "WWW-Authenticate");

	let cookie = sign_up(&auth, "Ada").await;
	let refused = |body: Value| {
		let auth = &auth;
		let cookie = cookie.clone();
		async move {
			let (status, _, error) = post(auth, "/oauth2/register", Some(&cookie), body).await;
			(status, error["error"].as_str().unwrap_or_default().to_string(), error["error_description"].as_str().unwrap_or_default().to_string())
		}
	};
	let (status, error, description) = refused(json!({ "redirect_uris": ["http://rp.example.com/callback"], "application_type": "web" })).await;
	assert_eq!((status, error.as_str()), (400, "invalid_redirect_uri"));
	assert_eq!(description, "web clients require https redirect URIs on non-loopback hosts: http://rp.example.com/callback");
	let (status, error, description) = refused(json!({ "redirect_uris": ["https://rp.example.com/callback"], "skip_consent": true })).await;
	assert_eq!((status, error.as_str(), description.as_str()), (400, "invalid_client_metadata", "skip_consent must be a never"));
	let (status, error, description) = refused(json!({ "redirect_uris": ["https://rp.example.com/cb#frag"] })).await;
	assert_eq!((status, error.as_str()), (400, "invalid_redirect_uri"));
	assert_eq!(description, "redirect_uris.0: Redirect URI must not contain a fragment component");
	let (status, error, _) = refused(json!({ "redirect_uris": ["https://rp.example.com/cb"], "scope": "openid admin" })).await;
	assert_eq!((status, error.as_str()), (400, "invalid_scope"));
	let (status, error, description) =
		refused(json!({ "grant_types": ["client_credentials"], "token_endpoint_auth_method": "private_key_jwt" })).await;
	assert_eq!(
		(status, error.as_str(), description.as_str()),
		(400, "invalid_client_metadata", "no mutually supported grant_type among client_credentials")
	);

	// With a session the client is the user's, and confidential by default.
	let (status, _, client) = post(&auth, "/oauth2/register", Some(&cookie), web).await;
	assert_eq!(status, 201, "{client}");
	assert_eq!(client["token_endpoint_auth_method"], "client_secret_basic");
	assert_eq!(client["client_secret_expires_at"], 0);
	assert!(client["client_secret"].as_str().is_some_and(|s| s.len() == 32));
	assert!(client["user_id"].is_string());
}

#[tokio::test]
async fn an_initial_access_token_authorizes_registration_for_its_owner() {
	let validate = Callback::new(|args| {
		let token = args[0]["initialAccessToken"].as_str().unwrap_or_default().to_string();
		boxed(async move { Ok(if token == "let-me-in" { json!({ "referenceId": "org-1" }) } else { json!(false) }) })
	});
	let plugin = oauth::Options { allow_unauthenticated_client_registration: false, validate_initial_access_token: Some(validate), ..mcp() };
	let (auth, _) = server(plugin).await;
	let body = Some(json!({ "redirect_uris": ["https://rp.example.com/callback"] }));

	let (status, _, client) = call(&auth, "POST", "/api/auth/oauth2/register", &[("authorization", "Bearer let-me-in")], body.clone()).await;
	assert_eq!(status, 201, "{client}");
	assert_eq!(client["reference_id"], "org-1");

	let (status, headers, error) = call(&auth, "POST", "/api/auth/oauth2/register", &[("authorization", "Bearer guess")], body.clone()).await;
	assert_eq!((status, &error["error"]), (401, &json!("invalid_token")));
	assert_eq!(headers.get("www-authenticate").unwrap(), "Bearer error=\"invalid_token\"");
	let (status, _, error) = call(&auth, "POST", "/api/auth/oauth2/register", &[("authorization", "Bearer two parts")], body).await;
	assert_eq!((status, &error["error"]), (400, &json!("invalid_request")));
}

#[tokio::test]
async fn a_user_manages_their_clients() {
	let (auth, _) = server(mcp()).await;
	let ada = sign_up(&auth, "Ada").await;
	let grace = sign_up(&auth, "Grace").await;

	let (status, _, created) = post(
		&auth,
		"/oauth2/create-client",
		Some(&ada),
		json!({ "client_name": "Notes", "redirect_uris": ["https://notes.example.com/cb"], "metadata": { "ignored": true } }),
	)
	.await;
	assert_eq!(status, 201, "{created}");
	let client_id = created["client_id"].as_str().unwrap().to_string();
	let secret = created["client_secret"].as_str().unwrap().to_string();
	// A managed client keeps the scope it asked for: none, so none.
	assert_eq!(created.get("scope"), None);

	let (status, read) = get(&auth, &format!("/oauth2/get-client?client_id={client_id}"), &ada).await;
	assert_eq!((status, &read["client_name"]), (200, &json!("Notes")));
	assert_eq!(read.get("client_secret"), None, "a stored secret never leaves the server");
	let (status, _) = get(&auth, &format!("/oauth2/get-client?client_id={client_id}"), &grace).await;
	assert_eq!(status, 401);
	let (status, public) = get(&auth, &format!("/oauth2/public-client?client_id={client_id}"), &grace).await;
	assert_eq!((status, public), (200, json!({ "client_id": client_id, "client_name": "Notes", "redirect_uris": [] })));

	let (status, list) = get(&auth, "/oauth2/get-clients", &ada).await;
	assert_eq!((status, list.as_array().map(Vec::len)), (200, Some(1)));
	let (_, list) = get(&auth, "/oauth2/get-clients", &grace).await;
	assert_eq!(list, json!([]));

	let (status, _, updated) = post(
		&auth,
		"/oauth2/update-client",
		Some(&ada),
		json!({ "client_id": client_id, "update": { "client_name": "Notes 2", "redirect_uris": ["https://notes.example.com/v2"] } }),
	)
	.await;
	assert_eq!(status, 200, "{updated}");
	assert_eq!((&updated["client_name"], &updated["redirect_uris"]), (&json!("Notes 2"), &json!(["https://notes.example.com/v2"])));
	let (status, _, error) = post(
		&auth,
		"/oauth2/update-client",
		Some(&ada),
		json!({ "client_id": client_id, "update": { "redirect_uris": ["http://evil.example.com/cb"] } }),
	)
	.await;
	assert_eq!((status, &error["error"]), (400, &json!("invalid_redirect_uri")));

	let (status, _, rotated) = post(&auth, "/oauth2/client/rotate-secret", Some(&ada), json!({ "client_id": client_id })).await;
	assert_eq!(status, 200, "{rotated}");
	assert_ne!(rotated["client_secret"].as_str().unwrap(), secret);

	let (status, _, _) = post(&auth, "/oauth2/delete-client", Some(&grace), json!({ "client_id": client_id })).await;
	assert_eq!(status, 401);
	let (status, _, _) = post(&auth, "/oauth2/delete-client", Some(&ada), json!({ "client_id": client_id })).await;
	assert_eq!(status, 200);
	let (status, error) = get(&auth, &format!("/oauth2/get-client?client_id={client_id}"), &ada).await;
	assert_eq!((status, error), (404, json!({ "error_description": "client not found", "error": "not_found" })));
}

#[tokio::test]
async fn an_administrator_links_clients_to_resources() {
	let resource = "https://mcp.example.com/mcp";
	let plugin = oauth::Options {
		resources: vec![oauth::ResourceInput::Identifier(resource.into())],
		client_registration_default_resources: strings(&[resource]),
		..mcp()
	};
	let (auth, _) = server(plugin).await;
	let ada = sign_up(&auth, "Ada").await;

	// The table did not exist yet when the plugin started, so the first
	// lookup seeds the configured resource; registration links the default.
	let (status, _, client) =
		post(&auth, "/oauth2/register", None, json!({ "redirect_uris": ["http://localhost:8765/cb"], "token_endpoint_auth_method": "none" })).await;
	assert_eq!((status, &client["resources"]), (201, &json!([resource])), "{client}");
	let rows = server_call(&auth, "adminListOAuthResources", &ada, json!({})).await.unwrap();
	assert_eq!(rows[0]["identifier"], resource);
	assert_eq!((&rows[0]["name"], &rows[0]["policyVersion"], &rows[0]["disabled"]), (&json!(resource), &json!(1), &json!(false)));
	let (status, _, error) =
		post(&auth, "/oauth2/register", None, json!({ "redirect_uris": ["http://localhost:8765/cb"], "resources": ["https://other.example.com"] }))
			.await;
	assert_eq!((status, &error["error"]), (400, &json!("invalid_target")));

	let created = server_call(&auth, "adminCreateOAuthResource", &ada, json!({ "identifier": "https://api.example.com", "accessTokenTtl": 300 }))
		.await
		.unwrap();
	assert_eq!((&created["name"], &created["accessTokenTtl"]), (&json!("https://api.example.com"), &json!(300)));
	let duplicate = server_call(&auth, "adminCreateOAuthResource", &ada, json!({ "identifier": "https://api.example.com" })).await.unwrap_err();
	assert_eq!(duplicate, (400, json!({ "error": "invalid_request", "error_description": "resource https://api.example.com already exists" })));
	let invalid = server_call(&auth, "adminCreateOAuthResource", &ada, json!({ "identifier": "not a uri" })).await.unwrap_err();
	assert_eq!((invalid.0, &invalid.1["error"]), (400, &json!("invalid_target")));

	let client = server_call(
		&auth,
		"adminCreateOAuthClient",
		&ada,
		json!({ "redirect_uris": ["https://rp.example.com/cb"], "resources": ["https://api.example.com"] }),
	)
	.await
	.unwrap();
	assert_eq!(client["resources"], json!([resource, "https://api.example.com"]));
	assert_eq!(client["client_credentials_scopes"], json!([]));

	// Over HTTP an identifier arrives percent-encoded in the path.
	let mut input = Input { headers: Some(HeaderMap::new()), ..Default::default() };
	input.headers.as_mut().unwrap().insert("cookie", ada.parse().unwrap());
	input.params.insert("identifier".into(), json!("https%3A%2F%2Fapi.example.com"));
	input.body = Some(json!({ "disabled": true }));
	let updated = match auth.call("adminUpdateOAuthResource", input).await.unwrap().result {
		Ok(Reply::Json(v)) => v,
		other => panic!("{other:?}"),
	};
	assert_eq!((&updated["disabled"], &updated["accessTokenTtl"]), (&json!(true), &json!(300)));
}

#[tokio::test]
async fn the_discovery_documents_describe_the_server() {
	let (auth, _) = server(mcp()).await;
	// RFC 8414 puts the issuer's path after the well-known segment, outside
	// the base path: the router answers it before routing.
	let request =
		|method: &str, path: &str| HttpRequest { method: method.into(), url: format!("{BASE}{path}"), headers: HeaderMap::new(), body: vec![] };
	let res = auth.handle(request("GET", "/.well-known/oauth-authorization-server/api/auth")).await.unwrap();
	let document: Value = serde_json::from_slice(&res.body).unwrap();
	assert_eq!(res.status, 200, "{document}");
	assert_eq!(res.headers.get("cache-control").unwrap(), "public, max-age=15, stale-while-revalidate=15, stale-if-error=86400");
	let head = auth.handle(request("HEAD", "/.well-known/oauth-authorization-server/api/auth")).await.unwrap();
	assert_eq!((head.status, head.body.len()), (200, 0));
	// An application mounting the server under its base path serves the
	// root document itself.
	let root = oauth::oauth_provider_auth_server_metadata(&auth, None).await.unwrap();
	assert_eq!(serde_json::from_slice::<Value>(&root.body).unwrap(), document);
	assert_eq!(document["issuer"], "http://localhost:3000/api/auth");
	assert_eq!(document["registration_endpoint"], "http://localhost:3000/api/auth/oauth2/register");
	assert_eq!(document["jwks_uri"], "http://localhost:3000/api/auth/jwks");
	assert_eq!(document["token_endpoint_auth_methods_supported"], json!(["none", "client_secret_basic", "client_secret_post", "private_key_jwt"]));
	assert_eq!(document["grant_types_supported"], json!(["authorization_code", "refresh_token"]));
	assert_eq!(document["scopes_supported"], json!(["openid", "profile", "offline_access", "mcp:tools"]));
	// With `openid` the document is the OpenID configuration.
	assert_eq!(
		document["claims_supported"],
		json!(["sub", "iss", "aud", "exp", "iat", "sid", "scope", "azp", "name", "picture", "given_name", "family_name"])
	);
	assert_eq!(document["userinfo_endpoint"], "http://localhost:3000/api/auth/oauth2/userinfo");

	let (status, _, same) = call(&auth, "GET", "/api/auth/.well-known/oauth-authorization-server", &[], None).await;
	assert_eq!((status, &same), (200, &document));
	let (status, _, openid) = call(&auth, "GET", "/api/auth/.well-known/openid-configuration", &[], None).await;
	assert_eq!((status, &openid["issuer"]), (200, &document["issuer"]));
	let (status, headers, _) = call(&auth, "POST", "/api/auth/.well-known/openid-configuration", &[], None).await;
	assert_eq!((status, headers.get("allow").unwrap().to_str().unwrap()), (405, "GET, HEAD"));

	// A protected resource on this server names it as its authorization
	// server, and advertises only resource scopes.
	let overrides = |v: Value| v.as_object().cloned().unwrap();
	let resource = oauth::protected_resource_metadata(
		auth.context(),
		overrides(json!({ "resource": "https://mcp.example.com/mcp", "scopes_supported": ["mcp:tools"] })),
		None,
	)
	.unwrap();
	assert_eq!(resource["authorization_servers"], json!(["http://localhost:3000/api/auth"]));
	assert_eq!(resource["scopes_supported"], json!(["mcp:tools"]));
	let refused = oauth::protected_resource_metadata(auth.context(), overrides(json!({ "scopes_supported": ["openid"] })), None).unwrap_err();
	assert_eq!(refused.to_string(), "BetterAuthError: Only the Auth Server should utilize the openid scope");
}

/// The tables as upstream's migration (kysely on SQLite) creates them for
/// `jwt()` and `oauthProvider()`.
const TYPESCRIPT_MIGRATION: [&str; 31] = [
	r#"create table "user" ("id" text not null primary key, "name" text not null, "email" text not null unique, "emailVerified" integer not null, "image" text, "createdAt" date not null, "updatedAt" date not null)"#,
	r#"create table "session" ("id" text not null primary key, "expiresAt" date not null, "token" text not null unique, "createdAt" date not null, "updatedAt" date not null, "ipAddress" text, "userAgent" text, "userId" text not null references "user" ("id") on delete cascade)"#,
	r#"create table "account" ("id" text not null primary key, "accountId" text not null, "providerId" text not null, "userId" text not null references "user" ("id") on delete cascade, "accessToken" text, "refreshToken" text, "idToken" text, "accessTokenExpiresAt" date, "refreshTokenExpiresAt" date, "scope" text, "password" text, "createdAt" date not null, "updatedAt" date not null)"#,
	r#"create table "verification" ("id" text not null primary key, "identifier" text not null, "value" text not null, "expiresAt" date not null, "createdAt" date not null, "updatedAt" date not null)"#,
	r#"create table "jwks" ("id" text not null primary key, "publicKey" text not null, "privateKey" text not null, "createdAt" date not null, "expiresAt" date, "alg" text, "crv" text)"#,
	r#"create table "oauthClient" ("id" text not null primary key, "clientId" text not null unique, "clientSecret" text, "clientDiscoveryId" text, "disabled" integer, "skipConsent" integer, "enableEndSession" integer, "subjectType" text, "scopes" text, "clientCredentialsScopes" text, "userId" text references "user" ("id") on delete cascade, "createdAt" date, "updatedAt" date, "name" text, "uri" text, "icon" text, "contacts" text, "tos" text, "policy" text, "softwareId" text, "softwareVersion" text, "softwareStatement" text, "redirectUris" text not null, "postLogoutRedirectUris" text, "backchannelLogoutUri" text, "backchannelLogoutSessionRequired" integer, "tokenEndpointAuthMethod" text, "applicationType" text, "jwks" text, "jwksUri" text, "grantTypes" text, "responseTypes" text, "requirePKCE" integer, "dpopBoundAccessTokens" integer, "referenceId" text, "metadata" text)"#,
	r#"create table "oauthResource" ("id" text not null primary key, "identifier" text not null unique, "name" text not null, "accessTokenTtl" integer, "refreshTokenTtl" integer, "signingAlgorithm" text, "signingKeyId" text, "allowedScopes" text, "customClaims" text, "dpopBoundAccessTokensRequired" integer, "disabled" integer, "createdAt" date, "updatedAt" date, "policyVersion" integer, "metadata" text)"#,
	r#"create table "oauthClientResource" ("id" text not null primary key, "clientId" text not null references "oauthClient" ("clientId") on delete cascade, "resourceId" text not null references "oauthResource" ("identifier") on delete cascade, "metadata" text, "createdAt" date)"#,
	r#"create table "oauthRefreshToken" ("id" text not null primary key, "token" text not null unique, "clientId" text not null references "oauthClient" ("clientId") on delete cascade, "sessionId" text references "session" ("id") on delete set null, "userId" text not null references "user" ("id") on delete cascade, "referenceId" text, "authorizationCodeId" text, "resources" text, "requestedUserInfoClaims" text, "expiresAt" date not null, "createdAt" date not null, "revoked" date, "rotatedAt" date, "rotationReplayResponse" text, "rotationReplayExpiresAt" date, "authTime" date, "confirmation" text, "scopes" text not null)"#,
	r#"create table "oauthAccessToken" ("id" text not null primary key, "token" text not null unique, "clientId" text not null references "oauthClient" ("clientId") on delete cascade, "sessionId" text references "session" ("id") on delete set null, "userId" text references "user" ("id") on delete cascade, "referenceId" text, "authorizationCodeId" text, "resources" text, "requestedUserInfoClaims" text, "refreshId" text references "oauthRefreshToken" ("id") on delete cascade, "expiresAt" date not null, "createdAt" date not null, "revoked" date, "confirmation" text, "scopes" text not null)"#,
	r#"create table "oauthConsent" ("id" text not null primary key, "clientId" text not null references "oauthClient" ("clientId") on delete cascade, "userId" text references "user" ("id") on delete cascade, "referenceId" text, "resources" text, "requestedUserInfoClaims" text, "scopes" text not null, "createdAt" date not null, "updatedAt" date not null)"#,
	r#"create table "oauthClientAssertion" ("id" text not null primary key, "expiresAt" date not null)"#,
	r#"create index "session_userId_idx" on "session" ("userId")"#,
	r#"create index "account_userId_idx" on "account" ("userId")"#,
	r#"create index "verification_identifier_idx" on "verification" ("identifier")"#,
	r#"create index "oauthClient_userId_idx" on "oauthClient" ("userId")"#,
	r#"create index "oauthClientResource_clientId_idx" on "oauthClientResource" ("clientId")"#,
	r#"create index "oauthClientResource_resourceId_idx" on "oauthClientResource" ("resourceId")"#,
	r#"create index "oauthRefreshToken_clientId_idx" on "oauthRefreshToken" ("clientId")"#,
	r#"create index "oauthRefreshToken_sessionId_idx" on "oauthRefreshToken" ("sessionId")"#,
	r#"create index "oauthRefreshToken_userId_idx" on "oauthRefreshToken" ("userId")"#,
	r#"create index "oauthRefreshToken_authorizationCodeId_idx" on "oauthRefreshToken" ("authorizationCodeId")"#,
	r#"create index "oauthAccessToken_clientId_idx" on "oauthAccessToken" ("clientId")"#,
	r#"create index "oauthAccessToken_sessionId_idx" on "oauthAccessToken" ("sessionId")"#,
	r#"create index "oauthAccessToken_userId_idx" on "oauthAccessToken" ("userId")"#,
	r#"create index "oauthAccessToken_authorizationCodeId_idx" on "oauthAccessToken" ("authorizationCodeId")"#,
	r#"create index "oauthAccessToken_refreshId_idx" on "oauthAccessToken" ("refreshId")"#,
	r#"create index "oauthConsent_clientId_idx" on "oauthConsent" ("clientId")"#,
	r#"create index "oauthConsent_userId_idx" on "oauthConsent" ("userId")"#,
	r#"create unique index "oauthClientResource_clientId_resourceId_uidx" on "oauthClientResource" ("clientId", "resourceId")"#,
	r#"insert into "oauthClient" ("id", "clientId", "clientSecret", "disabled", "scopes", "clientCredentialsScopes", "redirectUris", "tokenEndpointAuthMethod", "grantTypes", "responseTypes", "applicationType", "createdAt", "updatedAt", "name", "dpopBoundAccessTokens") values ('ts-client', 'tsClientId', null, 0, '["openid","mcp:tools"]', '[]', '["http://127.0.0.1:4000/cb"]', 'none', '["authorization_code"]', '["code"]', 'native', '2026-01-02T03:04:05.000Z', '2026-01-02T03:04:05.000Z', 'From TypeScript', 0)"#,
];

/// How SQLite holds the plugin's tables: columns, indexes, foreign keys.
async fn shape(pool: &sqlx::SqlitePool) -> Vec<String> {
	let mut shape = vec![];
	for table in
		["oauthClient", "oauthResource", "oauthClientResource", "oauthRefreshToken", "oauthAccessToken", "oauthConsent", "oauthClientAssertion"]
	{
		for query in [
			"SELECT ?1 || '.' || name || ' ' || type || ' notnull=' || \"notnull\" || ' pk=' || pk || ' default=' || coalesce(dflt_value, 'none') FROM pragma_table_info(?1) ORDER BY name",
			"SELECT ?1 || ' ' || l.name || ' unique=' || l.\"unique\" || ' on ' || i.name FROM pragma_index_list(?1) l, pragma_index_info(l.name) i ORDER BY l.name, i.seqno",
			"SELECT ?1 || '.' || \"from\" || ' -> ' || \"table\" || '.' || \"to\" || ' on delete ' || on_delete FROM pragma_foreign_key_list(?1) ORDER BY \"from\"",
		] {
			shape.extend(sqlx::query_scalar::<_, String>(query).bind(table).fetch_all(pool).await.unwrap());
		}
	}
	shape
}

#[tokio::test]
async fn a_database_the_typescript_server_made_opens_unchanged() {
	let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
	for statement in TYPESCRIPT_MIGRATION {
		sqlx::query(statement).execute(&pool).await.unwrap();
	}
	let mut options = options();
	options.plugins.push(better_auth::plugins::jwt::Options::default().into());
	options.plugins.push(mcp().into());
	let adapter = SqlAdapter::new(Arc::new(SqlxExecutor::new(pool.clone())), &options);
	assert_eq!(adapter.migration_sql().await.unwrap(), Vec::<String>::new());
	adapter.check_schema().await.unwrap();

	// The server reads the TypeScript server's client, and registers its own
	// in the same table.
	let adapter: Arc<dyn Adapter> = Arc::new(adapter);
	let auth = BetterAuth::builder(options, App).database(adapter).build().await.unwrap();
	let ada = sign_up(&auth, "Ada").await;
	let (status, public) = get(&auth, "/oauth2/public-client?client_id=tsClientId", &ada).await;
	assert_eq!((status, &public["client_name"]), (200, &json!("From TypeScript")));
	let (status, _, client) =
		post(&auth, "/oauth2/register", None, json!({ "redirect_uris": ["http://127.0.0.1:4000/cb"], "token_endpoint_auth_method": "none" })).await;
	assert_eq!(status, 201, "{client}");

	// And the tables this crate's own migration creates are the same tables.
	let (_, migrated) = server(mcp()).await;
	assert_eq!(shape(&migrated).await, shape(&pool).await);
}

#[tokio::test]
async fn the_tables_take_the_names_the_options_give_them() {
	let mut schema = indexmap::IndexMap::new();
	let renamed = |model: &str, fields: &[(&str, &str)]| better_auth::options::TableOptions {
		model_name: Some(model.into()),
		fields: fields.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
		..Default::default()
	};
	schema.insert("oauthClient".to_string(), renamed("oauth_clients", &[("clientId", "client_id")]));
	schema.insert("oauthClientResource".to_string(), renamed("oauth_client_resources", &[]));
	let resource = "https://mcp.example.com/mcp";
	let plugin = oauth::Options {
		schema,
		resources: vec![oauth::ResourceInput::Identifier(resource.into())],
		client_registration_default_resources: strings(&[resource]),
		..mcp()
	};
	let (auth, pool) = server(plugin).await;
	let (status, _, client) =
		post(&auth, "/oauth2/register", None, json!({ "redirect_uris": ["http://127.0.0.1:9/cb"], "token_endpoint_auth_method": "none" })).await;
	assert_eq!((status, &client["resources"]), (201, &json!([resource])), "{client}");
	let stored: String = sqlx::query_scalar("SELECT client_id FROM oauth_clients").fetch_one(&pool).await.unwrap();
	assert_eq!(stored, client["client_id"].as_str().unwrap());
	let links: i64 = sqlx::query_scalar("SELECT count(*) FROM oauth_client_resources").fetch_one(&pool).await.unwrap();
	assert_eq!(links, 1);
}
