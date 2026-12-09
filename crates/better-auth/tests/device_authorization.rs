//! The device authorization plugin natively over SQLite, end to end over
//! HTTP: a device gets a code pair, a signed-in user claims and approves the
//! user code, and the device's poll turns the code into a session once. A
//! grant adds its own request field and column and keeps its codes away
//! from the session endpoint.

use std::sync::Arc;

use better_auth::api::Ctx;
use better_auth::callback::Callback;
use better_auth::db::Record;
use better_auth::error::{ApiError, Result};
use better_auth::options::{BaseUrl, EmailAndPasswordOptions, FieldAttribute, PluginOptions};
use better_auth::plugins::device_authorization::{self, Grant, GrantAuthorization, RequestField};
use better_auth::runtime::boxed;
use better_auth::validation::{self, Issue};
use better_auth::{Auth, BetterAuth, Options};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use indexmap::IndexMap;
use serde_json::{Map, Value, json};
use tower_service::Service;

const BASE: &str = "http://localhost:3000";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

struct App;

impl Auth for App {
	type User = ();
	type Session = ();
}

async fn server(plugin: device_authorization::Options) -> (BetterAuth<App>, sqlx::SqlitePool) {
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
async fn send(
	auth: &BetterAuth<App>,
	method: &str,
	path: &str,
	cookie: Option<&str>,
	content_type: &str,
	body: String,
) -> (u16, http::HeaderMap, Value) {
	let mut req = http::Request::builder()
		.method(method)
		.uri(format!("/api/auth{path}"))
		.header("origin", BASE)
		.header("host", "localhost:3000")
		.header("content-type", content_type);
	if let Some(c) = cookie {
		req = req.header("cookie", c);
	}
	let res = auth.service().call(req.body(Full::new(Bytes::from(body))).unwrap()).await.unwrap();
	let (parts, body) = res.into_parts();
	let bytes = body.collect().await.unwrap().to_bytes();
	(parts.status.as_u16(), parts.headers, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn call(auth: &BetterAuth<App>, method: &str, path: &str, cookie: Option<&str>, body: Option<Value>) -> (u16, Value) {
	let (status, _, body) = send(auth, method, path, cookie, "application/json", body.map(|b| b.to_string()).unwrap_or_default()).await;
	(status, body)
}

/// Signs a user up; the session cookie and the user id.
async fn sign_up(auth: &BetterAuth<App>, email: &str) -> (String, String) {
	let body = json!({ "name": "Ada", "email": email, "password": "password1234" }).to_string();
	let (status, headers, body) = send(auth, "POST", "/sign-up/email", None, "application/json", body).await;
	assert_eq!(status, 200, "{body}");
	let cookie =
		headers.get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()?.split(';').next().map(String::from)).collect::<Vec<_>>().join("; ");
	(cookie, body["user"]["id"].as_str().unwrap().to_string())
}

fn poll(device_code: &Value, client_id: &str) -> Option<Value> {
	Some(json!({ "grant_type": DEVICE_GRANT, "device_code": device_code, "client_id": client_id }))
}

#[tokio::test]
async fn an_approved_device_code_becomes_a_session_once() {
	let (auth, pool) = server(device_authorization::Options::default()).await;
	let (cookie, user_id) = sign_up(&auth, "ada@example.com").await;

	let (status, headers, codes) =
		send(&auth, "POST", "/device/code", None, "application/json", json!({ "client_id": "tv", "scope": "read write" }).to_string()).await;
	assert_eq!(status, 200, "{codes}");
	assert_eq!(headers.get("cache-control").and_then(|v| v.to_str().ok()), Some("no-store"));
	let user_code = codes["user_code"].as_str().unwrap();
	assert_eq!((codes["device_code"].as_str().unwrap().len(), user_code.len()), (40, 8));
	assert_eq!((codes["expires_in"].as_i64(), codes["interval"].as_i64()), (Some(1800), Some(5)));
	assert_eq!(codes["verification_uri"], json!(format!("{BASE}/device")));
	assert_eq!(codes["verification_uri_complete"], json!(format!("{BASE}/device?user_code={user_code}")));

	// Before anyone decided, and then again too soon.
	let (status, body) = call(&auth, "POST", "/device/token", None, poll(&codes["device_code"], "tv")).await;
	assert_eq!((status, body["error"].as_str()), (400, Some("authorization_pending")), "{body}");
	let (status, body) = call(&auth, "POST", "/device/token", None, poll(&codes["device_code"], "tv")).await;
	assert_eq!((status, body["error"].as_str()), (400, Some("slow_down")), "{body}");

	// A stranger learns only the status; the signed-in user's lookup claims
	// the code, however they typed it, and sees what is asked for.
	let (status, body) = call(&auth, "GET", &format!("/device?user_code={user_code}"), None, None).await;
	assert_eq!((status, &body), (200, &json!({ "user_code": user_code, "status": "pending" })));
	let typed = format!("{}-{}", user_code[..4].to_lowercase(), &user_code[4..]);
	let (status, body) = call(&auth, "GET", &format!("/device?user_code={typed}"), Some(&cookie), None).await;
	assert_eq!(status, 200, "{body}");
	assert_eq!((body["client_id"].as_str(), body["scope"].as_str()), (Some("tv"), Some("read write")));
	let (owner,): (Option<String>,) = sqlx::query_as("SELECT userId FROM deviceCode").fetch_one(&pool).await.unwrap();
	assert_eq!(owner.as_deref(), Some(user_id.as_str()));

	// Another user cannot decide on it; its owner can.
	let (other, _) = sign_up(&auth, "eve@example.com").await;
	let (status, body) = call(&auth, "POST", "/device/approve", Some(&other), Some(json!({ "userCode": user_code }))).await;
	assert_eq!((status, body["error"].as_str()), (403, Some("access_denied")), "{body}");
	let (status, body) = call(&auth, "POST", "/device/approve", None, Some(json!({ "userCode": user_code }))).await;
	assert_eq!((status, body["error"].as_str()), (401, Some("unauthorized")), "{body}");
	let (status, body) = call(&auth, "POST", "/device/approve", Some(&cookie), Some(json!({ "userCode": user_code }))).await;
	assert_eq!((status, &body), (200, &json!({ "success": true })));

	// The poll, once the interval has passed, issues the session and uses
	// the code up.
	sqlx::query("UPDATE deviceCode SET lastPolledAt = NULL").execute(&pool).await.unwrap();
	let (status, body) = call(&auth, "POST", "/device/token", None, poll(&codes["device_code"], "another-client")).await;
	assert_eq!((status, body["error_description"].as_str()), (400, Some("Client ID mismatch")), "{body}");
	let (status, token) = call(&auth, "POST", "/device/token", None, poll(&codes["device_code"], "tv")).await;
	assert_eq!(status, 200, "{token}");
	assert_eq!((token["token_type"].as_str(), token["scope"].as_str()), (Some("Bearer"), Some("read write")));
	let (session_user,): (String,) =
		sqlx::query_as("SELECT userId FROM session WHERE token = ?").bind(token["access_token"].as_str().unwrap()).fetch_one(&pool).await.unwrap();
	assert_eq!(session_user, user_id);
	let (left,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM deviceCode").fetch_one(&pool).await.unwrap();
	assert_eq!(left, 0);
	let (status, body) = call(&auth, "POST", "/device/token", None, poll(&codes["device_code"], "tv")).await;
	assert_eq!((status, body["error"].as_str()), (400, Some("invalid_grant")), "{body}");
}

#[tokio::test]
async fn a_denied_code_ends_the_polling() {
	let (auth, pool) = server(device_authorization::Options::default()).await;
	let (cookie, _) = sign_up(&auth, "ada@example.com").await;
	let (_, codes) = call(&auth, "POST", "/device/code", None, Some(json!({ "client_id": "tv" }))).await;
	let user_code = codes["user_code"].as_str().unwrap();

	// Deciding needs a claim first: the lookup by the signed-in user.
	let (status, body) = call(&auth, "POST", "/device/deny", Some(&cookie), Some(json!({ "userCode": user_code }))).await;
	assert_eq!(status, 400, "{body}");
	assert!(body["error_description"].as_str().unwrap().starts_with("Device code has not been claimed"), "{body}");
	call(&auth, "GET", &format!("/device?user_code={user_code}"), Some(&cookie), None).await;
	let (status, _) = call(&auth, "POST", "/device/deny", Some(&cookie), Some(json!({ "userCode": user_code }))).await;
	assert_eq!(status, 200);

	let (status, body) = call(&auth, "POST", "/device/token", None, poll(&codes["device_code"], "tv")).await;
	assert_eq!((status, body["error"].as_str()), (400, Some("access_denied")), "{body}");
	let (left,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM deviceCode").fetch_one(&pool).await.unwrap();
	assert_eq!(left, 0, "a denied code is gone after the device learns of it");
}

#[tokio::test]
async fn a_bad_request_is_an_oauth_error() {
	let validate_client = Callback::new(|args| boxed(async move { Ok(json!(args[0] == json!("tv"))) }));
	let (auth, _) = server(device_authorization::Options { validate_client: Some(validate_client), ..Default::default() }).await;

	let (status, body) = call(&auth, "POST", "/device/code", None, Some(json!({ "scope": "read" }))).await;
	assert_eq!(status, 400);
	assert_eq!(
		body,
		json!({ "error": "invalid_request", "error_description": "[body.client_id] Invalid input: expected string, received undefined" })
	);
	let (status, body) = call(&auth, "POST", "/device/code", None, Some(json!({ "client_id": "radio" }))).await;
	assert_eq!((status, body["error"].as_str()), (400, Some("invalid_client")), "{body}");

	// A form names each parameter once; an empty one is as good as absent.
	let form = "application/x-www-form-urlencoded";
	let (status, _, body) = send(&auth, "POST", "/device/code", None, form, "client_id=tv&client_id=radio".into()).await;
	assert_eq!((status, body["error_description"].as_str()), (400, Some("client_id must not be repeated")), "{body}");
	let (status, _, body) = send(&auth, "POST", "/device/code", None, form, "client_id=&client_id=tv&scope=".into()).await;
	assert_eq!(status, 200, "{body}");
}

/// A grant as a token issuer would write one: its codes carry a `resource`,
/// belong to the client the grant names, and are not for `/device/token`.
struct ResourceGrant;

#[async_trait::async_trait]
impl Grant for ResourceGrant {
	fn request_schema_fields(&self) -> Vec<(String, RequestField)> {
		vec![("resource".into(), RequestField::Schema(validation::optional(validation::string())))]
	}
	async fn on_request_validation_error(&self, issues: &[Issue]) -> Result<()> {
		if issues.iter().all(|i| i.path.first().is_some_and(|p| p == "resource")) {
			let body = json!({ "error": "invalid_target", "error_description": "Invalid resource indicator" });
			return Err(ApiError::new("BAD_REQUEST", Some(body)).into());
		}
		Ok(())
	}
	fn device_code_schema_fields(&self) -> IndexMap<String, FieldAttribute> {
		serde_json::from_value(json!({ "resource": { "type": "string", "required": false } })).unwrap()
	}
	async fn authorize_request(&self, _ctx: &mut Ctx, request: &mut Map<String, Value>) -> Result<Option<GrantAuthorization>> {
		let Some(resource) = request.get("resource").cloned() else { return Ok(None) };
		// What the grant normalizes is what the plugin stores.
		request.insert("scope".into(), json!("normalized"));
		let mut device_code_fields = Record::new();
		device_code_fields.insert("resource".into(), resource);
		Ok(Some(GrantAuthorization { client_id: "grant-client".into(), device_code_fields }))
	}
	async fn assert_session_redemption(&self, _ctx: &mut Ctx, device_code: &Record) -> Result<()> {
		if device_code.get("resource").is_some_and(Value::is_string) {
			let body = json!({ "error": "invalid_grant", "error_description": "This device code is for the token endpoint." });
			return Err(ApiError::new("BAD_REQUEST", Some(body)).into());
		}
		Ok(())
	}
	async fn verification_context(&self, device_code: &Record) -> Result<Option<Map<String, Value>>> {
		let mut context = Map::new();
		context.insert("resource".into(), device_code.get("resource").cloned().unwrap_or(Value::Null));
		// The plugin's own fields are not the grant's to answer.
		context.insert("status".into(), json!("from-the-grant"));
		Ok(Some(context))
	}
}

#[tokio::test]
async fn a_grant_owns_its_part_of_the_flow() {
	let (auth, pool) = server(device_authorization::Options { grant: Some(Arc::new(ResourceGrant)), ..Default::default() }).await;
	let (cookie, _) = sign_up(&auth, "ada@example.com").await;

	let (status, body) = call(&auth, "POST", "/device/code", None, Some(json!({ "resource": 42 }))).await;
	assert_eq!((status, body["error"].as_str()), (400, Some("invalid_target")), "the grant names the error for its own field: {body}");
	let (status, body) = call(&auth, "POST", "/device/code", None, Some(json!({ "client_id": "tv" }))).await;
	assert_eq!((status, body["error"].as_str()), (400, Some("invalid_client")), "a client the grant does not know needs `validateClient`: {body}");

	let (status, codes) = call(&auth, "POST", "/device/code", None, Some(json!({ "resource": "https://api.example", "scope": "a  b" }))).await;
	assert_eq!(status, 200, "{codes}");
	let (client, resource, scope): (String, String, String) =
		sqlx::query_as("SELECT clientId, resource, scope FROM deviceCode").fetch_one(&pool).await.unwrap();
	assert_eq!((client.as_str(), resource.as_str(), scope.as_str()), ("grant-client", "https://api.example", "normalized"));

	let user_code = codes["user_code"].as_str().unwrap();
	let (_, body) = call(&auth, "GET", &format!("/device?user_code={user_code}"), Some(&cookie), None).await;
	assert_eq!((body["resource"].as_str(), body["status"].as_str()), (Some("https://api.example"), Some("pending")), "{body}");
	call(&auth, "POST", "/device/approve", Some(&cookie), Some(json!({ "userCode": user_code }))).await;
	let (status, body) = call(&auth, "POST", "/device/token", None, poll(&codes["device_code"], "grant-client")).await;
	assert_eq!((status, body["error"].as_str()), (400, Some("invalid_grant")), "{body}");
	let (left,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM deviceCode").fetch_one(&pool).await.unwrap();
	assert_eq!(left, 1, "the refused code is still there for the grant's own endpoint");
}

/// The plugin as a JavaScript host hands it over runs whole in Rust: every
/// endpoint of its JavaScript side has a native one, so none is borrowed.
#[test]
fn a_host_plugin_object_needs_none_of_its_javascript() {
	let host_function = |_| Callback::new(|_| boxed(async { Ok(Value::Null) }));
	let endpoint = |path: &str, method: &str| json!({ "$endpoint": { "handler": { "$fn": 1 }, "path": path, "options": { "method": method } } });
	let plugin: PluginOptions = better_auth::callback::with_resolver(host_function, || {
		serde_json::from_value(json!({
			"id": "device-authorization",
			"options": { "expiresIn": "30m", "interval": "5s", "deviceCodeLength": 40, "userCodeLength": 8 },
			"endpoints": {
				"deviceCode": endpoint("/device/code", "POST"),
				"deviceToken": endpoint("/device/token", "POST"),
				"deviceVerify": endpoint("/device", "GET"),
				"deviceApprove": endpoint("/device/approve", "POST"),
				"deviceDeny": endpoint("/device/deny", "POST"),
			},
		}))
		.unwrap()
	});
	let built = better_auth::plugins::build(&Options { plugins: vec![plugin], ..Default::default() });
	assert_eq!(better_auth::plugins::complete(&built), vec!["device-authorization"]);
	assert_eq!(built.len(), 1, "no plugin of borrowed JavaScript endpoints stands beside the native one");
}
