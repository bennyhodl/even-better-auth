//! The open-api plugin natively over SQLite, end to end over HTTP: the
//! document describes the server's endpoints and models, and the reference
//! page renders it.

use better_auth::options::{BaseUrl, EmailAndPasswordOptions};
use better_auth::plugins::{jwt, open_api};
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

async fn server(plugin: open_api::Options) -> BetterAuth<App> {
	let options = Options {
		base_url: Some(BaseUrl::Static(BASE.into())),
		secret: Some("a-test-secret-that-is-long-enough-for-better-auth".into()),
		email_and_password: EmailAndPasswordOptions { enabled: true, ..Default::default() },
		..Default::default()
	};
	let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
	let auth = BetterAuth::builder(options, App).database(pool).plugin(plugin).plugin(jwt::Options::default()).build().await.unwrap();
	auth.migrate().await.unwrap();
	auth
}

/// One `GET` through the tower service: status, content type and body.
async fn get(auth: &BetterAuth<App>, path: &str) -> (u16, String, String) {
	let req = http::Request::builder().method("GET").uri(format!("/api/auth{path}")).header("host", "localhost:3000");
	let res = auth.service().call(req.body(Full::new(Bytes::new())).unwrap()).await.unwrap();
	let (parts, body) = res.into_parts();
	let content_type = parts.headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
	let bytes = body.collect().await.unwrap().to_bytes();
	(parts.status.as_u16(), content_type, String::from_utf8(bytes.to_vec()).unwrap())
}

#[tokio::test]
async fn the_document_describes_the_endpoints_and_models() {
	let auth = server(open_api::Options::default()).await;
	let (status, content_type, body) = get(&auth, "/open-api/generate-schema").await;
	assert_eq!((status, content_type.as_str()), (200, "application/json"), "{body}");
	let document: Value = serde_json::from_str(&body).unwrap();
	assert_eq!(document["openapi"], "3.1.1");
	assert_eq!(document["servers"], json!([{ "url": format!("{BASE}/api/auth") }]));

	// A core endpoint: its request body from the schema, its responses from
	// upstream's metadata.
	let sign_in = &document["paths"]["/sign-in/email"]["post"];
	assert_eq!(sign_in["operationId"], "signInEmail");
	assert_eq!(sign_in["tags"], json!(["Default"]));
	let request_body = &sign_in["requestBody"];
	assert_eq!(request_body["required"], true);
	let schema = &request_body["content"]["application/json"]["schema"];
	assert_eq!(schema["required"], json!(["email", "password"]));
	assert_eq!(schema["properties"]["email"], json!({ "type": "string", "description": "Email of the user" }));
	assert_eq!(schema["properties"]["rememberMe"]["type"], "boolean");
	assert!(sign_in["responses"]["200"]["content"]["application/json"]["schema"].is_object());
	assert!(sign_in["responses"]["400"].is_object());

	// One operation id per document, for an endpoint that answers two methods.
	assert_eq!(document["paths"]["/get-session"]["get"]["operationId"], "getSession");
	assert_eq!(document["paths"]["/get-session"]["post"]["operationId"], "getSessionPost");
	assert_eq!(
		document["paths"]["/callback/{id}"]["get"]["parameters"].as_array().unwrap().last(),
		Some(&json!({ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }))
	);

	// A plugin's endpoints are tagged with the plugin, and its own are left out.
	assert_eq!(document["paths"]["/token"]["get"]["tags"], json!(["Jwt"]));
	assert!(document["paths"].get("/open-api/generate-schema").is_none());
	assert!(document["paths"].get("/reference").is_none());

	let user = &document["components"]["schemas"]["User"];
	assert_eq!(user["properties"]["id"], json!({ "type": "string", "readOnly": true }));
	assert_eq!(user["properties"]["emailVerified"], json!({ "type": "boolean", "default": false, "readOnly": true }));
	assert_eq!(user["properties"]["createdAt"], json!({ "type": "string", "format": "date-time" }));
	assert_eq!(user["required"], json!(["id", "name", "email", "emailVerified", "createdAt", "updatedAt"]));
	assert!(document["components"]["schemas"]["Jwks"].is_object());

	// The typed call answers the same document.
	assert_eq!(auth.open_api().generate_schema().await.unwrap(), document);
}

#[tokio::test]
async fn the_reference_page_renders_the_document() {
	let auth = server(open_api::Options { theme: Some("moon".into()), nonce: Some("n0nce".into()), ..Default::default() }).await;
	let (status, content_type, page) = get(&auth, "/reference").await;
	assert_eq!((status, content_type.as_str()), (200, "text/html"));
	assert!(page.starts_with("<!doctype html>"), "{}", &page[..80.min(page.len())]);
	assert!(page.contains("\"openapi\":\"3.1.1\""));
	assert!(page.contains("theme: \"moon\""));
	assert!(page.contains("<script src=\"https://cdn.jsdelivr.net/npm/@scalar/api-reference\" nonce=\"n0nce\"></script>"));
}

#[tokio::test]
async fn the_reference_page_moves_and_can_be_turned_off() {
	let auth = server(open_api::Options { path: Some("/docs".into()), ..Default::default() }).await;
	assert_eq!(get(&auth, "/docs").await.0, 200);
	assert_eq!(get(&auth, "/reference").await.0, 404);

	let auth = server(open_api::Options { disable_default_reference: true, ..Default::default() }).await;
	assert_eq!(get(&auth, "/reference").await.0, 404);
	assert_eq!(get(&auth, "/open-api/generate-schema").await.0, 200);
}
