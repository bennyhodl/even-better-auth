//! The native server end to end over a real database: migrate, sign up,
//! sign in, read the session, sign out.

use std::sync::Arc;

use better_auth::db::sql::sqlx::SqlxExecutor;
use better_auth::db::sql::{SqlAdapter, SqlExecutor};
use better_auth::http_client::NoHttp;
use better_auth::{BetterAuth, HttpRequest, Options, RawResponse};
use http::HeaderMap;
use serde_json::{Value, json};

const BASE: &str = "http://localhost:3000";

fn options() -> Options {
	serde_json::from_value(json!({
		"baseURL": BASE,
		"secret": "a-test-secret-that-is-long-enough-for-better-auth",
		"emailAndPassword": { "enabled": true },
	}))
	.unwrap()
}

async fn server(exec: Arc<dyn SqlExecutor>) -> (BetterAuth, SqlAdapter) {
	let options = options();
	let adapter = SqlAdapter::new(exec, &options);
	adapter.migrate().await.unwrap();
	let auth = BetterAuth::new(options, Arc::new(adapter.clone()), Arc::new(NoHttp), true).await.unwrap();
	(auth, adapter)
}

async fn send(auth: &BetterAuth, method: &str, path: &str, cookie: Option<&str>, body: Option<Value>) -> RawResponse {
	let mut headers = HeaderMap::new();
	headers.insert("origin", BASE.parse().unwrap());
	if let Some(c) = cookie {
		headers.insert("cookie", c.parse().unwrap());
	}
	if body.is_some() {
		headers.insert("content-type", "application/json".parse().unwrap());
	}
	let req = HttpRequest {
		method: method.into(),
		url: format!("{BASE}/api/auth{path}"),
		headers,
		body: body.map(|b| b.to_string().into_bytes()).unwrap_or_default(),
	};
	auth.handle(req).await.unwrap()
}

fn json_body(r: &RawResponse) -> Value {
	serde_json::from_slice(&r.body).unwrap_or(Value::Null)
}

/// The `name=value` pair of the session cookie a response sets.
fn session_cookie(r: &RawResponse) -> String {
	r.headers
		.get_all("set-cookie")
		.iter()
		.filter_map(|v| v.to_str().ok())
		.find(|c| c.starts_with("better-auth.session_token="))
		.and_then(|c| c.split(';').next())
		.expect("session cookie")
		.to_string()
}

async fn sign_up_in_out(exec: Arc<dyn SqlExecutor>, email: &str) {
	let (auth, adapter) = server(exec).await;
	// A second migration finds nothing to do.
	assert_eq!(adapter.migration_sql().await.unwrap(), Vec::<String>::new());

	let res = send(&auth, "POST", "/sign-up/email", None, Some(json!({ "email": email, "password": "password1234", "name": "Test" }))).await;
	assert_eq!(res.status, 200, "{}", String::from_utf8_lossy(&res.body));
	let user = json_body(&res)["user"].clone();
	assert_eq!(user["email"], email);
	assert_eq!(user["emailVerified"], false);

	let res = send(&auth, "POST", "/sign-up/email", None, Some(json!({ "email": email, "password": "password1234", "name": "Test" }))).await;
	assert_eq!(res.status, 422, "duplicate sign-up: {}", String::from_utf8_lossy(&res.body));

	let res = send(&auth, "POST", "/sign-in/email", None, Some(json!({ "email": email, "password": "wrong-password" }))).await;
	assert_eq!(res.status, 401);

	let res = send(&auth, "POST", "/sign-in/email", None, Some(json!({ "email": email, "password": "password1234" }))).await;
	assert_eq!(res.status, 200, "{}", String::from_utf8_lossy(&res.body));
	let cookie = session_cookie(&res);

	let res = send(&auth, "GET", "/get-session", Some(&cookie), None).await;
	let session = json_body(&res);
	assert_eq!(session["user"]["id"], user["id"]);
	assert_eq!(session["user"]["email"], email);
	let expires = session["session"]["expiresAt"].as_str().unwrap();
	assert!(expires.ends_with('Z') && expires.len() == 24, "ISO date: {expires}");

	let res = send(&auth, "POST", "/update-user", Some(&cookie), Some(json!({ "name": "Renamed" }))).await;
	assert_eq!(res.status, 200, "{}", String::from_utf8_lossy(&res.body));
	let res = send(&auth, "GET", "/get-session", Some(&cookie), None).await;
	assert_eq!(json_body(&res)["user"]["name"], "Renamed");

	let res = send(&auth, "GET", "/list-sessions", Some(&cookie), None).await;
	assert_eq!(json_body(&res).as_array().map(Vec::len), Some(2), "sign-up and sign-in sessions");

	let res = send(&auth, "POST", "/sign-out", Some(&cookie), Some(json!({}))).await;
	assert_eq!(res.status, 200);
	let res = send(&auth, "GET", "/get-session", Some(&cookie), None).await;
	assert_eq!(json_body(&res), Value::Null);
}

#[tokio::test]
async fn sqlite() {
	let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
	sign_up_in_out(Arc::new(SqlxExecutor::new(pool)), "sqlite@example.com").await;
}

#[tokio::test]
#[ignore = "needs a Postgres database in POSTGRES_URL"]
async fn postgres() {
	let url = std::env::var("POSTGRES_URL").expect("POSTGRES_URL");
	let pool = sqlx::PgPool::connect(&url).await.unwrap();
	for table in ["verification", "account", "session", "user"] {
		sqlx::query(sqlx::AssertSqlSafe(format!("drop table if exists \"{table}\" cascade"))).execute(&pool).await.unwrap();
	}
	sign_up_in_out(Arc::new(SqlxExecutor::new(pool)), "postgres@example.com").await;
}

/// A column better-auth never writes, required without a default, breaks
/// every insert; the server refuses requests with the reason instead.
#[tokio::test]
async fn sqlite_schema_mismatch() {
	let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
	sqlx::query(r#"create table "user" ("id" text primary key not null, "legacy" text not null)"#).execute(&pool).await.unwrap();
	let (auth, adapter) = server(Arc::new(SqlxExecutor::new(pool))).await;
	let req = HttpRequest { method: "GET".into(), url: format!("{BASE}/api/auth/get-session"), headers: HeaderMap::new(), body: vec![] };
	let err = match auth.handle(req).await {
		Err(e) => e,
		Ok(r) => panic!("expected a schema mismatch, got {}", r.status),
	};
	assert!(matches!(&err, better_auth::Error::Internal { name, .. } if name == "SchemaMismatchError"), "{err}");
	assert!(err.to_string().contains("user.legacy"), "{err}");

	// Fixing the schema and migrating clears the verdict.
	let options = options();
	let fixed = SqlAdapter::new(
		Arc::new(SqlxExecutor::new(sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap())),
		&options,
	);
	fixed.migrate().await.unwrap();
	assert!(better_auth::Adapter::check_schema(&fixed).await.is_ok());
	let _ = adapter;
}

/// A plugin's table and its table-level index are created as the
/// TypeScript migrations create them, and a second run finds nothing to do.
#[tokio::test]
async fn sqlite_plugin_table_indexes() {
	let options: Options = serde_json::from_value(json!({
		"baseURL": BASE,
		"secret": "a-test-secret-that-is-long-enough-for-better-auth",
		"plugins": [{
			"id": "directory",
			"schema": {
				"directoryIdentity": {
					"modelName": "directory_identity",
					"fields": {
						"providerId": { "type": "string", "required": true },
						"externalId": { "type": "string", "required": true },
					},
					"indexes": [{ "fields": ["providerId", "externalId"], "unique": true }],
				},
			},
		}],
	}))
	.unwrap();
	let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
	let adapter = SqlAdapter::new(Arc::new(SqlxExecutor::new(pool.clone())), &options);
	let statements = adapter.migration_sql().await.unwrap();
	assert!(
		statements.contains(
			&r#"create unique index "directory_identity_providerId_externalId_uidx" on "directory_identity" ("providerId", "externalId")"#
				.to_string()
		),
		"{statements:#?}"
	);
	adapter.migrate().await.unwrap();
	assert_eq!(adapter.migration_sql().await.unwrap(), Vec::<String>::new());
}
