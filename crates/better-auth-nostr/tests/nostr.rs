//! The plugin end to end over HTTP against SQLite: a client signs real
//! NIP-98 events, and the server answers as the TypeScript package does.

mod common;

use std::sync::Arc;

use better_auth::BetterAuth;
use better_auth::db::Adapter;
use better_auth::db::sql::SqlAdapter;
use better_auth::db::sql::sqlx::SqlxExecutor;
use better_auth::runtime::boxed;
use common::*;
use serde_json::{Value, json};
use sqlx::Row;

/// The key pair NIP-19 gives as its example.
const NIP19_SECRET: &str = "67dea2ed018072d675f5415ecfaed7d2597555e202d85b3d65ea4e58d2d92ffa";
const NIP19_PUBKEY: &str = "7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e";
const NIP19_NPUB: &str = "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg";

async fn count(pool: &sqlx::SqlitePool, table: &str) -> i64 {
	sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM \"{table}\""))).fetch_one(pool).await.unwrap()
}

fn refused(status: u16, message: &str) -> (u16, Value) {
	(status, json!({ "message": message }))
}

#[tokio::test]
async fn a_key_signs_up_then_signs_in_as_the_same_user() {
	let (auth, pool) = server(no_relays()).await;
	let key = Key::from_hex(NIP19_SECRET);
	assert_eq!(key.pubkey(), NIP19_PUBKEY);

	let (status, headers, body) = login(&auth, &key).await;
	assert_eq!(status, 200, "{body}");
	let user = &body["user"];
	assert_eq!(user["email"], json!(format!("{NIP19_NPUB}@nostr.local")));
	assert_eq!(user["name"], json!(NIP19_NPUB));
	assert_eq!(user["emailVerified"], json!(false));
	assert_eq!(body["session"]["userId"], user["id"]);

	// The cookie is the session: it reads back as this user.
	let cookie = cookies(&headers);
	assert!(cookie.contains("better-auth.session_token="), "{cookie}");
	let (status, _, session) = call(&auth, "GET", "/get-session", With { cookie: Some(&cookie), ..Default::default() }, None).await;
	assert_eq!((status, &session["user"]["id"], &session["session"]["token"]), (200, &user["id"], &body["session"]["token"]));

	// One row links the key to the user. There is no account row.
	let rows = sqlx::query("SELECT publicKey, userId, name FROM nostrPubkey").fetch_all(&pool).await.unwrap();
	assert_eq!(rows.len(), 1);
	assert_eq!(rows[0].get::<String, _>("publicKey"), NIP19_PUBKEY);
	assert_eq!(json!(rows[0].get::<String, _>("userId")), user["id"]);
	assert_eq!(rows[0].get::<Option<String>, _>("name"), None);
	assert_eq!(count(&pool, "account").await, 0);

	// A second sign-in, with a nonce of its own, is the same user.
	let (status, _, again) = login(&auth, &key).await;
	assert_eq!(status, 200, "{again}");
	assert_eq!(again["user"]["id"], user["id"]);
	assert_ne!(again["session"]["token"], body["session"]["token"]);
	assert_eq!((count(&pool, "user").await, count(&pool, "nostrPubkey").await), (1, 1));
}

#[tokio::test]
async fn a_nonce_signs_in_once_and_only_its_own_key() {
	let (auth, pool) = server(no_relays()).await;
	let (key, other) = (Key::number(1), Key::number(2));
	let invalid = refused(401, "Invalid or expired nonce");

	let used = nonce(&auth, &key).await;
	assert_eq!(login_with(&auth, &used, &key.http_auth(LOGIN_URL, &used)).await.0, 200);
	let (status, _, body) = login_with(&auth, &used, &key.http_auth(LOGIN_URL, &used)).await;
	assert_eq!((status, body), invalid, "a nonce is single use");

	// A nonce issued for one key does not sign another in, and is spent by
	// the attempt.
	let issued = nonce(&auth, &key).await;
	let (status, _, body) = login_with(&auth, &issued, &other.http_auth(LOGIN_URL, &issued)).await;
	assert_eq!((status, body), invalid);
	let (status, _, body) = login_with(&auth, &issued, &key.http_auth(LOGIN_URL, &issued)).await;
	assert_eq!((status, body), invalid);

	let (status, _, body) = login_with(&auth, "never-issued", &key.http_auth(LOGIN_URL, "never-issued")).await;
	assert_eq!((status, body), invalid);
	assert_eq!(count(&pool, "user").await, 1);
}

#[tokio::test]
async fn an_expired_nonce_is_refused() {
	let (auth, _) = server(better_auth_nostr::Options { nonce_ttl_ms: Some(-1000), ..no_relays() }).await;
	let (status, _, body) = login(&auth, &Key::number(1)).await;
	assert_eq!((status, body), refused(401, "Invalid or expired nonce"));
}

/// Each event is valid but for one thing. The check fails before the nonce
/// is touched, so the same nonce still signs in with a good event.
#[tokio::test]
async fn an_event_that_does_not_match_the_request_is_refused() {
	let (auth, pool) = server(no_relays()).await;
	let key = Key::number(1);
	let tags = |url: &str, method: &str, payload: &str| json!([["u", url], ["method", method], ["payload", payload]]);
	/// The message expected, and the event signed for a nonce.
	type Case<'a> = (&'static str, Box<dyn Fn(&str) -> Value + 'a>);
	let cases: Vec<Case> = vec![
		(
			"Invalid nostr event, url tag invalid",
			Box::new(|n| key.sign(27235, now(), tags("http://localhost:3000/nostr/login", "post", &payload(n)), "")),
		),
		("Invalid nostr event, url tag invalid", Box::new(|n| key.sign(27235, now(), tags(ADD_PUBKEY_URL, "post", &payload(n)), ""))),
		("Invalid nostr event, method tag invalid", Box::new(|n| key.sign(27235, now(), tags(LOGIN_URL, "get", &payload(n)), ""))),
		(
			"Invalid nostr event, payload tag does not match request body hash",
			Box::new(|_| key.sign(27235, now(), tags(LOGIN_URL, "post", &payload("another-nonce")), "")),
		),
		(
			"Invalid nostr event, payload tag does not match request body hash",
			Box::new(|_| key.sign(27235, now(), json!([["u", LOGIN_URL], ["method", "post"]]), "")),
		),
		("Invalid nostr event, created_at timestamp invalid", Box::new(|n| key.sign(27235, now() - 120, tags(LOGIN_URL, "post", &payload(n)), ""))),
		("Invalid nostr event, created_at timestamp invalid", Box::new(|n| key.sign(27235, now() + 120, tags(LOGIN_URL, "post", &payload(n)), ""))),
		("Invalid nostr event, kind invalid", Box::new(|n| key.sign(1, now(), tags(LOGIN_URL, "post", &payload(n)), ""))),
		(
			"Invalid nostr event, signature invalid",
			Box::new(|n| {
				// Signed by another key, under this one's name.
				let mut event = key.http_auth(LOGIN_URL, n);
				event["sig"] = Key::number(2).http_auth(LOGIN_URL, n)["sig"].clone();
				event
			}),
		),
		(
			"Invalid nostr event, signature invalid",
			Box::new(|n| {
				// Changed after it was signed.
				let mut event = key.http_auth(LOGIN_URL, n);
				event["created_at"] = json!(now() + 1);
				event
			}),
		),
	];
	for (message, event) in &cases {
		let nonce = nonce(&auth, &key).await;
		let (status, headers, body) = login_with(&auth, &nonce, &event(&nonce)).await;
		assert_eq!((status, body), refused(401, message));
		assert!(headers.get("set-cookie").is_none(), "{message}");
		assert_eq!(count(&pool, "session").await, 0, "{message}");
		let (status, _, body) = login_with(&auth, &nonce, &key.http_auth(LOGIN_URL, &nonce)).await;
		assert_eq!(status, 200, "{message}: {body}");
		sqlx::query("DELETE FROM session").execute(&pool).await.unwrap();
	}

	// The method is compared without case, and a fractional timestamp is a
	// number like any other: JavaScript clients may send either.
	let nonce = nonce(&auth, &key).await;
	let mut event = key.sign(27235, now(), tags(LOGIN_URL, "POST", &payload(&nonce)), "");
	let created_at = now() as f64 + 0.5;
	let (id, sig) = key.id_and_signature(&format!("[0,\"{}\",{created_at},27235,{},\"\"]", key.pubkey(), event["tags"]));
	event["created_at"] = json!(created_at);
	event["id"] = json!(id);
	event["sig"] = json!(sig);
	let (status, _, body) = login_with(&auth, &nonce, &event).await;
	assert_eq!(status, 200, "{body}");
}

#[tokio::test]
async fn a_malformed_request_is_refused() {
	let (auth, _) = server(no_relays()).await;
	let key = Key::number(1);
	let nonce = nonce(&auth, &key).await;
	let post = async |path: &str, authorization: Option<&str>, body: Value| {
		let (status, _, body) = call(&auth, "POST", path, With { authorization, ..Default::default() }, Some(body)).await;
		(status, body)
	};
	let body = json!({ "nonce": nonce });

	assert_eq!(post("/nostr/login", None, body.clone()).await, refused(400, "Missing authorization token"));
	assert_eq!(post("/nostr/login", Some("Nostr not base64!"), body.clone()).await, refused(400, "Invalid token"));
	// Base64 of `[]`: not an event.
	assert_eq!(post("/nostr/login", Some("Nostr W10="), body.clone()).await, refused(400, "Invalid token"));
	assert_eq!(post("/nostr/login", Some("Nostr W10="), json!({ "nonce": "  " })).await, refused(400, "Missing nonce"));
	// Base64 of `{}`: an event with nothing in it.
	assert_eq!(post("/nostr/login", Some("Nostr e30="), body).await, refused(401, "Invalid nostr event, signature invalid"));

	let validation = |message: &str| (400, json!({ "message": message, "code": "VALIDATION_ERROR" }));
	assert_eq!(post("/nostr/login", Some("Nostr e30="), json!({ "nonce": "" })).await, validation("[body.nonce] nonce is required"));
	assert_eq!(post("/nostr/nonce", None, json!({ "publicKey": "not a key" })).await, validation("[body.publicKey] publicKey must be 64 hex chars"));
}

#[tokio::test]
async fn an_unknown_key_is_refused_when_implicit_sign_up_is_off() {
	let (auth, pool) = server(better_auth_nostr::Options { disable_implicit_sign_up: true, ..no_relays() }).await;
	let (status, headers, body) = login(&auth, &Key::number(1)).await;
	assert_eq!((status, body), refused(401, "Nostr pubkey not registered"));
	assert!(headers.get("set-cookie").is_none());
	assert_eq!((count(&pool, "user").await, count(&pool, "nostrPubkey").await), (0, 0));
}

#[tokio::test]
async fn a_signed_in_user_adds_a_key_that_no_one_else_has() {
	let (auth, pool) = server(no_relays()).await;
	let (first, second, taken) = (Key::number(1), Key::number(2), Key::number(3));
	let (_, headers, ada) = login(&auth, &first).await;
	let cookie = Some(cookies(&headers));
	let cookie = cookie.as_deref();
	let (_, _, grace) = login(&auth, &taken).await;
	assert_ne!(ada["user"]["id"], grace["user"]["id"]);

	let (status, body) = add_pubkey(&auth, &second, cookie, Some("phone")).await;
	assert_eq!(status, 200, "{body}");
	let linked = &body["pubkey"];
	assert_eq!((&linked["publicKey"], &linked["userId"], &linked["name"]), (&json!(second.pubkey()), &ada["user"]["id"], &json!("phone")));

	// The new key signs in as the same user.
	let (status, _, body) = login(&auth, &second).await;
	assert_eq!((status, &body["user"]["id"]), (200, &ada["user"]["id"]));

	// Adding it again changes nothing.
	let (status, body) = add_pubkey(&auth, &second, cookie, Some("laptop")).await;
	assert_eq!((status, &body["pubkey"]), (200, linked));
	assert_eq!(count(&pool, "nostrPubkey").await, 3);

	let (status, body) = add_pubkey(&auth, &taken, cookie, None).await;
	assert_eq!((status, body), refused(409, "Pubkey is already linked to another account"));
	let owner: String = sqlx::query_scalar("SELECT userId FROM nostrPubkey WHERE publicKey = ?").bind(taken.pubkey()).fetch_one(&pool).await.unwrap();
	assert_eq!(json!(owner), grace["user"]["id"]);

	let (status, _) = add_pubkey(&auth, &second, None, None).await;
	assert_eq!(status, 401, "adding a key needs a session");
}

#[tokio::test]
async fn the_nonce_and_the_email_can_come_from_the_application() {
	let plugin = better_auth_nostr::Options {
		get_nonce: Some(better_auth::Callback::new(|_| boxed(async { Ok(json!("a-nonce_of-our-own")) }))),
		generate_email: Some(better_auth::Callback::new(|args| {
			boxed(async move { Ok(json!(format!("{}@keys.example", args[1].as_str().unwrap()))) })
		})),
		..no_relays()
	};
	let (auth, _) = server(plugin).await;
	let key = Key::number(1);
	assert_eq!(nonce(&auth, &key).await, "a-nonce_of-our-own");
	let (status, _, body) = login_with(&auth, "a-nonce_of-our-own", &key.http_auth(LOGIN_URL, "a-nonce_of-our-own")).await;
	assert_eq!(status, 200, "{body}");
	assert_eq!(body["user"]["email"], json!(format!("{}@keys.example", key.pubkey())));

	let plugin = better_auth_nostr::Options { get_nonce: Some(better_auth::Callback::new(|_| boxed(async { Ok(json!("short")) }))), ..no_relays() };
	let (auth, _) = server(plugin).await;
	let (status, _, body) = call(&auth, "POST", "/nostr/nonce", With::default(), Some(json!({ "publicKey": key.pubkey() }))).await;
	assert_eq!((status, body), refused(500, "getNonce() must return 8-249 characters from [A-Za-z0-9_-]"));
}

#[tokio::test]
async fn the_table_and_its_columns_can_be_renamed() {
	let plugin = better_auth_nostr::Options {
		model_name: Some("nostr_keys".into()),
		fields: better_auth_nostr::Fields { public_key: Some("pubkey_hex".into()), user_id: Some("owner".into()), ..Default::default() },
		..no_relays()
	};
	let (auth, pool) = server(plugin).await;
	let key = Key::number(1);
	let (status, _, body) = login(&auth, &key).await;
	assert_eq!(status, 200, "{body}");
	let (pubkey, owner): (String, String) = sqlx::query_as("SELECT pubkey_hex, owner FROM nostr_keys").fetch_one(&pool).await.unwrap();
	assert_eq!((pubkey, json!(owner)), (key.pubkey(), body["user"]["id"].clone()));
	let (status, _, again) = login(&auth, &key).await;
	assert_eq!((status, &again["user"]["id"]), (200, &body["user"]["id"]));
}

/// The tables as better-auth's TypeScript migration creates them on SQLite
/// for `plugins: [nostr()]`: the statements Kysely compiles from
/// `getMigrations` (`db/get-migration.ts`) for the core schema and the
/// package's `nostrPubkey` schema.
const TYPESCRIPT_MIGRATION: [&str; 9] = [
	r#"create table "user" ("id" text not null primary key, "name" text not null, "email" text not null unique, "emailVerified" integer not null, "image" text, "createdAt" date not null, "updatedAt" date not null)"#,
	r#"create table "session" ("id" text not null primary key, "expiresAt" date not null, "token" text not null unique, "createdAt" date not null, "updatedAt" date not null, "ipAddress" text, "userAgent" text, "userId" text not null references "user" ("id") on delete cascade)"#,
	r#"create table "account" ("id" text not null primary key, "accountId" text not null, "providerId" text not null, "userId" text not null references "user" ("id") on delete cascade, "accessToken" text, "refreshToken" text, "idToken" text, "accessTokenExpiresAt" date, "refreshTokenExpiresAt" date, "scope" text, "password" text, "createdAt" date not null, "updatedAt" date not null)"#,
	r#"create table "verification" ("id" text not null primary key, "identifier" text not null, "value" text not null, "expiresAt" date not null, "createdAt" date not null, "updatedAt" date not null)"#,
	r#"create table "nostrPubkey" ("id" text not null primary key, "name" text, "publicKey" text not null unique, "userId" text not null references "user" ("id") on delete cascade, "createdAt" date not null)"#,
	r#"create index "session_userId_idx" on "session" ("userId")"#,
	r#"create index "account_userId_idx" on "account" ("userId")"#,
	r#"create index "verification_identifier_idx" on "verification" ("identifier")"#,
	r#"create index "nostrPubkey_userId_idx" on "nostrPubkey" ("userId")"#,
];

async fn database() -> sqlx::SqlitePool {
	sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap()
}

/// How SQLite holds the `nostrPubkey` table: columns, indexes and foreign
/// keys.
async fn nostr_pubkey_shape(pool: &sqlx::SqlitePool) -> Vec<String> {
	let mut shape = vec![];
	for query in [
		"SELECT name || ' ' || type || ' notnull=' || \"notnull\" || ' pk=' || pk || ' default=' || coalesce(dflt_value, 'none') FROM pragma_table_info('nostrPubkey') ORDER BY name",
		"SELECT l.name || ' unique=' || l.\"unique\" || ' on ' || i.name FROM pragma_index_list('nostrPubkey') l, pragma_index_info(l.name) i ORDER BY l.name",
		"SELECT \"from\" || ' -> ' || \"table\" || '.' || \"to\" || ' on delete ' || on_delete FROM pragma_foreign_key_list('nostrPubkey')",
	] {
		shape.extend(sqlx::query_scalar::<_, String>(query).fetch_all(pool).await.unwrap());
	}
	shape
}

#[tokio::test]
async fn a_database_the_typescript_server_made_opens_unchanged() {
	// A database the TypeScript server migrated and used: a user who signed
	// in with a key, their rows as its SQLite adapter writes them (dates as
	// ISO strings, booleans as integers).
	let pool = database().await;
	for statement in TYPESCRIPT_MIGRATION {
		sqlx::query(statement).execute(&pool).await.unwrap();
	}
	let key = Key::number(7);
	sqlx::query("insert into \"user\" (id, name, email, emailVerified, image, createdAt, updatedAt) values ('ts-user', 'Ada', 'ada@nostr.local', 0, null, '2026-01-02T03:04:05.678Z', '2026-01-02T03:04:05.678Z')")
		.execute(&pool)
		.await
		.unwrap();
	sqlx::query("insert into \"nostrPubkey\" (id, publicKey, userId, createdAt) values ('ts-key', ?, 'ts-user', '2026-01-02T03:04:05.678Z')")
		.bind(key.pubkey())
		.execute(&pool)
		.await
		.unwrap();

	// The server finds every table and column it writes, and nothing to add.
	let mut options = options();
	options.plugins.push(no_relays().into());
	let adapter = SqlAdapter::new(Arc::new(SqlxExecutor::new(pool.clone())), &options);
	assert_eq!(adapter.migration_sql().await.unwrap(), Vec::<String>::new());
	adapter.check_schema().await.unwrap();

	// It signs the TypeScript server's user in with their key, and a new
	// key up, in the same tables.
	let adapter: Arc<dyn Adapter> = Arc::new(adapter);
	let auth = BetterAuth::builder(options, App).database(adapter).build().await.unwrap();
	let (status, _, body) = login(&auth, &key).await;
	assert_eq!(status, 200, "{body}");
	assert_eq!((&body["user"]["id"], &body["user"]["createdAt"]), (&json!("ts-user"), &json!("2026-01-02T03:04:05.678Z")));
	let (status, _, body) = login(&auth, &Key::number(8)).await;
	assert_eq!(status, 200, "{body}");
	assert_eq!((count(&pool, "user").await, count(&pool, "nostrPubkey").await), (2, 2));

	// And the table this crate's own migration creates is the same table.
	let (_, migrated) = server(no_relays()).await;
	assert_eq!(nostr_pubkey_shape(&migrated).await, nostr_pubkey_shape(&pool).await);
}
