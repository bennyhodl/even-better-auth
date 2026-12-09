//! A server with the plugin over SQLite, and a Nostr key that signs NIP-98
//! events the way a client does.

#![allow(dead_code)]

use base64::Engine;
use better_auth::options::BaseUrl;
use better_auth::{Auth, BetterAuth, Options};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use serde_json::{Value, json};
use tower_service::Service;

pub const BASE: &str = "http://localhost:3000";
pub const LOGIN_URL: &str = "http://localhost:3000/api/auth/nostr/login";
pub const ADD_PUBKEY_URL: &str = "http://localhost:3000/api/auth/nostr/add-pubkey";

pub struct App;

impl Auth for App {
	type User = ();
	type Session = ();
}

pub fn options() -> Options {
	Options {
		base_url: Some(BaseUrl::Static(BASE.into())),
		secret: Some("a-test-secret-that-is-long-enough-for-better-auth".into()),
		..Default::default()
	}
}

/// The plugin's options with the profile lookup off, so a sign-up asks no
/// public relay.
pub fn no_relays() -> better_auth_nostr::Options {
	better_auth_nostr::Options { relays: Some(vec![]), ..Default::default() }
}

pub async fn server(plugin: better_auth_nostr::Options) -> (BetterAuth<App>, sqlx::SqlitePool) {
	let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
	let auth = BetterAuth::builder(options(), App).database(pool.clone()).plugin(plugin).build().await.unwrap();
	auth.migrate().await.unwrap();
	(auth, pool)
}

/// What a request carries besides its body.
#[derive(Default, Clone, Copy)]
pub struct With<'a> {
	pub cookie: Option<&'a str>,
	pub authorization: Option<&'a str>,
}

/// One request through the tower service: status, headers and JSON body.
pub async fn call(auth: &BetterAuth<App>, method: &str, path: &str, with: With<'_>, body: Option<Value>) -> (u16, http::HeaderMap, Value) {
	let mut req = http::Request::builder()
		.method(method)
		.uri(format!("/api/auth{path}"))
		.header("origin", BASE)
		.header("host", "localhost:3000")
		.header("content-type", "application/json");
	if let Some(cookie) = with.cookie {
		req = req.header("cookie", cookie);
	}
	if let Some(authorization) = with.authorization {
		req = req.header("authorization", authorization);
	}
	let body = body.map(|b| b.to_string()).unwrap_or_default();
	let res = auth.service().call(req.body(Full::new(Bytes::from(body))).unwrap()).await.unwrap();
	let (parts, body) = res.into_parts();
	let bytes = body.collect().await.unwrap().to_bytes();
	(parts.status.as_u16(), parts.headers, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// The cookies a response sets, as a `Cookie` header.
pub fn cookies(headers: &http::HeaderMap) -> String {
	headers.get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()?.split(';').next().map(String::from)).collect::<Vec<_>>().join("; ")
}

pub fn now() -> i64 {
	std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

/// A Nostr identity.
pub struct Key(k256::schnorr::SigningKey);

impl Key {
	pub fn from_hex(secret: &str) -> Key {
		Key(k256::schnorr::SigningKey::from_bytes(&hex::decode(secret).unwrap()).unwrap())
	}

	/// A key of its own for each `n`.
	pub fn number(n: u8) -> Key {
		Key(k256::schnorr::SigningKey::from_bytes(&[n; 32]).unwrap())
	}

	pub fn pubkey(&self) -> String {
		hex::encode(self.0.verifying_key().to_bytes())
	}

	/// A signed event (NIP-01): the id is the SHA-256 of the serialized
	/// event, the signature BIP-340 over the id.
	pub fn sign(&self, kind: u32, created_at: i64, tags: Value, content: &str) -> Value {
		let pubkey = self.pubkey();
		let serialized = json!([0, pubkey, created_at, kind, tags, content]).to_string();
		let (id, sig) = self.id_and_signature(&serialized);
		json!({ "id": id, "pubkey": pubkey, "created_at": created_at, "kind": kind, "tags": tags, "content": content, "sig": sig })
	}

	/// The id and signature of the event that serializes to `serialized`.
	pub fn id_and_signature(&self, serialized: &str) -> (String, String) {
		let id = better_auth::crypto::sha256(serialized.as_bytes());
		(hex::encode(id), hex::encode(self.0.sign_raw(&id, &[0; 32]).unwrap().to_bytes()))
	}

	/// The NIP-98 event a client signs for a `POST` of `{ nonce }` to `url`.
	pub fn http_auth(&self, url: &str, nonce: &str) -> Value {
		self.sign(27235, now(), json!([["u", url], ["method", "post"], ["payload", payload(nonce)]]), "")
	}
}

/// The `payload` tag of a request whose body is `{ nonce }`.
pub fn payload(nonce: &str) -> String {
	hex::encode(better_auth::crypto::sha256(json!({ "nonce": nonce }).to_string().as_bytes()))
}

/// The `Authorization` header carrying `event`.
pub fn token(event: &Value) -> String {
	format!("Nostr {}", base64::engine::general_purpose::STANDARD.encode(event.to_string()))
}

/// Asks for a nonce for `key`.
pub async fn nonce(auth: &BetterAuth<App>, key: &Key) -> String {
	let (status, _, body) = call(auth, "POST", "/nostr/nonce", With::default(), Some(json!({ "publicKey": key.pubkey() }))).await;
	assert_eq!(status, 200, "{body}");
	body["nonce"].as_str().unwrap().to_string()
}

/// `POST /nostr/login` with `nonce` and `event`.
pub async fn login_with(auth: &BetterAuth<App>, nonce: &str, event: &Value) -> (u16, http::HeaderMap, Value) {
	let with = With { authorization: Some(&token(event)), ..Default::default() };
	call(auth, "POST", "/nostr/login", with, Some(json!({ "nonce": nonce }))).await
}

/// The whole sign-in a client does: a nonce, then the signed login.
pub async fn login(auth: &BetterAuth<App>, key: &Key) -> (u16, http::HeaderMap, Value) {
	let nonce = nonce(auth, key).await;
	login_with(auth, &nonce, &key.http_auth(LOGIN_URL, &nonce)).await
}

/// `POST /nostr/add-pubkey`: a nonce for `key`, then the signed request.
pub async fn add_pubkey(auth: &BetterAuth<App>, key: &Key, cookie: Option<&str>, name: Option<&str>) -> (u16, Value) {
	let nonce = nonce(auth, key).await;
	let authorization = token(&key.http_auth(ADD_PUBKEY_URL, &nonce));
	let mut body = json!({ "nonce": nonce });
	if let Some(name) = name {
		body["name"] = json!(name);
	}
	let (status, _, body) = call(auth, "POST", "/nostr/add-pubkey", With { cookie, authorization: Some(&authorization) }, Some(body)).await;
	(status, body)
}
