//! Sign in with Nostr for [`better_auth`]: a port of the `better-auth-nostr`
//! plugin (0.6.0), with the same endpoints, errors and `nostrPubkey` table,
//! so its client works unchanged and a database the TypeScript server wrote
//! opens as it is.
//!
//! ```ignore
//! let auth = BetterAuth::builder(options, App)
//!     .database(pool)
//!     .plugin(better_auth_nostr::Options::default())
//!     .build()
//!     .await?;
//! ```
//!
//! A client proves it holds a key in two steps. `POST /nostr/nonce` issues a
//! nonce for the public key. `POST /nostr/login` takes the nonce with a
//! [NIP-98](https://github.com/nostr-protocol/nips/blob/master/98.md) event
//! in the `Authorization` header, signed for that URL and body, and answers
//! with a session. `POST /nostr/add-pubkey` links a further key to the
//! signed-in user the same way.
//!
//! # Profiles
//!
//! A new user's name and image come from their kind 0 profile when a relay
//! has one. Relays are taken from [`Options::relays`], else from the
//! `BETTER_AUTH_NOSTR_RELAYS` environment variable (separated by commas),
//! else from [`DEFAULT_RELAYS`]. This is where the port differs from the
//! package, which asks no relay unless `relays` is set: here a sign-up waits
//! on the lookup, up to [`Options::relay_timeout_ms`] per relay once it is
//! connected, unless the list is empty. The lookup needs the `relays`
//! feature (on by default) and a tokio runtime.

mod nip98;
mod profile;
#[cfg(feature = "relays")]
mod relay;

use std::sync::Arc;

use better_auth::api::session::session_middleware;
use better_auth::api::{Ctx, Endpoint, Reply};
use better_auth::db::schema::{Action, truthy};
use better_auth::db::{Record, SessionWithUser, Where, str_field};
use better_auth::options::{CookieAttributes, FieldAttribute, FieldReference, FieldType, PluginOptions, PluginTable};
use better_auth::plugins::{NativePlugin, Plugin};
use better_auth::runtime::{boxed, now_ms};
use better_auth::validation::{self as v, Schema};
use better_auth::{ApiError, Callback, Error, Result};
use indexmap::IndexMap;
use serde::Deserialize;
use serde_json::{Value, json};

pub use profile::{DEFAULT_RELAYS, RELAYS_ENV};

const TABLE: &str = "nostrPubkey";
const DEFAULT_NONCE_TTL_MS: i64 = 300_000;
const VERIFICATION_PREFIX: &str = "nostr:";

/// `nostr({ ... })`. The functions are [`Callback`]s taking the package's
/// arguments.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Options {
	/// Relays to read a new user's kind 0 profile from. `None` takes them
	/// from `BETTER_AUTH_NOSTR_RELAYS`, else [`DEFAULT_RELAYS`]; an empty
	/// list asks none.
	pub relays: Option<Vec<String>>,
	/// Milliseconds to wait on a relay. Default 5000.
	pub relay_timeout_ms: Option<u64>,
	/// Only keys already in the table may sign in.
	pub disable_implicit_sign_up: bool,
	/// The table's name. Default `nostrPubkey`.
	pub model_name: Option<String>,
	/// Milliseconds a nonce stays valid. Default five minutes.
	pub nonce_ttl_ms: Option<i64>,
	/// The table's column names.
	pub fields: Fields,
	/// Also refresh an existing user's fields from their profile on every
	/// sign-in.
	pub override_user_info_on_sign_in: bool,
	/// `getNonce()`: a fresh nonce of 8 to 249 characters from
	/// `[A-Za-z0-9_-]`, in place of 16 random bytes as hex.
	#[serde(skip)]
	pub get_nonce: Option<Callback>,
	/// `generateEmail(npub, pubkey)`: the email of a user created at
	/// sign-in, in place of `<npub>@nostr.local`.
	#[serde(skip)]
	pub generate_email: Option<Callback>,
	/// `mapProfileToUser(profile)`: user fields from the kind 0 profile
	/// (`{ pubkey, relays, metadata, event }`), laid over the default
	/// mapping: the name from `display_name`, else `name`, and the image
	/// from an https `picture`.
	#[serde(skip)]
	pub map_profile_to_user: Option<Callback>,
}

/// `fields`: a column name for each field of the table that has another
/// one in the database.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Fields {
	pub name: Option<String>,
	pub public_key: Option<String>,
	pub user_id: Option<String>,
	pub created_at: Option<String>,
}

impl From<Options> for PluginOptions {
	fn from(mut options: Options) -> PluginOptions {
		let schema = schema(&options);
		options.relays = Some(profile::resolve_relays(options.relays.take(), better_auth::env::var(RELAYS_ENV)));
		PluginOptions { id: "nostr".into(), schema, native: Some(NativePlugin(Arc::new(Nostr(Arc::new(options))))), ..Default::default() }
	}
}

/// The `nostrPubkey` table: the keys that sign in as a user.
fn schema(options: &Options) -> IndexMap<String, PluginTable> {
	let field = |kind: &str, required: bool, key: &str, column: &Option<String>| {
		let attribute = FieldAttribute {
			kind: FieldType::named(kind),
			required: Some(required),
			field_name: Some(column.clone().unwrap_or_else(|| key.to_string())),
			..Default::default()
		};
		(key.to_string(), attribute)
	};
	let columns = &options.fields;
	let (public_key, public_key_field) = field("string", true, "publicKey", &columns.public_key);
	let (user_id, user_id_field) = field("string", true, "userId", &columns.user_id);
	let user = FieldReference { model: "user".into(), field: "id".into(), on_delete: Some("cascade".into()) };
	let fields = IndexMap::from([
		field("string", false, "name", &columns.name),
		(public_key, FieldAttribute { unique: true, index: true, ..public_key_field }),
		(user_id, FieldAttribute { references: Some(user), index: true, ..user_id_field }),
		field("date", true, "createdAt", &columns.created_at),
	]);
	IndexMap::from([(TABLE.to_string(), PluginTable { model_name: options.model_name.clone(), fields, ..Default::default() })])
}

/// The plugin as the server runs it: the options, with the relays resolved.
struct Nostr(Arc<Options>);

fn options(ctx: &Ctx) -> Result<Arc<Options>> {
	better_auth::plugins::find::<Nostr>(&ctx.auth).map(|plugin| plugin.0.clone()).ok_or_else(|| Error::internal("the nostr plugin is not enabled"))
}

/// `String.prototype.trim`: JavaScript's whitespace is Unicode's without
/// U+0085 and with U+FEFF.
fn js_trim(text: &str) -> &str {
	text.trim_matches(|c: char| (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}')
}

/// `nip19.npubEncode`.
fn npub(pubkey: &str) -> Result<String> {
	let bytes = hex::decode(pubkey).map_err(|e| Error::internal(e.to_string()))?;
	bech32::encode::<bech32::Bech32>(bech32::Hrp::parse_unchecked("npub"), &bytes).map_err(|e| Error::internal(e.to_string()))
}

async fn get_nonce(ctx: &mut Ctx) -> Result<Reply> {
	let options = options(ctx)?;
	let public_key = ctx.body_str("publicKey").unwrap_or_default().to_lowercase();
	let nonce = match &options.get_nonce {
		Some(get) => get.call(vec![]).await?,
		None => Value::Null,
	};
	let nonce = if nonce.is_null() { json!(hex::encode(better_auth::id::random_bytes::<16>())) } else { nonce };
	// The package takes whatever `getNonce` returns and reads it as text.
	let text = better_auth::js::string(&nonce);
	if !(8..=249).contains(&text.len()) || !text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
		return Err(ApiError::msg("INTERNAL_SERVER_ERROR", "getNonce() must return 8-249 characters from [A-Za-z0-9_-]").into());
	}
	let expires_at = now_ms() + options.nonce_ttl_ms.unwrap_or(DEFAULT_NONCE_TTL_MS);
	let mut verification = Record::new();
	verification.insert("identifier".into(), json!(format!("{VERIFICATION_PREFIX}{text}")));
	verification.insert("value".into(), json!(public_key));
	verification.insert("expiresAt".into(), json!(better_auth::time::iso(better_auth::runtime::from_ms(expires_at))));
	ctx.internal().create_verification_value(ctx.scope(), verification).await?;
	ctx.json(json!({ "nonce": nonce }))
}

/// What `/nostr/login` and `/nostr/add-pubkey` share: the request carries a
/// NIP-98 event signed for this endpoint and nonce, and the nonce, issued
/// to the event's key, is used up. Returns the key.
async fn authorize(ctx: &Ctx, path: &str, missing_token: &str) -> Result<String> {
	let token = ctx.header("authorization").unwrap_or_default();
	if token.is_empty() {
		return Err(ApiError::msg("BAD_REQUEST", missing_token).into());
	}
	let nonce = js_trim(ctx.body_str("nonce").unwrap_or_default());
	if nonce.is_empty() {
		return Err(ApiError::msg("BAD_REQUEST", "Missing nonce").into());
	}
	let event = nip98::unpack(token).map_err(|message| ApiError::msg("BAD_REQUEST", message))?;
	let base_url = &ctx.auth.base_url;
	let url = format!("{}{path}", base_url.strip_suffix('/').unwrap_or(base_url));
	nip98::validate(&event, &url, "post", &json!({ "nonce": nonce }), now_ms()).map_err(|message| ApiError::msg("UNAUTHORIZED", message))?;
	let pubkey = event["pubkey"].as_str().unwrap_or_default();
	// One row per nonce, holding the key it was issued for.
	let issued = ctx.internal().consume_verification_value(ctx.scope(), &format!("{VERIFICATION_PREFIX}{nonce}")).await?;
	if issued.as_ref().and_then(|v| str_field(v, "value")) != Some(pubkey) {
		return Err(ApiError::msg("UNAUTHORIZED", "Invalid or expired nonce").into());
	}
	Ok(pubkey.to_string())
}

fn pubkey_row(pubkey: &str, user_id: &Value, name: Option<&Value>) -> Record {
	let mut row = Record::new();
	row.insert("publicKey".into(), json!(pubkey));
	row.insert("userId".into(), user_id.clone());
	if let Some(name) = name {
		row.insert("name".into(), name.clone());
	}
	row.insert("createdAt".into(), json!(better_auth::time::now_iso()));
	row
}

async fn login(ctx: &mut Ctx) -> Result<Reply> {
	let options = options(ctx)?;
	let pubkey = authorize(ctx, "/nostr/login", "Missing authorization token").await?;
	let scope = ctx.scope().clone();
	let user = match scope.adapter().find_one(TABLE, &[Where::eq("publicKey", pubkey.as_str())], None).await? {
		None => {
			if options.disable_implicit_sign_up {
				return Err(ApiError::msg("UNAUTHORIZED", "Nostr pubkey not registered").into());
			}
			let npub = npub(&pubkey)?;
			let email = match &options.generate_email {
				Some(generate) => generate.call(vec![json!(npub), json!(pubkey)]).await?,
				None => Value::Null,
			};
			let mut user = profile::user_info(ctx, &options, &pubkey, Action::Create).await.unwrap_or_default();
			if !user.get("name").is_some_and(truthy) {
				user.insert("name".into(), json!(npub));
			}
			user.insert("email".into(), if email.is_null() { json!(format!("{npub}@nostr.local")) } else { email });
			let Some(user) = ctx.internal().create_user(&scope, user, json!({ "method": "nostr" })).await? else {
				return Err(ApiError::msg("INTERNAL_SERVER_ERROR", "Failed to create user").into());
			};
			scope.adapter().create(TABLE, pubkey_row(&pubkey, &user["id"], None), false).await?;
			user
		}
		Some(row) => {
			let user_id = better_auth::js::string(&row["userId"]);
			let Some(user) = ctx.internal().find_user_by_id(&scope, &user_id).await? else {
				return Err(ApiError::msg("UNAUTHORIZED", "User not found").into());
			};
			let info = if options.override_user_info_on_sign_in { profile::user_info(ctx, &options, &pubkey, Action::Update).await } else { None };
			match info {
				Some(info) => ctx.internal().update_user(&scope, &user_id, info).await?.unwrap_or(user),
				None => user,
			}
		}
	};
	let user_id = better_auth::js::string(&user["id"]);
	let Some(session) = ctx.internal().create_session(&scope, &user_id, false, None, false, false).await? else {
		return Err(ApiError::msg("UNAUTHORIZED", "Failed to create session").into());
	};
	let signed_in = SessionWithUser { session, user };
	ctx.set_session_cookie(&signed_in, None, CookieAttributes::default()).await?;
	ctx.json(signed_in.to_json())
}

async fn add_pubkey(ctx: &mut Ctx) -> Result<Reply> {
	let Some(user_id) = ctx.session.as_ref().map(|s| s.user["id"].clone()) else {
		return Err(ApiError::msg("UNAUTHORIZED", "Not signed in").into());
	};
	let pubkey = authorize(ctx, "/nostr/add-pubkey", "Missing NIP-98 authorization token").await?;
	let adapter = ctx.scope().adapter();
	let row = match adapter.find_one(TABLE, &[Where::eq("publicKey", pubkey.as_str())], None).await? {
		Some(row) if row["userId"] != user_id => {
			return Err(ApiError::msg("CONFLICT", "Pubkey is already linked to another account").into());
		}
		Some(row) => row,
		None => adapter.create(TABLE, pubkey_row(&pubkey, &user_id, ctx.body.get("name")), false).await?,
	};
	ctx.json(json!({ "pubkey": row }))
}

fn nonce_body() -> Schema {
	let hex64 = |key: &Value| {
		let ok = key.as_str().is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
		(!ok).then_some("publicKey must be 64 hex chars")
	};
	v::object(vec![("publicKey", Schema::Refine(Box::new(v::string()), hex64))])
}

/// `z.string().min(1, "nonce is required")`.
fn nonce_field() -> Schema {
	Schema::Refine(Box::new(v::string()), |nonce| (nonce.as_str() == Some("")).then_some("nonce is required"))
}

fn login_body() -> Schema {
	v::object(vec![("nonce", nonce_field())])
}

fn add_pubkey_body() -> Schema {
	let name = Schema::String { min: Some(1), max: Some(120), format: None };
	v::object(vec![("nonce", nonce_field()), ("name", v::optional(name))])
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for Nostr {
	fn id(&self) -> &str {
		"nostr"
	}

	fn endpoints(&self) -> Vec<Endpoint> {
		vec![
			Endpoint {
				body: Some(nonce_body),
				operation_id: Some("getNostrNonce"),
				..Endpoint::new("getNostrNonce", "/nostr/nonce", &["POST"], |ctx| boxed(get_nonce(ctx)))
			},
			Endpoint {
				body: Some(login_body),
				operation_id: Some("loginNostr"),
				..Endpoint::new("loginNostr", "/nostr/login", &["POST"], |ctx| boxed(login(ctx)))
			},
			Endpoint {
				body: Some(add_pubkey_body),
				middleware: &[session_middleware],
				operation_id: Some("addNostrPubkey"),
				..Endpoint::new("addPubkey", "/nostr/add-pubkey", &["POST"], |ctx| boxed(add_pubkey(ctx)))
			},
		]
	}
}
