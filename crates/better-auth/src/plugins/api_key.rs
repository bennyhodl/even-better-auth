//! The API key plugin: keys for a user (or an organization) that verify
//! without a session, each with its own expiry, usage quota and rate limit.
//!
//! Ported (`storage: "database"`, the default): `createApiKey`,
//! `verifyApiKey` (server only), `getApiKey`, `updateApiKey`, `deleteApiKey`,
//! `listApiKeys`, `deleteAllExpiredApiKeys`, the `apikey` table, several
//! configurations (`configId`), key hashing, permissions, metadata, per-key
//! rate limiting and quota with guarded writes, organization-owned keys
//! (`references: "organization"`) and `enableSessionForAPIKeys`.
//!
//! Not ported: `storage: "secondary-storage"` (with or without
//! `fallbackToDatabase`) and `customStorage`: a configuration that asks for
//! them fails with a configuration error instead of using the database.
//! `deferUpdates` runs its updates before the response. Organization
//! permission checks know the organization plugin's `creatorRole` and
//! `roles`, not dynamic access control.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::{Hook, HookResult, Matcher, Plugin};
use crate::BetterAuth;
use crate::api::session::session_middleware;
use crate::api::{Ctx, Endpoint, Reply};
use crate::callback::Callback;
use crate::db::{Adapter, Direction, FindMany, Operator, Record, SortBy, Where, str_field};
use crate::endpoints::Call;
use crate::error::{ApiError, Error, Result};
use crate::hooks::Auth;
use crate::models::js_date;
use crate::options::{PluginOptions, PluginTable};
use crate::runtime::{boxed, now_ms};
use crate::validation as v;

crate::error::error_codes! {
	/// `API_KEY_ERROR_CODES` upstream.
	INVALID_METADATA_TYPE = "metadata must be an object or undefined",
	REFILL_AMOUNT_AND_INTERVAL_REQUIRED = "refillAmount is required when refillInterval is provided",
	REFILL_INTERVAL_AND_AMOUNT_REQUIRED = "refillInterval is required when refillAmount is provided",
	USER_BANNED = "User is banned",
	UNAUTHORIZED_SESSION = "Unauthorized or invalid session",
	KEY_NOT_FOUND = "API Key not found",
	KEY_DISABLED = "API Key is disabled",
	KEY_EXPIRED = "API Key has expired",
	USAGE_EXCEEDED = "API Key has reached its usage limit",
	KEY_NOT_RECOVERABLE = "API Key is not recoverable",
	EXPIRES_IN_IS_TOO_SMALL = "The expiresIn is smaller than the predefined minimum value.",
	EXPIRES_IN_IS_TOO_LARGE = "The expiresIn is larger than the predefined maximum value.",
	INVALID_REMAINING = "The remaining count is either too large or too small.",
	INVALID_PREFIX_LENGTH = "The prefix length is either too large or too small.",
	INVALID_NAME_LENGTH = "The name length is either too large or too small.",
	METADATA_DISABLED = "Metadata is disabled.",
	RATE_LIMIT_EXCEEDED = "Rate limit exceeded.",
	NO_VALUES_TO_UPDATE = "No values to update.",
	KEY_DISABLED_EXPIRATION = "Custom key expiration values are disabled.",
	INVALID_API_KEY = "Invalid API key.",
	INVALID_USER_ID_FROM_API_KEY = "The user id from the API key is invalid.",
	INVALID_REFERENCE_ID_FROM_API_KEY = "The reference id from the API key is invalid.",
	INVALID_API_KEY_GETTER_RETURN_TYPE = "API Key getter returned an invalid key type. Expected string.",
	SERVER_ONLY_PROPERTY = "The property you're trying to set can only be set from the server auth instance only.",
	FAILED_TO_UPDATE_API_KEY = "Failed to update API key",
	NAME_REQUIRED = "API Key name is required.",
	ORGANIZATION_ID_REQUIRED = "Organization ID is required for organization-owned API keys.",
	USER_NOT_MEMBER_OF_ORGANIZATION = "You are not a member of the organization that owns this API key.",
	INSUFFICIENT_API_KEY_PERMISSIONS = "You do not have permission to perform this action on organization API keys.",
	NO_DEFAULT_API_KEY_CONFIGURATION_FOUND = "No default api-key configuration found.",
	ORGANIZATION_PLUGIN_REQUIRED = "Organization plugin is required for organization-owned API keys. Please install and configure the organization plugin.",
}

/// The table's schema key.
const TABLE: &str = "apikey";

// ---- options ---------------------------------------------------------------------

/// The header(s) a key is read from.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Headers {
	One(String),
	Many(Vec<String>),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Storage {
	#[default]
	Database,
	SecondaryStorage,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum References {
	#[default]
	User,
	Organization,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct StartingCharacters {
	/// Keep the first characters of a key in `start`. Default true.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub should_store: Option<bool>,
	/// How many, the prefix included. Default 6.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub characters_length: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct KeyExpiration {
	/// Seconds a new key lives. Default none.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub default_expires_in: Option<i64>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub disable_custom_expires_time: Option<bool>,
	/// Days. Default 1.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub min_expires_in: Option<f64>,
	/// Days. Default 365.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub max_expires_in: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RateLimit {
	/// Default true.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub enabled: Option<bool>,
	/// Milliseconds. Default one day.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub time_window: Option<i64>,
	/// Requests per window. Default 10.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub max_requests: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Permissions {
	/// The permissions a key gets when none are given: `{ "files": ["read"] }`.
	/// A JavaScript host may give a function of the reference id.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub default_permissions: Option<Value>,
}

/// One set of key settings, `ApiKeyConfigurationOptions` upstream. A
/// JavaScript host's functions (`customKeyGenerator`, `customAPIKeyGetter`,
/// `customAPIKeyValidator`, a function `defaultPermissions`) travel as
/// callbacks next to these fields.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Configuration {
	#[serde(skip_serializing_if = "Option::is_none")]
	pub config_id: Option<String>,
	/// Default `x-api-key`.
	#[serde(rename = "apiKeyHeaders", skip_serializing_if = "Option::is_none")]
	pub api_key_headers: Option<Headers>,
	/// Store keys as they are. Default false.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub disable_key_hashing: Option<bool>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub starting_characters_config: Option<StartingCharacters>,
	/// Default 64, the prefix not counted.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub default_key_length: Option<usize>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub default_prefix: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub maximum_prefix_length: Option<usize>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub minimum_prefix_length: Option<usize>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub maximum_name_length: Option<usize>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub minimum_name_length: Option<usize>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub require_name: Option<bool>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub enable_metadata: Option<bool>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub key_expiration: Option<KeyExpiration>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub rate_limit: Option<RateLimit>,
	/// A valid key in a request header stands for its user's session.
	#[serde(rename = "enableSessionForAPIKeys", skip_serializing_if = "Option::is_none")]
	pub enable_session_for_api_keys: Option<bool>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub permissions: Option<Permissions>,
	/// Only `database` is ported.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub storage: Option<Storage>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub defer_updates: Option<bool>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub references: Option<References>,
}

/// The names of the `apikey` table and its fields.
#[derive(Debug, Clone, Default)]
pub struct SchemaMapping {
	pub model_name: Option<String>,
	/// Logical field name to column.
	pub fields: IndexMap<String, String>,
}

/// `apiKey(configurations, options)`: one configuration, or several with
/// unique `configId`s.
#[derive(Debug, Clone)]
pub struct Options {
	pub configurations: Vec<Configuration>,
	pub schema: SchemaMapping,
}

impl Default for Options {
	fn default() -> Self {
		Options { configurations: vec![Configuration::default()], schema: SchemaMapping::default() }
	}
}

impl From<Options> for PluginOptions {
	fn from(o: Options) -> PluginOptions {
		let schema = schema(&o.configurations.iter().map(resolve_rate_limit_defaults).collect::<Vec<_>>(), &o.schema);
		let mut rest = IndexMap::new();
		rest.insert("options".into(), json!({ "configurations": serde_json::to_value(&o.configurations).expect("options serialize") }));
		PluginOptions { id: "api-key".into(), rest, schema, ..Default::default() }
	}
}

const DAY_MS: i64 = 1000 * 60 * 60 * 24;

/// The rate limit a configuration gives new keys, `(timeWindow, maxRequests)`.
fn resolve_rate_limit_defaults(c: &Configuration) -> (i64, i64) {
	let r = c.rate_limit.clone().unwrap_or_default();
	(r.time_window.unwrap_or(DAY_MS), r.max_requests.unwrap_or(10))
}

/// The `apikey` table, `apiKeySchema` upstream. With one configuration its
/// rate limit is the default of new rows. `metadata` is a plain string
/// column: the plugin writes and reads its JSON itself (see [`Codec`]).
pub fn schema(limits: &[(i64, i64)], mapping: &SchemaMapping) -> IndexMap<String, PluginTable> {
	let (window, max) = match limits {
		[one] => *one,
		_ => (DAY_MS, 10),
	};
	let input_off = |kind: &str, required: bool| json!({ "type": kind, "required": required, "input": false });
	let base = json!({
		"apikey": { "fields": {
			"configId": { "type": "string", "required": true, "defaultValue": "default", "input": false, "index": true },
			"name": input_off("string", false),
			"start": input_off("string", false),
			"referenceId": { "type": "string", "required": true, "input": false, "index": true },
			"prefix": input_off("string", false),
			"key": { "type": "string", "required": true, "input": false, "index": true },
			"refillInterval": input_off("number", false),
			"refillAmount": input_off("number", false),
			"lastRefillAt": input_off("date", false),
			"enabled": { "type": "boolean", "required": false, "input": false, "defaultValue": true },
			"rateLimitEnabled": { "type": "boolean", "required": false, "input": false, "defaultValue": true },
			"rateLimitTimeWindow": { "type": "number", "required": false, "input": false, "defaultValue": window },
			"rateLimitMax": { "type": "number", "required": false, "input": false, "defaultValue": max },
			"requestCount": { "type": "number", "required": false, "input": false, "defaultValue": 0 },
			"remaining": input_off("number", false),
			"lastRequest": input_off("date", false),
			"expiresAt": input_off("date", false),
			"createdAt": input_off("date", true),
			"updatedAt": input_off("date", true),
			"permissions": input_off("string", false),
			"metadata": { "type": "string", "required": false, "input": true },
		}},
	});
	let mut tables: IndexMap<String, PluginTable> = serde_json::from_value(base).expect("the api-key schema parses");
	let table = tables.get_mut(TABLE).expect("a declared table");
	table.model_name = mapping.model_name.clone();
	for (field, column) in &mapping.fields {
		if let Some(f) = table.fields.get_mut(field) {
			f.field_name = Some(column.clone());
		}
	}
	tables
}

// ---- resolved configuration --------------------------------------------------------

#[derive(Clone)]
enum DefaultPermissions {
	None,
	Static(Map<String, Value>),
	Fn(Callback),
}

/// A configuration with every default applied (`PredefinedApiKeyOptions`).
struct Resolved {
	/// `"default"` for a configuration without a `configId`.
	config_id: String,
	headers: Vec<String>,
	default_key_length: usize,
	default_prefix: Option<String>,
	maximum_prefix_length: usize,
	minimum_prefix_length: usize,
	maximum_name_length: usize,
	minimum_name_length: usize,
	enable_metadata: bool,
	disable_key_hashing: bool,
	require_name: bool,
	rate_limit_enabled: bool,
	rate_limit_time_window: i64,
	rate_limit_max: i64,
	default_expires_in: Option<i64>,
	disable_custom_expires_time: bool,
	max_expires_in_days: f64,
	min_expires_in_days: f64,
	store_start: bool,
	start_length: usize,
	enable_session: bool,
	references: References,
	permissions: DefaultPermissions,
	custom_getter: Option<Callback>,
	custom_validator: Option<Callback>,
	custom_generator: Option<Callback>,
}

impl Resolved {
	fn new(p: &PluginOptions, raw: &Value, c: &Configuration) -> Resolved {
		let limit = c.rate_limit.clone().unwrap_or_default();
		let expiration = c.key_expiration.clone().unwrap_or_default();
		let starting = c.starting_characters_config.clone().unwrap_or_default();
		let callback = |k: &str| raw.get(k).and_then(|f| p.callback(f));
		let permissions = match raw.pointer("/permissions/defaultPermissions") {
			Some(f) if f.get("$fn").is_some() => p.callback(f).map_or(DefaultPermissions::None, DefaultPermissions::Fn),
			Some(Value::Object(m)) => DefaultPermissions::Static(m.clone()),
			_ => DefaultPermissions::None,
		};
		Resolved {
			config_id: c.config_id.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| "default".into()),
			headers: match &c.api_key_headers {
				None => vec!["x-api-key".into()],
				Some(Headers::One(h)) => vec![h.clone()],
				Some(Headers::Many(h)) => h.clone(),
			},
			default_key_length: c.default_key_length.filter(|l| *l != 0).unwrap_or(64),
			default_prefix: c.default_prefix.clone(),
			maximum_prefix_length: c.maximum_prefix_length.unwrap_or(32),
			minimum_prefix_length: c.minimum_prefix_length.unwrap_or(1),
			maximum_name_length: c.maximum_name_length.unwrap_or(32),
			minimum_name_length: c.minimum_name_length.unwrap_or(1),
			enable_metadata: c.enable_metadata.unwrap_or(false),
			disable_key_hashing: c.disable_key_hashing.unwrap_or(false),
			require_name: c.require_name.unwrap_or(false),
			rate_limit_enabled: limit.enabled.unwrap_or(true),
			rate_limit_time_window: limit.time_window.unwrap_or(DAY_MS),
			rate_limit_max: limit.max_requests.unwrap_or(10),
			default_expires_in: expiration.default_expires_in,
			disable_custom_expires_time: expiration.disable_custom_expires_time.unwrap_or(false),
			max_expires_in_days: expiration.max_expires_in.unwrap_or(365.0),
			min_expires_in_days: expiration.min_expires_in.unwrap_or(1.0),
			store_start: starting.should_store.unwrap_or(true),
			start_length: starting.characters_length.unwrap_or(6),
			enable_session: c.enable_session_for_api_keys.unwrap_or(false),
			references: c.references.unwrap_or_default(),
			permissions,
			custom_getter: callback("customAPIKeyGetter"),
			custom_validator: callback("customAPIKeyValidator"),
			custom_generator: callback("customKeyGenerator"),
		}
	}
}

struct Config {
	configs: Vec<Arc<Resolved>>,
	/// Why the plugin cannot run: set at startup, raised by every use.
	problem: Option<String>,
}

pub struct ApiKeyPlugin(Arc<Config>);

impl ApiKeyPlugin {
	pub fn new(p: &PluginOptions) -> Self {
		let raw = p.rest.get("options").cloned().unwrap_or(Value::Null);
		let list = raw.get("configurations").and_then(Value::as_array).cloned().unwrap_or_default();
		let mut parsed = vec![];
		let mut problem = None;
		for item in &list {
			match serde_json::from_value::<Configuration>(item.clone()) {
				Ok(c) => parsed.push((item, c)),
				Err(e) => problem = Some(format!("The api-key configuration is invalid: {e}")),
			}
		}
		// Several configurations tell each other apart by `configId`.
		if list.len() > 1 {
			if parsed.iter().any(|(_, c)| c.config_id.as_deref().is_none_or(str::is_empty)) {
				problem = Some("configId is required for each API key configuration in the api-key plugin.".into());
			} else {
				let mut ids: Vec<&str> = parsed.iter().filter_map(|(_, c)| c.config_id.as_deref()).collect();
				let total = ids.len();
				ids.sort_unstable();
				ids.dedup();
				if ids.len() != total {
					problem = Some("configId must be unique for each API key configuration in the api-key plugin.".into());
				}
			}
		}
		if problem.is_none() && parsed.iter().any(|(_, c)| c.storage == Some(Storage::SecondaryStorage)) {
			problem = Some("The api-key plugin's `storage: \"secondary-storage\"` (and `customStorage`) is not supported by the native port; use `storage: \"database\"`.".into());
		}
		let configs = parsed.iter().map(|(raw, c)| Arc::new(Resolved::new(p, raw, c))).collect();
		ApiKeyPlugin(Arc::new(Config { configs, problem }))
	}
}

impl Config {
	/// `resolveConfiguration`: the configuration for `config_id`, else the
	/// default one.
	fn resolve(&self, ctx: &Ctx, config_id: Option<&str>) -> Result<Arc<Resolved>> {
		let default = || {
			self.configs.iter().find(|c| c.config_id == "default").cloned().ok_or_else(|| {
				ctx.auth.logger.error("No default api-key configuration found. Either provide an api-key configuration with configId 'default' or provide a configuration with no `configId` set.");
				Error::from(ApiError::from_code("BAD_REQUEST", codes::NO_DEFAULT_API_KEY_CONFIGURATION_FOUND))
			})
		};
		match config_id.filter(|c| !c.is_empty()) {
			None => default(),
			Some(id) => match self.configs.iter().find(|c| c.config_id == id) {
				Some(c) => Ok(c.clone()),
				None => default(),
			},
		}
	}
}

fn config(ctx: &Ctx) -> Result<Arc<Config>> {
	let config = super::find::<ApiKeyPlugin>(&ctx.auth).expect("the api-key plugin serves its own endpoints").0.clone();
	match &config.problem {
		Some(message) => Err(Error::config(message.clone())),
		None => Ok(config),
	}
}

// ---- rows ------------------------------------------------------------------------

fn num(r: &Record, k: &str) -> Option<i64> {
	r.get(k).and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
}

fn ms(r: &Record, k: &str) -> Option<i64> {
	r.get(k).and_then(crate::time::to_ms)
}

/// `=== false`, for databases that store booleans as 0 and 1.
fn is_false(v: Option<&Value>) -> bool {
	matches!(v, Some(Value::Bool(false))) || matches!(v, Some(Value::Number(n)) if n.as_i64() == Some(0))
}

fn row_id(r: &Record) -> String {
	match r.get("id") {
		Some(Value::String(s)) => s.clone(),
		Some(other) => other.to_string(),
		None => String::new(),
	}
}

fn iso_at(ms: i64) -> String {
	crate::time::iso(crate::runtime::from_ms(ms))
}

/// `isDefaultConfigId`.
fn is_default_config(id: Option<&str>) -> bool {
	id.is_none_or(|i| i.is_empty() || i == "default")
}

/// `configIdMatches`.
fn config_matches(key: Option<&str>, expected: Option<&str>) -> bool {
	if is_default_config(key) && is_default_config(expected) {
		return true;
	}
	key == expected
}

/// How `metadata` is stored. The adapter of a JavaScript host applies the
/// schema's `transform` (stringify on write, parse on read) to every call;
/// then the plugin passes objects. Otherwise the plugin does it itself.
#[derive(Clone, Copy)]
struct Codec {
	adapter_owned: bool,
}

/// What a stored `metadata` holds.
struct Decoded {
	value: Value,
	/// Stringified twice by an older version; written back as it should be.
	legacy: bool,
}

impl Codec {
	fn of(ctx: &Ctx) -> Codec {
		let owned = ctx
			.auth
			.schema
			.table(TABLE)
			.and_then(|t| t.field("metadata"))
			.is_some_and(|f| f.transform.input.is_some() || f.transform.output.is_some());
		Codec { adapter_owned: owned }
	}

	fn encode(self, metadata: &Value) -> Value {
		match metadata {
			Value::Null => Value::Null,
			m if self.adapter_owned => m.clone(),
			m => Value::String(m.to_string()),
		}
	}

	/// `parseDoubleStringifiedMetadata` over what the adapter returned.
	fn decode(self, stored: Option<&Value>) -> Decoded {
		let parse = |s: &str| serde_json::from_str::<Value>(s).ok();
		let (value, legacy) = match stored {
			None | Some(Value::Null) => (Value::Null, false),
			Some(Value::String(s)) if s.is_empty() => (Value::Null, false),
			Some(Value::String(s)) => match parse(s) {
				Some(Value::String(inner)) => (parse(&inner).unwrap_or(Value::Null), true),
				Some(parsed) => (parsed, self.adapter_owned),
				None => (Value::Null, false),
			},
			Some(object) => (object.clone(), false),
		};
		Decoded { value, legacy }
	}
}

/// The JSON a stored `permissions` string holds.
fn parse_permissions(stored: Option<&Value>) -> Value {
	match stored {
		Some(Value::String(s)) if !s.is_empty() => serde_json::from_str(s).unwrap_or(Value::Null),
		_ => Value::Null,
	}
}

/// A row as endpoints return it: without the key, with its metadata and
/// permissions parsed.
fn present(mut row: Record, metadata: Value) -> Record {
	row.remove("key");
	let permissions = parse_permissions(row.get("permissions"));
	row.insert("metadata".into(), metadata);
	row.insert("permissions".into(), permissions);
	row
}

/// `migrateDoubleStringifiedMetadata`: the metadata of `row`, rewritten
/// when it was stored the legacy way.
async fn read_metadata(ctx: &Ctx, row: &Record) -> Value {
	let codec = Codec::of(ctx);
	let decoded = codec.decode(row.get("metadata"));
	if decoded.legacy {
		let mut update = Record::new();
		update.insert("metadata".into(), codec.encode(&decoded.value));
		let migrated = ctx.scope().adapter().update(TABLE, &[Where::eq("id", row.get("id").cloned().unwrap_or(Value::Null))], update).await;
		if let Err(e) = migrated {
			ctx.auth.logger.warn(&format!("Failed to migrate double-stringified metadata for API key {}: {e}", row_id(row)));
		}
	}
	decoded.value
}

fn hash_key(key: &str) -> String {
	crate::crypto::b64url_encode(&crate::crypto::sha256(key.as_bytes()))
}

fn js_len(s: &str) -> usize {
	s.encode_utf16().count()
}

fn error(status: &'static str, code: crate::error::ErrorCode) -> Error {
	ApiError::from_code(status, code).into()
}

/// A body value its `z.coerce.string()` schema made a string.
fn coerced(value: &Value, key: &str) -> Option<String> {
	value.get(key)?.as_str().map(String::from)
}

// ---- access control ---------------------------------------------------------------

/// `role(statements).authorize(request)` with `AND`: every requested
/// resource must be granted, with all of its requested actions.
fn authorize(statements: &Map<String, Value>, request: &Map<String, Value>) -> bool {
	let mut any = false;
	for (resource, requested) in request {
		let Some(allowed) = statements.get(resource).and_then(Value::as_array) else { return false };
		let Some(actions) = requested.as_array().filter(|a| !a.is_empty()) else { return false };
		if !actions.iter().all(|a| a.as_str().is_some_and(|a| allowed.iter().any(|x| x.as_str() == Some(a)))) {
			return false;
		}
		any = true;
	}
	any
}

#[derive(Clone, Copy)]
enum Action {
	Create,
	Read,
	Update,
	Delete,
}

impl Action {
	fn as_str(self) -> &'static str {
		match self {
			Action::Create => "create",
			Action::Read => "read",
			Action::Update => "update",
			Action::Delete => "delete",
		}
	}
}

/// `checkOrgApiKeyPermission`: `user_id` must be a member of the
/// organization whose role allows `action` on `apiKey`. The creator role
/// may do everything.
async fn check_org_permission(ctx: &Ctx, user_id: &str, organization_id: &str, action: Action) -> Result<()> {
	let Some(org) = ctx.auth.options.plugins.iter().find(|p| p.id == "organization") else {
		return Err(error("INTERNAL_SERVER_ERROR", codes::ORGANIZATION_PLUGIN_REQUIRED));
	};
	let org_options = org.rest.get("options").cloned().unwrap_or(Value::Null);
	let member =
		ctx.scope().adapter().find_one("member", &[Where::eq("userId", user_id), Where::eq("organizationId", organization_id)], None).await?;
	let Some(member) = member else { return Err(error("FORBIDDEN", codes::USER_NOT_MEMBER_OF_ORGANIZATION)) };
	let creator = org_options.get("creatorRole").and_then(Value::as_str).filter(|r| !r.is_empty()).unwrap_or("owner");
	let roles = super::organization::parse_roles(&json!(str_field(&member, "role").unwrap_or_default()));
	let request = json!({ "apiKey": [action.as_str()] }).as_object().cloned().unwrap_or_default();
	let custom = org_options.get("roles").and_then(Value::as_object);
	let allowed = roles.split(',').filter(|r| !r.is_empty()).any(|role| {
		role == creator
			|| custom
				.and_then(|c| c.get(role))
				.and_then(|r| r.get("statements"))
				.and_then(Value::as_object)
				.is_some_and(|statements| authorize(statements, &request))
	});
	if allowed { Ok(()) } else { Err(error("FORBIDDEN", codes::INSUFFICIENT_API_KEY_PERMISSIONS)) }
}

// ---- storage ---------------------------------------------------------------------

static LAST_CHECKED: AtomicI64 = AtomicI64::new(0);

/// `deleteAllExpiredApiKeys`: at most every ten seconds unless `bypass`.
async fn delete_all_expired(ctx: &Ctx, bypass: bool) {
	let now = now_ms();
	if !bypass {
		let last = LAST_CHECKED.load(Ordering::Relaxed);
		if last != 0 && now - last < 10_000 {
			return;
		}
	}
	LAST_CHECKED.store(now, Ordering::Relaxed);
	let expired = [Where::op("expiresAt", Operator::Lt, iso_at(now)), Where::op("expiresAt", Operator::Ne, Value::Null)];
	if let Err(e) = ctx.scope().adapter().delete_many(TABLE, &expired).await {
		ctx.auth.logger.error_with("Failed to delete expired API keys:", e);
	}
}

async fn find_by(ctx: &Ctx, field: &str, value: &str) -> Result<Option<Record>> {
	ctx.scope().adapter().find_one(TABLE, &[Where::eq(field, value)], None).await
}

async fn delete_row(ctx: &Ctx, row: &Record) -> Result<()> {
	ctx.scope().adapter().delete(TABLE, &[Where::eq("id", row.get("id").cloned().unwrap_or(Value::Null))]).await
}

/// A row and the configuration that governs it, looked up by `id` for the
/// key endpoints: unknown or foreign-configured ids are "not found".
async fn find_by_id(ctx: &Ctx, config: &Config, id: &str, config_id: Option<&str>) -> Result<(Record, Arc<Resolved>)> {
	let lookup = config.resolve(ctx, config_id)?;
	let Some(row) = find_by(ctx, "id", id).await? else { return Err(error("NOT_FOUND", codes::KEY_NOT_FOUND)) };
	if !config_matches(str_field(&row, "configId"), Some(&lookup.config_id)) {
		return Err(error("NOT_FOUND", codes::KEY_NOT_FOUND));
	}
	let opts = config.resolve(ctx, str_field(&row, "configId"))?;
	Ok((row, opts))
}

// ---- rate limit ------------------------------------------------------------------

/// What the current request does to the key's counter, `RateLimitDecision`
/// upstream: decided from one read, applied by guarded writes.
#[derive(Debug, PartialEq)]
enum Decision {
	Skip { last_request: Option<i64> },
	Start { now: i64 },
	Reset { now: i64, window_start: i64 },
	Increment { now: i64, max: i64, window_start: i64 },
	Deny { try_again_in: i64 },
}

/// `evaluateRateLimit`.
fn evaluate_rate_limit(row: &Record, opts: &Resolved, now: i64) -> Decision {
	if !opts.rate_limit_enabled || is_false(row.get("rateLimitEnabled")) {
		return Decision::Skip { last_request: Some(now) };
	}
	let (Some(window), Some(max)) = (num(row, "rateLimitTimeWindow"), num(row, "rateLimitMax")) else {
		return Decision::Skip { last_request: None };
	};
	let Some(last) = ms(row, "lastRequest") else { return Decision::Start { now } };
	let since = now - last;
	if since > window {
		return Decision::Reset { now, window_start: now - window };
	}
	if num(row, "requestCount").unwrap_or(0) >= max {
		return Decision::Deny { try_again_in: window - since };
	}
	Decision::Increment { now, max, window_start: now - window }
}

fn rate_limited(try_again_in: i64) -> Error {
	ApiError::new(
		"TOO_MANY_REQUESTS",
		Some(json!({ "message": codes::RATE_LIMIT_EXCEEDED.message, "code": "RATE_LIMITED", "details": { "tryAgainIn": try_again_in } })),
	)
	.into()
}

/// `consumeRateLimit`: guarded writes, so a burst of concurrent verifies
/// cannot pass the max. A lost guard re-reads the row and decides again.
async fn consume_rate_limit(db: &Arc<dyn Adapter>, mut row: Record, opts: &Resolved) -> Result<Record> {
	loop {
		let id = row.get("id").cloned().unwrap_or(Value::Null);
		let by_id = Where::eq("id", id.clone());
		let (guard, at) = match evaluate_rate_limit(&row, opts, now_ms()) {
			Decision::Deny { try_again_in } => return Err(rate_limited(try_again_in)),
			Decision::Skip { last_request: None } => return Ok(row),
			Decision::Skip { last_request: Some(at) } => {
				let mut update = Record::new();
				update.insert("lastRequest".into(), json!(iso_at(at)));
				return Ok(db.update(TABLE, &[by_id], update).await?.unwrap_or(row));
			}
			Decision::Increment { now, max, window_start } => {
				let mut increment = Map::new();
				increment.insert("requestCount".into(), json!(1));
				let mut set = Record::new();
				set.insert("lastRequest".into(), json!(iso_at(now)));
				let guards = [by_id, Where::op("lastRequest", Operator::Gt, iso_at(window_start)), Where::op("requestCount", Operator::Lt, max)];
				if let Some(updated) = db.increment_one(TABLE, &guards, increment, set).await? {
					return Ok(updated);
				}
				row = match db.find_one(TABLE, &[Where::eq("id", id)], None).await? {
					Some(fresh) => fresh,
					None => return Err(error("UNAUTHORIZED", codes::INVALID_API_KEY)),
				};
				continue;
			}
			Decision::Start { now } => (Where::eq("lastRequest", Value::Null), now),
			Decision::Reset { now, window_start } => (Where::op("lastRequest", Operator::Lte, iso_at(window_start)), now),
		};
		// A fresh window: the count is 1, unless another request opened it first.
		let mut opened = Record::new();
		opened.insert("requestCount".into(), json!(1));
		opened.insert("lastRequest".into(), json!(iso_at(at)));
		if let Some(updated) = db.increment_one(TABLE, &[by_id, guard], Map::new(), opened).await? {
			return Ok(updated);
		}
		row = match db.find_one(TABLE, &[Where::eq("id", id)], None).await? {
			Some(fresh) => fresh,
			None => return Err(error("UNAUTHORIZED", codes::INVALID_API_KEY)),
		};
	}
}

/// `consumeRemaining`: one verification wins a due refill; the decrement
/// applies only while `remaining > 0`.
async fn consume_remaining(db: &Arc<dyn Adapter>, row: &Record) -> Result<Record> {
	let now = now_ms();
	let id = row.get("id").cloned().unwrap_or(Value::Null);
	if let (Some(interval), Some(amount)) = (num(row, "refillInterval").filter(|i| *i != 0), num(row, "refillAmount").filter(|a| *a != 0)) {
		let last = ms(row, "lastRefillAt").or_else(|| ms(row, "createdAt")).unwrap_or(now);
		if now - last > interval {
			let guards = [Where::eq("id", id.clone()), Where::eq("lastRefillAt", row.get("lastRefillAt").cloned().unwrap_or(Value::Null))];
			let mut set = Record::new();
			set.insert("remaining".into(), json!(amount - 1));
			set.insert("lastRefillAt".into(), json!(iso_at(now)));
			if let Some(refilled) = db.increment_one(TABLE, &guards, Map::new(), set).await? {
				return Ok(refilled);
			}
		}
	}
	let mut decrement = Map::new();
	decrement.insert("remaining".into(), json!(-1));
	let guards = [Where::eq("id", id), Where::op("remaining", Operator::Gt, 0)];
	match db.increment_one(TABLE, &guards, decrement, Record::new()).await? {
		Some(updated) => Ok(updated),
		None => Err(error("TOO_MANY_REQUESTS", codes::USAGE_EXCEEDED)),
	}
}

/// `claimUsageInDatabase`: takes a use of the key's quota and a rate-limit
/// slot, and returns the row as they left it.
async fn claim_usage(ctx: &Ctx, row: Record, opts: &Resolved) -> Result<Record> {
	let db = ctx.scope().adapter().clone();
	let mut row = row;
	if row.get("remaining").is_some_and(|r| !r.is_null()) {
		row = consume_remaining(&db, &row).await?;
	}
	row = consume_rate_limit(&db, row, opts).await?;
	let mut stamp = Record::new();
	stamp.insert("updatedAt".into(), json!(crate::time::now_iso()));
	// Gone meanwhile (revoked): do not hand out the stale row.
	match db.update(TABLE, &[Where::eq("id", row.get("id").cloned().unwrap_or(Value::Null))], stamp).await? {
		Some(final_row) => Ok(final_row),
		None => Err(error("UNAUTHORIZED", codes::INVALID_API_KEY)),
	}
}

// ---- verification ----------------------------------------------------------------

/// `validateApiKey`: the key's row after it was checked and one use of it
/// taken, with the configuration it belongs to.
async fn validate_api_key(
	ctx: &Ctx,
	config: &Config,
	key: &str,
	lookup: &Resolved,
	permissions: Option<&Map<String, Value>>,
	expected_config_id: Option<&str>,
	run_custom_validator: bool,
) -> Result<(Record, Arc<Resolved>)> {
	let hashed = if lookup.disable_key_hashing { key.to_string() } else { hash_key(key) };
	let Some(row) = find_by(ctx, "key", &hashed).await? else { return Err(error("UNAUTHORIZED", codes::INVALID_API_KEY)) };
	if expected_config_id.is_some() && !config_matches(str_field(&row, "configId"), expected_config_id) {
		return Err(error("UNAUTHORIZED", codes::INVALID_API_KEY));
	}
	// The key's own configuration governs from here on.
	let opts = config.resolve(ctx, str_field(&row, "configId"))?;
	if run_custom_validator && let Some(validator) = &opts.custom_validator {
		let valid = validator.call(vec![json!({ "ctx": ctx.view(), "key": key })]).await?;
		if !crate::db::schema::truthy(&valid) {
			return Err(error("UNAUTHORIZED", codes::KEY_NOT_FOUND));
		}
	}
	if is_false(row.get("enabled")) {
		return Err(error("UNAUTHORIZED", codes::KEY_DISABLED));
	}
	if let Some(expires_at) = ms(&row, "expiresAt")
		&& now_ms() > expires_at
	{
		delete_row(ctx, &row).await?;
		return Err(error("UNAUTHORIZED", codes::KEY_EXPIRED));
	}
	if let Some(requested) = permissions {
		let granted = parse_permissions(row.get("permissions"));
		let Some(statements) = granted.as_object() else { return Err(error("UNAUTHORIZED", codes::KEY_NOT_FOUND)) };
		if !authorize(statements, requested) {
			return Err(error("UNAUTHORIZED", codes::KEY_NOT_FOUND));
		}
	}
	// A key without refills that ran out is removed.
	if num(&row, "remaining") == Some(0) && row.get("refillAmount").is_none_or(Value::is_null) {
		delete_row(ctx, &row).await?;
		return Err(error("TOO_MANY_REQUESTS", codes::USAGE_EXCEEDED));
	}
	let row = claim_usage(ctx, row, &opts).await?;
	Ok((row, opts))
}

fn verify_failure(e: Error, ctx: &Ctx) -> Value {
	ctx.auth.logger.error_with("Failed to validate API key:", &e);
	let error = match e.as_api() {
		Some(api) => {
			let mut body = api.body.as_ref().and_then(Value::as_object).cloned().unwrap_or_default();
			let message = body.get("message").cloned().unwrap_or(Value::Null);
			body.insert("message".into(), message);
			if body.get("code").is_none() {
				crate::db::take(&mut body, "code");
			}
			Value::Object(body)
		}
		None => json!({ "message": codes::INVALID_API_KEY.message, "code": "INVALID_API_KEY" }),
	};
	json!({ "valid": false, "error": error, "key": null })
}

async fn verify_api_key(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx)?;
	let key = ctx.body_str("key").unwrap_or_default().to_string();
	let config_id = ctx.body_str("configId").map(String::from);
	let permissions = ctx.body.get("permissions").and_then(Value::as_object).cloned();
	let lookup = config.resolve(ctx, config_id.as_deref())?;
	// Scoped: the lookup configuration is the key's; unscoped runs its
	// validator once the key's configuration is known.
	if config_id.is_some()
		&& let Some(validator) = &lookup.custom_validator
	{
		let valid = validator.call(vec![json!({ "ctx": ctx.view(), "key": key })]).await?;
		if !crate::db::schema::truthy(&valid) {
			return ctx.json(json!({ "valid": false, "error": { "message": codes::INVALID_API_KEY.message, "code": "KEY_NOT_FOUND" }, "key": null }));
		}
	}
	let validated = validate_api_key(ctx, &config, &key, &lookup, permissions.as_ref(), config_id.as_deref(), config_id.is_none()).await;
	let (row, _) = match validated {
		Ok(found) => found,
		Err(e) => return ctx.json(verify_failure(e, ctx)),
	};
	let metadata = read_metadata(ctx, &row).await;
	ctx.json(json!({ "valid": true, "error": null, "key": present(row, metadata) }))
}

// ---- endpoints -------------------------------------------------------------------

fn min_one(v: &Value) -> Option<&'static str> {
	(v.as_f64()? < 1.0).then_some("Too small: expected number to be >=1")
}

fn min_zero(v: &Value) -> Option<&'static str> {
	(v.as_f64()? < 0.0).then_some("Too small: expected number to be >=0")
}

fn whole(v: &Value) -> Option<&'static str> {
	(v.as_f64()?.fract() != 0.0).then_some("Invalid input: expected int, received number")
}

fn prefix_format(v: &Value) -> Option<&'static str> {
	let ok = v.as_str()?.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
	let ok = ok && !v.as_str()?.is_empty();
	(!ok).then_some("Invalid prefix format, must be alphanumeric and contain only underscores and hyphens.")
}

fn at_least(schema: v::Schema, check: fn(&Value) -> Option<&'static str>) -> v::Schema {
	v::Schema::Refine(Box::new(schema), check)
}

fn permissions_schema(description: &'static str) -> v::Schema {
	v::describe(v::record(v::array(v::string())), description)
}

fn create_body() -> v::Schema {
	v::object(vec![
		(
			"configId",
			v::optional(v::describe(
				v::string(),
				"The configuration ID to use for the API key. If not provided, the default configuration will be used.",
			)),
		),
		("name", v::optional(v::describe(v::string(), "Name of the Api Key"))),
		("expiresIn", v::nullable(v::optional(at_least(v::describe(v::number(), "Expiration time of the Api Key in seconds"), min_one)))),
		("prefix", v::optional(at_least(v::describe(v::string(), "Prefix of the Api Key"), prefix_format))),
		("remaining", v::nullable(v::optional(at_least(v::describe(v::number(), "Remaining number of requests. Server side only"), min_zero)))),
		("metadata", v::optional(v::any())),
		(
			"refillAmount",
			v::optional(at_least(v::describe(v::number(), "Amount to refill the remaining count of the Api Key. server-only. Eg: 100"), min_one)),
		),
		("refillInterval", v::optional(v::describe(v::number(), "Interval to refill the Api Key in milliseconds. server-only. Eg: 1000"))),
		(
			"rateLimitTimeWindow",
			v::optional(v::describe(
				v::number(),
				"The duration in milliseconds where each request is counted. Once the `maxRequests` is reached, the request will be rejected until the `timeWindow` has passed, at which point the `timeWindow` will be reset. server-only. Eg: 1000",
			)),
		),
		(
			"rateLimitMax",
			v::optional(v::describe(
				v::number(),
				"Maximum amount of requests allowed within a window. Once the `maxRequests` is reached, the request will be rejected until the `timeWindow` has passed, at which point the `timeWindow` will be reset. server-only. Eg: 100",
			)),
		),
		("rateLimitEnabled", v::optional(v::describe(v::boolean(), "Whether the key has rate limiting enabled. server-only. Eg: true"))),
		("permissions", v::optional(permissions_schema("Permissions of the Api Key."))),
		(
			"userId",
			v::optional(v::describe(v::Schema::CoerceString, "User Id of the user that the Api Key belongs to. server-only. Eg: \"user-id\"")),
		),
		(
			"organizationId",
			v::optional(v::describe(v::Schema::CoerceString, "Organization Id of the organization that the Api Key belongs to. Eg: 'org-id'")),
		),
	])
}

/// `createApiKey`'s key: random letters after the prefix.
async fn generate_key(opts: &Resolved, prefix: Option<&str>) -> Result<String> {
	if let Some(generator) = &opts.custom_generator {
		let made = generator.call(vec![json!({ "length": opts.default_key_length, "prefix": prefix })]).await?;
		return made.as_str().map(String::from).ok_or_else(|| Error::internal("customKeyGenerator did not return a string"));
	}
	let letters: Vec<u8> = (b'a'..=b'z').chain(b'A'..=b'Z').collect();
	Ok(format!("{}{}", prefix.unwrap_or_default(), crate::id::random_string(opts.default_key_length, &letters)))
}

async fn create_api_key(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx)?;
	let opts = config.resolve(ctx, ctx.body_str("configId"))?;
	// A key is a long-lived credential: read the session from the store, not
	// from the cookie cache, so a revoked session cannot mint one.
	let session = ctx.session_from_ctx(true, false).await?;
	let is_client = ctx.request.is_some() || ctx.headers.is_some();
	let body = ctx.body.clone();
	let given = |k: &str| body.get(k).filter(|v| !v.is_null());
	let provided = |k: &str| body.get(k).is_some();
	let server_only = provided("refillAmount")
		|| provided("refillInterval")
		|| provided("rateLimitMax")
		|| provided("rateLimitTimeWindow")
		|| provided("rateLimitEnabled")
		|| provided("permissions")
		|| given("remaining").is_some();
	if is_client && server_only {
		return Err(error("BAD_REQUEST", codes::SERVER_ONLY_PROPERTY));
	}
	let body_user = coerced(&body, "userId");
	if ctx.request.is_some() && body.get("userId").is_some() {
		return Err(error("UNAUTHORIZED", codes::UNAUTHORIZED_SESSION));
	}
	let session_user = session.as_ref().and_then(|s| str_field(&s.user, "id")).map(String::from);
	let reference_id = if opts.references == References::Organization {
		let Some(organization_id) = coerced(&body, "organizationId").filter(|o| !o.is_empty()) else {
			return Err(error("BAD_REQUEST", codes::ORGANIZATION_ID_REQUIRED));
		};
		let Some(user_id) = session_user.clone().or(body_user).filter(|u| !u.is_empty()) else {
			return Err(error("UNAUTHORIZED", codes::UNAUTHORIZED_SESSION));
		};
		check_org_permission(ctx, &user_id, &organization_id, Action::Create).await?;
		organization_id
	} else if is_client {
		match session_user.filter(|u| !u.is_empty()) {
			Some(user) => user,
			None => return Err(error("UNAUTHORIZED", codes::UNAUTHORIZED_SESSION)),
		}
	} else {
		let body_user = body_user.filter(|u| !u.is_empty());
		if session_user.is_none() && body_user.is_none() {
			return Err(error("UNAUTHORIZED", codes::UNAUTHORIZED_SESSION));
		}
		// The session's user and the body's must agree.
		if session.is_some() && body_user.is_some() && session_user != body_user {
			return Err(error("UNAUTHORIZED", codes::UNAUTHORIZED_SESSION));
		}
		session_user.or(body_user).unwrap_or_default()
	};

	let metadata = body.get("metadata").filter(|m| crate::db::schema::truthy(m));
	if let Some(m) = metadata {
		if !opts.enable_metadata {
			return Err(error("BAD_REQUEST", codes::METADATA_DISABLED));
		}
		if !m.is_object() && !m.is_array() {
			return Err(error("BAD_REQUEST", codes::INVALID_METADATA_TYPE));
		}
	}
	let refill_amount = given("refillAmount").and_then(Value::as_f64);
	let refill_interval = given("refillInterval").and_then(Value::as_f64);
	if refill_amount.is_some_and(|a| a != 0.0) && !refill_interval.is_some_and(|i| i != 0.0) {
		return Err(error("BAD_REQUEST", codes::REFILL_AMOUNT_AND_INTERVAL_REQUIRED));
	}
	if refill_interval.is_some_and(|i| i != 0.0) && !refill_amount.is_some_and(|a| a != 0.0) {
		return Err(error("BAD_REQUEST", codes::REFILL_INTERVAL_AND_AMOUNT_REQUIRED));
	}
	let expires_in = given("expiresIn").and_then(Value::as_f64);
	if let Some(seconds) = expires_in {
		if opts.disable_custom_expires_time {
			return Err(error("BAD_REQUEST", codes::KEY_DISABLED_EXPIRATION));
		}
		let days = seconds / (60.0 * 60.0 * 24.0);
		if opts.min_expires_in_days > days {
			return Err(error("BAD_REQUEST", codes::EXPIRES_IN_IS_TOO_SMALL));
		} else if opts.max_expires_in_days < days {
			return Err(error("BAD_REQUEST", codes::EXPIRES_IN_IS_TOO_LARGE));
		}
	}
	let prefix = ctx.body_str("prefix").filter(|p| !p.is_empty());
	if let Some(p) = prefix {
		let len = js_len(p);
		if len < opts.minimum_prefix_length || len > opts.maximum_prefix_length {
			return Err(error("BAD_REQUEST", codes::INVALID_PREFIX_LENGTH));
		}
	}
	let name = ctx.body_str("name").filter(|n| !n.is_empty());
	match name {
		Some(n) => {
			let len = js_len(n);
			if len < opts.minimum_name_length || len > opts.maximum_name_length {
				return Err(error("BAD_REQUEST", codes::INVALID_NAME_LENGTH));
			}
		}
		None if opts.require_name => return Err(error("BAD_REQUEST", codes::NAME_REQUIRED)),
		None => {}
	}
	delete_all_expired(ctx, false).await;

	let effective_prefix = prefix.map(String::from).or_else(|| opts.default_prefix.clone());
	let key = generate_key(&opts, effective_prefix.as_deref()).await?;
	let hashed = if opts.disable_key_hashing { key.clone() } else { hash_key(&key) };
	let start = opts.store_start.then(|| key.chars().take(opts.start_length).collect::<String>());
	let default_permissions = match &opts.permissions {
		DefaultPermissions::None => None,
		DefaultPermissions::Static(p) => Some(Value::Object(p.clone())),
		DefaultPermissions::Fn(f) => Some(f.call(vec![json!(reference_id), ctx.view()]).await?).filter(crate::db::schema::truthy),
	};
	let permissions = match body.get("permissions") {
		Some(p) if !p.is_null() => Some(p.to_string()),
		_ => default_permissions.map(|p| p.to_string()),
	};

	let now = crate::time::now_iso();
	let rate_limit_enabled = body.get("rateLimitEnabled").and_then(Value::as_bool).unwrap_or(opts.rate_limit_enabled);
	let mut data = Record::new();
	data.insert("configId".into(), json!(opts.config_id));
	data.insert("createdAt".into(), json!(now));
	data.insert("updatedAt".into(), json!(now));
	data.insert("name".into(), json!(name));
	data.insert("prefix".into(), json!(effective_prefix));
	data.insert("start".into(), json!(start));
	data.insert("key".into(), json!(hashed));
	data.insert("enabled".into(), json!(true));
	data.insert(
		"expiresAt".into(),
		match (expires_in, opts.default_expires_in.filter(|e| *e != 0)) {
			(Some(s), _) => json!(iso_at(now_ms() + (s * 1000.0) as i64)),
			(None, Some(s)) => json!(iso_at(now_ms() + s * 1000)),
			(None, None) => Value::Null,
		},
	);
	data.insert("referenceId".into(), json!(reference_id));
	data.insert("lastRefillAt".into(), Value::Null);
	data.insert("lastRequest".into(), Value::Null);
	data.insert("metadata".into(), Value::Null);
	data.insert("rateLimitMax".into(), given("rateLimitMax").cloned().unwrap_or(json!(opts.rate_limit_max)));
	data.insert("rateLimitTimeWindow".into(), given("rateLimitTimeWindow").cloned().unwrap_or(json!(opts.rate_limit_time_window)));
	data.insert(
		"remaining".into(),
		// An omitted `remaining` is `null` (zod's default), not the refill amount.
		given("remaining").cloned().unwrap_or(Value::Null),
	);
	data.insert("refillAmount".into(), given("refillAmount").cloned().unwrap_or(Value::Null));
	data.insert("refillInterval".into(), given("refillInterval").cloned().unwrap_or(Value::Null));
	data.insert("rateLimitEnabled".into(), json!(rate_limit_enabled));
	data.insert("requestCount".into(), json!(0));
	if let Some(p) = permissions {
		data.insert("permissions".into(), json!(p));
	}
	if let Some(m) = metadata {
		data.insert("metadata".into(), Codec::of(ctx).encode(m));
	}
	let created = ctx.scope().adapter().create(TABLE, data, false).await?;
	let mut out = present(created, body.get("metadata").cloned().filter(|m| !m.is_null()).unwrap_or(Value::Null));
	out.insert("key".into(), json!(key));
	ctx.json(Value::Object(out))
}

fn verify_body() -> v::Schema {
	v::object(vec![
		(
			"configId",
			v::optional(v::describe(
				v::string(),
				"Configuration ID to scope verification to. When omitted, the key is validated against its own configuration.",
			)),
		),
		("key", v::describe(v::string(), "The key to verify")),
		("permissions", v::optional(permissions_schema("The permissions to verify."))),
	])
}

fn get_query() -> v::Schema {
	v::object(vec![
		(
			"configId",
			v::optional(v::describe(
				v::string(),
				"The configuration ID to use for the API key lookup. If not provided, the default configuration will be used.",
			)),
		),
		("id", v::describe(v::string(), "The id of the Api Key")),
	])
}

async fn get_api_key(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx)?;
	let id = ctx.query_str("id").unwrap_or_default().to_string();
	let session = ctx.current_session().clone();
	let user_id = str_field(&session.user, "id").unwrap_or_default().to_string();
	let (row, opts) = find_by_id(ctx, &config, &id, ctx.query_str("configId")).await?;
	let reference_id = str_field(&row, "referenceId").unwrap_or_default().to_string();
	if opts.references == References::Organization {
		check_org_permission(ctx, &user_id, &reference_id, Action::Read).await?;
	} else if reference_id != user_id {
		return Err(error("NOT_FOUND", codes::KEY_NOT_FOUND));
	}
	delete_all_expired(ctx, false).await;
	let metadata = read_metadata(ctx, &row).await;
	ctx.json(Value::Object(present(row, metadata)))
}

fn update_body() -> v::Schema {
	v::object(vec![
		(
			"configId",
			v::optional(v::describe(
				v::string(),
				"The configuration ID to use for the API key lookup. If not provided, the default configuration will be used.",
			)),
		),
		("keyId", v::describe(v::string(), "The id of the Api Key")),
		(
			"userId",
			v::optional(v::describe(v::Schema::CoerceString, "The id of the user which the api key belongs to. server-only. Eg: \"some-user-id\"")),
		),
		("name", v::optional(v::describe(v::string(), "The name of the key"))),
		("enabled", v::optional(v::describe(v::boolean(), "Whether the Api Key is enabled or not"))),
		("remaining", v::optional(at_least(v::describe(v::number(), "The number of remaining requests"), min_one))),
		("refillAmount", v::optional(v::describe(v::number(), "The refill amount"))),
		("refillInterval", v::optional(v::describe(v::number(), "The refill interval"))),
		("metadata", v::optional(v::any())),
		("expiresIn", v::nullable(v::optional(at_least(v::describe(v::number(), "Expiration time of the Api Key in seconds"), min_one)))),
		("rateLimitEnabled", v::optional(v::describe(v::boolean(), "Whether the key has rate limiting enabled."))),
		(
			"rateLimitTimeWindow",
			v::optional(v::describe(v::number(), "The duration in milliseconds where each request is counted. server-only. Eg: 1000")),
		),
		(
			"rateLimitMax",
			v::optional(v::describe(
				v::number(),
				"Maximum amount of requests allowed within a window. Once the `maxRequests` is reached, the request will be rejected until the `timeWindow` has passed, at which point the `timeWindow` will be reset. server-only. Eg: 100",
			)),
		),
		("permissions", v::nullable(v::optional(permissions_schema("Update the permissions on the API Key. server-only.")))),
	])
}

async fn update_api_key(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx)?;
	let session = ctx.session_from_ctx(true, false).await?;
	let auth_required = ctx.request.is_some() || ctx.headers.is_some();
	let body = ctx.body.clone();
	let body_user = coerced(&body, "userId").filter(|u| !u.is_empty());
	let session_user = session.as_ref().and_then(|s| str_field(&s.user, "id")).map(String::from);
	let user_id = if auth_required && session.is_none() { None } else { session_user.clone().or(body_user.clone()) };
	let Some(user_id) = user_id.filter(|u| !u.is_empty()) else { return Err(error("UNAUTHORIZED", codes::UNAUTHORIZED_SESSION)) };
	if session.is_some() && body_user.is_some() && session_user != body_user {
		return Err(error("UNAUTHORIZED", codes::UNAUTHORIZED_SESSION));
	}
	let has = |k: &str| body.get(k).is_some();
	if auth_required
		&& (has("refillAmount")
			|| has("refillInterval")
			|| has("rateLimitMax")
			|| has("rateLimitTimeWindow")
			|| has("rateLimitEnabled")
			|| has("remaining")
			|| has("permissions"))
	{
		return Err(error("BAD_REQUEST", codes::SERVER_ONLY_PROPERTY));
	}
	let key_id = ctx.body_str("keyId").unwrap_or_default().to_string();
	let (row, opts) = find_by_id(ctx, &config, &key_id, ctx.body_str("configId")).await?;
	let reference_id = str_field(&row, "referenceId").unwrap_or_default().to_string();
	if opts.references == References::Organization {
		check_org_permission(ctx, &user_id, &reference_id, Action::Update).await?;
	} else if reference_id != user_id {
		return Err(error("NOT_FOUND", codes::KEY_NOT_FOUND));
	}

	let mut new_values = Record::new();
	if let Some(name) = ctx.body_str("name") {
		let len = js_len(name);
		if len < opts.minimum_name_length || len > opts.maximum_name_length {
			return Err(error("BAD_REQUEST", codes::INVALID_NAME_LENGTH));
		}
		new_values.insert("name".into(), json!(name));
	}
	if let Some(enabled) = body.get("enabled") {
		new_values.insert("enabled".into(), enabled.clone());
	}
	if let Some(expires_in) = body.get("expiresIn") {
		if opts.disable_custom_expires_time {
			return Err(error("BAD_REQUEST", codes::KEY_DISABLED_EXPIRATION));
		}
		if let Some(seconds) = expires_in.as_f64() {
			let days = seconds / (60.0 * 60.0 * 24.0);
			if days < opts.min_expires_in_days {
				return Err(error("BAD_REQUEST", codes::EXPIRES_IN_IS_TOO_SMALL));
			} else if days > opts.max_expires_in_days {
				return Err(error("BAD_REQUEST", codes::EXPIRES_IN_IS_TOO_LARGE));
			}
		}
		let expires_at = match expires_in.as_f64().filter(|s| *s != 0.0) {
			Some(s) => json!(iso_at(now_ms() + (s * 1000.0) as i64)),
			None => Value::Null,
		};
		new_values.insert("expiresAt".into(), expires_at);
	}
	if let Some(metadata) = body.get("metadata")
		&& opts.enable_metadata
	{
		if !(metadata.is_object() || metadata.is_array() || metadata.is_null()) {
			return Err(error("BAD_REQUEST", codes::INVALID_METADATA_TYPE));
		}
		new_values.insert("metadata".into(), Codec::of(ctx).encode(metadata));
	}
	if let Some(remaining) = body.get("remaining") {
		new_values.insert("remaining".into(), remaining.clone());
	}
	let (amount, interval) = (body.get("refillAmount"), body.get("refillInterval"));
	if amount.is_some() || interval.is_some() {
		if amount.is_some() && interval.is_none() {
			return Err(error("BAD_REQUEST", codes::REFILL_AMOUNT_AND_INTERVAL_REQUIRED));
		} else if interval.is_some() && amount.is_none() {
			return Err(error("BAD_REQUEST", codes::REFILL_INTERVAL_AND_AMOUNT_REQUIRED));
		}
		new_values.insert("refillAmount".into(), amount.cloned().unwrap_or(Value::Null));
		new_values.insert("refillInterval".into(), interval.cloned().unwrap_or(Value::Null));
	}
	for field in ["rateLimitEnabled", "rateLimitTimeWindow", "rateLimitMax"] {
		if let Some(value) = body.get(field) {
			new_values.insert(field.into(), value.clone());
		}
	}
	if let Some(permissions) = body.get("permissions") {
		new_values.insert("permissions".into(), json!(permissions.to_string()));
	}
	if new_values.is_empty() {
		return Err(error("BAD_REQUEST", codes::NO_VALUES_TO_UPDATE));
	}
	let updated = ctx
		.scope()
		.adapter()
		.update(TABLE, &[Where::eq("id", row.get("id").cloned().unwrap_or(Value::Null))], new_values)
		.await
		.map_err(|e| Error::from(ApiError::msg("INTERNAL_SERVER_ERROR", e.to_string())))?;
	delete_all_expired(ctx, false).await;
	let row = updated.unwrap_or(row);
	let metadata = read_metadata(ctx, &row).await;
	ctx.json(Value::Object(present(row, metadata)))
}

fn delete_body() -> v::Schema {
	v::object(vec![
		(
			"configId",
			v::optional(v::describe(
				v::string(),
				"The configuration ID to use for the API key lookup. If not provided, the default configuration will be used.",
			)),
		),
		("keyId", v::describe(v::string(), "The id of the Api Key")),
	])
}

async fn delete_api_key(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx)?;
	let session = ctx.current_session().clone();
	if session.user.get("banned") == Some(&Value::Bool(true)) {
		return Err(error("UNAUTHORIZED", codes::USER_BANNED));
	}
	let user_id = str_field(&session.user, "id").unwrap_or_default().to_string();
	let key_id = ctx.body_str("keyId").unwrap_or_default().to_string();
	let (row, opts) = find_by_id(ctx, &config, &key_id, ctx.body_str("configId")).await?;
	let reference_id = str_field(&row, "referenceId").unwrap_or_default().to_string();
	if opts.references == References::Organization {
		check_org_permission(ctx, &user_id, &reference_id, Action::Delete).await?;
	} else if reference_id != user_id {
		return Err(error("NOT_FOUND", codes::KEY_NOT_FOUND));
	}
	delete_row(ctx, &row).await.map_err(|e| Error::from(ApiError::msg("INTERNAL_SERVER_ERROR", e.to_string())))?;
	delete_all_expired(ctx, false).await;
	ctx.json(json!({ "success": true }))
}

fn list_query() -> v::Schema {
	let count = |description| v::optional(at_least(at_least(v::describe(v::Schema::CoerceNumber, description), whole), min_zero));
	v::optional(v::object(vec![
		("configId", v::optional(v::describe(v::string(), "Filter by configuration ID. If not provided, returns keys from all configurations."))),
		(
			"organizationId",
			v::optional(v::describe(
				v::string(),
				"Organization ID to list keys for. If provided, returns organization-owned keys. If not provided, returns user-owned keys.",
			)),
		),
		("limit", count("The number of API keys to return")),
		("offset", count("The offset to start from")),
		("sortBy", v::optional(v::describe(v::string(), "The field to sort by (e.g., createdAt, name, expiresAt)"))),
		("sortDirection", v::optional(v::describe(v::Schema::Enum(&["asc", "desc"]), "The direction to sort by"))),
	]))
}

async fn list_api_keys(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx)?;
	let session = ctx.current_session().clone();
	let user_id = str_field(&session.user, "id").unwrap_or_default().to_string();
	let query = ctx.query.clone();
	let config_id = query.get("configId").and_then(Value::as_str).map(String::from);
	let organization_id = query.get("organizationId").and_then(Value::as_str).filter(|o| !o.is_empty()).map(String::from);
	let limit = query.get("limit").and_then(Value::as_i64);
	let offset = query.get("offset").and_then(Value::as_i64);
	if let Some(org) = &organization_id {
		check_org_permission(ctx, &user_id, org, Action::Read).await?;
	}
	let reference_id = organization_id.clone().unwrap_or(user_id);
	let expected = if organization_id.is_some() { References::Organization } else { References::User };
	if let Some(id) = &config_id {
		// An unknown id falls back to the default configuration, which must exist.
		config.resolve(ctx, Some(id))?;
	}
	let sort_by = query.get("sortBy").and_then(Value::as_str).map(|field| SortBy {
		field: field.to_string(),
		direction: if query.get("sortDirection").and_then(Value::as_str) == Some("desc") { Direction::Desc } else { Direction::Asc },
	});
	let all = ctx
		.scope()
		.adapter()
		.find_many(FindMany { model: TABLE.into(), r#where: vec![Where::eq("referenceId", reference_id.as_str())], sort_by, ..Default::default() })
		.await?;
	let mut keys: Vec<Record> = all
		.into_iter()
		.filter(|key| {
			let key_config = str_field(key, "configId");
			let owned_as = config
				.configs
				.iter()
				.find(|c| if is_default_config(key_config) { c.config_id == "default" } else { Some(c.config_id.as_str()) == key_config })
				.map_or(References::User, |c| c.references);
			owned_as == expected && str_field(key, "referenceId") == Some(reference_id.as_str())
		})
		.collect();
	if let Some(id) = &config_id {
		keys.retain(|key| config_matches(str_field(key, "configId"), Some(id)));
	}
	let total = keys.len();
	let page: Vec<Record> = keys.into_iter().skip(offset.unwrap_or(0) as usize).take(limit.map_or(usize::MAX, |l| l as usize)).collect();
	delete_all_expired(ctx, false).await;
	let mut api_keys = vec![];
	for row in page {
		let metadata = read_metadata(ctx, &row).await;
		api_keys.push(Value::Object(present(row, metadata)));
	}
	ctx.json(json!({ "apiKeys": api_keys, "total": total, "limit": limit, "offset": offset }))
}

async fn delete_all_expired_api_keys(ctx: &mut Ctx) -> Result<Reply> {
	delete_all_expired(ctx, true).await;
	ctx.json(json!({ "success": true, "error": null }))
}

// ---- the session an API key stands for ----------------------------------------------

/// The key a request carries for `config`, `getApiKeyFromConfig`.
async fn key_in_request(ctx: &Ctx, config: &Resolved) -> Result<Value> {
	if let Some(getter) = &config.custom_getter {
		return getter.call(vec![ctx.view()]).await;
	}
	Ok(config.headers.iter().find_map(|h| ctx.header(h).filter(|v| !v.is_empty())).map_or(Value::Null, |v| json!(v)))
}

/// `enableSessionForAPIKeys`: a valid key in the request stands for its
/// user's session.
async fn session_from_key(ctx: &mut Ctx, config: Arc<Config>) -> HookResult {
	let mut found = None;
	for c in config.configs.iter().filter(|c| c.enable_session) {
		let key = key_in_request(ctx, c).await?;
		if crate::db::schema::truthy(&key) {
			found = Some((key, c.clone()));
			break;
		}
	}
	let Some((key, opts)) = found else { return Ok(None) };
	let Some(key) = key.as_str().map(String::from) else {
		return Err(error("BAD_REQUEST", codes::INVALID_API_KEY_GETTER_RETURN_TYPE));
	};
	if js_len(&key) < opts.default_key_length {
		return Err(error("FORBIDDEN", codes::INVALID_API_KEY));
	}
	if let Some(validator) = &opts.custom_validator {
		let valid = validator.call(vec![json!({ "ctx": ctx.view(), "key": key })]).await?;
		if !crate::db::schema::truthy(&valid) {
			return Err(error("FORBIDDEN", codes::INVALID_API_KEY));
		}
	}
	let (row, _) = validate_api_key(ctx, &config, &key, &opts, None, Some(&opts.config_id), false).await?;
	delete_all_expired(ctx, false).await;
	// A session can only stand for a user.
	if opts.references != References::User {
		return Err(error("UNAUTHORIZED", codes::INVALID_REFERENCE_ID_FROM_API_KEY));
	}
	let reference_id = str_field(&row, "referenceId").unwrap_or_default().to_string();
	let scope = ctx.scope().clone();
	let Some(user) = ctx.internal().find_user_by_id(&scope, &reference_id).await? else {
		return Err(error("UNAUTHORIZED", codes::INVALID_REFERENCE_ID_FROM_API_KEY));
	};
	let now = crate::time::now_iso();
	let expires_at = match row.get("expiresAt").filter(|e| !e.is_null()) {
		Some(e) => e.clone(),
		// Upstream reads the session lifetime in seconds as milliseconds.
		None => json!(iso_at(now_ms() + ctx.auth.session_config.expires_in)),
	};
	let session = json!({
		"id": row_id(&row),
		"token": key,
		"userId": reference_id,
		"userAgent": ctx.request_header("user-agent"),
		"ipAddress": ctx.request.as_ref().and_then(|r| crate::ip::get_ip(&r.headers, &ctx.auth.options)),
		"createdAt": now,
		"updatedAt": now,
		"expiresAt": expires_at,
	});
	let session = session.as_object().cloned().unwrap_or_default();
	ctx.session = Some(crate::db::SessionWithUser { session: session.clone(), user: user.clone() });
	if ctx.path == "/get-session" {
		return Ok(Some(Ok(Reply::Json(json!({ "session": session, "user": user })))));
	}
	Ok(None)
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for ApiKeyPlugin {
	fn id(&self) -> &str {
		"api-key"
	}

	fn endpoints(&self) -> Vec<Endpoint> {
		vec![
			Endpoint {
				body: Some(create_body),
				openapi: Some(|| crate::api::openapi::metadata("api-key", "createApiKey")),
				..Endpoint::new("createApiKey", "/api-key/create", &["POST"], |ctx| boxed(create_api_key(ctx)))
			},
			Endpoint { server_only: true, body: Some(verify_body), ..Endpoint::new("verifyApiKey", "", &["POST"], |ctx| boxed(verify_api_key(ctx))) },
			Endpoint {
				query: Some(get_query),
				middleware: &[session_middleware],
				openapi: Some(|| crate::api::openapi::metadata("api-key", "getApiKey")),
				..Endpoint::new("getApiKey", "/api-key/get", &["GET"], |ctx| boxed(get_api_key(ctx)))
			},
			Endpoint {
				body: Some(update_body),
				openapi: Some(|| crate::api::openapi::metadata("api-key", "updateApiKey")),
				..Endpoint::new("updateApiKey", "/api-key/update", &["POST"], |ctx| boxed(update_api_key(ctx)))
			},
			Endpoint {
				body: Some(delete_body),
				middleware: &[session_middleware],
				openapi: Some(|| crate::api::openapi::metadata("api-key", "deleteApiKey")),
				..Endpoint::new("deleteApiKey", "/api-key/delete", &["POST"], |ctx| boxed(delete_api_key(ctx)))
			},
			Endpoint {
				query: Some(list_query),
				middleware: &[session_middleware],
				openapi: Some(|| crate::api::openapi::metadata("api-key", "listApiKeys")),
				..Endpoint::new("listApiKeys", "/api-key/list", &["GET"], |ctx| boxed(list_api_keys(ctx)))
			},
			Endpoint { server_only: true, ..Endpoint::new("deleteAllExpiredApiKeys", "", &["POST"], |ctx| boxed(delete_all_expired_api_keys(ctx))) },
		]
	}

	fn before(&self) -> Vec<Hook> {
		if !self.0.configs.iter().any(|c| c.enable_session) || self.0.problem.is_some() {
			return vec![];
		}
		let config = self.0.clone();
		vec![Hook { matcher: Matcher::Always, handler: Arc::new(move |ctx| boxed(session_from_key(ctx, config.clone()))) }]
	}
}

// ---- typed calls ---------------------------------------------------------------

/// What an API key is, without its secret.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiKey {
	pub id: String,
	pub config_id: String,
	pub name: Option<String>,
	/// The first characters of the key, for telling keys apart.
	pub start: Option<String>,
	pub prefix: Option<String>,
	/// The user or organization that owns the key.
	pub reference_id: String,
	pub refill_interval: Option<i64>,
	pub refill_amount: Option<i64>,
	#[serde(default, with = "js_date::option")]
	pub last_refill_at: Option<DateTime<Utc>>,
	pub enabled: bool,
	pub rate_limit_enabled: bool,
	pub rate_limit_time_window: Option<i64>,
	pub rate_limit_max: Option<i64>,
	pub request_count: i64,
	pub remaining: Option<i64>,
	#[serde(default, with = "js_date::option")]
	pub last_request: Option<DateTime<Utc>>,
	#[serde(default, with = "js_date::option")]
	pub expires_at: Option<DateTime<Utc>>,
	#[serde(with = "js_date")]
	pub created_at: DateTime<Utc>,
	#[serde(with = "js_date")]
	pub updated_at: DateTime<Utc>,
	pub metadata: Option<Value>,
	pub permissions: Option<BTreeMap<String, Vec<String>>>,
}

/// A new key: the only time its secret is known.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct CreatedApiKey {
	pub key: String,
	#[serde(flatten)]
	pub api_key: ApiKey,
}

/// `POST /api-key/create`. Everything but `name`, `prefix`, `expires_in`,
/// `metadata` and `organization_id` is server only.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateApiKey {
	#[serde(skip_serializing_if = "Option::is_none")]
	pub config_id: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub name: Option<String>,
	/// Seconds until it expires.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub expires_in: Option<i64>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub prefix: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub remaining: Option<i64>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub metadata: Option<Value>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub refill_amount: Option<i64>,
	/// Milliseconds.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub refill_interval: Option<i64>,
	/// Milliseconds.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub rate_limit_time_window: Option<i64>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub rate_limit_max: Option<i64>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub rate_limit_enabled: Option<bool>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub permissions: Option<BTreeMap<String, Vec<String>>>,
	/// The owner, for a call without a session (server only).
	#[serde(skip_serializing_if = "Option::is_none")]
	pub user_id: Option<String>,
	/// The owner, with `references: "organization"`.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub organization_id: Option<String>,
}

/// `auth.api.verifyApiKey` (server only).
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyApiKey {
	pub key: String,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub config_id: Option<String>,
	/// What the key must allow: every listed action of every resource.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub permissions: Option<BTreeMap<String, Vec<String>>>,
}

impl VerifyApiKey {
	pub fn new(key: impl Into<String>) -> Self {
		VerifyApiKey { key: key.into(), ..Default::default() }
	}
}

/// Why a key did not verify.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct VerifyError {
	pub message: String,
	#[serde(default)]
	pub code: Option<String>,
	/// `{ "tryAgainIn": ms }` for a rate-limited key.
	#[serde(default)]
	pub details: Option<Value>,
}

/// The answer of [`Api::verify`]: a bad key is a result, not an error.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Verified {
	pub valid: bool,
	pub error: Option<VerifyError>,
	pub key: Option<ApiKey>,
}

/// `POST /api-key/update`. Without a session, `user_id` names the owner.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateApiKey {
	pub key_id: String,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub config_id: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub user_id: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub name: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub enabled: Option<bool>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub remaining: Option<i64>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub refill_amount: Option<i64>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub refill_interval: Option<i64>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub metadata: Option<Value>,
	/// Seconds; `Some(None)` removes the expiry.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub expires_in: Option<Option<i64>>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub rate_limit_enabled: Option<bool>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub rate_limit_time_window: Option<i64>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub rate_limit_max: Option<i64>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub permissions: Option<Option<BTreeMap<String, Vec<String>>>>,
}

impl UpdateApiKey {
	pub fn new(key_id: impl Into<String>) -> Self {
		UpdateApiKey { key_id: key_id.into(), ..Default::default() }
	}
}

/// `GET /api-key/list`'s query.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListApiKeys {
	#[serde(skip_serializing_if = "Option::is_none")]
	pub config_id: Option<String>,
	/// The organization's keys instead of the user's.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub organization_id: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub limit: Option<u32>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub offset: Option<u32>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub sort_by: Option<String>,
	/// `asc` or `desc`.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub sort_direction: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiKeyList {
	pub api_keys: Vec<ApiKey>,
	/// Before `limit` and `offset`.
	pub total: usize,
	pub limit: Option<u32>,
	pub offset: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct Deleted {
	pub success: bool,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ExpiredDeleted {
	pub success: bool,
	pub error: Option<Value>,
}

/// The API key plugin's calls; see [`BetterAuth::api_key`].
pub struct Api<'a, A: Auth> {
	auth: &'a BetterAuth<A>,
}

impl<'a, A: Auth> Api<'a, A> {
	/// `POST /api-key/create`: for the session in the call's headers, or
	/// with [`CreateApiKey::user_id`] and no headers, for that user.
	pub fn create(&self, body: CreateApiKey) -> Call<'a, A, CreatedApiKey> {
		Call::new(self.auth, "createApiKey").body(body)
	}

	/// `auth.api.verifyApiKey`: takes one use of the key's quota and rate limit.
	pub fn verify(&self, body: VerifyApiKey) -> Call<'a, A, Verified> {
		Call::new(self.auth, "verifyApiKey").body(body)
	}

	/// `GET /api-key/get`: a key of the session's user (or organization).
	pub fn get(&self, headers: &http::HeaderMap, id: &str) -> Call<'a, A, ApiKey> {
		Call::new(self.auth, "getApiKey").headers(headers).query(json!({ "id": id }))
	}

	/// `POST /api-key/update`.
	pub fn update(&self, body: UpdateApiKey) -> Call<'a, A, ApiKey> {
		Call::new(self.auth, "updateApiKey").body(body)
	}

	/// `POST /api-key/delete`.
	pub fn delete(&self, headers: &http::HeaderMap, key_id: &str) -> Call<'a, A, Deleted> {
		Call::new(self.auth, "deleteApiKey").headers(headers).body(json!({ "keyId": key_id }))
	}

	/// `GET /api-key/list`.
	pub fn list(&self, headers: &http::HeaderMap, query: ListApiKeys) -> Call<'a, A, ApiKeyList> {
		Call::new(self.auth, "listApiKeys").headers(headers).query(query)
	}

	/// `auth.api.deleteAllExpiredApiKeys`.
	pub fn delete_expired(&self) -> Call<'a, A, ExpiredDeleted> {
		Call::new(self.auth, "deleteAllExpiredApiKeys").body(json!({}))
	}
}

impl<A: Auth> BetterAuth<A> {
	/// The API key plugin's endpoints.
	pub fn api_key(&self) -> Api<'_, A> {
		Api { auth: self }
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn statements(v: Value) -> Map<String, Value> {
		v.as_object().cloned().unwrap()
	}

	#[test]
	fn keys_hash_to_unpadded_base64url_sha256() {
		assert_eq!(hash_key("abc"), "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0");
	}

	#[test]
	fn a_permission_request_needs_every_resource_and_action() {
		let granted = statements(json!({ "files": ["read", "write"], "users": ["read"] }));
		assert!(authorize(&granted, &statements(json!({ "files": ["read"] }))));
		assert!(authorize(&granted, &statements(json!({ "files": ["read", "write"], "users": ["read"] }))));
		assert!(!authorize(&granted, &statements(json!({ "files": ["delete"] }))));
		assert!(!authorize(&granted, &statements(json!({ "files": ["read"], "billing": ["read"] }))));
		assert!(!authorize(&granted, &statements(json!({ "files": [] }))));
		assert!(!authorize(&granted, &Map::new()));
	}

	#[test]
	fn legacy_double_stringified_metadata_is_found_and_flagged() {
		let native = Codec { adapter_owned: false };
		let once = json!(r#"{"a":1}"#);
		let twice = json!(r#""{\"a\":1}""#);
		assert_eq!((native.decode(Some(&once)).value, native.decode(Some(&once)).legacy), (json!({ "a": 1 }), false));
		assert_eq!((native.decode(Some(&twice)).value, native.decode(Some(&twice)).legacy), (json!({ "a": 1 }), true));
		// An adapter that parses on read hands over the inner string of a legacy row.
		let owned = Codec { adapter_owned: true };
		assert!(owned.decode(Some(&once)).legacy);
		assert!(!owned.decode(Some(&json!({ "a": 1 }))).legacy);
		assert_eq!(native.encode(&json!({ "a": 1 })), once);
		assert_eq!(owned.encode(&json!({ "a": 1 })), json!({ "a": 1 }));
	}

	fn limited_row(window: i64, max: i64, count: i64, last: Option<i64>) -> Record {
		let mut r = Record::new();
		r.insert("rateLimitTimeWindow".into(), json!(window));
		r.insert("rateLimitMax".into(), json!(max));
		r.insert("requestCount".into(), json!(count));
		r.insert("lastRequest".into(), last.map_or(Value::Null, |l| json!(iso_at(l))));
		r
	}

	fn defaults() -> Resolved {
		Resolved::new(&PluginOptions::default(), &Value::Null, &Configuration::default())
	}

	#[test]
	fn the_rate_limit_counts_within_a_window_and_denies_at_the_max() {
		let opts = defaults();
		let now = 1_000_000;
		assert_eq!(evaluate_rate_limit(&limited_row(60_000, 2, 0, None), &opts, now), Decision::Start { now });
		assert_eq!(
			evaluate_rate_limit(&limited_row(60_000, 2, 1, Some(now - 10_000)), &opts, now),
			Decision::Increment { now, max: 2, window_start: now - 60_000 }
		);
		assert_eq!(evaluate_rate_limit(&limited_row(60_000, 2, 2, Some(now - 10_000)), &opts, now), Decision::Deny { try_again_in: 50_000 });
		assert_eq!(
			evaluate_rate_limit(&limited_row(60_000, 2, 2, Some(now - 70_000)), &opts, now),
			Decision::Reset { now, window_start: now - 60_000 }
		);
	}

	#[test]
	fn the_schema_defaults_come_from_a_single_configuration() {
		let tables = schema(&[(60_000, 60)], &SchemaMapping::default());
		let fields = &tables[TABLE].fields;
		assert!(matches!(&fields["rateLimitMax"].default_value, Some(crate::options::DefaultValue::Value(v)) if v == &json!(60)));
		assert!(matches!(&fields["rateLimitTimeWindow"].default_value, Some(crate::options::DefaultValue::Value(v)) if v == &json!(60_000)));
	}
}
