//! Configuration, the `BetterAuthOptions` object upstream.
//!
//! Field names and shapes follow the JS options exactly (camelCase in serde),
//! so the WASM build deserializes the JS object as-is and the docs for
//! better-auth's options apply here unchanged.

use indexmap::IndexMap;
use serde::Deserialize;
use serde_json::Value;

use crate::callback::Callback;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Options {
	pub app_name: Option<String>,
	#[serde(rename = "baseURL")]
	pub base_url: Option<BaseUrl>,
	pub base_path: Option<String>,
	pub secret: Option<String>,
	pub secrets: Option<Vec<SecretEntry>>,
	pub secondary_storage: Option<SecondaryStorageOptions>,
	pub email_verification: EmailVerificationOptions,
	pub email_and_password: EmailAndPasswordOptions,
	/// A `null` entry is skipped, as upstream filters it out.
	pub social_providers: IndexMap<String, Option<crate::social::ProviderConfig>>,
	pub plugins: Vec<PluginOptions>,
	pub user: UserOptions,
	pub session: SessionOptions,
	pub account: AccountOptions,
	pub verification: VerificationOptions,
	pub trusted_origins: Option<TrustedOrigins>,
	pub rate_limit: RateLimitOptions,
	pub advanced: AdvancedOptions,
	pub logger: LoggerOptions,
	pub database_hooks: DatabaseHooks,
	#[serde(rename = "onAPIError")]
	pub on_api_error: OnApiErrorOptions,
	pub hooks: HooksOptions,
	pub disabled_paths: Vec<String>,
	pub telemetry: Value,
	pub experimental: Value,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum BaseUrl {
	Static(String),
	Dynamic(DynamicBaseUrl),
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DynamicBaseUrl {
	pub allowed_hosts: Vec<String>,
	pub fallback: Option<String>,
	pub protocol: Option<String>,
}

/// A `secrets` entry as given: `version` a number or a numeric string.
#[derive(Debug, Clone, Deserialize)]
pub struct SecretEntry {
	pub version: Value,
	#[serde(default)]
	pub value: String,
}

/// A validated secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionedSecret {
	pub version: u32,
	pub value: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SecondaryStorageOptions {
	pub get: Callback,
	pub set: Callback,
	pub delete: Callback,
	#[serde(default, rename = "getAndDelete")]
	pub get_and_delete: Option<Callback>,
	#[serde(default)]
	pub increment: Option<Callback>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct EmailVerificationOptions {
	pub send_verification_email: Option<Callback>,
	pub send_on_sign_up: Option<bool>,
	pub send_on_sign_in: Option<bool>,
	pub auto_sign_in_after_verification: Option<bool>,
	pub expires_in: Option<i64>,
	pub before_email_verification: Option<Callback>,
	pub after_email_verification: Option<Callback>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct EmailAndPasswordOptions {
	pub enabled: bool,
	pub disable_sign_up: bool,
	pub require_email_verification: bool,
	pub max_password_length: Option<usize>,
	pub min_password_length: Option<usize>,
	pub send_reset_password: Option<Callback>,
	pub reset_password_token_expires_in: Option<i64>,
	pub on_password_reset: Option<Callback>,
	pub password: PasswordFns,
	pub auto_sign_in: Option<bool>,
	pub revoke_sessions_on_password_reset: bool,
	pub on_existing_user_sign_up: Option<Callback>,
	pub custom_synthetic_user: Option<Callback>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct PasswordFns {
	pub hash: Option<Callback>,
	pub verify: Option<Callback>,
}

/// A plugin entry. Built-in plugins are recognized by `id`; the rest of the
/// object is kept for the plugin to read its own options, with any
/// function handles in it resolved into `callbacks`.
#[derive(Debug, Clone, Default)]
pub struct PluginOptions {
	pub id: String,
	pub rest: IndexMap<String, Value>,
	pub callbacks: std::collections::HashMap<u64, Callback>,
	/// `schema`: fields the plugin adds to tables, and its own tables.
	pub schema: IndexMap<String, PluginTable>,
	/// A plugin built outside this crate (`better-auth-oauth-provider`, ...).
	/// [`plugins::build`](crate::plugins::build) runs it in place of looking
	/// the `id` up among the built-in ones.
	pub native: Option<crate::plugins::NativePlugin>,
}

/// A table in a plugin's `schema`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PluginTable {
	pub model_name: Option<String>,
	pub fields: IndexMap<String, FieldAttribute>,
	/// The plugin manages this table's storage itself.
	pub disable_migration: bool,
	/// Table-level indexes, by logical field names.
	pub indexes: Vec<crate::db::indexes::TableIndex>,
}

impl PluginOptions {
	/// The callback behind a `{"$fn": id}` handle in `rest`.
	pub fn callback(&self, v: &Value) -> Option<Callback> {
		self.callbacks.get(&v.get("$fn")?.as_u64()?).cloned()
	}

	/// Reads a typed value out of `rest` (a plugin's `options`), its function
	/// handles becoming the [`Callback`] fields of `T`.
	pub fn typed<T: serde::de::DeserializeOwned>(&self, v: &Value) -> Result<T, serde_json::Error> {
		let callbacks = self.callbacks.clone();
		let resolve = move |id: u64| match callbacks.get(&id) {
			Some(f) => f.clone(),
			None => Callback::new(move |_| Box::pin(async move { Err(crate::error::Error::internal(format!("unknown function handle {id}"))) })),
		};
		crate::callback::with_resolver(resolve, || T::deserialize(v))
	}

	/// Puts `f` at `path` in `rest` (e.g. `["options", "sendVerificationOTP"]`)
	/// as a handle [`callback`](Self::callback) resolves.
	pub fn set_callback(&mut self, path: &[&str], f: Callback) {
		let id = self.callbacks.keys().max().map_or(1, |m| m + 1);
		self.callbacks.insert(id, f);
		let Some((last, parents)) = path.split_last() else { return };
		let Some((first, middle)) = parents.split_first() else {
			self.rest.insert(last.to_string(), serde_json::json!({ "$fn": id }));
			return;
		};
		let mut at = self.rest.entry(first.to_string()).or_insert_with(|| Value::Object(Default::default()));
		for key in middle {
			if !at.is_object() {
				*at = Value::Object(Default::default());
			}
			at = at.as_object_mut().expect("an object").entry(key.to_string()).or_insert_with(|| Value::Object(Default::default()));
		}
		if !at.is_object() {
			*at = Value::Object(Default::default());
		}
		at.as_object_mut().expect("an object").insert(last.to_string(), serde_json::json!({ "$fn": id }));
	}
}

impl<'de> Deserialize<'de> for PluginOptions {
	fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
		let v = Value::deserialize(d)?;
		let callbacks = crate::callback::resolve_all(&v);
		let mut rest: IndexMap<String, Value> = match v {
			Value::Object(m) => m.into_iter().collect(),
			_ => IndexMap::new(),
		};
		let id = rest.shift_remove("id").and_then(|i| i.as_str().map(String::from)).unwrap_or_default();
		let schema = match rest.get("schema") {
			Some(s) => serde_json::from_value(s.clone()).map_err(serde::de::Error::custom)?,
			None => IndexMap::new(),
		};
		Ok(PluginOptions { id, rest, callbacks, schema, native: None })
	}
}

/// `mergeSchema`: a plugin's tables with the `modelName` and column names
/// of `options.schema` laid over them. Tables and fields the plugin doesn't
/// declare are ignored.
pub fn merge_schema(mut tables: IndexMap<String, PluginTable>, overrides: &IndexMap<String, TableOptions>) -> IndexMap<String, PluginTable> {
	for (name, over) in overrides {
		let Some(table) = tables.get_mut(name) else { continue };
		if let Some(model_name) = over.model_name.as_ref().filter(|m| !m.is_empty()) {
			table.model_name = Some(model_name.clone());
		}
		for (field, column) in &over.fields {
			if let Some(attribute) = table.fields.get_mut(field).filter(|_| !column.is_empty()) {
				attribute.field_name = Some(column.clone());
			}
		}
	}
	tables
}

/// `modelName`, `fields` and `additionalFields`, shared by every table.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TableOptions {
	pub model_name: Option<String>,
	pub fields: IndexMap<String, String>,
	pub additional_fields: IndexMap<String, FieldAttribute>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UserOptions {
	#[serde(flatten)]
	pub table: TableOptions,
	pub validate_user_info: Option<Callback>,
	pub change_email: ChangeEmailOptions,
	pub delete_user: DeleteUserOptions,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ChangeEmailOptions {
	pub enabled: bool,
	pub send_change_email_confirmation: Option<Callback>,
	pub update_email_without_verification: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeleteUserOptions {
	pub enabled: bool,
	pub send_delete_account_verification: Option<Callback>,
	pub before_delete: Option<Callback>,
	pub after_delete: Option<Callback>,
	pub delete_token_expires_in: Option<i64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SessionOptions {
	#[serde(flatten)]
	pub table: TableOptions,
	pub expires_in: Option<i64>,
	pub update_age: Option<i64>,
	pub disable_session_refresh: bool,
	pub defer_session_refresh: bool,
	pub store_session_in_database: bool,
	pub preserve_session_in_database: bool,
	pub cookie_cache: CookieCacheOptions,
	pub fresh_age: Option<i64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CookieCacheOptions {
	pub max_age: Option<i64>,
	pub enabled: bool,
	pub strategy: Option<String>,
	pub refresh_cache: Option<RefreshCache>,
	pub version: Option<StringOrFn>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum RefreshCache {
	Enabled(bool),
	Config {
		#[serde(rename = "updateAge")]
		update_age: Option<i64>,
	},
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum StringOrFn {
	Fn(Callback),
	String(String),
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AccountOptions {
	#[serde(flatten)]
	pub table: TableOptions,
	pub update_account_on_sign_in: Option<bool>,
	pub account_linking: AccountLinkingOptions,
	pub encrypt_o_auth_tokens: bool,
	pub skip_state_cookie_check: bool,
	pub store_state_strategy: Option<String>,
	pub store_account_cookie: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AccountLinkingOptions {
	pub enabled: Option<bool>,
	pub disable_implicit_linking: bool,
	pub require_local_email_verified: Option<bool>,
	pub trusted_providers: Option<StringsOrFn>,
	pub allow_different_emails: bool,
	pub allow_unlinking_all: bool,
	pub update_user_info_on_link: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum StringsOrFn {
	Fn(Callback),
	List(Vec<Option<String>>),
}

pub type TrustedOrigins = StringsOrFn;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VerificationOptions {
	#[serde(flatten)]
	pub table: TableOptions,
	pub disable_cleanup: bool,
	pub store_identifier: Option<StoreIdentifier>,
	pub store_in_database: bool,
}

/// How verification identifiers are stored: `"plain"`, `"hashed"`,
/// `{ hash }`, or per identifier prefix.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum StoreIdentifier {
	PerPrefix {
		default: Box<StoreIdentifier>,
		#[serde(default)]
		overrides: IndexMap<String, StoreIdentifier>,
	},
	Hash {
		hash: Callback,
	},
	Mode(String),
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RateLimitOptions {
	pub window: Option<i64>,
	pub max: Option<i64>,
	pub model_name: Option<String>,
	pub fields: IndexMap<String, String>,
	pub enabled: Option<bool>,
	pub custom_rules: IndexMap<String, CustomRateLimitRule>,
	pub storage: Option<String>,
	pub custom_storage: Option<RateLimitStorage>,
}

/// A `customRules` entry: a rule, `false` to disable limiting, or a
/// function of `(request, currentRule)` returning either.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum CustomRateLimitRule {
	Fn(Callback),
	Rule { window: f64, max: f64 },
	Disabled(bool),
}

#[derive(Debug, Clone, Deserialize)]
pub struct RateLimitStorage {
	pub consume: Callback,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AdvancedOptions {
	pub ip_address: IpAddressOptions,
	pub use_secure_cookies: Option<bool>,
	#[serde(rename = "disableCSRFCheck")]
	pub disable_csrf_check: Option<bool>,
	/// `true`, `false`, or a list of paths to skip.
	pub disable_origin_check: Option<Value>,
	pub cross_sub_domain_cookies: Option<CrossSubDomainCookies>,
	pub cookies: IndexMap<String, CookieOverride>,
	pub default_cookie_attributes: CookieAttributes,
	pub cookie_prefix: Option<String>,
	pub database: AdvancedDatabaseOptions,
	pub trusted_proxy_headers: Option<bool>,
	pub background_tasks: Option<BackgroundTasks>,
	/// The legacy `advanced.generateId`. Ids come from
	/// `advanced.database.generateId`; the organization plugin only asks
	/// whether this one is a function.
	pub generate_id: Option<Value>,
	pub skip_trailing_slashes: bool,
}

impl AdvancedOptions {
	pub fn disable_csrf_check_unset(&self) -> bool {
		self.disable_csrf_check.is_none()
	}
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct IpAddressOptions {
	pub ip_address_headers: Option<Vec<String>>,
	pub disable_ip_tracking: bool,
	pub ipv6_subnet: Option<u8>,
	pub trusted_proxies: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CrossSubDomainCookies {
	pub enabled: bool,
	pub additional_cookies: Vec<String>,
	pub domain: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct CookieOverride {
	pub name: Option<String>,
	pub attributes: CookieAttributes,
}

/// Cookie attributes, better-call's `CookieOptions`. Every field is optional
/// so layers of overrides merge field by field.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CookieAttributes {
	pub max_age: Option<i64>,
	pub expires: Option<Value>,
	pub domain: Option<String>,
	pub path: Option<String>,
	pub secure: Option<bool>,
	pub http_only: Option<bool>,
	pub same_site: Option<String>,
	pub partitioned: Option<bool>,
	pub prefix: Option<String>,
}

impl CookieAttributes {
	/// Fields set in `other` replace ours (`{ ...self, ...other }`).
	pub fn merge(&self, other: &CookieAttributes) -> CookieAttributes {
		CookieAttributes {
			max_age: other.max_age.or(self.max_age),
			expires: other.expires.clone().or_else(|| self.expires.clone()),
			domain: other.domain.clone().or_else(|| self.domain.clone()),
			path: other.path.clone().or_else(|| self.path.clone()),
			secure: other.secure.or(self.secure),
			http_only: other.http_only.or(self.http_only),
			same_site: other.same_site.clone().or_else(|| self.same_site.clone()),
			partitioned: other.partitioned.or(self.partitioned),
			prefix: other.prefix.clone().or_else(|| self.prefix.clone()),
		}
	}
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AdvancedDatabaseOptions {
	pub default_find_many_limit: Option<i64>,
	pub generate_id: Option<GenerateId>,
	pub joins: bool,
	pub validate_schema: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum GenerateId {
	Fn(Callback),
	Disabled(bool),
	Named(String),
}

#[derive(Debug, Clone, Deserialize)]
pub struct BackgroundTasks {
	pub handler: Callback,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct LoggerOptions {
	pub disabled: bool,
	pub level: Option<String>,
	pub log: Option<Callback>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DatabaseHooks {
	pub user: ModelHooks,
	pub session: ModelHooks,
	pub account: ModelHooks,
	pub verification: ModelHooks,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ModelHooks {
	pub create: HookPair,
	pub update: HookPair,
	pub delete: HookPair,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct HookPair {
	pub before: Option<Callback>,
	pub after: Option<Callback>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct OnApiErrorOptions {
	pub throw: bool,
	pub on_error: Option<Callback>,
	#[serde(rename = "errorURL")]
	pub error_url: Option<String>,
	pub customize_default_error_page: Value,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct HooksOptions {
	pub before: Option<Callback>,
	pub after: Option<Callback>,
}

/// A column definition, `DBFieldAttribute` upstream.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FieldAttribute {
	#[serde(rename = "type")]
	pub kind: FieldType,
	pub required: Option<bool>,
	pub returned: Option<bool>,
	pub input: Option<bool>,
	pub default_value: Option<DefaultValue>,
	pub on_update: Option<Callback>,
	pub transform: FieldTransform,
	pub references: Option<FieldReference>,
	pub unique: bool,
	pub bigint: bool,
	pub sortable: bool,
	pub index: bool,
	pub field_name: Option<String>,
	pub validator: FieldValidator,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum FieldType {
	Named(String),
	/// A list of allowed string values (an enum column).
	Enum(Vec<String>),
}

impl Default for FieldType {
	fn default() -> Self {
		FieldType::Named("string".into())
	}
}

impl FieldType {
	pub fn named(name: &str) -> Self {
		FieldType::Named(name.into())
	}
	pub fn is(&self, name: &str) -> bool {
		matches!(self, FieldType::Named(n) if n == name)
	}
	pub fn is_date(&self) -> bool {
		self.is("date")
	}
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum DefaultValue {
	Fn(Callback),
	Value(Value),
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct FieldTransform {
	pub input: Option<Callback>,
	pub output: Option<Callback>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct FieldValidator {
	pub input: Option<Callback>,
	pub output: Option<Callback>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FieldReference {
	pub model: String,
	pub field: String,
	pub on_delete: Option<String>,
}
