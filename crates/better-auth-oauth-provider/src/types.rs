//! The plugin's options, `types/index.ts` upstream.
//!
//! Field names follow upstream's `OAuthOptions` (camelCase in serde), so the
//! WASM build reads the host's options object as it is. Functions are
//! [`Callback`]s taking upstream's arguments as JSON; where upstream passes
//! a `Headers` it is `{"$headers": [[name, value], ...]}`, and where it
//! passes a `URL`, `{"$url": href}`.

use better_auth::Callback;
use better_auth::options::TableOptions;
use indexmap::IndexMap;
use serde::Deserialize;
use serde_json::Value;

/// `oauthProvider({ ... })`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Options {
	/// The tables' names and column names (`modelName`, `fields`).
	pub schema: IndexMap<String, TableOptions>,
	/// The scopes the server accepts. Default [`DEFAULT_OAUTH_SCOPES`](crate::DEFAULT_OAUTH_SCOPES).
	pub scopes: Option<Vec<String>>,
	pub require_open_id: bool,
	/// `validateRedirectUri(redirectUri, registeredUris, defaultResult)`.
	pub validate_redirect_uri: Option<Callback>,
	/// `allowInsecureRedirectUri(url)`: `true` lets an `http:` redirect URI
	/// on a host other than loopback through.
	pub allow_insecure_redirect_uri: Option<Callback>,
	/// Protected resources seeded into `oauthResource`.
	pub resources: Vec<ResourceInput>,
	pub resource_seed_mode: Option<SeedMode>,
	/// `"adapter"` (default) or `"process"`.
	pub resource_seed_scope: Option<String>,
	/// Resources whose rows are cached in memory.
	pub cached_resources: Option<Membership>,
	/// Whether a client may only ask for resources it is linked to. Default
	/// `true`.
	pub enforce_per_client_resources: Option<bool>,
	pub client_registration_default_resources: Option<Vec<String>>,
	pub client_registration_allowed_resources: Option<Vec<String>>,
	/// `identifierValidator(identifier)`: replaces the RFC 8707 identifier
	/// check.
	pub identifier_validator: Option<Callback>,
	/// `resourcePrivileges({ headers, action, user, session, resourceId })`.
	pub resource_privileges: Option<Callback>,
	/// Clients cached in memory, which the management endpoints refuse to
	/// change.
	pub cached_trusted_clients: Option<Membership>,
	pub access_token_expires_in: Option<i64>,
	pub m2m_access_token_expires_in: Option<i64>,
	pub id_token_expires_in: Option<i64>,
	pub refresh_token_expires_in: Option<i64>,
	pub refresh_token_reuse_interval: Option<i64>,
	pub code_expires_in: Option<i64>,
	/// Per scope: seconds, a time string or a date.
	pub scope_expirations: IndexMap<String, Value>,
	pub assertion_max_lifetime: Option<i64>,
	pub assertion_clock_tolerance: Option<i64>,
	pub allow_client_key_rotation: bool,
	pub allow_public_client_prelogin: bool,
	pub allow_unauthenticated_client_registration: bool,
	pub allow_dynamic_client_registration: bool,
	/// `validateInitialAccessToken({ initialAccessToken, headers,
	/// clientMetadata })`: an object (with an optional `referenceId`)
	/// authorizes the registration, `false` refuses it.
	pub validate_initial_access_token: Option<Callback>,
	pub client_registration_default_scopes: Option<Vec<String>>,
	pub client_registration_allowed_scopes: Option<Vec<String>>,
	#[serde(rename = "clientRegistrationRequirePKCE")]
	pub client_registration_require_pkce: Option<bool>,
	/// `"web"` (default), `"native"` or `"infer"`.
	pub client_registration_default_application_type: Option<String>,
	/// Seconds, a time string or a date.
	pub client_registration_client_secret_expiration: Option<Value>,
	/// `clientReference({ user, session })`: the owner (`referenceId`) of the
	/// clients a user creates, in place of the user.
	pub client_reference: Option<Callback>,
	/// `clientPrivileges({ headers, action, user, session, clientId })`.
	pub client_privileges: Option<Callback>,
	pub grant_types: Option<Vec<String>>,
	pub login_page: String,
	pub consent_page: String,
	pub signup: Option<Signup>,
	pub select_account: Option<SelectAccount>,
	pub post_login: Option<PostLogin>,
	pub format_refresh_token: Option<FormatRefreshToken>,
	pub store_client_secret: Option<StoreClientSecret>,
	pub store_tokens: Option<StoreTokens>,
	pub custom_user_info_claims: Option<Callback>,
	pub custom_id_token_claims: Option<Callback>,
	pub custom_access_token_claims: Option<Callback>,
	pub custom_token_response_fields: Option<Callback>,
	pub advertised_metadata: Option<AdvertisedMetadata>,
	pub prefix: Prefix,
	pub generate_client_id: Option<Callback>,
	pub generate_client_secret: Option<Callback>,
	pub generate_opaque_access_token: Option<Callback>,
	pub generate_refresh_token: Option<Callback>,
	pub disable_jwt_plugin: bool,
	pub rate_limit: RateLimits,
	pub pairwise_secret: Option<String>,
	/// `requestUriResolver({ requestUri, clientId, ctx })`.
	pub request_uri_resolver: Option<Callback>,
	pub dpop: Option<Dpop>,
	/// What companion plugins add; [`extend_oauth_provider`](crate::extend_oauth_provider)
	/// adds to them from a plugin's `init`.
	pub extensions: crate::extensions::Extensions,
	/// The claims advertised in `claims_supported`, which the plugin derives
	/// from the scopes.
	pub claims: Option<Vec<String>>,
}

/// A set of strings: a list, or a host's `Set`, which reaches us as its
/// `has` function so later changes to it count.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum Membership {
	Fixed(Vec<String>),
	Host(Callback),
}

impl Membership {
	pub async fn has(&self, value: &str) -> better_auth::Result<bool> {
		Ok(match self {
			Membership::Fixed(values) => values.iter().any(|v| v == value),
			Membership::Host(has) => has.call(vec![Value::from(value)]).await?.as_bool() == Some(true),
		})
	}
}

/// A `resources` entry: an identifier, or the resource's policy.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum ResourceInput {
	Identifier(String),
	Policy(Box<OAuthResourceInput>),
}

impl ResourceInput {
	pub fn input(&self) -> OAuthResourceInput {
		match self {
			ResourceInput::Identifier(identifier) => OAuthResourceInput { identifier: identifier.clone(), ..Default::default() },
			ResourceInput::Policy(input) => (**input).clone(),
		}
	}
}

/// `OAuthResourceInput`: the policy of a protected resource. An absent
/// field inherits the plugin's default.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct OAuthResourceInput {
	pub identifier: String,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub name: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub access_token_ttl: Option<i64>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub refresh_token_ttl: Option<i64>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub signing_algorithm: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub signing_key_id: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub allowed_scopes: Option<Vec<String>>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub custom_claims: Option<serde_json::Map<String, Value>>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub dpop_bound_access_tokens_required: Option<bool>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub disabled: Option<bool>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub metadata: Option<serde_json::Map<String, Value>>,
}

/// How seeding treats a resource row that exists.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SeedMode {
	/// Leave it as it is.
	#[default]
	InsertOnly,
	/// Update the fields the configuration sets.
	Merge,
	/// Replace every policy column.
	Overwrite,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Signup {
	pub page: Option<String>,
	pub should_redirect: Option<Callback>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectAccount {
	#[serde(default)]
	pub page: Option<String>,
	pub should_redirect: Callback,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostLogin {
	pub page: String,
	pub consent_reference_id: Callback,
	pub should_redirect: Callback,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FormatRefreshToken {
	pub encrypt: Callback,
	pub decrypt: Callback,
}

/// `storeClientSecret`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum StoreClientSecret {
	/// `"hashed"` or `"encrypted"`.
	Named(String),
	Hash {
		hash: Callback,
		#[serde(default)]
		verify: Option<Callback>,
	},
	Encrypt {
		encrypt: Callback,
		decrypt: Callback,
	},
}

impl StoreClientSecret {
	pub fn is_hashed(&self) -> bool {
		matches!(self, StoreClientSecret::Named(n) if n == "hashed") || matches!(self, StoreClientSecret::Hash { .. })
	}
	pub fn is_encrypted(&self) -> bool {
		matches!(self, StoreClientSecret::Named(n) if n == "encrypted") || matches!(self, StoreClientSecret::Encrypt { .. })
	}
}

/// `storeTokens`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum StoreTokens {
	/// `"hashed"`.
	Named(String),
	Hash {
		hash: Callback,
	},
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct AdvertisedMetadata {
	pub scopes_supported: Option<Vec<String>>,
	pub claims_supported: Option<Vec<String>>,
	pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Prefix {
	pub opaque_access_token: Option<String>,
	pub refresh_token: Option<String>,
	pub client_secret: Option<String>,
}

/// One endpoint's `rateLimit` entry: a rule, or `false` to turn it off.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(untagged)]
pub enum RateLimitSetting {
	Off(bool),
	Rule { window: i64, max: i64 },
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RateLimits {
	pub token: Option<RateLimitSetting>,
	pub authorize: Option<RateLimitSetting>,
	pub introspect: Option<RateLimitSetting>,
	pub revoke: Option<RateLimitSetting>,
	pub register: Option<RateLimitSetting>,
	pub rotate_client_keys: Option<RateLimitSetting>,
	pub userinfo: Option<RateLimitSetting>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Dpop {
	pub proof_max_age_seconds: Option<i64>,
	pub signing_algorithms: Option<Vec<String>>,
}
