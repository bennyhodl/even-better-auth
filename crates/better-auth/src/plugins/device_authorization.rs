//! The device authorization plugin, RFC 8628 (`plugins/device-authorization`
//! upstream): a device asks for a code pair (`/device/code`), a signed-in
//! user looks the user code up (`/device`) and approves or denies it
//! (`/device/approve`, `/device/deny`), and the device polls `/device/token`
//! for a session.
//!
//! A [`Grant`] lets a token issuer (the OAuth provider) put its own request
//! fields and columns on the flow and redeem the code itself, through
//! [`redeem_device_code`].

use std::sync::Arc;

use indexmap::IndexMap;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{NativePlugin, Plugin, RateLimitRule};
use crate::api::{Ctx, Endpoint, Reply};
use crate::callback::Callback;
use crate::context::AuthContext;
use crate::db::{Record, SessionWithUser, Where, str_field};
use crate::error::{ApiError, Error, Result};
use crate::options::{FieldAttribute, PluginOptions, PluginTable};
use crate::runtime::{BoxFuture, MaybeSend, MaybeSync, boxed, now_ms};
use crate::validation::{self as v, Issue, Schema};

crate::error::error_codes! {
	/// `DEVICE_AUTHORIZATION_ERROR_CODES` upstream.
	INVALID_DEVICE_CODE = "Invalid device code",
	EXPIRED_DEVICE_CODE = "Device code has expired",
	EXPIRED_USER_CODE = "User code has expired",
	AUTHORIZATION_PENDING = "Authorization pending",
	ACCESS_DENIED = "Access denied",
	INVALID_USER_CODE = "Invalid user code",
	DEVICE_CODE_ALREADY_PROCESSED = "Device code already processed",
	DEVICE_CODE_NOT_CLAIMED = "Device code has not been claimed by a verifying session; call `GET /device` with the `user_code` while signed in before approving or denying",
	POLLING_TOO_FREQUENTLY = "Polling too frequently",
	USER_NOT_FOUND = "User not found",
	FAILED_TO_CREATE_SESSION = "Failed to create session",
	INVALID_DEVICE_CODE_STATUS = "Invalid device code status",
	AUTHENTICATION_REQUIRED = "Authentication required",
}

/// The longest code the unique indexes on the code columns take.
pub const CODE_MAX_LENGTH: usize = 191;
const TABLE: &str = "deviceCode";
const DEFAULT_CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const MAX_GENERATION_ATTEMPTS: usize = 3;
const BASE_REQUEST_FIELDS: [&str; 3] = ["client_id", "user_id", "scope"];
const VERIFICATION_RESPONSE_FIELDS: [&str; 4] = ["user_code", "status", "client_id", "scope"];
const REQUEST_ERROR_CODES: [&str; 4] = ["invalid_request", "invalid_client", "unauthorized_client", "invalid_scope"];

/// The names of the `deviceCode` table and its fields (`options.schema`).
#[derive(Debug, Clone, Default)]
pub struct SchemaMapping {
	pub model_name: Option<String>,
	/// Logical field name to column.
	pub fields: IndexMap<String, String>,
}

/// `deviceAuthorization({ ... })`. Functions are [`Callback`]s taking
/// upstream's arguments: `generateDeviceCode()`, `generateUserCode()`,
/// `validateClient(clientId)` and `onDeviceAuthRequest(clientId, scope)`.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Options {
	/// How long a code pair lives, as a time string (`30m`, `5s`, `1h`).
	pub expires_in: String,
	/// The least time between two polls of one device, as a time string.
	pub interval: String,
	pub device_code_length: f64,
	pub user_code_length: f64,
	pub generate_device_code: Option<Callback>,
	pub generate_user_code: Option<Callback>,
	/// Without it any client id is accepted.
	pub validate_client: Option<Callback>,
	pub on_device_auth_request: Option<Callback>,
	/// Where users enter the code: a URL, or a path on the base URL's
	/// origin. Default `/device`.
	pub verification_uri: Option<String>,
	#[serde(skip)]
	pub schema: SchemaMapping,
	#[serde(skip)]
	pub grant: Option<Arc<dyn Grant>>,
}

impl Default for Options {
	fn default() -> Self {
		Options {
			expires_in: "30m".into(),
			interval: "5s".into(),
			device_code_length: 40.0,
			user_code_length: 8.0,
			generate_device_code: None,
			generate_user_code: None,
			validate_client: None,
			on_device_auth_request: None,
			verification_uri: None,
			schema: SchemaMapping::default(),
			grant: None,
		}
	}
}

impl From<Options> for PluginOptions {
	fn from(o: Options) -> PluginOptions {
		let schema = schema(o.grant.as_deref(), &o.schema);
		let plugin = DeviceAuthorization { options: o, invalid: None };
		PluginOptions { id: "device-authorization".into(), schema, native: Some(NativePlugin(Arc::new(plugin))), ..Default::default() }
	}
}

/// The `deviceCode` table: the plugin's fields, then the grant's.
pub fn schema(grant: Option<&dyn Grant>, mapping: &SchemaMapping) -> IndexMap<String, PluginTable> {
	let optional = |kind: &str| json!({ "type": kind, "required": false });
	let required = |kind: &str| json!({ "type": kind, "required": true });
	let mut tables: IndexMap<String, PluginTable> = serde_json::from_value(json!({
		"deviceCode": {
			"fields": {
				"deviceCode": required("string"),
				"userCode": required("string"),
				"userId": optional("string"),
				"expiresAt": required("date"),
				"status": required("string"),
				"lastPolledAt": optional("date"),
				"pollingInterval": optional("number"),
				"clientId": optional("string"),
				"scope": optional("string"),
			},
			"indexes": [{ "fields": ["deviceCode"], "unique": true }, { "fields": ["userCode"], "unique": true }],
		},
	}))
	.expect("the device authorization schema parses");
	let table = tables.get_mut(TABLE).expect("a declared table");
	table.fields.extend(grant.map(|g| g.device_code_schema_fields()).unwrap_or_default());
	table.model_name = mapping.model_name.clone();
	for (field, column) in &mapping.fields {
		if let Some(f) = table.fields.get_mut(field) {
			f.field_name = Some(column.clone());
		}
	}
	tables
}

/// A field a [`Grant`] adds to the `/device/code` request.
#[derive(Clone)]
pub enum RequestField {
	Schema(Schema),
	/// A host's standard-schema `validate` function.
	Validator(Callback),
}

/// `DeviceAuthorizationGrantAuthorization`: the client a code belongs to,
/// and the grant's own columns to store with it.
#[derive(Debug, Clone, Default)]
pub struct GrantAuthorization {
	pub client_id: String,
	pub device_code_fields: Record,
}

/// `DeviceAuthorizationGrant`: a token grant that puts its own request
/// state on device authorization without changing what the plugin does on
/// its own. The functions take the endpoint context, which a [`Callback`]
/// cannot carry, so a grant is a trait; a host's (functions as handles) is
/// read from `options.grant`.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait Grant: MaybeSend + MaybeSync {
	/// Runs with the plugin's `init`: a grant that extends another plugin
	/// (the OAuth provider's device grant) registers itself there.
	async fn init(&self, _ctx: &mut AuthContext) -> Result<()> {
		Ok(())
	}
	/// `requestSchemaFields`: request fields accepted only with this grant.
	fn request_schema_fields(&self) -> Vec<(String, RequestField)> {
		vec![]
	}
	/// `requestErrorCodes`: the `error` values the grant's request protocol adds.
	fn request_error_codes(&self) -> Vec<String> {
		vec![]
	}
	/// `requestOpenAPIResponses`: responses the grant adds to `/device/code`, by status.
	fn request_openapi_responses(&self) -> Map<String, Value> {
		Map::new()
	}
	/// `onRequestValidationError`: an error returned here replaces
	/// `invalid_request` for a request that failed validation.
	async fn on_request_validation_error(&self, _issues: &[Issue]) -> Result<()> {
		Ok(())
	}
	/// `deviceCodeSchemaFields`: columns stored only with this grant.
	fn device_code_schema_fields(&self) -> IndexMap<String, FieldAttribute> {
		IndexMap::new()
	}
	/// `authorizeRequest`: checks a request, which it may normalize in
	/// place, and names its client and the fields to store. `None` leaves
	/// the request to the plugin's own client validation.
	async fn authorize_request(&self, ctx: &mut Ctx, request: &mut Map<String, Value>) -> Result<Option<GrantAuthorization>>;
	/// `assertSessionRedemption`: an error refuses `/device/token`, which
	/// issues a session, for a code the grant redeems itself.
	async fn assert_session_redemption(&self, ctx: &mut Ctx, device_code: &Record) -> Result<()>;
	/// `getVerificationContext`: what the grant adds to the answer of
	/// `/device` for the user who owns the request.
	async fn verification_context(&self, device_code: &Record) -> Result<Option<Map<String, Value>>>;
	/// `verificationOpenAPIProperties`: the properties
	/// [`verification_context`](Self::verification_context) returns.
	fn verification_openapi_properties(&self) -> Map<String, Value> {
		Map::new()
	}
}

/// A host's grant: `options.grant` of its plugin object.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HostGrant {
	/// Standard schemas, which reach us as their `validate` functions.
	#[serde(default)]
	request_schema_fields: IndexMap<String, Callback>,
	#[serde(default)]
	request_error_codes: Vec<String>,
	#[serde(default, rename = "requestOpenAPIResponses")]
	request_openapi_responses: Map<String, Value>,
	#[serde(default)]
	on_request_validation_error: Option<Callback>,
	#[serde(default)]
	device_code_schema_fields: IndexMap<String, FieldAttribute>,
	authorize_request: Callback,
	assert_session_redemption: Callback,
	get_verification_context: Callback,
	#[serde(default, rename = "verificationOpenAPIProperties")]
	verification_openapi_properties: Map<String, Value>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Grant for HostGrant {
	fn request_schema_fields(&self) -> Vec<(String, RequestField)> {
		self.request_schema_fields.iter().map(|(k, f)| (k.clone(), RequestField::Validator(f.clone()))).collect()
	}
	fn request_error_codes(&self) -> Vec<String> {
		self.request_error_codes.clone()
	}
	fn request_openapi_responses(&self) -> Map<String, Value> {
		self.request_openapi_responses.clone()
	}
	async fn on_request_validation_error(&self, issues: &[Issue]) -> Result<()> {
		let Some(f) = &self.on_request_validation_error else { return Ok(()) };
		let issues: Vec<Value> = issues.iter().map(|i| json!({ "path": i.path, "message": i.message })).collect();
		f.call(vec![Value::Array(issues)]).await.map(|_| ())
	}
	fn device_code_schema_fields(&self) -> IndexMap<String, FieldAttribute> {
		self.device_code_schema_fields.clone()
	}
	/// The host sees a copy of `request`: what it changes there stays there.
	async fn authorize_request(&self, ctx: &mut Ctx, request: &mut Map<String, Value>) -> Result<Option<GrantAuthorization>> {
		let out = self.authorize_request.call(vec![json!({ "ctx": ctx.external_view(), "request": request })]).await?;
		let Some(client_id) = out.get("clientId").and_then(Value::as_str) else { return Ok(None) };
		let device_code_fields = out.get("deviceCodeFields").and_then(Value::as_object).cloned().unwrap_or_default();
		Ok(Some(GrantAuthorization { client_id: client_id.into(), device_code_fields }))
	}
	async fn assert_session_redemption(&self, ctx: &mut Ctx, device_code: &Record) -> Result<()> {
		self.assert_session_redemption.call(vec![json!({ "ctx": ctx.external_view(), "deviceCode": device_code })]).await.map(|_| ())
	}
	async fn verification_context(&self, device_code: &Record) -> Result<Option<Map<String, Value>>> {
		Ok(self.get_verification_context.call(vec![json!(device_code)]).await?.as_object().cloned())
	}
	fn verification_openapi_properties(&self) -> Map<String, Value> {
		self.verification_openapi_properties.clone()
	}
}

pub struct DeviceAuthorization {
	options: Options,
	/// Why a host's options could not be read.
	invalid: Option<String>,
}

impl DeviceAuthorization {
	/// From a host's plugin object, whose factory applied the defaults.
	pub fn new(p: &PluginOptions) -> Self {
		let raw = p.rest.get("options").cloned().unwrap_or_else(|| json!({}));
		let read = || -> std::result::Result<Options, serde_json::Error> {
			let mut options: Options = p.typed(&raw)?;
			if let Some(grant) = raw.get("grant").filter(|g| !g.is_null()) {
				options.grant = Some(Arc::new(p.typed::<HostGrant>(grant)?));
			}
			Ok(options)
		};
		match read() {
			Ok(options) => DeviceAuthorization { options, invalid: None },
			Err(e) => DeviceAuthorization { options: Options::default(), invalid: Some(e.to_string()) },
		}
	}

	pub fn options(&self) -> &Options {
		&self.options
	}

	/// With `grant` in place of the one the host's options named: a grant
	/// ported natively runs here, not on the host.
	pub fn with_grant(mut self, grant: Arc<dyn Grant>) -> Self {
		self.options.grant = Some(grant);
		self
	}

	/// `ms(expiresIn)`, valid since `init`.
	fn expires_in_ms(&self) -> i64 {
		crate::time::duration_ms(&self.options.expires_in).unwrap_or_default() as i64
	}

	fn interval_ms(&self) -> i64 {
		crate::time::duration_ms(&self.options.interval).unwrap_or_default() as i64
	}

	/// The checks upstream's factory runs: `deviceAuthorizationOptionsSchema`
	/// and `assertGrantFieldsAreAdditional`.
	fn validate(&self) -> Result<()> {
		if let Some(e) = &self.invalid {
			return Err(Error::config(format!("Invalid device authorization options: {e}")));
		}
		let o = &self.options;
		for (name, value) in [("expiresIn", &o.expires_in), ("interval", &o.interval)] {
			if crate::time::duration_ms(value).is_err() {
				return Err(Error::config(format!("{name}: Invalid time string format. Use formats like '30m', '5s', '1h', etc.")));
			}
		}
		for (name, value) in [("deviceCodeLength", o.device_code_length), ("userCodeLength", o.user_code_length)] {
			if value.fract() != 0.0 || value <= 0.0 || value > CODE_MAX_LENGTH as f64 {
				return Err(Error::config(format!("{name} must be a positive integer of at most {CODE_MAX_LENGTH}")));
			}
		}
		let Some(grant) = &o.grant else { return Ok(()) };
		let base = schema(None, &SchemaMapping::default());
		let conflicts = |fields: Vec<String>, taken: &dyn Fn(&str) -> bool, what: &str| -> Result<()> {
			let conflicting: Vec<String> = fields.into_iter().filter(|f| taken(f)).collect();
			if conflicting.is_empty() {
				return Ok(());
			}
			Err(Error::config(format!("Device authorization grant {what}: {}", conflicting.join(", "))))
		};
		conflicts(
			grant.device_code_schema_fields().into_keys().collect(),
			&|f| base[TABLE].fields.contains_key(f),
			"fields must be additional and cannot redefine deviceCode fields",
		)?;
		conflicts(
			grant.request_schema_fields().into_iter().map(|(k, _)| k).collect(),
			&|f| BASE_REQUEST_FIELDS.contains(&f),
			"request fields must be additional and cannot redefine request fields",
		)?;
		conflicts(
			grant.verification_openapi_properties().into_iter().map(|(k, _)| k).collect(),
			&|f| VERIFICATION_RESPONSE_FIELDS.contains(&f),
			"verification fields must be additional and cannot redefine response fields",
		)
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for DeviceAuthorization {
	fn id(&self) -> &str {
		"device-authorization"
	}

	async fn init(&self, ctx: &mut AuthContext) -> Result<()> {
		self.validate()?;
		match &self.options.grant {
			Some(grant) => grant.init(ctx).await,
			None => Ok(()),
		}
	}

	fn endpoints(&self) -> Vec<Endpoint> {
		vec![
			// The request is validated in the handler: its fields depend on
			// the grant, and its validation error is this endpoint's own.
			Endpoint {
				clone_request: true,
				no_store: true,
				allowed_media_types: Some(&["application/json", "application/x-www-form-urlencoded"]),
				openapi: Some({
					let grant = self.options.grant.clone();
					crate::api::OpenApi::new(move || openapi::device_code(grant.as_deref()))
				}),
				..Endpoint::new("deviceCode", "/device/code", &["POST"], |ctx| boxed(device_code(ctx)))
			},
			Endpoint {
				body: Some(device_token_body),
				no_store: true,
				openapi: Some(crate::api::OpenApi::new(openapi::device_token)),
				..Endpoint::new("deviceToken", "/device/token", &["POST"], |ctx| boxed(device_token(ctx)))
			},
			Endpoint {
				query: Some(|| v::object(vec![("user_code", v::describe(v::string(), "The user code to verify"))])),
				openapi: Some(crate::api::OpenApi::new(openapi::device_verify)),
				..Endpoint::new("deviceVerify", "/device", &["GET"], |ctx| boxed(device_verify(ctx)))
			},
			Endpoint {
				body: Some(|| v::object(vec![("userCode", v::describe(v::string(), "The user code to approve"))])),
				require_headers: true,
				openapi: Some(crate::api::OpenApi::new(openapi::device_approve)),
				..Endpoint::new("deviceApprove", "/device/approve", &["POST"], |ctx| boxed(decide(ctx, Decision::Approve)))
			},
			Endpoint {
				body: Some(|| v::object(vec![("userCode", v::describe(v::string(), "The user code to deny"))])),
				require_headers: true,
				openapi: Some(crate::api::OpenApi::new(openapi::device_deny)),
				..Endpoint::new("deviceDeny", "/device/deny", &["POST"], |ctx| boxed(decide(ctx, Decision::Deny)))
			},
		]
	}

	/// Guessing user codes is limited to five tries per code lifetime.
	async fn rate_limit(&self, path: &str) -> Result<Option<RateLimitRule>> {
		Ok((path == "/device").then(|| RateLimitRule { window: self.expires_in_ms() / 1000, max: 5 }))
	}

	fn rate_limit_windows(&self) -> Vec<i64> {
		vec![self.expires_in_ms() / 1000]
	}
}

/// The base fields of a `/device/code` request (`deviceCodeBodySchema`).
/// With a grant the client may be named by the grant's own fields instead.
pub fn device_code_body(client_id_optional: bool) -> Schema {
	let client_id = v::describe(v::string(), "The client ID of the application");
	v::object(vec![
		("client_id", if client_id_optional { v::optional(v::string()) } else { client_id }),
		("user_id", v::optional(v::describe(v::string(), "The user ID to which the device code should be pre-bound."))),
		("scope", v::optional(v::describe(v::string(), "Space-separated list of scopes"))),
	])
}

fn device_token_body() -> Schema {
	v::object(vec![
		("grant_type", v::describe(Schema::Literal(json!("urn:ietf:params:oauth:grant-type:device_code")), "The grant type for device flow")),
		("device_code", v::describe(v::string(), "The device verification code")),
		("client_id", v::describe(v::string(), "The client ID of the application")),
	])
}

/// `new APIError(status, { error, error_description })`.
fn oauth_error(status: &'static str, error: &str, description: &str) -> Error {
	ApiError::new(status, Some(json!({ "error": error, "error_description": description }))).into()
}

fn invalid_request(description: &str) -> Error {
	oauth_error("BAD_REQUEST", "invalid_request", description)
}

fn expired(record: &Record) -> bool {
	record.get("expiresAt").and_then(crate::time::to_ms).is_some_and(|at| at < now_ms())
}

fn record_id(record: &Record) -> Where {
	Where::eq("id", record.get("id").cloned().unwrap_or(Value::Null))
}

/// A string field, an empty one read as absent.
fn text<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
	map.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
}

/// The issues of a standard-schema result, under `field`.
fn validator_issues(field: &str, result: &Value) -> Vec<Issue> {
	let segment = |x: &Value| x.get("key").unwrap_or(x).as_str().map(String::from).unwrap_or_else(|| x.to_string());
	result
		.get("issues")
		.and_then(Value::as_array)
		.into_iter()
		.flatten()
		.map(|i| {
			Issue::new(
				std::iter::once(field.to_string()).chain(i.get("path").and_then(Value::as_array).into_iter().flatten().map(segment)).collect(),
				i.get("message").and_then(Value::as_str).unwrap_or_default(),
			)
		})
		.collect()
}

/// Validates a `/device/code` request: the base fields, then the grant's.
/// A failure is `invalid_request` unless the grant makes it its own error
/// (better-call's `onValidationError`).
async fn validate_request(ctx: &Ctx, grant: Option<&dyn Grant>) -> Result<Map<String, Value>> {
	let body = ctx.body_opt();
	let (mut request, mut issues) = match v::validate(&device_code_body(grant.is_some()), body) {
		Ok(parsed) => (parsed.and_then(|p| p.as_object().cloned()).unwrap_or_default(), vec![]),
		Err(issues) => (Map::new(), issues),
	};
	for (name, field) in grant.filter(|_| body.is_some_and(Value::is_object)).map(|g| g.request_schema_fields()).unwrap_or_default() {
		let given = body.and_then(|b| b.get(&name));
		let parsed = match field {
			RequestField::Schema(schema) => match v::validate(&schema, given) {
				Ok(parsed) => parsed,
				Err(found) => {
					let under_field = |issue: Issue| Issue { path: std::iter::once(name.clone()).chain(issue.path).collect(), ..issue };
					issues.extend(found.into_iter().map(under_field));
					None
				}
			},
			RequestField::Validator(validate) => {
				let result = validate.call(vec![given.cloned().unwrap_or(json!({ "$undefined": true }))]).await?;
				issues.extend(validator_issues(&name, &result));
				result.get("value").cloned()
			}
		};
		if let Some(value) = parsed {
			request.insert(name, value);
		}
	}
	if issues.is_empty() {
		return Ok(request);
	}
	if let Some(grant) = grant {
		grant.on_request_validation_error(&issues).await?;
	}
	Err(invalid_request(&v::format_issues(&issues, "body")))
}

/// `normalizeDeviceAuthorizationBaseRequestParameters`: an empty base
/// parameter is an omitted one (RFC 8628 section 3.1), and a form may carry
/// each only once.
fn normalize_base_parameters(ctx: &Ctx, request: &mut Map<String, Value>) -> Result<()> {
	for field in BASE_REQUEST_FIELDS {
		if request.get(field).and_then(Value::as_str) == Some("") {
			crate::db::take(request, field);
		}
	}
	let Some(req) = &ctx.request else { return Ok(()) };
	let content_type = req.headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or_default().to_lowercase();
	let Some(raw) = req.body.as_ref().filter(|_| content_type.contains("application/x-www-form-urlencoded")) else { return Ok(()) };
	let params = crate::url::form_urlencoded_parse(raw);
	for field in BASE_REQUEST_FIELDS {
		let mut values = params.iter().filter(|(k, v)| k == field && !v.is_empty()).map(|(_, v)| v);
		match (values.next(), values.next()) {
			(Some(_), Some(_)) => return Err(invalid_request(&format!("{field} must not be repeated"))),
			(Some(value), None) => request.insert(field.into(), json!(value)),
			(None, _) => crate::db::take(request, field),
		};
	}
	Ok(())
}

/// A generated code: the host's generator's, or `default`. It must fit the
/// indexed column.
async fn generate_code(generator: &Option<Callback>, default: impl FnOnce() -> String, label: &str) -> Result<String> {
	let code = match generator {
		Some(f) => f.call(vec![]).await?,
		None => json!(default()),
	};
	let Some(code) = code.as_str() else { return Err(invalid_request(&format!("Generated {label} code must be a string"))) };
	if code.chars().count() > CODE_MAX_LENGTH {
		return Err(invalid_request(&format!("Generated {label} code must be at most {CODE_MAX_LENGTH} characters")));
	}
	Ok(code.to_string())
}

/// `buildVerificationUris`: where the user goes, without and with the code.
fn verification_uris(configured: Option<&str>, base_url: &str, user_code: &str) -> Result<(String, String)> {
	let uri = configured.filter(|u| !u.is_empty()).unwrap_or("/device");
	let url = url::Url::parse(uri)
		.or_else(|_| url::Url::parse(base_url).and_then(|base| base.join(uri)))
		.map_err(|e| Error::internal(format!("Invalid URL: {e}")))?;
	let mut complete = url.clone();
	crate::url::set_query_param(&mut complete, "user_code", user_code);
	Ok((url.to_string(), complete.to_string()))
}

fn plugin(auth: &AuthContext) -> Result<&DeviceAuthorization> {
	super::find::<DeviceAuthorization>(auth).ok_or_else(|| Error::internal("the device-authorization plugin is not enabled"))
}

async fn device_code(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let plugin = plugin(&auth)?;
	let (o, grant) = (&plugin.options, plugin.options.grant.as_deref());
	let mut request = validate_request(ctx, grant).await?;
	normalize_base_parameters(ctx, &mut request)?;
	ctx.body = Value::Object(request.clone());

	let authorization = match grant {
		Some(grant) => grant.authorize_request(ctx, &mut request).await?,
		None => None,
	};
	if authorization.is_none() {
		let Some(client_id) = text(&request, "client_id") else { return Err(invalid_request("client_id is required")) };
		let valid = match &o.validate_client {
			Some(validate) => crate::db::schema::truthy(&validate.call(vec![json!(client_id)]).await?),
			// A grant's clients are the grant's to recognize.
			None => grant.is_none(),
		};
		if !valid {
			return Err(oauth_error("BAD_REQUEST", "invalid_client", "Invalid client ID"));
		}
	}
	let client_id = authorization.as_ref().map(|a| a.client_id.as_str()).or_else(|| text(&request, "client_id")).unwrap_or_default().to_string();
	if client_id.is_empty() {
		return Err(invalid_request("client_id is required"));
	}
	let scope = request.get("scope").cloned();
	if let Some(f) = &o.on_device_auth_request {
		f.call(vec![json!(client_id), scope.clone().unwrap_or(json!({ "$undefined": true }))]).await?;
	}

	let expires_in = plugin.expires_in_ms();
	let expires_at = crate::time::iso(crate::runtime::from_ms(now_ms() + expires_in));
	for _ in 0..MAX_GENERATION_ATTEMPTS {
		let alphanumeric =
			|| crate::id::random_string(o.device_code_length as usize, b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
		let device_code = generate_code(&o.generate_device_code, alphanumeric, "device").await?;
		let user_code =
			generate_code(&o.generate_user_code, || crate::id::random_string(o.user_code_length as usize, DEFAULT_CHARSET), "user").await?;
		let mut data = authorization.as_ref().map(|a| a.device_code_fields.clone()).unwrap_or_default();
		data.insert("deviceCode".into(), json!(device_code));
		data.insert("userCode".into(), json!(user_code));
		data.insert("userId".into(), text(&request, "user_id").map_or(Value::Null, |id| json!(id)));
		data.insert("expiresAt".into(), json!(expires_at));
		data.insert("status".into(), json!("pending"));
		data.insert("pollingInterval".into(), json!(plugin.interval_ms()));
		data.insert("clientId".into(), json!(client_id));
		if let Some(scope) = &scope {
			data.insert("scope".into(), scope.clone());
		}
		match ctx.scope().adapter().create(TABLE, data, false).await {
			Ok(_) => {}
			// A code already in use: draw again.
			Err(e) if crate::db::is_unique_violation(&e) => continue,
			Err(e) => return Err(e),
		}
		let (verification_uri, verification_uri_complete) = verification_uris(o.verification_uri.as_deref(), &auth.base_url, &user_code)?;
		ctx.set_header("Cache-Control", "no-store");
		ctx.set_header("Pragma", "no-cache");
		return ctx.json(json!({
			"device_code": device_code,
			"user_code": user_code,
			"verification_uri": verification_uri,
			"verification_uri_complete": verification_uri_complete,
			"expires_in": expires_in / 1000,
			"interval": plugin.interval_ms() / 1000,
		}));
	}
	Err(oauth_error("INTERNAL_SERVER_ERROR", "server_error", "Failed to generate a unique device code"))
}

/// What [`redeem_device_code`] hands the issuer: the consumed code, its
/// user, and what the issuer's two steps returned.
pub struct Redeemed<A, R> {
	pub device_code: Record,
	pub authorization: A,
	pub redemption: R,
	pub user: Record,
}

/// `redeemDeviceCode`: the polling and one-time claim every token issuer
/// shares. `authorize` checks that the caller may redeem the code and
/// returns the ownership condition of the claim along with its own state;
/// `prepare` runs once the code is approved, before it is consumed, so a
/// failure there leaves the code for another try. Neither can bypass
/// expiry, the polling interval, denial, or the atomic claim.
pub async fn redeem_device_code<A: MaybeSend, R: MaybeSend>(
	ctx: &mut Ctx,
	device_code: &str,
	authorize: impl for<'a> FnOnce(&'a mut Ctx, &'a Record) -> BoxFuture<'a, Result<(Where, A)>> + MaybeSend,
	prepare: impl for<'a> FnOnce(&'a mut Ctx, &'a Record, &'a A) -> BoxFuture<'a, Result<R>> + MaybeSend,
) -> Result<Redeemed<A, R>> {
	let invalid = || oauth_error("BAD_REQUEST", "invalid_grant", codes::INVALID_DEVICE_CODE.message);
	let server_error = |code: crate::error::ErrorCode| oauth_error("INTERNAL_SERVER_ERROR", "server_error", code.message);
	let db = ctx.scope().adapter().clone();
	let Some(record) = db.find_one(TABLE, &[Where::eq("deviceCode", device_code)], None).await? else { return Err(invalid()) };
	let (ownership, authorization) = authorize(ctx, &record).await?;
	let interval = record.get("pollingInterval").and_then(Value::as_f64).filter(|i| *i != 0.0);
	if let (Some(last), Some(interval)) = (record.get("lastPolledAt").and_then(crate::time::to_ms), interval)
		&& ((now_ms() - last) as f64) < interval
	{
		return Err(oauth_error("BAD_REQUEST", "slow_down", codes::POLLING_TOO_FREQUENTLY.message));
	}
	let by_id = [record_id(&record)];
	let mut polled = Record::new();
	polled.insert("lastPolledAt".into(), json!(crate::time::now_iso()));
	db.update(TABLE, &by_id, polled).await?;
	if expired(&record) {
		db.delete(TABLE, &by_id).await?;
		return Err(oauth_error("BAD_REQUEST", "expired_token", codes::EXPIRED_DEVICE_CODE.message));
	}
	let user_id = str_field(&record, "userId").filter(|id| !id.is_empty());
	match (str_field(&record, "status"), user_id) {
		(Some("pending"), _) => return Err(oauth_error("BAD_REQUEST", "authorization_pending", codes::AUTHORIZATION_PENDING.message)),
		(Some("denied"), _) => {
			db.delete(TABLE, &by_id).await?;
			return Err(oauth_error("BAD_REQUEST", "access_denied", codes::ACCESS_DENIED.message));
		}
		(Some("approved"), Some(_)) => {}
		_ => return Err(server_error(codes::INVALID_DEVICE_CODE_STATUS)),
	}
	let redemption = prepare(ctx, &record, &authorization).await?;
	let scope = ctx.scope().clone();
	let Some(user) = ctx.internal().find_user_by_id(&scope, user_id.unwrap_or_default()).await? else {
		return Err(server_error(codes::USER_NOT_FOUND));
	};
	// Every check that can fail comes before this claim, and issuing
	// credentials after it, so two polls cannot both issue from one code.
	let claim = [record_id(&record), ownership, Where::eq("status", "approved")];
	match db.consume_one(TABLE, &claim).await? {
		Some(claimed) if str_field(&claimed, "userId").is_some_and(|id| !id.is_empty()) => {
			Ok(Redeemed { device_code: claimed, authorization, redemption, user })
		}
		_ => Err(invalid()),
	}
}

async fn device_token(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let plugin = plugin(&auth)?;
	let device_code = ctx.body_str("device_code").unwrap_or_default().to_string();
	let client_id = ctx.body_str("client_id").unwrap_or_default().to_string();
	if let Some(validate) = &plugin.options.validate_client
		&& !crate::db::schema::truthy(&validate.call(vec![json!(client_id)]).await?)
	{
		return Err(oauth_error("BAD_REQUEST", "invalid_client", "Invalid client ID"));
	}
	let grant = plugin.options.grant.clone();
	let owner = client_id.clone();
	let redeemed = redeem_device_code(
		ctx,
		&device_code,
		move |ctx, record| {
			boxed(async move {
				if str_field(record, "clientId").is_some_and(|id| !id.is_empty() && id != owner) {
					return Err(oauth_error("BAD_REQUEST", "invalid_grant", "Client ID mismatch"));
				}
				if let Some(grant) = &grant {
					grant.assert_session_redemption(ctx, record).await?;
				}
				Ok((Where::eq("clientId", owner), ()))
			})
		},
		|_, _, _| boxed(async { Ok(()) }),
	)
	.await?;
	let scope = ctx.scope().clone();
	let user_id = str_field(&redeemed.user, "id").unwrap_or_default().to_string();
	let Some(session) = ctx.internal().create_session(&scope, &user_id, false, None, false, false).await? else {
		return Err(oauth_error("INTERNAL_SERVER_ERROR", "server_error", codes::FAILED_TO_CREATE_SESSION.message));
	};
	let token = str_field(&session, "token").unwrap_or_default().to_string();
	let expires_in = (session.get("expiresAt").and_then(crate::time::to_ms).unwrap_or_default() - now_ms()).div_euclid(1000);
	ctx.new_session = Some(SessionWithUser { session: session.clone(), user: redeemed.user.clone() });
	if let Some(storage) = auth.secondary.as_ref().filter(|_| auth.options.secondary_storage.is_some()) {
		storage.set(&token, &json!({ "user": redeemed.user, "session": session }).to_string(), Some(expires_in)).await?;
	}
	ctx.set_header("Cache-Control", "no-store");
	ctx.set_header("Pragma", "no-cache");
	ctx.json(json!({
		"access_token": token,
		"token_type": "Bearer",
		"expires_in": expires_in,
		"scope": text(&redeemed.device_code, "scope").unwrap_or_default(),
	}))
}

/// `findDeviceCodeByUserCode`: the code as typed, or (for a code of the
/// default alphabet) without the punctuation and case a person adds. A
/// custom code matches exactly, whatever the database's collation.
async fn find_by_user_code(ctx: &Ctx, user_code: &str) -> Result<Option<Record>> {
	async fn find(ctx: &Ctx, value: &str) -> Result<Option<Record>> {
		let found = ctx.scope().adapter().find_one(TABLE, &[Where::eq("userCode", value)], None).await?;
		Ok(found.filter(|r| str_field(r, "userCode") == Some(value)))
	}
	if let Some(exact) = find(ctx, user_code).await? {
		return Ok(Some(exact));
	}
	let normalized: String = user_code.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_uppercase();
	if normalized == user_code || normalized.is_empty() || !normalized.bytes().all(|b| DEFAULT_CHARSET.contains(&b)) {
		return Ok(None);
	}
	find(ctx, &normalized).await
}

/// The pending, unexpired code a signed-in user looks up or decides on.
async fn live_code(ctx: &Ctx, user_code: &str) -> Result<Record> {
	let Some(record) = find_by_user_code(ctx, user_code).await? else { return Err(invalid_request(codes::INVALID_USER_CODE.message)) };
	if expired(&record) {
		return Err(oauth_error("BAD_REQUEST", "expired_token", codes::EXPIRED_USER_CODE.message));
	}
	Ok(record)
}

async fn device_verify(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let grant = plugin(&auth)?.options.grant.clone();
	let user_code = ctx.query_str("user_code").unwrap_or_default().to_string();
	let mut record = live_code(ctx, &user_code).await?;
	let session = ctx.authoritative_session().await?;
	let user_id = session.as_ref().and_then(|s| str_field(&s.user, "id")).filter(|id| !id.is_empty()).map(String::from);
	let unclaimed = |r: &Record| str_field(r, "userId").is_none_or(str::is_empty);
	if let Some(user_id) = &user_id
		&& unclaimed(&record)
		&& str_field(&record, "status") == Some("pending")
	{
		// The first signed-in lookup claims the code for its user.
		let db = ctx.scope().adapter().clone();
		let claim = [record_id(&record), Where::eq("status", "pending"), Where::eq("userId", Value::Null)];
		let mut set = Record::new();
		set.insert("userId".into(), json!(user_id));
		if db.increment_one(TABLE, &claim, Map::new(), set).await?.is_some() {
			record.insert("userId".into(), json!(user_id));
		} else {
			// Another lookup claimed it first, possibly for this same user:
			// the stored owner decides who may review it.
			let Some(current) = db.find_one(TABLE, &[record_id(&record)], None).await? else {
				return Err(invalid_request(codes::INVALID_USER_CODE.message));
			};
			for key in ["userId", "status"] {
				record.insert(key.into(), current.get(key).cloned().unwrap_or(Value::Null));
			}
		}
	}
	let can_review = user_id.is_some() && str_field(&record, "userId") == user_id.as_deref();
	let mut response = match grant.filter(|_| can_review) {
		Some(grant) => grant.verification_context(&record).await?.unwrap_or_default(),
		None => Map::new(),
	};
	response.insert("user_code".into(), json!(user_code));
	response.insert("status".into(), record.get("status").cloned().unwrap_or(Value::Null));
	if can_review {
		// The plugin's fields win over the grant's of the same name.
		for (key, field) in [("client_id", "clientId"), ("scope", "scope")] {
			match record.get(field) {
				Some(value) => response.insert(key.into(), value.clone()),
				None => crate::db::take(&mut response, key),
			};
		}
	}
	ctx.json(Value::Object(response))
}

#[derive(Clone, Copy)]
enum Decision {
	Approve,
	Deny,
}

/// `/device/approve` and `/device/deny`: the user who claimed a pending
/// code settles it.
async fn decide(ctx: &mut Ctx, decision: Decision) -> Result<Reply> {
	let (status, verb) = match decision {
		Decision::Approve => ("approved", "approve"),
		Decision::Deny => ("denied", "deny"),
	};
	let Some(session) = ctx.authoritative_session().await? else {
		return Err(oauth_error("UNAUTHORIZED", "unauthorized", codes::AUTHENTICATION_REQUIRED.message));
	};
	let user_code = ctx.body_str("userCode").unwrap_or_default().to_string();
	let record = live_code(ctx, &user_code).await?;
	if str_field(&record, "status") != Some("pending") {
		return Err(invalid_request(codes::DEVICE_CODE_ALREADY_PROCESSED.message));
	}
	let Some(owner) = str_field(&record, "userId").filter(|id| !id.is_empty()) else {
		return Err(invalid_request(codes::DEVICE_CODE_NOT_CLAIMED.message));
	};
	let user_id = str_field(&session.user, "id").unwrap_or_default();
	if owner != user_id {
		return Err(oauth_error("FORBIDDEN", "access_denied", &format!("You are not authorized to {verb} this device authorization")));
	}
	let mut update = Record::new();
	update.insert("status".into(), json!(status));
	update.insert("userId".into(), json!(user_id));
	ctx.scope().adapter().update(TABLE, &[record_id(&record)], update).await?;
	ctx.json(json!({ "success": true }))
}

/// Each endpoint's `metadata.openapi`, for the plugin without a grant.
mod openapi {
	use serde_json::{Value, json};

	fn json_content(schema: Value) -> Value {
		json!({ "application/json": { "schema": schema } })
	}

	fn error(codes: &[&str]) -> Value {
		json_content(json!({
			"type": "object",
			"properties": { "error": { "type": "string", "enum": codes }, "error_description": { "type": "string" } },
		}))
	}

	fn success(description: &str) -> Value {
		json!({
			"description": description,
			"responses": {
				"200": {
					"description": "Success",
					"content": json_content(json!({ "type": "object", "properties": { "success": { "type": "boolean" } } })),
				},
			},
		})
	}

	/// The request is the base fields and the grant's, and the responses
	/// the grant's and the plugin's, its error codes among the plugin's.
	pub fn device_code(grant: Option<&dyn super::Grant>) -> Value {
		let mut body = crate::plugins::open_api::body_schema(&super::device_code_body(grant.is_some()));
		let mut codes: Vec<String> = super::REQUEST_ERROR_CODES.iter().map(|c| c.to_string()).collect();
		let mut responses = serde_json::Map::new();
		if let Some(grant) = grant {
			for (name, field) in grant.request_schema_fields() {
				// A host's field validates with a function, which documents
				// nothing.
				let schema = match field {
					super::RequestField::Schema(schema) => crate::plugins::open_api::body_schema(&schema),
					super::RequestField::Validator(_) => json!({}),
				};
				body["properties"][name] = schema;
			}
			codes.extend(grant.request_error_codes());
			responses.extend(grant.request_openapi_responses());
		}
		let codes: Vec<&str> = codes.iter().map(String::as_str).collect();
		let own = json!({
				"200": {
					"description": "Success",
					"content": json_content(json!({
						"type": "object",
						"properties": {
							"device_code": { "type": "string", "description": "The device verification code" },
							"user_code": { "type": "string", "description": "The user code to display" },
							"verification_uri": {
								"type": "string",
								"format": "uri",
								"description": "The URL for user verification. Defaults to /device if not configured.",
							},
							"verification_uri_complete": {
								"type": "string",
								"format": "uri",
								"description": "The complete URL with user code as query parameter.",
							},
							"expires_in": { "type": "number", "description": "Lifetime in seconds of the device code" },
							"interval": { "type": "number", "description": "Minimum polling interval in seconds" },
						},
					})),
				},
				"400": { "description": "Error response", "content": error(&codes) },
				"500": { "description": "Server error", "content": error(&["server_error"]) },
		});
		responses.extend(own.as_object().cloned().unwrap_or_default());
		json!({
			"description": "Request a device and user code\n\nFollow [rfc8628#section-3.2](https://datatracker.ietf.org/doc/html/rfc8628#section-3.2)",
			"requestBody": { "required": true, "content": json_content(body) },
			"responses": responses,
		})
	}

	pub fn device_token() -> Value {
		json!({
			"description": "Exchange device code for access token\n\nFollow [rfc8628#section-3.4](https://datatracker.ietf.org/doc/html/rfc8628#section-3.4)",
			"responses": {
				"200": {
					"description": "Success",
					"content": json_content(json!({
						"type": "object",
						"properties": {
							"session": { "$ref": "#/components/schemas/Session" },
							"user": { "$ref": "#/components/schemas/User" },
						},
					})),
				},
				"400": {
					"description": "Error response",
					"content": error(&[
						"authorization_pending",
						"slow_down",
						"expired_token",
						"access_denied",
						"invalid_request",
						"invalid_client",
						"invalid_grant",
					]),
				},
			},
		})
	}

	pub fn device_verify() -> Value {
		json!({
			"description": "Verify user code and get device authorization status",
			"responses": {
				"200": {
					"description": "Device authorization status",
					"content": json_content(json!({
						"type": "object",
						"properties": {
							"user_code": { "type": "string", "description": "The user code to verify" },
							"status": {
								"type": "string",
								"enum": ["pending", "approved", "denied"],
								"description": "Current status of the device authorization",
							},
							"client_id": {
								"type": "string",
								"description": "The client requesting authorization, returned only to the authenticated user who owns this request",
							},
							"scope": {
								"type": "string",
								"description": "The requested scopes, returned only to the authenticated user who owns this request",
							},
						},
					})),
				},
			},
		})
	}

	pub fn device_approve() -> Value {
		success("Approve device authorization")
	}

	pub fn device_deny() -> Value {
		success("Deny device authorization")
	}
}
