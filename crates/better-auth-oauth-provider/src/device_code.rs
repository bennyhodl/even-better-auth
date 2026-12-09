//! The device authorization grant (RFC 8628) for OAuth clients,
//! `device-code.ts` upstream: the device-authorization plugin owns the
//! codes and the user's approval; the provider checks the client and
//! issues a real OAuth token set at `/oauth2/token`.

use std::sync::Arc;

use better_auth::api::Ctx;
use better_auth::context::AuthContext;
use better_auth::db::{Record, Where};
use better_auth::options::{FieldAttribute, PluginOptions};
use better_auth::plugins::NativePlugin;
use better_auth::plugins::device_authorization::{self, DeviceAuthorization, Grant, GrantAuthorization, RequestField, redeem_device_code};
use better_auth::runtime::boxed;
use better_auth::validation::{self as v, Issue, Schema};
use better_auth::{ApiError, Error, Result};
use indexmap::IndexMap;
use serde_json::{Map, Value, json};

use crate::OAuthProvider;
use crate::extensions::{Extension, MetadataInput, extend_oauth_provider};
use crate::resources::{repeated_form_resources, resolve_resource_policy};
use crate::token::{
	AuthenticatedClient, AuthenticationRequest, IssueParams, ProviderApi, check_dpop_before_consume, create_user_tokens, record_replay,
};
use crate::utils::{
	auth_endpoint_url, get_client, normalize_client_authentication, str_list, to_audience_claim, to_resource_list, validate_client_scopes,
};
use crate::zod::{nonempty_array, resource_uri};

/// The RFC 8628 grant type a client polls the token endpoint with.
pub const DEVICE_CODE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";
const DEVICE_AUTHORIZATION_PATH: &str = "/device/code";

/// `deviceCodeResourceSchema`: one resource, several, or `""` for none.
fn resource_schema() -> Schema {
	Schema::Union(vec![resource_uri(), nonempty_array(resource_uri()), Schema::Literal(json!(""))])
}

/// `parseScopes`.
fn parse_scopes(scope: Option<&str>) -> Vec<String> {
	scope.map(better_auth::js::trim).filter(|s| !s.is_empty()).map(|s| s.split_whitespace().map(String::from).collect()).unwrap_or_default()
}

fn token_error(status: &'static str, error: &str, description: &str) -> Error {
	ApiError::new(status, Some(json!({ "error": error, "error_description": description }))).into()
}

/// The OAuth device grant: a device-authorization grant and a provider
/// extension at once.
#[derive(Default)]
pub struct OAuthDeviceGrant {
	/// Itself as the extension it registers, once registered.
	extension: std::sync::OnceLock<Arc<dyn Extension>>,
}

/// The extension the grant registers with the provider.
struct DeviceExtension;

/// `oauthDeviceAuthorization`: the device-authorization plugin with the
/// OAuth grant. Pair it with the provider; first-party device login keeps
/// `deviceAuthorization` and `/device/token`.
pub fn oauth_device_authorization(options: device_authorization::Options) -> PluginOptions {
	device_authorization::Options { grant: Some(Arc::new(OAuthDeviceGrant::default())), ..options }.into()
}

/// A host's `oauthDeviceAuthorization(...)` plugin object, its grant run
/// natively.
pub fn adopt_host_device_authorization(p: &mut PluginOptions) {
	let grant: Arc<dyn Grant> = Arc::new(OAuthDeviceGrant::default());
	let mapping = device_authorization::SchemaMapping::default();
	p.schema = device_authorization::schema(Some(grant.as_ref()), &mapping);
	p.native = Some(NativePlugin(Arc::new(DeviceAuthorization::new(p).with_grant(grant))));
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Grant for OAuthDeviceGrant {
	/// Registers the grant with the provider, which must be there, and
	/// alone: another device-authorization plugin would answer for it.
	async fn init(&self, ctx: &mut AuthContext) -> Result<()> {
		let count = ctx.options.plugins.iter().filter(|p| p.id == "device-authorization").count();
		if count > 1 {
			return Err(Error::config("oauthDeviceAuthorization() cannot be combined with another Device Authorization plugin."));
		}
		if better_auth::plugins::find::<OAuthProvider>(ctx).is_none() {
			return Err(Error::config("oauthDeviceAuthorization() requires oauthProvider() or mcp()."));
		}
		let extension = self.extension.get_or_init(|| Arc::new(DeviceExtension)).clone();
		extend_oauth_provider(ctx, extension)
	}

	fn request_schema_fields(&self) -> Vec<(String, RequestField)> {
		let text = |description: &'static str| RequestField::Schema(v::optional(v::describe(v::string(), description)));
		vec![
			("client_secret".into(), text("OAuth client secret")),
			("client_assertion".into(), text("OAuth client assertion")),
			("client_assertion_type".into(), text("OAuth client assertion type")),
			(
				"resource".into(),
				RequestField::Schema(v::optional(v::describe(
					resource_schema(),
					"RFC 8707 resource indicator(s) to bind to this authorization request",
				))),
			),
		]
	}

	fn request_error_codes(&self) -> Vec<String> {
		vec!["invalid_target".into()]
	}

	fn request_openapi_responses(&self) -> Map<String, Value> {
		let response = json!({
			"description": "Invalid Basic client authentication",
			"headers": {
				"WWW-Authenticate": {
					"description": "Basic client authentication challenge",
					"schema": { "type": "string", "example": "Basic" },
				},
			},
			"content": {
				"application/json": {
					"schema": {
						"type": "object",
						"properties": {
							"error": { "type": "string", "enum": ["invalid_client"] },
							"error_description": { "type": "string" },
						},
						"required": ["error"],
					},
				},
			},
		});
		let mut out = Map::new();
		out.insert("401".into(), response);
		out
	}

	async fn on_request_validation_error(&self, issues: &[Issue]) -> Result<()> {
		if !issues.is_empty() && issues.iter().all(|i| i.path.first().map(String::as_str) == Some("resource")) {
			return Err(token_error("BAD_REQUEST", "invalid_target", "Invalid resource indicator"));
		}
		Ok(())
	}

	fn device_code_schema_fields(&self) -> IndexMap<String, FieldAttribute> {
		let mut fields = IndexMap::new();
		for (name, kind) in [("resources", "string[]"), ("oauthClientId", "string")] {
			if let Ok(field) = serde_json::from_value(json!({ "type": kind, "required": false })) {
				fields.insert(name.to_string(), field);
			}
		}
		fields
	}

	/// The OAuth client a code is for, authenticated when it presents
	/// credentials, with its scopes and resources checked now. A request
	/// naming an unknown id without credentials stays first-party.
	async fn authorize_request(&self, ctx: &mut Ctx, request: &mut Map<String, Value>) -> Result<Option<GrantAuthorization>> {
		let mut body = ctx.body.as_object().cloned().unwrap_or_default();
		let authenticated = normalize_client_authentication(ctx, &mut body)?;
		ctx.body = Value::Object(body);
		if let Some(resources) = repeated_form_resources(ctx) {
			let value = if resources.len() == 1 { json!(resources[0]) } else { json!(resources) };
			let parsed = v::validate(&resource_schema(), Some(&value));
			if parsed.is_err() {
				return Err(token_error("BAD_REQUEST", "invalid_target", "Invalid resource indicator"));
			}
			request.insert("resource".into(), value);
		}
		let auth = ctx.auth.clone();
		let Some(provider) = better_auth::plugins::find::<OAuthProvider>(&auth) else { return Ok(None) };
		let scopes = parse_scopes(request.get("scope").and_then(Value::as_str));
		if request.contains_key("scope") {
			request.insert("scope".into(), json!(scopes.join(" ")));
		}
		let resource = request.get("resource").filter(|r| r.as_str() != Some("")).cloned();
		let client_id = request.get("client_id").and_then(Value::as_str).filter(|c| !c.is_empty()).map(String::from);
		if client_id.is_none() && !authenticated {
			return Err(token_error("BAD_REQUEST", "invalid_request", "client_id is required"));
		}
		let known = match &client_id {
			Some(id) => get_client(ctx, provider, id).await?.is_some(),
			None => false,
		};
		if client_id.is_some() && !known && !authenticated {
			return Ok(None);
		}
		let client = ProviderApi::new(ctx, Some(DEVICE_CODE_GRANT_TYPE))
			.authenticate_client(AuthenticationRequest { scopes: Some(scopes.clone()), require_credentials: false })
			.await?;
		if client_id.as_ref().is_some_and(|id| *id != client.client_id) {
			return Err(token_error("BAD_REQUEST", "invalid_client", "Client ID mismatch"));
		}
		resolve_resource_policy(ctx, provider, resource.as_ref(), &client.client_id, &scopes).await?;
		let mut fields = Map::new();
		fields.insert("oauthClientId".into(), json!(client.client_id));
		fields.insert("resources".into(), to_resource_list(resource.as_ref()).map_or(Value::Null, |r| json!(r)));
		Ok(Some(GrantAuthorization { client_id: client.client_id, device_code_fields: fields }))
	}

	/// An OAuth code is exchanged at the token endpoint, not `/device/token`.
	async fn assert_session_redemption(&self, _ctx: &mut Ctx, device_code: &Record) -> Result<()> {
		if device_code.get("oauthClientId").is_some_and(Value::is_string) {
			return Err(token_error(
				"BAD_REQUEST",
				"invalid_grant",
				"This device code must be exchanged at the OAuth token endpoint (/oauth2/token).",
			));
		}
		Ok(())
	}

	/// The resources the code asks for, shown to the user who owns it.
	async fn verification_context(&self, device_code: &Record) -> Result<Option<Map<String, Value>>> {
		if !device_code.get("oauthClientId").is_some_and(Value::is_string) {
			return Ok(None);
		}
		let Some(resources) = device_code.get("resources").and_then(Value::as_array).filter(|r| r.iter().all(Value::is_string)) else {
			return Ok(None);
		};
		let resources: Vec<String> = resources.iter().map(better_auth::js::string).collect();
		let mut context = Map::new();
		if let Some(resource) = to_audience_claim(&resources) {
			context.insert("resource".into(), resource);
		}
		Ok(Some(context))
	}

	fn verification_openapi_properties(&self) -> Map<String, Value> {
		let mut out = Map::new();
		out.insert(
			"resource".into(),
			json!({
				"oneOf": [{ "type": "string" }, { "type": "array", "items": { "type": "string" } }],
				"description": "The requested resource indicators, returned only to the authenticated user who owns this request",
			}),
		);
		out
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Extension for DeviceExtension {
	fn grant_types(&self) -> Vec<String> {
		vec![DEVICE_CODE_GRANT_TYPE.into()]
	}

	async fn metadata(&self, input: &MetadataInput<'_>) -> Result<Map<String, Value>> {
		let mut out = Map::new();
		out.insert("device_authorization_endpoint".into(), json!(auth_endpoint_url(input.auth, DEVICE_AUTHORIZATION_PATH)));
		Ok(out)
	}

	/// `exchangeOAuthDeviceCode`: an approved code for an OAuth token set,
	/// through the plugin's polling and one-time claim.
	async fn grant(&self, _grant_type: &str, ctx: &mut Ctx) -> Result<Value> {
		let auth = ctx.auth.clone();
		let provider = crate::provider(&auth)?;
		let body = ctx.body.clone();
		let Some(device_code) = body.get("device_code").and_then(Value::as_str).filter(|c| !c.is_empty()).map(String::from) else {
			return Err(token_error("BAD_REQUEST", "invalid_request", "device_code is required"));
		};
		// An unknown or unauthenticated client is `invalid_client`, before
		// the code is looked up (RFC 6749 §5.2).
		let authentication = ProviderApi::new(ctx, Some(DEVICE_CODE_GRANT_TYPE))
			.authenticate_client(AuthenticationRequest { scopes: None, require_credentials: false })
			.await?;
		let requested_client = body.get("client_id").and_then(Value::as_str).filter(|c| !c.is_empty()).map(String::from);
		let requested_resources = to_resource_list(body.get("resource"));
		let redeemed = redeem_device_code(
			ctx,
			&device_code,
			move |_ctx, record| {
				boxed(async move {
					let Some(owner) = record.get("oauthClientId").and_then(Value::as_str).filter(|o| !o.is_empty()) else {
						return Err(token_error("BAD_REQUEST", "invalid_grant", "invalid device code"));
					};
					// Mismatched credentials fail before the scopes are checked, so a
					// stolen code does not disclose another client's scopes.
					if requested_client.as_deref().is_some_and(|c| c != owner) || owner != authentication.client_id {
						return Err(token_error("BAD_REQUEST", "invalid_grant", "Client ID mismatch"));
					}
					let scopes = parse_scopes(record.get("scope").and_then(Value::as_str));
					validate_client_scopes(&authentication.client, Some(&scopes))?;
					Ok((Where::eq("oauthClientId", authentication.client_id.as_str()), (authentication, scopes)))
				})
			},
			move |ctx, record, authorization: &(AuthenticatedClient, Vec<String>)| {
				boxed(async move {
					let auth = ctx.auth.clone();
					let provider = crate::provider(&auth)?;
					let (client, scopes) = authorization;
					let bound = record.get("resources").filter(|r| r.is_array()).map(|r| str_list(Some(r)));
					if let Some(requested) = &requested_resources
						&& !bound.as_ref().is_some_and(|b| requested.iter().all(|r| b.contains(r)))
					{
						return Err(token_error("BAD_REQUEST", "invalid_target", "Requested resource was not authorized by the user"));
					}
					let resources = requested_resources.or(bound);
					// An invalid target must not spend a code its own resources
					// still redeem.
					let resource = resources.as_ref().map(|r| json!(r));
					let policy = resolve_resource_policy(ctx, provider, resource.as_ref(), &client.client_id, scopes).await?;
					if let Some(confirmation) = &client.confirmation {
						return Ok((resources, Some(confirmation.clone()), None));
					}
					let (confirmation, replay) = check_dpop_before_consume(ctx, provider, &client.client, &policy, None).await?;
					Ok((resources, confirmation, replay))
				})
			},
		)
		.await?;
		let (resources, confirmation, replay) = redeemed.redemption;
		record_replay(ctx, replay).await?;
		let (client, scopes) = redeemed.authorization;
		let params = IssueParams {
			client: client.client,
			scopes,
			user: Some(redeemed.user),
			resources,
			// Refresh tokens keep every approved resource, not the poll's.
			original_resources: redeemed.device_code.get("resources").filter(|r| r.is_array()).map(|r| str_list(Some(r))),
			confirmation,
			..Default::default()
		};
		create_user_tokens(ctx, provider, DEVICE_CODE_GRANT_TYPE, params).await
	}
}
