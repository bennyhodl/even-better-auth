//! Token introspection (RFC 7662), `introspect.ts` upstream, and the access
//! token validation UserInfo and resource servers share.

use better_auth::api::{Ctx, Reply};
use better_auth::db::{Record, Where};
use better_auth::oauth2::jwks::{VerifyError, VerifyOptions, verify_with_jwks};
use better_auth::{ApiError, Error, Result};
use serde_json::{Map, Value, json};

use crate::OAuthProvider;
use crate::claims::{AccessTokenClaimsInput, resolve_access_token_claims};
use crate::resources::{is_audience_claim_allowed, is_client_linked_to_any_resource, resource_custom_claims, user_info_audience};
use crate::schema::{ACCESS_TOKEN, REFRESH_TOKEN};
use crate::token::{confirmation_token_type, decode_refresh_token_for_lookup};
use crate::utils::{
	ClientCheck, TokenKind, auth_endpoint_url, challenge_headers, extract_client_credentials, find_active_session_id, get_client,
	is_invalid_jwt_error, oauth_error, own_jwks, parse_client_metadata, resolve_refresh_token_session, resolve_subject_identifier, store_token,
	str_list, to_audience_claim, validate_client_credentials,
};

const INVALID_ACCESS_TOKEN: &str = "Invalid access token";

/// A validated access token: the RFC 7662 payload, and the OIDC
/// `claims.userinfo` names UserInfo resolves for it, which travel beside
/// the payload so no introspection response shows them.
#[derive(Debug, Clone)]
pub struct ValidatedAccessToken {
	pub payload: Map<String, Value>,
	/// Empty for a JWT, whose UserInfo claims follow its scopes.
	pub requested_user_info_claims: Vec<String>,
}

fn inactive() -> Map<String, Value> {
	let mut payload = Map::new();
	payload.insert("active".into(), json!(false));
	payload
}

fn inactive_token() -> ValidatedAccessToken {
	ValidatedAccessToken { payload: inactive(), requested_user_info_claims: vec![] }
}

/// `createInvalidAccessTokenError`: the bearer challenge of a token that is
/// not active.
pub fn invalid_access_token_error() -> Error {
	let mut e = ApiError::new("UNAUTHORIZED", Some(json!({ "error_description": INVALID_ACCESS_TOKEN, "error": "invalid_token" })));
	e.headers = challenge_headers(&format!("Bearer error=\"invalid_token\", error_description=\"{INVALID_ACCESS_TOKEN}\""));
	e.into()
}

/// The token's audience values that are resources, not the userinfo
/// endpoint.
fn audience_resources(aud: Option<&Value>, user_info: &str) -> Vec<String> {
	let values = match aud {
		Some(Value::Array(a)) => a.clone(),
		Some(Value::Null) | None => vec![],
		Some(one) => vec![one.clone()],
	};
	values.into_iter().filter_map(|v| v.as_str().map(String::from)).filter(|v| v != user_info).collect()
}

/// `isIntrospectionAuthorized` (RFC 7662 §2.1, §4): the issuing client, or
/// a resource server linked to one of the token's resources. Anyone else
/// sees an inactive token.
async fn is_introspection_authorized(
	ctx: &Ctx,
	provider: &OAuthProvider,
	introspecting: Option<&str>,
	issuer: Option<&str>,
	resources: &[String],
) -> Result<bool> {
	let Some(introspecting) = introspecting else { return Ok(true) };
	if Some(introspecting) == issuer {
		return Ok(true);
	}
	if resources.is_empty() {
		return Ok(false);
	}
	is_client_linked_to_any_resource(ctx, provider, introspecting, resources).await
}

/// A JWT this server cannot verify may still be an opaque token.
fn not_a_jwt() -> Error {
	oauth_error("BAD_REQUEST", "invalid_request", "invalid JWT signature")
}

/// Verifies a JWT this server signed against its own keys and `iss`,
/// without `aud`, which callers check against the resources. `Ok(None)`
/// for an expired or malformed token.
pub async fn verify_own_jwt(ctx: &Ctx, provider: &OAuthProvider, token: &str) -> Result<Option<Map<String, Value>>> {
	if provider.options().disable_jwt_plugin {
		return Err(oauth_error("BAD_REQUEST", "invalid_request", "JWT access tokens are disabled"));
	}
	let issuer = crate::utils::jwt_options(&ctx.auth)?.jwt.issuer.clone().unwrap_or_else(|| ctx.auth.base_url.clone());
	// `getJwks`: the token's header is read before any key.
	if better_auth::jose::decode_header(token).is_none() || !matches!(token.split('.').count(), 3 | 5) {
		return Err(not_a_jwt());
	}
	let jwks = own_jwks(ctx, token).await?;
	match verify_with_jwks(token, &jwks, &VerifyOptions { issuer: vec![issuer], ..Default::default() }) {
		Ok(verified) => Ok(Some(verified.payload)),
		// Raised only after the signature verified.
		Err(VerifyError::Expired { .. } | VerifyError::InvalidJwt(_)) => Ok(None),
		Err(e) => {
			let e = Error::from(e);
			if is_invalid_jwt_error(&e) { Err(not_a_jwt()) } else { Err(e) }
		}
	}
}

/// `validateJwtAccessToken`: a JWT access token this server issued through
/// the token endpoint (with `azp`), for resources that still exist, of an
/// enabled client, in a session still active.
async fn validate_jwt_access_token(ctx: &mut Ctx, provider: &OAuthProvider, token: &str, client_id: Option<&str>) -> Result<Map<String, Value>> {
	let Some(mut payload) = verify_own_jwt(ctx, provider, token).await? else { return Ok(inactive()) };
	let user_info = user_info_audience(&ctx.auth);
	// Every `aud` value must still be a resource: the userinfo audience must
	// not mask a deleted one.
	if !is_audience_claim_allowed(&ctx.auth, provider, payload.get("aud"), std::slice::from_ref(&user_info)).await? {
		return Ok(inactive());
	}
	// The JWT plugin's own tokens share issuer and keys, but only the token
	// endpoint stamps `azp`.
	let Some(azp) = payload.get("azp").and_then(Value::as_str).filter(|a| !a.is_empty()).map(String::from) else { return Ok(inactive()) };
	let client = get_client(ctx, provider, &azp).await?;
	if client.as_ref().is_none_or(|c| c.get("disabled").is_some_and(better_auth::db::schema::truthy)) {
		return Ok(inactive());
	}
	let resources = audience_resources(payload.get("aud"), &user_info);
	if !is_introspection_authorized(ctx, provider, client_id, Some(&azp), &resources).await? {
		return Ok(inactive());
	}
	// A token with `sid` ends with its session (OIDC Back-Channel Logout §2.7).
	if let Some(sid) = payload.get("sid").and_then(Value::as_str).filter(|s| !s.is_empty())
		&& find_active_session_id(ctx, Some(sid)).await?.is_none()
	{
		return Ok(inactive());
	}
	payload.insert("client_id".into(), json!(azp));
	payload.insert("active".into(), json!(true));
	let token_type = confirmation_token_type(payload.get("cnf"));
	payload.insert("token_type".into(), json!(token_type));
	Ok(payload)
}

/// `validateOpaqueAccessToken`: a stored access token, unexpired and not
/// revoked, of an enabled client, in a session still active, for
/// resources that still exist. Its claims are derived again as a JWT's
/// would be.
async fn validate_opaque_access_token(ctx: &mut Ctx, provider: &OAuthProvider, token: &str, client_id: Option<&str>) -> Result<ValidatedAccessToken> {
	let options = provider.options();
	let mut value = token.to_string();
	if let Some(prefix) = options.prefix.opaque_access_token.as_deref().filter(|p| !p.is_empty()) {
		let Some(rest) = value.strip_prefix(prefix) else {
			return Err(oauth_error("BAD_REQUEST", "invalid_request", "opaque access token not found"));
		};
		value = rest.to_string();
	}
	let stored = store_token(provider, &value, TokenKind::AccessToken).await?;
	let Some(access_token) = ctx.scope().adapter().find_one(ACCESS_TOKEN, &[Where::eq("token", stored)], None).await? else {
		return Err(oauth_error("BAD_REQUEST", "invalid_token", "opaque access token not found"));
	};
	let expires_at = access_token.get("expiresAt").and_then(better_auth::time::to_ms);
	if expires_at.is_none_or(|at| at < better_auth::runtime::now_ms()) || access_token.get("revoked").is_some_and(better_auth::db::schema::truthy) {
		return Ok(inactive_token());
	}
	let resources = access_token.get("resources").filter(|r| r.is_array()).map(|r| str_list(Some(r)));
	let issuer = access_token.get("clientId").and_then(Value::as_str).filter(|c| !c.is_empty()).map(String::from);
	let mut client: Option<Record> = None;
	if let Some(issuer) = &issuer {
		client = get_client(ctx, provider, issuer).await?;
		if client.as_ref().is_none_or(|c| c.get("disabled").is_some_and(better_auth::db::schema::truthy)) {
			return Ok(inactive_token());
		}
		if !is_introspection_authorized(ctx, provider, client_id, Some(issuer), resources.as_deref().unwrap_or_default()).await? {
			return Ok(inactive_token());
		}
	}
	// A deleted session leaves `sessionId` empty where the foreign key is
	// enforced; the logout hook's `revoked` covers that.
	let session_id = access_token.get("sessionId").and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from);
	if session_id.is_some() && find_active_session_id(ctx, session_id.as_deref()).await?.is_none() {
		return Ok(inactive_token());
	}
	let scope = ctx.scope().clone();
	let user = match access_token.get("userId").and_then(Value::as_str).filter(|u| !u.is_empty()) {
		Some(user_id) => ctx.internal().find_user_by_id(&scope, user_id).await?,
		None => None,
	};
	let user_info = user_info_audience(&ctx.auth);
	// A deleted resource revokes its tokens; a disabled one keeps them.
	if let Some(resources) = resources.as_ref().filter(|r| !r.is_empty())
		&& !is_audience_claim_allowed(&ctx.auth, provider, Some(&json!(resources)), std::slice::from_ref(&user_info)).await?
	{
		return Ok(inactive_token());
	}
	let scopes = str_list(access_token.get("scopes"));
	let mut audience = resources.clone();
	if let Some(audience) = audience.as_mut().filter(|a| !a.is_empty())
		&& scopes.iter().any(|s| s == "openid")
		&& !audience.contains(&user_info)
	{
		audience.push(user_info.clone());
	}
	let resource_claims = match resources.as_ref().filter(|r| !r.is_empty()) {
		Some(resources) => resource_custom_claims(ctx, provider, resources).await?,
		None => Map::new(),
	};
	let reference_id = access_token.get("referenceId").and_then(Value::as_str).map(String::from);
	let mut payload = match &client {
		Some(client) => {
			let metadata = parse_client_metadata(client.get("metadata"))?;
			let input = AccessTokenClaimsInput {
				user: user.as_ref(),
				client,
				scopes: &scopes,
				resources: resources.as_deref(),
				reference_id: reference_id.as_deref(),
				metadata: metadata.as_ref(),
				grant_type: None,
				session_id: None,
				per_request: None,
				resource_claims: &resource_claims,
			};
			resolve_access_token_claims(ctx, provider, input).await?
		}
		None => Map::new(),
	};
	let issuer_url = if options.disable_jwt_plugin { None } else { crate::utils::jwt_options(&ctx.auth)?.jwt.issuer.clone() };
	let confirmation = access_token.get("confirmation").filter(|c| !c.is_null()).cloned();
	let mut put = |k: &str, v: Option<Value>| {
		match v {
			Some(v) => payload.insert(k.into(), v),
			None => better_auth::db::take(&mut payload, k),
		};
	};
	put("active", Some(json!(true)));
	put("iss", Some(json!(issuer_url.unwrap_or_else(|| ctx.auth.base_url.clone()))));
	put("aud", audience.as_deref().and_then(to_audience_claim));
	put("client_id", access_token.get("clientId").cloned());
	put("azp", access_token.get("clientId").cloned());
	put("sub", user.as_ref().and_then(|u| u.get("id").cloned()));
	put("sid", session_id.map(Value::String));
	put("exp", epoch_floor(access_token.get("expiresAt")));
	put("iat", epoch_floor(access_token.get("createdAt")));
	put("scope", Some(json!(scopes.join(" "))));
	put("token_type", Some(json!(confirmation_token_type(confirmation.as_ref()))));
	put("cnf", confirmation);
	Ok(ValidatedAccessToken { payload, requested_user_info_claims: str_list(access_token.get("requestedUserInfoClaims")) })
}

/// A date column as whole seconds since the epoch, floored.
fn epoch_floor(value: Option<&Value>) -> Option<Value> {
	value.and_then(better_auth::time::to_ms).map(|ms| json!(ms.div_euclid(1000)))
}

/// `validateRefreshToken`: a stored refresh token of `client_id`,
/// unexpired, not revoked, its session not ended.
async fn validate_refresh_token(ctx: &mut Ctx, provider: &OAuthProvider, token: &str, client_id: &str) -> Result<Map<String, Value>> {
	let stored = store_token(provider, token, TokenKind::RefreshToken).await?;
	let Some(refresh_token) = ctx.scope().adapter().find_one(REFRESH_TOKEN, &[Where::eq("token", stored)], None).await? else {
		return Err(oauth_error("BAD_REQUEST", "invalid_token", "token not found"));
	};
	if refresh_token.get("clientId").and_then(Value::as_str) != Some(client_id) {
		return Ok(inactive());
	}
	if refresh_token.get("expiresAt").and_then(better_auth::time::to_ms).is_none_or(|at| at < better_auth::runtime::now_ms()) {
		return Ok(inactive());
	}
	if refresh_token.get("revoked").is_some_and(better_auth::db::schema::truthy) {
		return Ok(inactive());
	}
	let (session_id, ended) = resolve_refresh_token_session(ctx, &refresh_token).await?;
	if ended {
		return Ok(inactive());
	}
	let scope = ctx.scope().clone();
	let user = match refresh_token.get("userId").and_then(Value::as_str).filter(|u| !u.is_empty()) {
		Some(user_id) => ctx.internal().find_user_by_id(&scope, user_id).await?,
		None => None,
	};
	let issuer = if provider.options().disable_jwt_plugin { None } else { crate::utils::jwt_options(&ctx.auth)?.jwt.issuer.clone() };
	let confirmation = refresh_token.get("confirmation").filter(|c| !c.is_null()).cloned();
	let mut payload = Map::new();
	let mut put = |k: &str, v: Option<Value>| {
		if let Some(v) = v {
			payload.insert(k.into(), v);
		}
	};
	put("active", Some(json!(true)));
	put("client_id", Some(json!(client_id)));
	put("iss", Some(json!(issuer.unwrap_or_else(|| ctx.auth.base_url.clone()))));
	put("sub", user.as_ref().and_then(|u| u.get("id").cloned()));
	put("sid", session_id.map(Value::String));
	put("exp", epoch_floor(refresh_token.get("expiresAt")));
	put("iat", epoch_floor(refresh_token.get("createdAt")));
	put("scope", Some(json!(str_list(refresh_token.get("scopes")).join(" "))));
	put("token_type", Some(json!(confirmation_token_type(confirmation.as_ref()))));
	put("cnf", confirmation);
	Ok(payload)
}

/// Whether an error is a token failure to keep looking past: any
/// `APIError`, as upstream catches them.
fn is_api_error(e: &Error) -> bool {
	matches!(e, Error::Api(_))
}

/// `resolveAccessTokenValidation`: the token as a JWT, else as an opaque
/// token, else the bearer challenge.
async fn resolve_access_token_validation(
	ctx: &mut Ctx,
	provider: &OAuthProvider,
	token: &str,
	client_id: Option<&str>,
) -> Result<ValidatedAccessToken> {
	match validate_jwt_access_token(ctx, provider, token, client_id).await {
		Ok(payload) => return Ok(ValidatedAccessToken { payload, requested_user_info_claims: vec![] }),
		Err(e) if is_api_error(&e) => {}
		Err(e) => return Err(e),
	}
	match validate_opaque_access_token(ctx, provider, token, client_id).await {
		Ok(validated) => return Ok(validated),
		Err(e) if is_api_error(&e) => {}
		Err(e) => return Err(e),
	}
	Err(invalid_access_token_error())
}

/// `validateAccessToken`: the token's RFC 7662 payload, which may be
/// inactive.
pub async fn validate_access_token(ctx: &mut Ctx, provider: &OAuthProvider, token: &str, client_id: Option<&str>) -> Result<ValidatedAccessToken> {
	resolve_access_token_validation(ctx, provider, token, client_id).await
}

/// `requireActiveAccessToken`: an active token's payload and its
/// requested UserInfo claims, else the bearer challenge.
pub async fn require_active_access_token(
	ctx: &mut Ctx,
	provider: &OAuthProvider,
	token: &str,
	client_id: Option<&str>,
) -> Result<ValidatedAccessToken> {
	let validated = resolve_access_token_validation(ctx, provider, token, client_id).await?;
	if validated.payload.get("active") == Some(&Value::Bool(true)) {
		return Ok(validated);
	}
	Err(invalid_access_token_error())
}

/// `resolveIntrospectionSub`: a pairwise `sub` for the token's own client
/// (its sector), not the caller's.
async fn resolve_introspection_sub(
	ctx: &mut Ctx,
	provider: &OAuthProvider,
	mut payload: Map<String, Value>,
	caller: &Record,
) -> Result<Map<String, Value>> {
	let sub = payload.get("sub").and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from);
	let (Some(true), Some(sub)) = (payload.get("active").and_then(Value::as_bool), sub) else { return Ok(payload) };
	let issuer = payload.get("client_id").or_else(|| payload.get("azp")).and_then(Value::as_str).map(String::from);
	// A client credentials token's subject is its client, which has no
	// pairwise identifier.
	let Some(issuer) = issuer.filter(|i| *i != sub) else { return Ok(payload) };
	let issuing = if caller.get("clientId").and_then(Value::as_str) == Some(issuer.as_str()) {
		Some(caller.clone())
	} else {
		get_client(ctx, provider, &issuer).await?
	};
	if let Some(issuing) = issuing {
		payload.insert("sub".into(), json!(resolve_subject_identifier(&sub, &issuing, provider)?));
	}
	Ok(payload)
}

/// The token's type hint, when it is one the server knows (RFC 7662 §2.1).
pub fn token_type_hint(ctx: &Ctx) -> Option<&'static str> {
	match ctx.body_str("token_type_hint") {
		Some("access_token") => Some("access_token"),
		Some("refresh_token") => Some("refresh_token"),
		_ => None,
	}
}

/// `stripAccessTokenAuthorizationScheme`: a token pasted with its
/// `Bearer `/`DPoP ` scheme.
pub fn strip_authorization_scheme(token: &str) -> String {
	match better_auth::oauth2::dpop::parse_authorization(Some(token)) {
		Some(auth) if auth.scheme != better_auth::oauth2::dpop::Scheme::Unknown => auth.token,
		_ => token.to_string(),
	}
}

/// `POST /oauth2/introspect`.
pub async fn introspect_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let hint = token_type_hint(ctx);
	let audience = auth_endpoint_url(&auth, "/oauth2/introspect");
	let credentials = extract_client_credentials(ctx, provider, Some(&audience)).await?;
	let Some(credentials) = credentials.filter(|c| c.secret().is_some() || c.pre_verified()) else {
		let mut e = ApiError::new("UNAUTHORIZED", Some(json!({ "error_description": "missing required credentials", "error": "invalid_client" })));
		e.headers = challenge_headers("Basic");
		return Err(e.into());
	};
	let token = strip_authorization_scheme(ctx.body_str("token").unwrap_or_default());
	if token.is_empty() {
		return Err(oauth_error("BAD_REQUEST", "invalid_request", "missing a required token for introspection"));
	}
	let check = ClientCheck {
		secret: credentials.secret(),
		pre_verified: credentials.pre_verified(),
		method: Some(&credentials.method),
		..Default::default()
	};
	let client = validate_client_credentials(ctx, provider, &credentials.client_id, check).await?;
	let client_id = client.get("clientId").map(better_auth::js::string).unwrap_or_default();
	match introspect(ctx, provider, &token, hint, &client, &client_id).await {
		Ok(payload) => ctx.json(Value::Object(payload)),
		// An unknown or invalid token is just inactive (RFC 7662 §2.2).
		Err(Error::Api(e))
			if e.status.code() == 400 || e.body.as_ref().and_then(|b| b.get("error")).and_then(Value::as_str) == Some("invalid_token") =>
		{
			ctx.json(json!({ "active": false }))
		}
		Err(e @ Error::Api(_)) => Err(e),
		Err(e) => {
			better_auth::logger::Logger::default().error_with("Introspection error:", e);
			Err(ApiError::new("INTERNAL_SERVER_ERROR", None).into())
		}
	}
}

async fn introspect(
	ctx: &mut Ctx,
	provider: &OAuthProvider,
	token: &str,
	hint: Option<&str>,
	client: &Record,
	client_id: &str,
) -> Result<Map<String, Value>> {
	if hint != Some("refresh_token") {
		match validate_access_token(ctx, provider, token, Some(client_id)).await {
			Ok(validated) => return resolve_introspection_sub(ctx, provider, validated.payload, client).await,
			Err(e) if is_api_error(&e) && hint != Some("access_token") => {}
			Err(e) => return Err(e),
		}
	}
	if hint != Some("access_token") {
		let attempt = async {
			let stored = decode_refresh_token_for_lookup(provider, token).await?;
			validate_refresh_token(ctx, provider, &stored, client_id).await
		};
		match attempt.await {
			Ok(payload) => return resolve_introspection_sub(ctx, provider, payload, client).await,
			Err(e) if is_api_error(&e) && hint != Some("refresh_token") => {}
			Err(e) => return Err(e),
		}
	}
	Err(oauth_error("BAD_REQUEST", "invalid_request", "token not found"))
}
