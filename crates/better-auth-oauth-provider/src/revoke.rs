//! Token revocation (RFC 7009), `revoke.ts` upstream.

use better_auth::api::{Ctx, Reply};
use better_auth::db::{Operator, Where};
use better_auth::{ApiError, Error, Result};
use serde_json::{Map, Value, json};

use crate::OAuthProvider;
use crate::introspect::{strip_authorization_scheme, token_type_hint, verify_own_jwt};
use crate::resources::{is_audience_claim_allowed, user_info_audience};
use crate::schema::{ACCESS_TOKEN, REFRESH_TOKEN};
use crate::token::{decode_refresh_token_for_lookup, invalidate_refresh_family};
use crate::utils::{
	ClientCheck, TokenKind, auth_endpoint_url, challenge_headers, extract_client_credentials, iso_at, now_seconds, oauth_error, store_token,
	validate_client_credentials,
};

fn is_unsupported_token_type(e: &Error) -> bool {
	e.as_api().and_then(|a| a.body.as_ref()).and_then(|b| b.get("error")).and_then(Value::as_str) == Some("unsupported_token_type")
}

/// `revokeJwtAccessToken`: a JWT access token is not stored, so there is
/// nothing to revoke: a valid one for this server is `unsupported_token_type`
/// (RFC 7009 §2.2.1) rather than a silent success. An expired one, or one
/// for a deleted resource, is already inactive.
async fn revoke_jwt_access_token(ctx: &Ctx, provider: &OAuthProvider, token: &str) -> Result<()> {
	let Some(payload) = verify_own_jwt(ctx, provider, token).await? else { return Ok(()) };
	let user_info = user_info_audience(&ctx.auth);
	let has_azp = payload.get("azp").is_some_and(better_auth::db::schema::truthy);
	if !has_azp || !is_audience_claim_allowed(&ctx.auth, provider, payload.get("aud"), std::slice::from_ref(&user_info)).await? {
		return Ok(());
	}
	Err(oauth_error("BAD_REQUEST", "unsupported_token_type", "JWT access tokens are self-contained and cannot be revoked server-side"))
}

/// `revokeOpaqueAccessToken`: deletes the client's own stored token.
async fn revoke_opaque_access_token(ctx: &Ctx, provider: &OAuthProvider, token: &str, client_id: &str) -> Result<()> {
	let mut value = token.to_string();
	if let Some(prefix) = provider.options().prefix.opaque_access_token.as_deref().filter(|p| !p.is_empty()) {
		let Some(rest) = value.strip_prefix(prefix) else {
			return Err(oauth_error("BAD_REQUEST", "invalid_request", "opaque access token not found"));
		};
		value = rest.to_string();
	}
	let stored = store_token(provider, &value, TokenKind::AccessToken).await?;
	let db = ctx.scope().adapter().clone();
	let Some(access_token) = db.find_one(ACCESS_TOKEN, &[Where::eq("token", stored.as_str())], None).await? else {
		return Err(oauth_error("BAD_REQUEST", "invalid_request", "opaque access token not found"));
	};
	if access_token.get("clientId").and_then(Value::as_str) != Some(client_id) {
		return Ok(());
	}
	match access_token.get("id").filter(|id| better_auth::db::schema::truthy(id)) {
		Some(id) => db.delete(ACCESS_TOKEN, &[Where::eq("id", id.clone())]).await,
		None => db.delete(ACCESS_TOKEN, &[Where::eq("token", stored)]).await,
	}
}

/// `revokeRefreshToken`: revokes the client's refresh token and the access
/// tokens issued with it. One already revoked was replayed: its owner's
/// family ends (RFC 9700 §4.14).
async fn revoke_refresh_token(ctx: &Ctx, provider: &OAuthProvider, token: &str, client_id: &str) -> Result<()> {
	let stored = store_token(provider, token, TokenKind::RefreshToken).await?;
	let db = ctx.scope().adapter().clone();
	let Some(refresh_token) = db.find_one(REFRESH_TOKEN, &[Where::eq("token", stored)], None).await? else {
		return Err(oauth_error("BAD_REQUEST", "invalid_request", "token not found"));
	};
	let owner = refresh_token.get("clientId").and_then(Value::as_str);
	let user_id = refresh_token.get("userId").map(better_auth::js::string).unwrap_or_default();
	if refresh_token.get("revoked").is_some_and(better_auth::db::schema::truthy) {
		// Only the owner can replay a token; another client's must not end
		// the owner's grants.
		if owner == Some(client_id) {
			invalidate_refresh_family(ctx, client_id, &user_id).await?;
		}
		return Err(oauth_error("BAD_REQUEST", "invalid_request", "refresh token revoked"));
	}
	if owner != Some(client_id) {
		return Ok(());
	}
	let id = refresh_token.get("id").cloned().unwrap_or(Value::Null);
	let mut set = Map::new();
	set.insert("revoked".into(), json!(iso_at(now_seconds())));
	// Compare-and-swap: a concurrent rotation already revoked (and replaced)
	// the row, so its offspring go too.
	let won =
		db.increment_one(REFRESH_TOKEN, &[Where::eq("id", id.clone()), Where::op("revoked", Operator::Eq, Value::Null)], Map::new(), set).await?;
	if won.is_none() {
		invalidate_refresh_family(ctx, client_id, &user_id).await?;
		return Err(oauth_error("BAD_REQUEST", "invalid_request", "refresh token revoked"));
	}
	db.delete_many(ACCESS_TOKEN, &[Where::eq("refreshId", id)]).await?;
	Ok(())
}

/// `revokeAccessToken`: as a JWT, else as an opaque token.
async fn revoke_access_token(ctx: &Ctx, provider: &OAuthProvider, client_id: &str, token: &str) -> Result<()> {
	match revoke_jwt_access_token(ctx, provider, token).await {
		Ok(()) => return Ok(()),
		Err(e) if is_unsupported_token_type(&e) => return Err(e),
		Err(Error::Api(_)) => {}
		Err(e) => return Err(e),
	}
	match revoke_opaque_access_token(ctx, provider, token, client_id).await {
		Ok(()) => return Ok(()),
		Err(Error::Api(_)) => {}
		Err(e) => return Err(e),
	}
	Err(oauth_error("BAD_REQUEST", "invalid_request", "Invalid access token"))
}

/// `POST /oauth2/revoke`.
pub async fn revoke_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let hint = token_type_hint(ctx);
	let audience = auth_endpoint_url(&auth, "/oauth2/revoke");
	let Some(credentials) = extract_client_credentials(ctx, provider, Some(&audience)).await? else {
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
	match revoke(ctx, provider, &token, hint, &client_id).await {
		Ok(()) => ctx.json(Value::Null),
		// Upstream's catch for an unknown or invalid token compares the
		// error's name with a status and never matches, so every protocol
		// error reaches the client.
		Err(e @ Error::Api(_)) => Err(e),
		Err(e) => {
			better_auth::logger::Logger::default().error_with("Introspection error:", e);
			Err(ApiError::new("INTERNAL_SERVER_ERROR", None).into())
		}
	}
}

async fn revoke(ctx: &Ctx, provider: &OAuthProvider, token: &str, hint: Option<&str>, client_id: &str) -> Result<()> {
	if hint != Some("refresh_token") {
		match revoke_access_token(ctx, provider, client_id, token).await {
			Ok(()) => return Ok(()),
			Err(e) if is_unsupported_token_type(&e) || hint == Some("access_token") => return Err(e),
			Err(Error::Api(_)) => {}
			Err(e) => return Err(e),
		}
	}
	if hint != Some("access_token") {
		let attempt = async {
			let stored = decode_refresh_token_for_lookup(provider, token).await?;
			revoke_refresh_token(ctx, provider, &stored, client_id).await
		};
		match attempt.await {
			Ok(()) => return Ok(()),
			Err(e @ Error::Api(_)) if hint == Some("refresh_token") => return Err(e),
			Err(Error::Api(_)) => {}
			Err(e) => return Err(e),
		}
	}
	Err(oauth_error("BAD_REQUEST", "invalid_request", "token not found"))
}
