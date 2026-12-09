//! RFC 7591 §3 initial access tokens, `utils/initial-access-token.ts`
//! upstream.

use better_auth::api::Ctx;
use better_auth::{ApiError, Error, Result};
use serde_json::{Map, Value, json};

use super::{challenge_headers, headers_arg, no_store_headers, parse_bearer_token};
use crate::OAuthProvider;

/// What a valid initial access token authorizes.
#[derive(Debug, Clone, Default)]
pub struct InitialAccessTokenAuthorization {
	/// The owner of the client it registers.
	pub reference_id: Option<String>,
}

/// An RFC 6750 §3 Bearer challenge: `invalid_request` is a 400,
/// `invalid_token` a 401.
fn bearer_error(status: &'static str, error: &str, description: &str) -> Error {
	let mut headers = challenge_headers(&format!("Bearer error=\"{error}\""));
	headers.extend(no_store_headers());
	let mut e = ApiError::new(status, Some(json!({ "error": error, "error_description": description })));
	e.headers = headers;
	e.into()
}

/// `authorizeInitialAccessToken`: the authorization of the request's
/// `Authorization: Bearer` token, `None` when it sent none. A malformed
/// header, a token without `validateInitialAccessToken` to check it, and a
/// rejected token are refused.
pub async fn authorize(ctx: &Ctx, provider: &OAuthProvider, client_metadata: &Map<String, Value>) -> Result<Option<InitialAccessTokenAuthorization>> {
	let Some(headers) = &ctx.headers else { return Ok(None) };
	let authorization = headers.get("authorization").and_then(|v| v.to_str().ok());
	let token = parse_bearer_token(authorization)
		.map_err(|_| bearer_error("BAD_REQUEST", "invalid_request", "Malformed initial access token Authorization header"))?;
	let Some(token) = token else { return Ok(None) };
	// A token with nothing to check it against is refused rather than let
	// through to open registration, with the same answer as a rejected one.
	let Some(validate) = &provider.options().validate_initial_access_token else {
		return Err(bearer_error("UNAUTHORIZED", "invalid_token", "Invalid initial access token"));
	};
	let input = json!({ "initialAccessToken": token, "headers": headers_arg(headers), "clientMetadata": client_metadata });
	let authorization = match validate.call(vec![input]).await {
		Ok(value) => value,
		// A validator may throw an APIError to shape its own answer; anything
		// else stays off the wire.
		Err(Error::Api(e)) => return Err(Error::Api(e)),
		Err(_) => {
			return Err(ApiError::new(
				"INTERNAL_SERVER_ERROR",
				Some(json!({ "error": "server_error", "error_description": "Initial access token validation failed" })),
			)
			.into());
		}
	};
	if !better_auth::db::schema::truthy(&authorization) {
		return Err(bearer_error("UNAUTHORIZED", "invalid_token", "Invalid initial access token"));
	}
	let reference_id = authorization.get("referenceId").and_then(Value::as_str).map(String::from);
	Ok(Some(InitialAccessTokenAuthorization { reference_id }))
}
