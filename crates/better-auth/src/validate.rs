//! `user.validateUserInfo`, the hook that may veto creating, linking or
//! signing in a user.

use serde_json::Value;

use crate::hooks::RawHooks;
use crate::db::{Record, Scope};
use crate::error::{ApiError, Result};

fn missing(message: &str) -> crate::error::Error {
	ApiError::coded("FORBIDDEN", "validation_source_missing", message).into()
}

/// `assertValidUserInfoSource`.
pub fn assert_valid_source(source: &Value) -> Result<()> {
	let method = source.get("method").and_then(Value::as_str).unwrap_or_default();
	let provider = |key: &str| source.get(key).and_then(|o| o.get("providerId")).and_then(Value::as_str).unwrap_or_default();
	if method.is_empty() {
		return Err(missing("User validation source is required"));
	}
	if method == "oauth" && provider("oauth").is_empty() {
		return Err(missing("OAuth user validation source requires oauth.providerId"));
	}
	if (method == "sso-oidc" || method == "sso-saml") && provider("sso").is_empty() {
		return Err(missing("SSO user validation source requires sso.providerId"));
	}
	Ok(())
}

/// `assertValidUserInfo`: runs the hook and turns `{ error }` into a 403.
pub async fn assert_valid_user_info(hooks: &dyn RawHooks, scope: &Scope, user: &Record, source: &Value) -> Result<()> {
	assert_valid_source(source)?;
	let result = hooks
		.validate_user_info(Value::Object(user.clone()), source.clone(), scope)
		.await
		.map_err(|_| ApiError::coded("FORBIDDEN", "validation_failed", "User validation failed"))?;
	if let Some(error) = result.get("error").and_then(Value::as_str).filter(|e| !e.is_empty()) {
		let description = result
			.get("errorDescription")
			.and_then(Value::as_str)
			.filter(|d| !d.is_empty())
			.unwrap_or(error);
		return Err(ApiError::coded("FORBIDDEN", error, description).into());
	}
	Ok(())
}
