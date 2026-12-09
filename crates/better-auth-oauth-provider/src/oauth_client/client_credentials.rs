//! The client credentials scope ceiling, `oauthClient/client-credentials.ts`
//! upstream: what an administrator lets a client ask for on its own behalf.

use better_auth::Result;

use crate::OAuthProvider;
use crate::utils::oauth_error;

/// Scopes that act for a user, which a client acting for itself cannot
/// hold.
const USER_DELEGATED_SCOPES: [&str; 4] = ["openid", "profile", "email", "offline_access"];

pub fn is_user_delegated_scope(scope: &str) -> bool {
	USER_DELEGATED_SCOPES.contains(&scope)
}

/// `normalizeClientCredentialsScopes`: trimmed, non-empty, each once.
pub fn normalize_client_credentials_scopes<'a>(scopes: impl IntoIterator<Item = &'a str>) -> Vec<String> {
	let mut out: Vec<String> = vec![];
	for scope in scopes.into_iter().map(better_auth::js::trim).filter(|s| !s.is_empty()) {
		if !out.iter().any(|s| s == scope) {
			out.push(scope.to_string());
		}
	}
	out
}

/// `validateClientCredentialsScopes`: a ceiling needs the
/// `client_credentials` grant and a confidential client, and holds only
/// the server's scopes that are not delegated by a user.
pub fn validate_client_credentials_scopes(
	provider: &OAuthProvider,
	scopes: &[String],
	grant_types: &[String],
	auth_method: Option<&str>,
) -> Result<()> {
	if scopes.is_empty() {
		return Ok(());
	}
	if !grant_types.iter().any(|g| g == "client_credentials") {
		return Err(oauth_error("BAD_REQUEST", "invalid_client_metadata", "client_credentials_scopes requires the client_credentials grant"));
	}
	if auth_method == Some("none") {
		return Err(oauth_error("BAD_REQUEST", "invalid_client_metadata", "public clients cannot be assigned client_credentials scopes"));
	}
	let provider_scopes = provider.options().scopes.clone().unwrap_or_default();
	let invalid: Vec<&str> =
		scopes.iter().map(String::as_str).filter(|s| !provider_scopes.iter().any(|p| p == s) || is_user_delegated_scope(s)).collect();
	if !invalid.is_empty() {
		return Err(oauth_error(
			"BAD_REQUEST",
			"invalid_scope",
			format!("The following client_credentials scopes are invalid: {}", invalid.join(", ")),
		));
	}
	Ok(())
}
