//! The OIDC standard claims the provider resolves from its user model,
//! `standard-claims.ts` upstream: the one registry discovery's
//! `claims_supported` and UserInfo both read.

use crate::types::Options;

/// Each standard claim (OIDC Core §5.1) and the scope that requests it
/// (§5.4).
pub const STANDARD_CLAIMS: [(&str, &str); 6] = [
	("name", "profile"),
	("picture", "profile"),
	("given_name", "profile"),
	("family_name", "profile"),
	("email", "email"),
	("email_verified", "email"),
];

/// The claims every token carries, advertised whatever the scopes.
pub const PROTOCOL_CLAIMS: [&str; 8] = ["sub", "iss", "aud", "exp", "iat", "sid", "scope", "azp"];

/// The claims a server with `scopes` advertises: the protocol claims, and
/// the standard claims whose scope it has.
pub fn claims_for_scopes(scopes: &[String]) -> Vec<String> {
	let standard = STANDARD_CLAIMS.iter().filter(|(_, scope)| scopes.iter().any(|s| s == scope)).map(|(name, _)| *name);
	PROTOCOL_CLAIMS.iter().copied().chain(standard).map(String::from).collect()
}

/// `getSupportedClaims`: `advertisedMetadata.claims_supported`, else the
/// claims derived from the scopes.
pub fn supported_claims(options: &Options) -> Vec<String> {
	options.advertised_metadata.as_ref().and_then(|m| m.claims_supported.clone()).or_else(|| options.claims.clone()).unwrap_or_default()
}

/// `splitDisplayName`: a name of two or more words as given and family
/// names.
fn split_display_name(name: Option<&str>) -> (Option<String>, Option<String>) {
	let parts: Vec<&str> = name.unwrap_or_default().split(' ').filter(|p| !p.is_empty()).collect();
	match parts.split_last() {
		Some((family, given)) if !given.is_empty() => (Some(given.join(" ")), Some(family.to_string())),
		_ => (None, None),
	}
}

/// A standard claim's value for `user`; `None` when it has none.
pub fn resolve(claim: &str, user: &serde_json::Map<String, serde_json::Value>) -> Option<serde_json::Value> {
	use serde_json::Value;
	let text = |key: &str| user.get(key).filter(|v| !v.is_null()).cloned();
	match claim {
		"name" => text("name"),
		"picture" => text("image"),
		"given_name" => split_display_name(user.get("name").and_then(Value::as_str)).0.map(Value::String),
		"family_name" => split_display_name(user.get("name").and_then(Value::as_str)).1.map(Value::String),
		"email" => text("email"),
		"email_verified" => Some(text("emailVerified").unwrap_or(Value::Bool(false))),
		_ => None,
	}
}
