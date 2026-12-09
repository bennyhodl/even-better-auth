//! A client's inline public key set, `client-jwks.ts` upstream: what
//! registration and key rotation accept.

use better_auth::Result;
use better_auth::oauth2::client_assertion::PRIVATE_KEY_JWT_SIGNING_ALGORITHMS;
use serde_json::{Map, Value};

use crate::utils::oauth_error;

const NOT_A_SET: &str = "jwks must be an RFC 7517 JWK Set object with a non-empty keys array";
const NOT_PUBLIC: &str = "jwks must contain only public asymmetric keys";
const UNSUPPORTED_KEY: &str = "jwks keys must be supported public JWKs with required key parameters";
const UNSUPPORTED_ALG: &str = "jwks key alg must be supported for private_key_jwt and compatible with its key type and signing curve";
const PRIVATE_MEMBERS: [&str; 7] = ["d", "p", "q", "dp", "dq", "qi", "oth"];

/// The `private_key_jwt` algorithm of each supported EC curve.
fn ec_algorithm(curve: &str) -> Option<&'static str> {
	match curve {
		"P-256" => Some("ES256"),
		"P-384" => Some("ES384"),
		"P-521" => Some("ES512"),
		_ => None,
	}
}

fn has_string(key: &Map<String, Value>, member: &str) -> bool {
	key.get(member).and_then(Value::as_str).is_some_and(|s| !s.is_empty())
}

fn curve(key: &Map<String, Value>) -> Option<&str> {
	key.get("crv").and_then(Value::as_str)
}

fn is_supported_public_jwk(key: &Map<String, Value>) -> bool {
	match key.get("kty").and_then(Value::as_str) {
		Some("RSA") => has_string(key, "n") && has_string(key, "e"),
		Some("EC") => curve(key).and_then(ec_algorithm).is_some() && has_string(key, "x") && has_string(key, "y"),
		Some("OKP") => curve(key) == Some("Ed25519") && has_string(key, "x"),
		_ => false,
	}
}

fn has_supported_algorithm(key: &Map<String, Value>) -> bool {
	let Some(alg) = key.get("alg") else { return true };
	let Some(alg) = alg.as_str().filter(|a| PRIVATE_KEY_JWT_SIGNING_ALGORITHMS.contains(a)) else { return false };
	match key.get("kty").and_then(Value::as_str) {
		Some("RSA") => alg.starts_with("RS") || alg.starts_with("PS"),
		Some("EC") => curve(key).and_then(ec_algorithm) == Some(alg),
		Some("OKP") => curve(key) == Some("Ed25519") && alg == "EdDSA",
		_ => false,
	}
}

/// `validatePublicClientJwks`: `input` is a `{ keys: [...] }` set of public
/// asymmetric keys a client may sign assertions with, or why not.
pub fn validate_public_client_jwks(input: &Value) -> std::result::Result<&Vec<Value>, &'static str> {
	let keys = input.as_object().and_then(|o| o.get("keys")).and_then(Value::as_array).filter(|k| !k.is_empty()).ok_or(NOT_A_SET)?;
	for key in keys {
		let Some(key) = key.as_object() else { return Err(UNSUPPORTED_KEY) };
		if key.get("kty").and_then(Value::as_str) == Some("oct") || key.contains_key("k") || PRIVATE_MEMBERS.iter().any(|m| key.contains_key(*m)) {
			return Err(NOT_PUBLIC);
		}
		if !is_supported_public_jwk(key) {
			return Err(UNSUPPORTED_KEY);
		}
		if !has_supported_algorithm(key) {
			return Err(UNSUPPORTED_ALG);
		}
	}
	Ok(keys)
}

/// `assertValidClientJwks`: `invalid_client_metadata` unless `jwks` is a
/// public key set.
pub fn assert_valid_client_jwks(jwks: &Value) -> Result<()> {
	validate_public_client_jwks(jwks).map(|_| ()).map_err(|e| oauth_error("BAD_REQUEST", "invalid_client_metadata", e))
}
