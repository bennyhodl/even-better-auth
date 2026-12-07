//! JWS verification against JSON Web Key Sets, as `jose`'s `jwtVerify`
//! checks ID tokens: signature, `iss`, `aud`, `exp`/`nbf`/`iat` with clock
//! tolerance, `maxTokenAge` and required claims.

use std::collections::HashMap;
use std::sync::Mutex;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::{Map, Value};

use crate::error::{Error, Result};
use crate::http_client::{FetchRequest, FetchResult, HttpClient};
use crate::runtime::now_ms;

fn b64(s: &str) -> Option<Vec<u8>> {
	B64.decode(s.trim_end_matches('=')).ok()
}

/// Verifies `signature` over `input` with one JWK.
pub fn verify_with_jwk(alg: &str, jwk: &Value, input: &[u8], signature: &[u8]) -> bool {
	let s = |k: &str| jwk.get(k).and_then(Value::as_str);
	match alg {
		"RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => {
			use rsa::{BigUint, RsaPublicKey};
			let (Some(n), Some(e)) = (s("n").and_then(b64), s("e").and_then(b64)) else { return false };
			let Ok(key) = RsaPublicKey::new(BigUint::from_bytes_be(&n), BigUint::from_bytes_be(&e)) else { return false };
			use sha2::Digest;
			let ok = match alg {
				"RS256" => key.verify(rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), &sha2::Sha256::digest(input), signature),
				"RS384" => key.verify(rsa::Pkcs1v15Sign::new::<sha2::Sha384>(), &sha2::Sha384::digest(input), signature),
				"RS512" => key.verify(rsa::Pkcs1v15Sign::new::<sha2::Sha512>(), &sha2::Sha512::digest(input), signature),
				"PS256" => key.verify(rsa::Pss::new::<sha2::Sha256>(), &sha2::Sha256::digest(input), signature),
				"PS384" => key.verify(rsa::Pss::new::<sha2::Sha384>(), &sha2::Sha384::digest(input), signature),
				_ => key.verify(rsa::Pss::new::<sha2::Sha512>(), &sha2::Sha512::digest(input), signature),
			};
			ok.is_ok()
		}
		"ES256" => {
			use p256::ecdsa::signature::Verifier;
			let (Some(x), Some(y)) = (s("x").and_then(b64), s("y").and_then(b64)) else { return false };
			let mut point = vec![4u8];
			point.extend(x);
			point.extend(y);
			let Ok(key) = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point) else { return false };
			let Ok(sig) = p256::ecdsa::Signature::from_slice(signature) else { return false };
			key.verify(input, &sig).is_ok()
		}
		"ES384" => {
			use p384::ecdsa::signature::Verifier;
			let (Some(x), Some(y)) = (s("x").and_then(b64), s("y").and_then(b64)) else { return false };
			let mut point = vec![4u8];
			point.extend(x);
			point.extend(y);
			let Ok(key) = p384::ecdsa::VerifyingKey::from_sec1_bytes(&point) else { return false };
			let Ok(sig) = p384::ecdsa::Signature::from_slice(signature) else { return false };
			key.verify(input, &sig).is_ok()
		}
		"ES512" => {
			use p521::ecdsa::signature::Verifier;
			let (Some(x), Some(y)) = (s("x").and_then(b64), s("y").and_then(b64)) else { return false };
			let mut point = vec![4u8];
			point.extend(x);
			point.extend(y);
			let Ok(key) = p521::ecdsa::VerifyingKey::from_sec1_bytes(&point) else { return false };
			let Ok(sig) = p521::ecdsa::Signature::from_slice(signature) else { return false };
			key.verify(input, &sig).is_ok()
		}
		"EdDSA" | "Ed25519" => {
			use ed25519_dalek::Verifier;
			let Some(x) = s("x").and_then(b64) else { return false };
			let Ok(bytes) = <[u8; 32]>::try_from(x.as_slice()) else { return false };
			let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&bytes) else { return false };
			let Ok(sig) = ed25519_dalek::Signature::from_slice(signature) else { return false };
			key.verify(input, &sig).is_ok()
		}
		"HS256" | "HS384" | "HS512" => {
			let Some(k) = s("k").and_then(b64) else { return false };
			use hmac::Mac;
			match alg {
				"HS256" => hmac::Hmac::<sha2::Sha256>::new_from_slice(&k).map(|mut m| {
					m.update(input);
					m.verify_slice(signature).is_ok()
				}),
				"HS384" => hmac::Hmac::<sha2::Sha384>::new_from_slice(&k).map(|mut m| {
					m.update(input);
					m.verify_slice(signature).is_ok()
				}),
				_ => hmac::Hmac::<sha2::Sha512>::new_from_slice(&k).map(|mut m| {
					m.update(input);
					m.verify_slice(signature).is_ok()
				}),
			}
			.unwrap_or(false)
		}
		_ => false,
	}
}

fn kty_for(alg: &str) -> &'static str {
	match alg {
		a if a.starts_with("RS") || a.starts_with("PS") => "RSA",
		a if a.starts_with("ES") => "EC",
		"EdDSA" | "Ed25519" => "OKP",
		_ => "oct",
	}
}

/// Claims checks, `jwtVerify`'s options.
#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
	pub issuer: Vec<String>,
	pub audience: Vec<String>,
	pub algorithms: Vec<String>,
	/// Seconds.
	pub max_token_age: Option<i64>,
	pub required_claims: Vec<String>,
	/// Seconds.
	pub clock_tolerance: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
	Invalid(String),
	NoMatchingKey,
	SignatureFailed,
	Expired,
	Claim(String),
}

/// Checks a decoded payload's registered claims.
pub fn check_claims(payload: &Map<String, Value>, opts: &VerifyOptions) -> std::result::Result<(), VerifyError> {
	let now = now_ms() / 1000;
	let tol = opts.clock_tolerance;
	for c in &opts.required_claims {
		if !payload.contains_key(c) {
			return Err(VerifyError::Claim(format!("missing required \"{c}\" claim")));
		}
	}
	if !opts.issuer.is_empty() {
		let iss = payload.get("iss").and_then(Value::as_str).unwrap_or_default();
		if !opts.issuer.iter().any(|i| i == iss) {
			return Err(VerifyError::Claim("unexpected \"iss\" claim value".into()));
		}
	}
	if !opts.audience.is_empty() {
		let ok = match payload.get("aud") {
			Some(Value::String(a)) => opts.audience.contains(a),
			Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).any(|x| opts.audience.iter().any(|y| y == x)),
			_ => false,
		};
		if !ok {
			return Err(VerifyError::Claim("unexpected \"aud\" claim value".into()));
		}
	}
	if let Some(v) = payload.get("nbf") {
		let n = v.as_f64().ok_or_else(|| VerifyError::Claim("\"nbf\" claim must be a number".into()))? as i64;
		if n > now + tol {
			return Err(VerifyError::Claim("\"nbf\" claim timestamp check failed".into()));
		}
	}
	if let Some(v) = payload.get("exp") {
		let e = v.as_f64().ok_or_else(|| VerifyError::Claim("\"exp\" claim must be a number".into()))? as i64;
		if e <= now - tol {
			return Err(VerifyError::Expired);
		}
	}
	if let Some(max) = opts.max_token_age {
		let iat = payload
			.get("iat")
			.and_then(Value::as_f64)
			.ok_or_else(|| VerifyError::Claim("\"iat\" claim must be a number".into()))? as i64;
		if now - iat - tol > max {
			return Err(VerifyError::Claim("\"iat\" claim timestamp check failed (too far in the past)".into()));
		}
		if iat - tol > now {
			return Err(VerifyError::Claim("\"iat\" claim timestamp check failed (it should be in the past)".into()));
		}
	}
	Ok(())
}

/// Verifies `token` against `jwks` and checks claims.
pub fn verify_with_jwks(token: &str, jwks: &Value, opts: &VerifyOptions) -> std::result::Result<Map<String, Value>, VerifyError> {
	let parts: Vec<&str> = token.split('.').collect();
	if parts.len() != 3 {
		return Err(VerifyError::Invalid("Invalid Compact JWS".into()));
	}
	let header = super::decode_header(token).ok_or_else(|| VerifyError::Invalid("Invalid Compact JWS".into()))?;
	let alg = header.get("alg").and_then(Value::as_str).unwrap_or_default().to_string();
	if !opts.algorithms.is_empty() && !opts.algorithms.contains(&alg) {
		return Err(VerifyError::Invalid("\"alg\" (Algorithm) Header Parameter value not allowed".into()));
	}
	let kid = header.get("kid").and_then(Value::as_str);
	let candidates: Vec<&Value> = jwks
		.get("keys")
		.and_then(Value::as_array)
		.map(|keys| {
			keys.iter()
				.filter(|k| {
					k.get("kty").and_then(Value::as_str) == Some(kty_for(&alg))
						&& kid.is_none_or(|kid| k.get("kid").and_then(Value::as_str) == Some(kid))
						&& k.get("alg").and_then(Value::as_str).is_none_or(|a| a == alg)
						&& k.get("use").and_then(Value::as_str).is_none_or(|u| u == "sig")
				})
				.collect()
		})
		.unwrap_or_default();
	if candidates.is_empty() {
		return Err(VerifyError::NoMatchingKey);
	}
	let input = format!("{}.{}", parts[0], parts[1]);
	let sig = b64(parts[2]).ok_or(VerifyError::SignatureFailed)?;
	if !candidates.iter().any(|k| verify_with_jwk(&alg, k, input.as_bytes(), &sig)) {
		return Err(VerifyError::SignatureFailed);
	}
	let payload = super::decode_jwt(token).ok_or_else(|| VerifyError::Invalid("Invalid JWT payload".into()))?;
	check_claims(&payload, opts)?;
	Ok(payload)
}

struct CacheEntry {
	jwks: Option<Value>,
	fetched_at: i64,
	refetched_at: i64,
}

/// A remote key set's cache, `createRemoteJWKSet` upstream: one per
/// provider instance, shared by its clones.
#[derive(Clone, Default)]
pub struct JwksCache(std::sync::Arc<Mutex<Option<HashMap<String, CacheEntry>>>>);
const TTL_MS: i64 = 5 * 60 * 1000;
const REFETCH_COOLDOWN_MS: i64 = 30 * 1000;

/// `plain_fetch`: see [`FetchRequest::plain_fetch`].
async fn fetch_jwks(http: &dyn HttpClient, url: &str, plain_fetch: bool) -> Result<Value> {
	let request = FetchRequest { plain_fetch, ..FetchRequest::get(url).header("accept", "application/json") };
	match http.fetch(request).await? {
		FetchResult::Data(d) if !d.is_null() => Ok(d),
		FetchResult::Data(_) => Err(Error::internal("No jwks found")),
		e => {
			let j = e.error_json().unwrap_or_default();
			let m = j.get("message").or_else(|| j.get("statusText")).and_then(Value::as_str).unwrap_or_default();
			Err(Error::internal(format!("Jwks failed: {m}")))
		}
	}
}

/// `verifyJwsToken` with a JWKS URL. With a `cache`, keys are kept for five
/// minutes and refetched (at most every 30 s) when the token's `kid` is
/// unknown; without one they are fetched for every token.
pub async fn verify_with_jwks_url(
	http: &dyn HttpClient,
	token: &str,
	url: &str,
	opts: &VerifyOptions,
	cache: Option<&JwksCache>,
	plain_fetch: bool,
) -> Result<Map<String, Value>> {
	if token.split('.').count() != 3 {
		return Err(Error::internal("Invalid Compact JWS"));
	}
	let Some(cache) = cache else {
		let jwks = fetch_jwks(http, url, plain_fetch).await?;
		return verify_with_jwks(token, &jwks, opts).map_err(|e| Error::internal(format!("{e:?}")));
	};
	let cache = &cache.0;
	let kid = super::decode_header(token).and_then(|h| h.get("kid").and_then(Value::as_str).map(String::from));
	let now = now_ms();
	let cached = {
		let guard = cache.lock().unwrap();
		guard
			.as_ref()
			.and_then(|c| c.get(url))
			.filter(|e| now - e.fetched_at < TTL_MS)
			.and_then(|e| e.jwks.clone())
	};
	let store = |jwks: &Value, refetch: bool| {
		let mut guard = cache.lock().unwrap();
		let map = guard.get_or_insert_with(HashMap::new);
		let entry = map.entry(url.to_string()).or_insert(CacheEntry { jwks: None, fetched_at: 0, refetched_at: 0 });
		entry.jwks = Some(jwks.clone());
		entry.fetched_at = now_ms();
		if refetch {
			entry.refetched_at = now_ms();
		}
	};
	let can_refetch = || {
		let guard = cache.lock().unwrap();
		guard.as_ref().and_then(|c| c.get(url)).is_none_or(|e| now_ms() - e.refetched_at >= REFETCH_COOLDOWN_MS)
	};
	let jwks = match cached {
		None => {
			let j = fetch_jwks(http, url, plain_fetch).await?;
			store(&j, false);
			j
		}
		Some(c) => {
			let known = kid.as_deref().is_none_or(|k| {
				c.get("keys").and_then(Value::as_array).is_some_and(|ks| ks.iter().any(|j| j.get("kid").and_then(Value::as_str) == Some(k)))
			});
			if known || !can_refetch() {
				c
			} else {
				let j = fetch_jwks(http, url, plain_fetch).await?;
				store(&j, true);
				j
			}
		}
	};
	match verify_with_jwks(token, &jwks, opts) {
		Ok(p) => Ok(p),
		Err(e @ (VerifyError::NoMatchingKey | VerifyError::SignatureFailed)) if kid.is_none() && can_refetch() => {
			let j = fetch_jwks(http, url, plain_fetch).await?;
			store(&j, true);
			verify_with_jwks(token, &j, opts).map_err(|_| Error::internal(format!("{e:?}")))
		}
		Err(e) => Err(Error::internal(format!("{e:?}"))),
	}
}

/// `nonceMatches`: exact, or (optionally) the SHA-256 hex of the nonce.
pub fn nonce_matches(claim: Option<&Value>, nonce: &str, allow_sha256: bool) -> bool {
	let Some(c) = claim.and_then(Value::as_str) else { return false };
	if c == nonce {
		return true;
	}
	allow_sha256 && c == hex::encode(crate::crypto::sha256(nonce.as_bytes()))
}
