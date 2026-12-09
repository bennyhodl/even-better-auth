//! JWS verification against JSON Web Key Sets, as `jose`'s `jwtVerify`
//! does it (signature, `typ`, `iss`, `sub`, `aud`, `exp`/`nbf`/`iat` with
//! clock tolerance, `maxTokenAge` and required claims), and the key set
//! cache of `core/oauth2/verify` upstream that ID tokens and access tokens
//! share.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use futures::FutureExt;
use futures::future::{Either, Shared, select};
use serde_json::{Map, Value, json};

use crate::callback::Callback;
use crate::db::schema::truthy;
use crate::error::{Error, Result};
use crate::http_client::{FetchRequest, FetchResult, SharedHttp};
use crate::logger::{Level, Logger};
use crate::runtime::{BoxFuture, boxed, now_ms, sleep, yield_to_host};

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
	/// The expected `typ` header, compared as a media type (`at+jwt`).
	pub typ: Option<String>,
	pub subject: Option<String>,
}

/// Why a token did not verify: one variant for each `jose` error class the
/// verification raises.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
	/// `JWSInvalid`.
	Invalid(String),
	/// `JWTInvalid`.
	InvalidJwt(String),
	/// `JOSEAlgNotAllowed`.
	AlgNotAllowed,
	/// `JOSENotSupported`.
	NotSupported(String),
	/// `JWKSInvalid`.
	KeySetInvalid(String),
	/// `JWKSNoMatchingKey`.
	NoMatchingKey,
	/// `JWKSMultipleMatchingKeys`.
	MultipleMatchingKeys,
	/// `JWKSTimeout`.
	Timeout,
	/// `JWSSignatureVerificationFailed`.
	SignatureFailed,
	/// `JWTExpired`, with the claim that expired.
	Expired { message: String, claim: &'static str },
	/// `JWTClaimValidationFailed`, with the claim and `jose`'s reason
	/// (`missing`, `invalid`, `check_failed`).
	Claim { message: String, claim: String, reason: &'static str },
}

/// `jose`'s error classes and their `code`s.
const JOSE_ERRORS: &[(&str, &str)] = &[
	("JWSInvalid", "ERR_JWS_INVALID"),
	("JWTInvalid", "ERR_JWT_INVALID"),
	("JOSEAlgNotAllowed", "ERR_JOSE_ALG_NOT_ALLOWED"),
	("JOSENotSupported", "ERR_JOSE_NOT_SUPPORTED"),
	("JWKSInvalid", "ERR_JWKS_INVALID"),
	("JWKSNoMatchingKey", "ERR_JWKS_NO_MATCHING_KEY"),
	("JWKSMultipleMatchingKeys", "ERR_JWKS_MULTIPLE_MATCHING_KEYS"),
	("JWKSTimeout", "ERR_JWKS_TIMEOUT"),
	("JWSSignatureVerificationFailed", "ERR_JWS_SIGNATURE_VERIFICATION_FAILED"),
	("JWTExpired", "ERR_JWT_EXPIRED"),
	("JWTClaimValidationFailed", "ERR_JWT_CLAIM_VALIDATION_FAILED"),
];

impl VerifyError {
	/// The `jose` error class.
	pub fn name(&self) -> &'static str {
		match self {
			VerifyError::Invalid(_) => "JWSInvalid",
			VerifyError::InvalidJwt(_) => "JWTInvalid",
			VerifyError::AlgNotAllowed => "JOSEAlgNotAllowed",
			VerifyError::NotSupported(_) => "JOSENotSupported",
			VerifyError::KeySetInvalid(_) => "JWKSInvalid",
			VerifyError::NoMatchingKey => "JWKSNoMatchingKey",
			VerifyError::MultipleMatchingKeys => "JWKSMultipleMatchingKeys",
			VerifyError::Timeout => "JWKSTimeout",
			VerifyError::SignatureFailed => "JWSSignatureVerificationFailed",
			VerifyError::Expired { .. } => "JWTExpired",
			VerifyError::Claim { .. } => "JWTClaimValidationFailed",
		}
	}
	pub fn message(&self) -> String {
		match self {
			VerifyError::Invalid(m) | VerifyError::InvalidJwt(m) | VerifyError::NotSupported(m) | VerifyError::KeySetInvalid(m) => m.clone(),
			VerifyError::Expired { message, .. } | VerifyError::Claim { message, .. } => message.clone(),
			VerifyError::AlgNotAllowed => "\"alg\" (Algorithm) Header Parameter value not allowed".into(),
			VerifyError::NoMatchingKey => "no applicable key found in the JSON Web Key Set".into(),
			VerifyError::MultipleMatchingKeys => "multiple matching keys found in the JSON Web Key Set".into(),
			VerifyError::Timeout => "request timed out".into(),
			VerifyError::SignatureFailed => "signature verification failed".into(),
		}
	}
	fn claim(message: impl Into<String>, claim: &str, reason: &'static str) -> Self {
		VerifyError::Claim { message: message.into(), claim: claim.into(), reason }
	}
}

impl std::fmt::Display for VerifyError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "{}: {}", self.name(), self.message())
	}
}

/// An [`Error::Internal`] named after the `jose` class, as upstream's code
/// tells these errors apart; a claim failure keeps `{ claim, reason }` as
/// its cause.
impl From<VerifyError> for Error {
	fn from(e: VerifyError) -> Self {
		let cause = match &e {
			VerifyError::Expired { claim, .. } => Some(json!({ "claim": claim, "reason": "check_failed" })),
			VerifyError::Claim { claim, reason, .. } => Some(json!({ "claim": claim, "reason": reason })),
			_ => None,
		};
		Error::Internal { name: e.name().into(), message: e.message(), cause: cause.map(Box::new) }
	}
}

/// The `code` of the `jose` error `e` stands for (`ERR_JWT_EXPIRED`, ...);
/// `None` when it is not one.
pub fn jose_code(e: &Error) -> Option<&'static str> {
	match e {
		Error::Internal { name, .. } => JOSE_ERRORS.iter().find(|(n, _)| n == name).map(|(_, code)| *code),
		Error::Api(_) => None,
	}
}

fn type_error(message: impl Into<String>) -> Error {
	Error::Internal { name: "TypeError".into(), message: message.into(), cause: None }
}

/// `validateClaimsSet`: a decoded payload's registered claims. The `typ`
/// header is checked by [`verify_with_jwks`], which has the header.
pub fn check_claims(payload: &Map<String, Value>, opts: &VerifyOptions) -> std::result::Result<(), VerifyError> {
	let mut presence: Vec<&str> = opts.required_claims.iter().map(String::as_str).collect();
	if opts.max_token_age.is_some() {
		presence.push("iat");
	}
	if !opts.audience.is_empty() {
		presence.push("aud");
	}
	if opts.subject.is_some() {
		presence.push("sub");
	}
	if !opts.issuer.is_empty() {
		presence.push("iss");
	}
	for claim in presence.iter().rev() {
		if !payload.contains_key(*claim) {
			return Err(VerifyError::claim(format!("missing required \"{claim}\" claim"), claim, "missing"));
		}
	}
	if !opts.issuer.is_empty() && !payload.get("iss").and_then(Value::as_str).is_some_and(|iss| opts.issuer.iter().any(|i| i == iss)) {
		return Err(VerifyError::claim("unexpected \"iss\" claim value", "iss", "check_failed"));
	}
	if let Some(subject) = opts.subject.as_deref().filter(|s| !s.is_empty())
		&& payload.get("sub").and_then(Value::as_str) != Some(subject)
	{
		return Err(VerifyError::claim("unexpected \"sub\" claim value", "sub", "check_failed"));
	}
	if !opts.audience.is_empty() {
		let ok = match payload.get("aud") {
			Some(Value::String(a)) => opts.audience.contains(a),
			Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).any(|x| opts.audience.iter().any(|y| y == x)),
			_ => false,
		};
		if !ok {
			return Err(VerifyError::claim("unexpected \"aud\" claim value", "aud", "check_failed"));
		}
	}
	let now = (now_ms() / 1000) as f64;
	let tol = opts.clock_tolerance as f64;
	let max_age = opts.max_token_age.filter(|m| *m != 0);
	let number = |claim: &str| -> std::result::Result<Option<f64>, VerifyError> {
		match payload.get(claim) {
			None => Ok(None),
			Some(Value::Number(n)) => Ok(n.as_f64()),
			Some(_) => Err(VerifyError::claim(format!("\"{claim}\" claim must be a number"), claim, "invalid")),
		}
	};
	let iat = number("iat")?;
	if max_age.is_some() && iat.is_none() {
		return Err(VerifyError::claim("\"iat\" claim must be a number", "iat", "invalid"));
	}
	if let Some(nbf) = number("nbf")?
		&& nbf > now + tol
	{
		return Err(VerifyError::claim("\"nbf\" claim timestamp check failed", "nbf", "check_failed"));
	}
	if let Some(exp) = number("exp")?
		&& exp <= now - tol
	{
		return Err(VerifyError::Expired { message: "\"exp\" claim timestamp check failed".into(), claim: "exp" });
	}
	if let (Some(max), Some(iat)) = (max_age, iat) {
		let age = now - iat;
		if age - tol > max as f64 {
			return Err(VerifyError::Expired { message: "\"iat\" claim timestamp check failed (too far in the past)".into(), claim: "iat" });
		}
		if age < 0.0 - tol {
			return Err(VerifyError::claim("\"iat\" claim timestamp check failed (it should be in the past)", "iat", "check_failed"));
		}
	}
	Ok(())
}

/// `jose` compares `typ` as a media type: `at+jwt` is `application/at+jwt`.
fn normalize_typ(typ: &str) -> String {
	if typ.contains('/') { typ.to_lowercase() } else { format!("application/{}", typ.to_lowercase()) }
}

/// A verified token: `jwtVerify`'s result.
#[derive(Debug, Clone, PartialEq)]
pub struct Verified {
	pub payload: Map<String, Value>,
	pub protected_header: Map<String, Value>,
}

/// `createLocalJWKSet`'s key for a header: the one key of the algorithm's
/// type that the header's `kid` and the key's own `alg`, `use`, `key_ops`
/// and curve allow.
fn select_key<'a>(keys: &'a [Value], alg: &str, kid: Option<&str>) -> std::result::Result<&'a Value, VerifyError> {
	let kty = match alg.get(..2) {
		Some("RS" | "PS") => "RSA",
		Some("ES") => "EC",
		Some("Ed") => "OKP",
		_ => return Err(VerifyError::NotSupported("Unsupported \"alg\" value for a JSON Web Key Set".into())),
	};
	let s = |k: &'a Value, name: &str| k.get(name).and_then(Value::as_str);
	let mut candidates = keys.iter().filter(|k| {
		s(k, "kty") == Some(kty)
			&& kid.is_none_or(|kid| s(k, "kid") == Some(kid))
			&& s(k, "alg").is_none_or(|a| a == alg)
			&& s(k, "use").is_none_or(|u| u == "sig")
			&& k.get("key_ops").and_then(Value::as_array).is_none_or(|ops| ops.iter().any(|op| op == "verify"))
			&& match alg {
				"ES256" => s(k, "crv") == Some("P-256"),
				"ES384" => s(k, "crv") == Some("P-384"),
				"ES512" => s(k, "crv") == Some("P-521"),
				"Ed25519" | "EdDSA" => s(k, "crv") == Some("Ed25519"),
				_ => true,
			}
	});
	let key = candidates.next().ok_or(VerifyError::NoMatchingKey)?;
	if candidates.next().is_some() {
		return Err(VerifyError::MultipleMatchingKeys);
	}
	if key.get("d").is_some() {
		return Err(VerifyError::KeySetInvalid("JSON Web Key Set members must be public keys".into()));
	}
	Ok(key)
}

/// A signature that verified: `compactVerify`'s result, the payload as
/// signed.
#[derive(Debug, Clone, PartialEq)]
pub struct CompactVerified {
	pub payload: Vec<u8>,
	pub protected_header: Map<String, Value>,
	/// `b64: false`: the payload was signed unencoded.
	unencoded_payload: bool,
}

/// `compactVerify(token, createLocalJWKSet(jwks), { algorithms })`: the
/// signature of `token` against `jwks`, and nothing about its claims.
pub fn compact_verify(token: &str, jwks: &Value, algorithms: &[String]) -> std::result::Result<CompactVerified, VerifyError> {
	let invalid = |m: &str| VerifyError::Invalid(m.into());
	let keys = jwks
		.get("keys")
		.and_then(Value::as_array)
		.filter(|keys| keys.iter().all(Value::is_object))
		.ok_or_else(|| VerifyError::KeySetInvalid("JSON Web Key Set malformed".into()))?;
	let parts: Vec<&str> = token.split('.').collect();
	if parts.len() != 3 {
		return Err(invalid("Invalid Compact JWS"));
	}
	let header = match parts[0] {
		"" => Map::new(),
		encoded => match b64(encoded).and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok()) {
			Some(Value::Object(m)) => m,
			Some(_) => Map::new(),
			None => return Err(invalid("JWS Protected Header is invalid")),
		},
	};
	let mut unencoded_payload = false;
	if let Some(crit) = header.get("crit") {
		let names: Vec<&str> = crit.as_array().map(|a| a.iter().filter_map(Value::as_str).filter(|s| !s.is_empty()).collect()).unwrap_or_default();
		if names.is_empty() || Some(names.len()) != crit.as_array().map(Vec::len) {
			return Err(invalid("\"crit\" (Critical) Header Parameter MUST be an array of non-empty strings when present"));
		}
		for name in names {
			if name != "b64" {
				return Err(VerifyError::NotSupported(format!("Extension Header Parameter \"{name}\" is not recognized")));
			}
			match header.get("b64") {
				None => return Err(VerifyError::Invalid("Extension Header Parameter \"b64\" is missing".into())),
				Some(Value::Bool(b)) => unencoded_payload = !b,
				Some(_) => return Err(invalid("The \"b64\" (base64url-encode payload) Header Parameter must be a boolean")),
			}
		}
	}
	let alg = header
		.get("alg")
		.and_then(Value::as_str)
		.filter(|a| !a.is_empty())
		.ok_or_else(|| invalid("JWS \"alg\" (Algorithm) Header Parameter missing or invalid"))?;
	if !algorithms.is_empty() && !algorithms.iter().any(|a| a == alg) {
		return Err(VerifyError::AlgNotAllowed);
	}
	let key = select_key(keys, alg, header.get("kid").and_then(Value::as_str))?;
	let signature = b64(parts[2]).ok_or_else(|| invalid("Failed to base64url decode the signature"))?;
	if !verify_with_jwk(alg, key, format!("{}.{}", parts[0], parts[1]).as_bytes(), &signature) {
		return Err(VerifyError::SignatureFailed);
	}
	let payload = if unencoded_payload {
		parts[1].as_bytes().to_vec()
	} else {
		b64(parts[1]).ok_or_else(|| invalid("Failed to base64url decode the payload"))?
	};
	Ok(CompactVerified { payload, protected_header: header, unencoded_payload })
}

/// `jwtVerify(token, createLocalJWKSet(jwks), opts)`: verifies `token`
/// against `jwks` and checks its claims.
pub fn verify_with_jwks(token: &str, jwks: &Value, opts: &VerifyOptions) -> std::result::Result<Verified, VerifyError> {
	let verified = compact_verify(token, jwks, &opts.algorithms)?;
	if verified.unencoded_payload {
		return Err(VerifyError::InvalidJwt("JWTs MUST NOT use unencoded payload".into()));
	}
	let header = verified.protected_header;
	let Ok(Value::Object(payload)) = serde_json::from_slice::<Value>(&verified.payload) else {
		return Err(VerifyError::InvalidJwt("JWT Claims Set must be a top-level JSON object".into()));
	};
	if let Some(typ) = opts.typ.as_deref().filter(|t| !t.is_empty())
		&& header.get("typ").and_then(Value::as_str).map(normalize_typ) != Some(normalize_typ(typ))
	{
		return Err(VerifyError::claim("unexpected \"typ\" JWT header value", "typ", "check_failed"));
	}
	check_claims(&payload, opts)?;
	Ok(Verified { payload, protected_header: header })
}

/// How long a cached key set is trusted before it is refetched.
const TTL_MS: i64 = 5 * 60 * 1000;
/// Minimum spacing between refetches of a fresh key set that lacks a token's
/// key. Bounds how often tokens naming made-up `kid` values make a source
/// fetch.
const REFETCH_COOLDOWN_MS: i64 = 30 * 1000;
const FETCH_TIMEOUT_MS: i64 = 5_000;
/// Maximum age an expired cached key set is trusted for when its refetch
/// fails or times out, from the fetch that produced it: two cache lifetimes.
/// A key the issuer has already rotated out is accepted until then.
const MAX_STALE_MS: i64 = 2 * TTL_MS;

type SharedFetch = Shared<BoxFuture<'static, Result<Arc<Value>>>>;

/// A fetch in flight, shared by the verifications waiting for it.
#[derive(Clone)]
struct Pending {
	id: u64,
	started_at: i64,
	fetch: SharedFetch,
	/// Resolves when the fetch has run for its timeout. Every verification
	/// waiting has the same deadline, so one timer serves them all.
	deadline: Shared<BoxFuture<'static, ()>>,
}

/// One source's keys: `JwksCacheEntry`.
#[derive(Default)]
struct Entry {
	/// Last fetched key set; absent until a fetch succeeds.
	jwks: Option<Arc<Value>>,
	/// Start time of the fetch that produced `jwks`.
	fetched_at: i64,
	/// Completion time of the last failed refetch of an expired set, or
	/// start time of the last refetch for a key missing from `jwks`,
	/// whatever its outcome.
	refetched_at: i64,
	pending: Option<Pending>,
}

impl Entry {
	/// A fetch older than its own timeout is dead: nothing may be driving
	/// it any more.
	fn is_fetching(&self, now: i64) -> bool {
		self.pending.as_ref().is_some_and(|p| now - p.started_at < FETCH_TIMEOUT_MS)
	}
}

#[derive(Clone, Default)]
struct EntryRef(Arc<Mutex<Entry>>);

impl EntryRef {
	fn lock(&self) -> MutexGuard<'_, Entry> {
		self.0.lock().unwrap_or_else(|e| e.into_inner())
	}
}

/// Key sets fetched from URLs, by URL (`jwksCache` upstream): kept for five
/// minutes, refetched (at most every 30 s) when a token's `kid` is unknown.
/// Clones share the cache.
#[derive(Clone, Default)]
pub struct JwksCache(Arc<Mutex<HashMap<String, EntryRef>>>);

impl JwksCache {
	fn entries(&self) -> MutexGuard<'_, HashMap<String, EntryRef>> {
		self.0.lock().unwrap_or_else(|e| e.into_inner())
	}
	fn entry(&self, url: &str) -> EntryRef {
		self.entries().entry(url.to_string()).or_default().clone()
	}
	/// The number of sources with an entry.
	pub fn len(&self) -> usize {
		self.entries().len()
	}
	pub fn is_empty(&self) -> bool {
		self.len() == 0
	}
	/// Forgets every key set.
	pub fn clear(&self) {
		self.entries().clear();
	}
}

/// The identity a function source's keys are cached under (`jwksCacheKey`
/// upstream): callers pass a new closure per request, so the key they keep
/// is what ties their requests together. The keys go when it is dropped.
#[derive(Clone, Default)]
pub struct JwksCacheKey(EntryRef);

impl JwksCacheKey {
	pub fn new() -> Self {
		Self::default()
	}
}

impl std::fmt::Debug for JwksCacheKey {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str("JwksCacheKey")
	}
}

/// Where a token's keys come from: `jwksFetch` upstream.
#[derive(Debug, Clone)]
pub enum JwksSource {
	/// A JWKS URL, fetched over HTTP and cached under the URL.
	Url(String),
	/// A function resolving to the key set, for a verifier in the
	/// authorization server's own process. Without a `cache_key` it is
	/// called for every token.
	Function { fetch: Callback, cache_key: Option<JwksCacheKey> },
}

/// What key resolution works with, upstream's module state: the HTTP
/// client, the logger, and the cache of URL sources.
#[derive(Clone)]
pub struct JwksClient {
	pub http: SharedHttp,
	pub logger: Logger,
	pub cache: JwksCache,
	/// Fetch key sets with [`FetchRequest::plain_fetch`], as `jose`'s
	/// `createRemoteJWKSet` does for the providers that use it. Everything
	/// else, access tokens' keys included, goes through better-fetch.
	pub plain_fetch: bool,
	/// Headers sent with a key set request.
	pub headers: Vec<(String, String)>,
}

impl JwksClient {
	pub fn new(http: SharedHttp, logger: Logger) -> Self {
		JwksClient { http, logger, cache: JwksCache::default(), plain_fetch: false, headers: vec![] }
	}

	fn entry(&self, source: &JwksSource) -> EntryRef {
		match source {
			JwksSource::Url(url) => self.cache.entry(url),
			JwksSource::Function { cache_key: Some(key), .. } => key.0.clone(),
			// A throwaway entry still bounds the fetch.
			JwksSource::Function { cache_key: None, .. } => EntryRef::default(),
		}
	}

	/// `fetchJwks`. A `TypeError` from the source (a failed `fetch`) is an
	/// infrastructure failure, not an opaque token: it is logged and
	/// replaced, so callers see no runtime-specific detail.
	fn fetch(&self, source: &JwksSource) -> BoxFuture<'static, Result<Arc<Value>>> {
		let (client, source) = (self.clone(), source.clone());
		boxed(async move {
			let fetched = match &source {
				JwksSource::Url(url) => match client
					.http
					.fetch(FetchRequest {
						plain_fetch: client.plain_fetch,
						..FetchRequest::get(url).header("accept", "application/json").headers(&client.headers)
					})
					.await
				{
					Ok(FetchResult::Data(data)) => Ok(data),
					Ok(error) => {
						let e = error.error_json().unwrap_or_default();
						let message = e.get("message").or_else(|| e.get("statusText")).and_then(Value::as_str).unwrap_or_default();
						Err(Error::internal(format!("Jwks failed: {message}")))
					}
					Err(e) => Err(e),
				},
				JwksSource::Function { fetch, .. } => fetch.call(vec![]).await,
			};
			match fetched {
				Ok(jwks) if truthy(&jwks) => Ok(Arc::new(jwks)),
				Ok(_) => Err(Error::internal("No jwks found")),
				Err(Error::Internal { name, message, cause }) if name == "TypeError" => {
					let detail = cause.map(|c| *c).unwrap_or_else(|| json!({ "name": name, "message": message }));
					client.logger.log(Level::Error, "JWKS fetch failed:", vec![detail]);
					Err(Error::internal("JWKS fetch failed"))
				}
				Err(e) => Err(e),
			}
		})
	}

	/// `loadJwks`: fetches the key set into `entry`, joining a fetch already
	/// in flight so concurrent verifications share one call. A caller waits
	/// no longer than the fetch's deadline: the request that started the
	/// fetch may end before it settles.
	async fn load(&self, entry: &EntryRef, source: &JwksSource) -> Result<Arc<Value>> {
		static NEXT: AtomicU64 = AtomicU64::new(1);
		let now = now_ms();
		let pending = {
			let mut guard = entry.lock();
			match &guard.pending {
				Some(p) if guard.is_fetching(now) => p.clone(),
				_ => {
					let id = NEXT.fetch_add(1, Ordering::Relaxed);
					let (fetch, weak) = (self.fetch(source), Arc::downgrade(&entry.0));
					let fetch: SharedFetch = boxed(async move {
						let result = fetch.await;
						settle(&weak, id, now, &result);
						result
					})
					.shared();
					let pending = Pending { id, started_at: now, fetch, deadline: boxed(sleep(FETCH_TIMEOUT_MS)).shared() };
					guard.pending = Some(pending.clone());
					detach(&pending.fetch);
					pending
				}
			}
		};
		match select(pending.fetch, pending.deadline).await {
			Either::Left((result, _)) => result,
			Either::Right(_) => Err(VerifyError::Timeout.into()),
		}
	}

	/// `refreshJwks`: refetches a cached set, `current`, that lacks a
	/// token's key, such as a newly rotated-in `kid`. Uses a set another
	/// request fetched after `current` was read, or joins a fetch in
	/// flight. Otherwise refetches unless another refetch started within
	/// the cooldown, and resolves `None` then. A refetch consumes the
	/// cooldown whether or not it succeeds.
	async fn refresh(&self, entry: &EntryRef, current: &Arc<Value>, source: &JwksSource) -> Result<Option<Arc<Value>>> {
		{
			let mut guard = entry.lock();
			if !guard.jwks.as_ref().is_some_and(|jwks| Arc::ptr_eq(jwks, current)) {
				return Ok(guard.jwks.clone());
			}
			let now = now_ms();
			if !guard.is_fetching(now) {
				if now - guard.refetched_at < REFETCH_COOLDOWN_MS {
					return Ok(None);
				}
				guard.refetched_at = now;
			}
		}
		self.load(entry, source).await.map(Some)
	}

	/// `getJwksForVerification`: the key set to verify `token` with. The
	/// cache is scoped to the source, so a token is only ever matched
	/// against the keys its own source published.
	async fn resolve(&self, token: &str, source: &JwksSource, allow_stale: bool) -> Result<Resolved> {
		// `decodeProtectedHeader`: of a compact JWS or JWE, else a `TypeError`.
		let header = crate::jose::decode_header(token)
			.filter(|_| matches!(token.split('.').count(), 3 | 5))
			.ok_or_else(|| type_error("Invalid Token or Protected Header formatting"))?;
		let kid = header.get("kid").filter(|k| truthy(k)).cloned();
		let entry = self.entry(source);
		let resolved = |jwks, refresh| Resolved { jwks, kid: kid.clone(), refresh, entry: entry.clone() };

		let now = now_ms();
		let (cached, refetched_at) = {
			let guard = entry.lock();
			(guard.jwks.clone().filter(|_| now - guard.fetched_at < TTL_MS), guard.refetched_at)
		};
		if let Some(cached) = cached {
			return self.resolve_cached(resolved(cached, Refresh::Strict), source).await;
		}
		if !allow_stale {
			return Ok(resolved(self.load(&entry, source).await?, Refresh::No));
		}

		// The expired set in the entry while it is within the stale window
		// at `at`, and whether it can verify this token. A set is cached
		// without validation, so its entries are checked before `kid` is
		// read from them.
		let stale_jwks = |at: i64| {
			let guard = entry.lock();
			let stale = guard.jwks.clone()?;
			let keys = stale.get("keys").and_then(Value::as_array)?;
			if at - guard.fetched_at >= MAX_STALE_MS {
				return None;
			}
			let can_use = kid.as_ref().is_none_or(|kid| keys.iter().any(|jwk| jwk.is_object() && jwk.get("kid") == Some(kid)));
			Some((stale.clone(), can_use))
		};

		let expired = stale_jwks(now);
		if let Some((stale, can_use)) = expired
			&& now - refetched_at < REFETCH_COOLDOWN_MS
		{
			if can_use {
				return Ok(resolved(stale, Refresh::Stale));
			}
			// The set is not known to lack the key, because the refetch
			// that could tell failed, so this is an outage rather than an
			// invalid token. A refetch still in flight settles it, and
			// this joins it.
			if !entry.lock().is_fetching(now) {
				return Err(Error::internal("JWKS fetch failed"));
			}
		}

		match self.load(&entry, source).await {
			Ok(jwks) => Ok(resolved(jwks, Refresh::No)),
			Err(error) => {
				let failed_at = now_ms();
				// An earlier fetch that outlived its wait can land while
				// this one fails. Its set replaces the one read above,
				// which may still hold a key the issuer has since dropped,
				// so the entry is read again and each set is judged by the
				// time of its own fetch.
				let landed = {
					let mut guard = entry.lock();
					guard.refetched_at = failed_at;
					guard.jwks.clone().filter(|_| failed_at - guard.fetched_at < TTL_MS)
				};
				if let Some(jwks) = landed {
					return self.resolve_cached(resolved(jwks, Refresh::Strict), source).await;
				}
				match stale_jwks(failed_at) {
					Some((stale, true)) => Ok(resolved(stale, Refresh::Stale)),
					_ => Err(error),
				}
			}
		}
	}

	/// A fresh cached set as the resolution, refetched first when it lacks
	/// the token's `kid`. Without `kid`, key selection is left to
	/// verification, because RFC 7515 makes the header parameter optional.
	async fn resolve_cached(&self, cached: Resolved, source: &JwksSource) -> Result<Resolved> {
		let Some(kid) = &cached.kid else { return Ok(cached) };
		// The set is cached as fetched, so reading `kid` from it fails the
		// way it does upstream when it is not a list of keys.
		let keys = cached.jwks.get("keys").and_then(Value::as_array).ok_or_else(|| type_error("cached.keys.some is not a function"))?;
		for jwk in keys {
			if jwk.is_null() {
				return Err(type_error("Cannot read properties of null (reading 'kid')"));
			}
			if jwk.get("kid") == Some(kid) {
				return Ok(cached);
			}
		}
		let refreshed = self.refresh(&cached.entry, &cached.jwks, source).await?;
		Ok(Resolved { jwks: refreshed.unwrap_or_else(|| cached.jwks.clone()), refresh: Refresh::No, ..cached })
	}

	/// `getJwks`: the key set `token` would be verified with.
	pub async fn get_jwks(&self, token: &str, source: &JwksSource) -> Result<Arc<Value>> {
		Ok(self.resolve(token, source, false).await?.jwks)
	}

	/// `verifyJwsToken`: verifies `token` against its source's keys.
	/// `allow_stale` verifies against an expired cached set when its
	/// refetch fails; only access-token verification sets it.
	pub async fn verify_jws_token(&self, token: &str, source: &JwksSource, opts: &VerifyOptions, allow_stale: bool) -> Result<Verified> {
		if token.split('.').count() != 3 {
			return Err(VerifyError::Invalid("Invalid Compact JWS".into()).into());
		}
		let resolved = self.resolve(token, source, allow_stale).await?;
		let mut jwks = resolved.jwks.clone();
		// Retry with a newer cached key set, then await a fetch already in
		// progress: at most two retries.
		let mut refreshes = 0;
		loop {
			let error = match verify_with_jwks(token, &jwks, opts) {
				Ok(verified) => return Ok(verified),
				Err(e) => e,
			};
			// Only a token without `kid` can have missed for want of a
			// newer set: one with `kid` was matched against the set first.
			let retry = refreshes < 2 && resolved.kid.is_none() && matches!(error, VerifyError::NoMatchingKey | VerifyError::SignatureFailed);
			if retry && error == VerifyError::SignatureFailed {
				// `jose` checks a signature through WebCrypto, and a fetch
				// another request started can land meanwhile. The refresh
				// below must see that set rather than start over.
				yield_to_host().await;
			}
			let refreshed = match (retry, resolved.refresh) {
				(true, Refresh::Strict) => self.refresh(&resolved.entry, &jwks, source).await?,
				// Only while serving a stale set does a failed refresh leave
				// the token with its own verification error. With a fresh
				// set, the failure stays an outage error.
				(true, Refresh::Stale) => self.refresh(&resolved.entry, &jwks, source).await.unwrap_or(None),
				_ => None,
			};
			match refreshed {
				Some(newer) => jwks = newer,
				None => return Err(error.into()),
			}
			refreshes += 1;
		}
	}
}

/// How a resolved set that turns out to lack the token's key is refetched.
#[derive(Clone, Copy)]
enum Refresh {
	/// The set was just fetched.
	No,
	Strict,
	/// The set is expired: a failed refetch resolves nothing.
	Stale,
}

struct Resolved {
	jwks: Arc<Value>,
	kid: Option<Value>,
	refresh: Refresh,
	entry: EntryRef,
}

/// What a settled fetch leaves in its entry: the key set, unless a later
/// fetch already landed one.
fn settle(entry: &Weak<Mutex<Entry>>, id: u64, started_at: i64, result: &Result<Arc<Value>>) {
	let Some(entry) = entry.upgrade() else { return };
	let mut guard = entry.lock().unwrap_or_else(|e| e.into_inner());
	if let Ok(jwks) = result
		&& started_at >= guard.fetched_at
	{
		guard.jwks = Some(jwks.clone());
		guard.fetched_at = started_at;
	}
	if guard.pending.as_ref().is_some_and(|p| p.id == id) {
		guard.pending = None;
	}
}

/// Lets a fetch finish after every verification waiting for it gave up, as
/// a JavaScript promise does, so a slow key set still lands in the cache.
/// A native server has no executor of ours to leave it with: there a fetch
/// only runs while a verification waits for it, as Cloudflare Workers
/// cancels the I/O of a request that has ended.
#[cfg(target_arch = "wasm32")]
fn detach(fetch: &SharedFetch) {
	wasm_bindgen_futures::spawn_local(fetch.clone().map(|_| ()));
}
#[cfg(not(target_arch = "wasm32"))]
fn detach(_fetch: &SharedFetch) {}

/// How [`verify_with_jwks_url`] fetches the key set. With a `cache` the keys
/// are shared between tokens; without one they are fetched for every token.
/// `plain_fetch` and `headers` are [`JwksClient`]'s.
#[derive(Clone, Copy, Default)]
pub struct KeySetFetch<'a> {
	pub cache: Option<&'a JwksCache>,
	pub plain_fetch: bool,
	pub headers: &'a [(String, String)],
}

/// Verifies a provider's ID token against the key set at `url`.
pub async fn verify_with_jwks_url(
	http: &SharedHttp,
	token: &str,
	url: &str,
	opts: &VerifyOptions,
	fetch: KeySetFetch<'_>,
) -> Result<Map<String, Value>> {
	// Key sets for ID tokens are fetched quietly, as upstream's providers
	// fetch them.
	let logger = Logger::new(&crate::options::LoggerOptions { disabled: true, ..Default::default() });
	let client = JwksClient {
		http: http.clone(),
		logger,
		cache: fetch.cache.cloned().unwrap_or_default(),
		plain_fetch: fetch.plain_fetch,
		headers: fetch.headers.to_vec(),
	};
	Ok(client.verify_jws_token(token, &JwksSource::Url(url.to_string()), opts, false).await?.payload)
}

/// `nonceMatches`: exact, or (optionally) the SHA-256 hex of the nonce.
pub fn nonce_matches(claim: Option<&Value>, nonce: &str, allow_sha256: bool) -> bool {
	let Some(c) = claim.and_then(Value::as_str) else { return false };
	if c == nonce {
		return true;
	}
	allow_sha256 && c == hex::encode(crate::crypto::sha256(nonce.as_bytes()))
}

#[cfg(test)]
mod tests {
	use std::sync::atomic::AtomicUsize;

	use super::*;
	use crate::http_client::HttpClient;

	/// An issuer's JWKS endpoint: serves the keys it currently publishes
	/// and counts the fetches.
	#[derive(Default)]
	struct Issuer {
		keys: Mutex<Vec<Value>>,
		fetches: AtomicUsize,
	}

	#[async_trait::async_trait]
	impl HttpClient for Issuer {
		async fn fetch(&self, _: FetchRequest) -> Result<FetchResult> {
			self.fetches.fetch_add(1, Ordering::SeqCst);
			Ok(FetchResult::Data(json!({ "keys": *self.keys.lock().unwrap() })))
		}
	}

	impl Issuer {
		/// Publishes a new key and returns a token signed with it, naming
		/// `kid` in its header.
		fn publish(&self, kid: &str) -> String {
			let pair = crate::jose::generate("EdDSA", None).unwrap();
			let mut public = pair.public;
			public["kid"] = json!(kid);
			self.keys.lock().unwrap().push(public);
			sign(&pair.private, kid)
		}
	}

	fn sign(private: &Value, kid: &str) -> String {
		let mut header = Map::new();
		header.insert("kid".into(), json!(kid));
		crate::jose::sign_compact(header, &json!({ "sub": "user-1", "exp": now_ms() / 1000 + 60 }), "EdDSA", private).unwrap()
	}

	#[tokio::test]
	async fn a_newly_published_key_costs_one_fetch_however_many_tokens_ask() {
		let issuer = Arc::new(Issuer::default());
		let client = JwksClient::new(issuer.clone(), Logger::default());
		let source = JwksSource::Url("https://issuer.example/jwks".into());
		let verify = |token: String| {
			let (client, source) = (&client, &source);
			async move { client.verify_jws_token(&token, source, &VerifyOptions::default(), true).await }
		};

		let first = issuer.publish("key-1");
		assert_eq!(verify(first.clone()).await.unwrap().payload["sub"], json!("user-1"));
		verify(first).await.unwrap();
		assert_eq!(issuer.fetches.load(Ordering::SeqCst), 1, "a fresh set is served from the cache");

		// The issuer rotates in a key the cached set lacks: the tokens
		// arriving together share the refetch.
		let second = issuer.publish("key-2");
		let results = futures::future::join_all((0..5).map(|_| verify(second.clone()))).await;
		assert!(results.iter().all(Result::is_ok), "{results:?}");
		assert_eq!(issuer.fetches.load(Ordering::SeqCst), 2);

		// Tokens naming keys nobody published cannot make the issuer's
		// endpoint a target: within the cooldown they are refused from the
		// cached set.
		let forger = crate::jose::generate("EdDSA", None).unwrap();
		for i in 0..3 {
			let error = verify(sign(&forger.private, &format!("made-up-{i}"))).await.unwrap_err();
			assert_eq!(jose_code(&error), Some("ERR_JWKS_NO_MATCHING_KEY"), "{error}");
		}
		assert_eq!(issuer.fetches.load(Ordering::SeqCst), 2);
	}
}
