//! DPoP (RFC 9449), `core/oauth2/dpop` upstream: proof verification, the
//! `cnf.jkt` binding of access tokens, and replay protection.

use std::collections::HashMap;
use std::sync::Mutex;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::{Map, Value};
use sha2::Digest;

use crate::context::AuthContext;
use crate::db::Scope;
use crate::error::{Error, Result};
use crate::runtime::{MaybeSend, MaybeSync};

pub const PROOF_TYPE: &str = "dpop+jwt";
pub const SIGNING_ALGORITHMS: &[&str] = &["EdDSA", "ES256", "ES512", "PS256", "RS256"];
const DEFAULT_PROOF_MAX_AGE: i64 = 300;
const MAX_JTI_LENGTH: usize = 512;
const PRIVATE_FIELDS: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "oth", "k"];
const REPLAY_SWEEP_INTERVAL_MS: i64 = 60_000;

/// Why a request's DPoP use is refused, with the OAuth error code it maps
/// to.
#[derive(Debug)]
pub enum DpopError {
	/// `invalid_dpop_proof`.
	InvalidProof(String),
	/// `invalid_token`: the scheme and the token's binding disagree.
	InvalidToken(String),
	/// Not the client's fault (the replay store failed).
	Server(Error),
}

impl DpopError {
	pub fn code(&self) -> &'static str {
		match self {
			DpopError::InvalidProof(_) => "invalid_dpop_proof",
			DpopError::InvalidToken(_) => "invalid_token",
			DpopError::Server(_) => "server_error",
		}
	}
	pub fn message(&self) -> String {
		match self {
			DpopError::InvalidProof(m) | DpopError::InvalidToken(m) => m.clone(),
			DpopError::Server(e) => e.to_string(),
		}
	}
}

fn proof_error(message: impl Into<String>) -> DpopError {
	DpopError::InvalidProof(message.into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
	Bearer,
	DPoP,
	Unknown,
}

/// An `Authorization` header split into scheme and token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorization {
	pub scheme: Scheme,
	pub token: String,
}

/// `parseAccessTokenAuthorization`.
pub fn parse_authorization(header: Option<&str>) -> Option<Authorization> {
	let value = header?.trim();
	if value.is_empty() {
		return None;
	}
	let tchar = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+.^_`|~-".contains(c);
	let unknown = || Some(Authorization { scheme: Scheme::Unknown, token: value.to_string() });
	let Some(split) = value.find(char::is_whitespace) else { return unknown() };
	let (scheme, token) = (&value[..split], value[split..].trim());
	if token.is_empty() || !scheme.starts_with(|c: char| c.is_ascii_alphabetic()) || !scheme.chars().all(tchar) {
		return unknown();
	}
	match scheme.to_ascii_lowercase().as_str() {
		"bearer" => Some(Authorization { scheme: Scheme::Bearer, token: token.to_string() }),
		"dpop" => Some(Authorization { scheme: Scheme::DPoP, token: token.to_string() }),
		_ => unknown(),
	}
}

/// `normalizeDpopHtu`: the URL without query and fragment; a fragment is
/// an error rather than stripped.
pub fn normalize_htu(url: &str) -> std::result::Result<String, String> {
	let parsed = url::Url::parse(url).map_err(|_| "Invalid URL".to_string())?;
	if parsed.fragment().is_some_and(|f| !f.is_empty()) {
		return Err("DPoP proof htu must not contain a fragment".into());
	}
	Ok(format!("{}{}", parsed.origin().ascii_serialization(), parsed.path()))
}

/// `deriveDpopAth`: the access token's SHA-256, base64url.
pub fn ath(access_token: &str) -> String {
	B64.encode(sha2::Sha256::digest(access_token.as_bytes()))
}

/// `getConfirmationJkt`: `cnf.jkt` when it is a non-empty string.
pub fn confirmation_jkt(confirmation: Option<&Value>) -> Option<String> {
	confirmation?.as_object()?.get("jkt")?.as_str().filter(|s| !s.is_empty()).map(String::from)
}

/// Records each proof once: `DpopReplayStore`.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait ReplayStore: MaybeSend + MaybeSync {
	/// `true` the first time `key` is seen before `expires_at` (ms).
	async fn reserve(&self, key: &str, expires_at: i64, now: i64) -> Result<bool>;
}

/// `createInMemoryDpopReplayStore`: for one process.
#[derive(Default)]
pub struct MemoryReplayStore {
	state: Mutex<(HashMap<String, i64>, i64)>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl ReplayStore for MemoryReplayStore {
	async fn reserve(&self, key: &str, expires_at: i64, now: i64) -> Result<bool> {
		let mut guard = self.state.lock().map_err(|_| Error::internal("replay store poisoned"))?;
		let (reservations, next_sweep) = &mut *guard;
		if now >= *next_sweep {
			reservations.retain(|_, e| *e > now);
			*next_sweep = now + REPLAY_SWEEP_INTERVAL_MS;
		}
		if reservations.get(key).is_some_and(|e| *e > now) {
			return Ok(false);
		}
		reservations.insert(key.to_string(), expires_at);
		Ok(true)
	}
}

/// `createDpopReplayStore(authContext)`: secondary storage when verification
/// values live there, else a reserved verification row, so replays are
/// refused across server instances.
pub struct AuthReplayStore<'a> {
	pub auth: &'a AuthContext,
	pub scope: &'a Scope,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl ReplayStore for AuthReplayStore<'_> {
	async fn reserve(&self, key: &str, expires_at: i64, now: i64) -> Result<bool> {
		if let Some(secondary) = &self.auth.secondary
			&& !self.auth.options.verification.store_in_database
		{
			let ttl = ((expires_at - now) as f64 / 1000.0).ceil().max(1.0) as i64;
			let count = secondary.increment(&format!("dpop-proof:{key}"), ttl).await?;
			return Ok(count.ok_or_else(|| Error::internal("secondaryStorage.increment is required for DPoP replay protection"))? == 1);
		}
		let expires = crate::time::iso(crate::runtime::from_ms(expires_at));
		self.auth.internal.reserve_verification_value(self.scope, &format!("dpop-proof:{key}"), key, &expires).await
	}
}

/// What to check a proof against: `VerifyDpopProofOptions`.
#[derive(Default)]
pub struct ProofCheck<'a> {
	pub proof_jwt: &'a str,
	pub method: &'a str,
	pub url: &'a str,
	/// The token the proof must be bound to (`ath`).
	pub access_token: Option<&'a str>,
	/// The thumbprint a bound token names (`cnf.jkt`).
	pub expected_jkt: Option<&'a str>,
	pub require_ath: bool,
	pub now_seconds: Option<i64>,
	pub proof_max_age: Option<i64>,
	pub signing_algorithms: Option<&'a [String]>,
	pub replay_store: Option<&'a dyn ReplayStore>,
}

/// A proof that passed: `VerifiedDpopProof`.
#[derive(Debug, Clone)]
pub struct VerifiedProof {
	pub jwk: Value,
	pub jkt: String,
	pub jti: String,
	pub htm: String,
	pub htu: String,
	pub iat: i64,
	pub ath: Option<String>,
	pub replay_key: String,
	/// Milliseconds.
	pub expires_at: i64,
}

fn string_claim(payload: &Map<String, Value>, claim: &str) -> Option<String> {
	payload.get(claim)?.as_str().filter(|s| !s.is_empty()).map(String::from)
}

/// `verifyDpopProof`.
pub async fn verify_proof(c: ProofCheck<'_>) -> std::result::Result<VerifiedProof, DpopError> {
	let parts: Vec<&str> = c.proof_jwt.split('.').collect();
	if c.proof_jwt.is_empty() || parts.len() != 3 {
		return Err(proof_error("DPoP proof must be a compact JWT"));
	}
	let header = crate::jose::decode_header(c.proof_jwt).ok_or_else(|| proof_error("Invalid Token or Protected Header formatting"))?;
	if header.get("typ").and_then(Value::as_str) != Some(PROOF_TYPE) {
		return Err(proof_error("DPoP proof typ must be \"dpop+jwt\""));
	}
	let alg = header.get("alg").and_then(Value::as_str).unwrap_or_default();
	if alg.is_empty() || alg == "none" || alg.starts_with("HS") {
		return Err(proof_error("DPoP proof must use an asymmetric JWS algorithm"));
	}
	let allowed = match c.signing_algorithms {
		Some(list) => list.iter().any(|a| a == alg),
		None => SIGNING_ALGORITHMS.contains(&alg),
	};
	if !allowed {
		return Err(proof_error("DPoP proof uses an unsupported JWS algorithm"));
	}
	let jwk = match header.get("jwk") {
		Some(Value::Object(m)) => m.clone(),
		_ => return Err(proof_error("DPoP proof header must include a public jwk")),
	};
	if jwk.get("kty").and_then(Value::as_str) == Some("oct") {
		return Err(proof_error("DPoP proof jwk must be asymmetric"));
	}
	if PRIVATE_FIELDS.iter().any(|f| jwk.contains_key(*f)) {
		return Err(proof_error("DPoP proof jwk must not contain private key material"));
	}
	let jwk = Value::Object(jwk);
	let sig = B64.decode(parts[2]).map_err(|_| proof_error("signature verification failed"))?;
	if !crate::oauth2::jwks::verify_with_jwk(alg, &jwk, format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig) {
		return Err(proof_error("signature verification failed"));
	}
	let payload = match B64.decode(parts[1]).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) {
		Some(Value::Object(m)) => m,
		_ => return Err(proof_error("JWT Claims Set must be a top-level JSON object")),
	};
	crate::oauth2::jwks::check_claims(&payload, &Default::default()).map_err(|e| {
		proof_error(match e {
			crate::oauth2::jwks::VerifyError::Expired => "\"exp\" claim timestamp check failed".to_string(),
			crate::oauth2::jwks::VerifyError::Claim(m) | crate::oauth2::jwks::VerifyError::Invalid(m) => m,
			_ => "DPoP proof is invalid".to_string(),
		})
	})?;
	let (htm, htu, jti) = (string_claim(&payload, "htm"), string_claim(&payload, "htu"), string_claim(&payload, "jti"));
	let iat = payload.get("iat").and_then(Value::as_f64).filter(|f| f.is_finite());
	let (Some(htm), Some(htu), Some(jti), Some(iat)) = (htm, htu, jti, iat) else {
		return Err(proof_error("DPoP proof must include htm, htu, jti, and iat claims"));
	};
	if jti.chars().count() > MAX_JTI_LENGTH {
		return Err(proof_error("DPoP proof jti is too large"));
	}
	if !htm.eq_ignore_ascii_case(c.method) {
		return Err(proof_error("DPoP proof htm does not match the request method"));
	}
	let normalized = normalize_htu(c.url).map_err(proof_error)?;
	if normalize_htu(&htu).map_err(proof_error)? != normalized {
		return Err(proof_error("DPoP proof htu does not match the request URL"));
	}
	let now = c.now_seconds.unwrap_or_else(|| crate::runtime::now_ms() / 1000);
	let max_age = c.proof_max_age.unwrap_or(DEFAULT_PROOF_MAX_AGE);
	if iat > (now + 5) as f64 || now as f64 - iat > max_age as f64 {
		return Err(proof_error("DPoP proof iat is outside the accepted window"));
	}
	let proof_ath = string_claim(&payload, "ath");
	if c.require_ath && proof_ath.is_none() {
		return Err(proof_error("DPoP proof must include an ath claim"));
	}
	if let Some(token) = c.access_token
		&& proof_ath.as_deref() != Some(ath(token).as_str())
	{
		return Err(proof_error("DPoP proof ath does not match the access token"));
	}
	let jkt = crate::jose::thumbprint(&jwk).ok_or_else(|| proof_error("DPoP proof jwk is invalid"))?;
	if c.expected_jkt.is_some_and(|e| e != jkt) {
		return Err(proof_error("DPoP proof key does not match the bound token"));
	}
	// Keyed on what was compared, so a different `htm` casing or query
	// string can't reuse a `jti`.
	let replay_key = B64.encode(sha2::Sha256::digest(format!("{jkt}\n{}\n{normalized}\n{jti}", htm.to_ascii_uppercase()).as_bytes()));
	let iat = iat as i64;
	// `now` is floored, so the window accepts the proof until one second
	// after `iat + max_age`; the reservation outlives it.
	let expires_at = (iat + max_age + 1) * 1000;
	if let Some(store) = c.replay_store
		&& !store.reserve(&replay_key, expires_at, now * 1000).await.map_err(DpopError::Server)?
	{
		return Err(proof_error("DPoP proof jti has already been used"));
	}
	Ok(VerifiedProof { jwk, jkt, jti, htm, htu: normalized, iat, ath: proof_ath, replay_key, expires_at })
}

/// A resource request carrying an access token: `EnforceDpopBindingParams`.
pub struct Binding<'a> {
	pub payload: &'a Map<String, Value>,
	pub authorization: &'a Authorization,
	pub proof_jwt: Option<&'a str>,
	pub method: &'a str,
	pub url: &'a str,
	pub replay_store: Option<&'a dyn ReplayStore>,
	pub proof_max_age: Option<i64>,
	pub signing_algorithms: Option<&'a [String]>,
}

/// `enforceDpopBinding`: a `cnf.jkt`-bound token must come with the DPoP
/// scheme and a proof by that key; an unbound one must not use DPoP.
pub async fn enforce_binding(b: Binding<'_>) -> std::result::Result<(), DpopError> {
	let Some(jkt) = confirmation_jkt(b.payload.get("cnf")) else {
		if b.authorization.scheme == Scheme::DPoP {
			return Err(DpopError::InvalidToken("DPoP authorization requires a DPoP-bound access token".into()));
		}
		return Ok(());
	};
	if b.authorization.scheme != Scheme::DPoP {
		return Err(DpopError::InvalidToken("DPoP-bound access token requires the DPoP authorization scheme".into()));
	}
	let Some(proof_jwt) = b.proof_jwt.filter(|p| !p.is_empty()) else {
		return Err(proof_error("DPoP proof header is required"));
	};
	verify_proof(ProofCheck {
		proof_jwt,
		method: b.method,
		url: b.url,
		access_token: Some(&b.authorization.token),
		expected_jkt: Some(&jkt),
		require_ath: true,
		proof_max_age: b.proof_max_age,
		signing_algorithms: b.signing_algorithms,
		replay_store: b.replay_store,
		..Default::default()
	})
	.await
	.map(|_| ())
}

#[cfg(test)]
mod tests {
	use super::*;
	use serde_json::json;

	fn proof(alg: &str, claims: Value) -> (String, Value) {
		let pair = crate::jose::generate(alg, None).unwrap();
		let mut header = Map::new();
		header.insert("typ".into(), json!(PROOF_TYPE));
		header.insert("jwk".into(), pair.public.clone());
		(crate::jose::sign_compact(header, &claims, alg, &pair.private).unwrap(), pair.public)
	}

	fn claims(htm: &str, htu: &str) -> Value {
		json!({ "htm": htm, "htu": htu, "jti": crate::id::generate_id(16), "iat": crate::runtime::now_ms() / 1000 })
	}

	#[tokio::test]
	async fn a_proof_is_accepted_once_and_names_its_key() {
		let store = MemoryReplayStore::default();
		let (jwt, jwk) = proof("ES256", claims("POST", "https://as.example/token?x=1"));
		let check = || ProofCheck { proof_jwt: &jwt, method: "post", url: "https://as.example/token", replay_store: Some(&store), ..Default::default() };
		let verified = verify_proof(check()).await.unwrap();
		assert_eq!(verified.jkt, crate::jose::thumbprint(&jwk).unwrap());
		assert_eq!(verified.htu, "https://as.example/token");
		let replay = verify_proof(check()).await.unwrap_err();
		assert_eq!(replay.message(), "DPoP proof jti has already been used");
	}

	#[tokio::test]
	async fn a_bound_token_needs_the_dpop_scheme_and_a_proof_over_it() {
		let token = "access-token";
		let mut c = claims("GET", "https://rs.example/mcp");
		c["ath"] = json!(ath(token));
		let (jwt, jwk) = proof("EdDSA", c);
		let payload = json!({ "cnf": { "jkt": crate::jose::thumbprint(&jwk).unwrap() } });
		let payload = payload.as_object().unwrap();
		let bearer = parse_authorization(Some(&format!("Bearer {token}"))).unwrap();
		let dpop = parse_authorization(Some(&format!("DPoP {token}"))).unwrap();
		let bind = |authorization, proof_jwt| Binding {
			payload,
			authorization,
			proof_jwt,
			method: "GET",
			url: "https://rs.example/mcp",
			replay_store: None,
			proof_max_age: None,
			signing_algorithms: None,
		};
		assert_eq!(enforce_binding(bind(&bearer, Some(&jwt))).await.unwrap_err().code(), "invalid_token");
		assert_eq!(enforce_binding(bind(&dpop, None)).await.unwrap_err().code(), "invalid_dpop_proof");
		enforce_binding(bind(&dpop, Some(&jwt))).await.unwrap();
	}

	#[test]
	fn authorization_schemes_parse_case_insensitively() {
		assert_eq!(parse_authorization(Some("bearer abc")).unwrap().scheme, Scheme::Bearer);
		assert_eq!(parse_authorization(Some("DPOP abc")).unwrap().scheme, Scheme::DPoP);
		assert_eq!(parse_authorization(Some("abc")), Some(Authorization { scheme: Scheme::Unknown, token: "abc".into() }));
		assert_eq!(parse_authorization(Some("  ")), None);
	}
}
