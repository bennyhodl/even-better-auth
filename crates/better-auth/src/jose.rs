//! Asymmetric JWS signing as `jose` does it: key pairs as JWKs, compact
//! JWS, and JWK thumbprints. Verification is in [`crate::oauth2::jwks`].
//!
//! Keys are JWK JSON throughout, the form the `jwks` table stores, so a key
//! written by the TypeScript server signs here and the other way round.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::{Map, Value, json};
use sha2::Digest;

use crate::error::{Error, Result};

/// The algorithms keys are generated for: `JWKOptions["alg"]` upstream.
pub const KEY_ALGORITHMS: &[&str] = &["EdDSA", "ES256", "ES512", "PS256", "RS256"];

/// A generated key pair, both halves as JWKs.
#[derive(Debug, Clone)]
pub struct KeyPair {
	pub public: Value,
	pub private: Value,
}

/// `crypto.getRandomValues` for the RustCrypto key generators.
struct Rng;

impl rsa::rand_core::RngCore for Rng {
	fn next_u32(&mut self) -> u32 {
		u32::from_le_bytes(crate::id::random_bytes())
	}
	fn next_u64(&mut self) -> u64 {
		u64::from_le_bytes(crate::id::random_bytes())
	}
	fn fill_bytes(&mut self, dest: &mut [u8]) {
		dest.copy_from_slice(&crate::id::random_vec(dest.len()));
	}
	fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), rsa::rand_core::Error> {
		self.fill_bytes(dest);
		Ok(())
	}
}

impl rsa::rand_core::CryptoRng for Rng {}

fn b64(bytes: &[u8]) -> Value {
	Value::String(B64.encode(bytes))
}

fn field(jwk: &Value, k: &str) -> Result<Vec<u8>> {
	jwk.get(k)
		.and_then(Value::as_str)
		.and_then(|s| B64.decode(s.trim_end_matches('=')).ok())
		.ok_or_else(|| Error::internal(format!("JWK is missing \"{k}\"")))
}

fn uint(jwk: &Value, k: &str) -> Result<rsa::BigUint> {
	Ok(rsa::BigUint::from_bytes_be(&field(jwk, k)?))
}

fn unsupported(alg: &str) -> Error {
	Error::internal(format!("Unsupported JWS algorithm: {alg}"))
}

/// `generateKeyPair(alg, { extractable: true })` and `exportJWK` of both
/// halves. `modulus_length` is for RSA (default 2048).
pub fn generate(alg: &str, modulus_length: Option<usize>) -> Result<KeyPair> {
	match alg {
		"EdDSA" => {
			let key = ed25519_dalek::SigningKey::from_bytes(&crate::id::random_bytes());
			let x = b64(key.verifying_key().as_bytes());
			Ok(KeyPair {
				public: json!({ "kty": "OKP", "crv": "Ed25519", "x": x }),
				private: json!({ "kty": "OKP", "crv": "Ed25519", "x": x, "d": b64(key.as_bytes()) }),
			})
		}
		"ES256" => {
			let key = p256::ecdsa::SigningKey::random(&mut Rng);
			let point = key.verifying_key().to_encoded_point(false);
			Ok(ec_pair("P-256", point.x(), point.y(), &key.to_bytes()))
		}
		"ES384" => {
			let key = p384::ecdsa::SigningKey::random(&mut Rng);
			let point = key.verifying_key().to_encoded_point(false);
			Ok(ec_pair("P-384", point.x(), point.y(), &key.to_bytes()))
		}
		"ES512" => {
			let key = p521::ecdsa::SigningKey::random(&mut Rng);
			let point = p521::ecdsa::VerifyingKey::from(&key).to_encoded_point(false);
			Ok(ec_pair("P-521", point.x(), point.y(), &key.to_bytes()))
		}
		"RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => {
			let key = rsa::RsaPrivateKey::new(&mut Rng, modulus_length.unwrap_or(2048)).map_err(|e| Error::internal(e.to_string()))?;
			rsa_pair(key)
		}
		_ => Err(unsupported(alg)),
	}
}

fn rsa_pair(mut key: rsa::RsaPrivateKey) -> Result<KeyPair> {
	key.precompute().map_err(|e| Error::internal(e.to_string()))?;
	use rsa::traits::{PrivateKeyParts, PublicKeyParts};
	let (n, e) = (b64(&key.n().to_bytes_be()), b64(&key.e().to_bytes_be()));
	let primes = key.primes();
	if primes.len() != 2 {
		return Err(Error::internal("Invalid private key: multi-prime RSA keys are not supported"));
	}
	let crt = |v: Option<&rsa::BigUint>| v.map(|v| b64(&v.to_bytes_be())).unwrap_or(Value::Null);
	let qi = key.crt_coefficient().map(|v| b64(&v.to_bytes_be())).unwrap_or(Value::Null);
	Ok(KeyPair {
		public: json!({ "kty": "RSA", "n": n, "e": e }),
		private: json!({
			"kty": "RSA", "n": n, "e": e,
			"d": b64(&key.d().to_bytes_be()),
			"p": b64(&primes[0].to_bytes_be()),
			"q": b64(&primes[1].to_bytes_be()),
			"dp": crt(key.dp()),
			"dq": crt(key.dq()),
			"qi": qi,
		}),
	})
}

fn ec_pair(crv: &str, x: Option<&impl AsRef<[u8]>>, y: Option<&impl AsRef<[u8]>>, d: &[u8]) -> KeyPair {
	let (x, y) = (x.map(|v| b64(v.as_ref())).unwrap_or(Value::Null), y.map(|v| b64(v.as_ref())).unwrap_or(Value::Null));
	KeyPair { public: json!({ "kty": "EC", "x": x, "y": y, "crv": crv }), private: json!({ "kty": "EC", "x": x, "y": y, "crv": crv, "d": b64(d) }) }
}

/// `importPKCS8(pem, alg)` as a private JWK, the form [`sign`] takes: an
/// unencrypted PKCS#8 key (`-----BEGIN PRIVATE KEY-----`) of the type `alg`
/// signs with.
pub fn private_jwk_from_pkcs8_pem(pem: &str, alg: &str) -> Result<Value> {
	if !pem.starts_with("-----BEGIN PRIVATE KEY-----") {
		return Err(Error::Internal { name: "TypeError".into(), message: "\"pkcs8\" must be PKCS#8 formatted string".into(), cause: None });
	}
	let bad = |e: &dyn std::fmt::Display| Error::internal(format!("Invalid private key: {e}"));
	let body: String =
		pem.replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", "").chars().filter(|c| !c.is_whitespace()).collect();
	let der = crate::crypto::b64_decode_lenient(&body).ok_or_else(|| bad(&"not base64"))?;
	let pair = match alg {
		"RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => {
			use rsa::pkcs8::DecodePrivateKey;
			rsa_pair(rsa::RsaPrivateKey::from_pkcs8_der(&der).map_err(|e| bad(&e))?)?
		}
		"ES256" => {
			use p256::pkcs8::DecodePrivateKey;
			let key = p256::ecdsa::SigningKey::from_pkcs8_der(&der).map_err(|e| bad(&e))?;
			let point = key.verifying_key().to_encoded_point(false);
			ec_pair("P-256", point.x(), point.y(), &key.to_bytes())
		}
		"ES384" => {
			use p384::pkcs8::DecodePrivateKey;
			let key = p384::ecdsa::SigningKey::from_pkcs8_der(&der).map_err(|e| bad(&e))?;
			let point = key.verifying_key().to_encoded_point(false);
			ec_pair("P-384", point.x(), point.y(), &key.to_bytes())
		}
		"ES512" => {
			use p521::pkcs8::DecodePrivateKey;
			let secret = p521::SecretKey::from_pkcs8_der(&der).map_err(|e| bad(&e))?;
			let key = p521::ecdsa::SigningKey::from_slice(&secret.to_bytes()).map_err(|e| bad(&e))?;
			let point = p521::ecdsa::VerifyingKey::from(&key).to_encoded_point(false);
			ec_pair("P-521", point.x(), point.y(), &key.to_bytes())
		}
		"EdDSA" | "Ed25519" => {
			use ed25519_dalek::pkcs8::DecodePrivateKey;
			let key = ed25519_dalek::SigningKey::from_pkcs8_der(&der).map_err(|e| bad(&e))?;
			let x = b64(key.verifying_key().as_bytes());
			KeyPair {
				public: json!({ "kty": "OKP", "crv": "Ed25519", "x": x }),
				private: json!({ "kty": "OKP", "crv": "Ed25519", "x": x, "d": b64(key.as_bytes()) }),
			}
		}
		_ => return Err(unsupported(alg)),
	};
	Ok(pair.private)
}

/// The JWS signature over `input` with a private JWK.
pub fn sign(alg: &str, private_jwk: &Value, input: &[u8]) -> Result<Vec<u8>> {
	let bad = |e: &dyn std::fmt::Display| Error::internal(format!("Invalid private key: {e}"));
	match alg {
		"EdDSA" | "Ed25519" => {
			use ed25519_dalek::Signer;
			let d: [u8; 32] = field(private_jwk, "d")?.try_into().map_err(|_| bad(&"wrong Ed25519 key length"))?;
			Ok(ed25519_dalek::SigningKey::from_bytes(&d).sign(input).to_bytes().to_vec())
		}
		"ES256" => {
			use p256::ecdsa::signature::Signer;
			let key = p256::ecdsa::SigningKey::from_slice(&field(private_jwk, "d")?).map_err(|e| bad(&e))?;
			let sig: p256::ecdsa::Signature = key.sign(input);
			Ok(sig.to_bytes().to_vec())
		}
		"ES384" => {
			use p384::ecdsa::signature::Signer;
			let key = p384::ecdsa::SigningKey::from_slice(&field(private_jwk, "d")?).map_err(|e| bad(&e))?;
			let sig: p384::ecdsa::Signature = key.sign(input);
			Ok(sig.to_bytes().to_vec())
		}
		"ES512" => {
			// P-521 signs only with an explicit RNG (no RFC 6979 without
			// its `getrandom` feature); either form verifies the same.
			use p521::ecdsa::signature::RandomizedSigner;
			let key = p521::ecdsa::SigningKey::from_slice(&field(private_jwk, "d")?).map_err(|e| bad(&e))?;
			let sig: p521::ecdsa::Signature = key.sign_with_rng(&mut Rng, input);
			Ok(sig.to_bytes().to_vec())
		}
		"RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => {
			let key = rsa::RsaPrivateKey::from_components(
				uint(private_jwk, "n")?,
				uint(private_jwk, "e")?,
				uint(private_jwk, "d")?,
				vec![uint(private_jwk, "p")?, uint(private_jwk, "q")?],
			)
			.map_err(|e| bad(&e))?;
			// PSS salts are as long as the digest, as WebCrypto's are in `jose`.
			let sig = match alg {
				"RS256" => key.sign(rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), &sha2::Sha256::digest(input)),
				"RS384" => key.sign(rsa::Pkcs1v15Sign::new::<sha2::Sha384>(), &sha2::Sha384::digest(input)),
				"RS512" => key.sign(rsa::Pkcs1v15Sign::new::<sha2::Sha512>(), &sha2::Sha512::digest(input)),
				"PS256" => key.sign_with_rng(&mut Rng, rsa::Pss::new::<sha2::Sha256>(), &sha2::Sha256::digest(input)),
				"PS384" => key.sign_with_rng(&mut Rng, rsa::Pss::new::<sha2::Sha384>(), &sha2::Sha384::digest(input)),
				_ => key.sign_with_rng(&mut Rng, rsa::Pss::new::<sha2::Sha512>(), &sha2::Sha512::digest(input)),
			};
			sig.map_err(|e| bad(&e))
		}
		"HS256" | "HS384" | "HS512" => {
			use hmac::Mac;
			let k = field(private_jwk, "k")?;
			let mac = match alg {
				"HS256" => hmac::Hmac::<sha2::Sha256>::new_from_slice(&k).map(|m| m.chain_update(input).finalize().into_bytes().to_vec()),
				"HS384" => hmac::Hmac::<sha2::Sha384>::new_from_slice(&k).map(|m| m.chain_update(input).finalize().into_bytes().to_vec()),
				_ => hmac::Hmac::<sha2::Sha512>::new_from_slice(&k).map(|m| m.chain_update(input).finalize().into_bytes().to_vec()),
			};
			mac.map_err(|e| bad(&e))
		}
		_ => Err(unsupported(alg)),
	}
}

/// A compact JWS: `header` gets `alg` set, `payload` is signed as written.
pub fn sign_compact(mut header: Map<String, Value>, payload: &Value, alg: &str, private_jwk: &Value) -> Result<String> {
	header.insert("alg".into(), Value::String(alg.into()));
	let input = format!("{}.{}", B64.encode(Value::Object(header).to_string()), B64.encode(payload.to_string()));
	let sig = sign(alg, private_jwk, input.as_bytes())?;
	Ok(format!("{input}.{}", B64.encode(sig)))
}

/// The protected header of a compact JWS, unverified (`decodeProtectedHeader`).
pub fn decode_header(token: &str) -> Option<Map<String, Value>> {
	let part = token.split('.').next()?;
	match serde_json::from_slice(&B64.decode(part.trim_end_matches('=')).ok()?).ok()? {
		Value::Object(m) => Some(m),
		_ => None,
	}
}

/// The public half of a JWK: the private members removed.
pub fn public_jwk(jwk: &Value) -> Value {
	let mut out = jwk.clone();
	if let Some(m) = out.as_object_mut() {
		for k in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
			crate::db::take(m, k);
		}
	}
	out
}

/// `calculateJwkThumbprint(jwk, "sha256")` (RFC 7638): the SHA-256 of the
/// key's required members in lexicographic order, base64url.
pub fn thumbprint(jwk: &Value) -> Option<String> {
	let s = |k: &str| jwk.get(k).and_then(Value::as_str).map(String::from);
	let members: Vec<(&str, String)> = match jwk.get("kty")?.as_str()? {
		"EC" => vec![("crv", s("crv")?), ("kty", "EC".into()), ("x", s("x")?), ("y", s("y")?)],
		"OKP" => vec![("crv", s("crv")?), ("kty", "OKP".into()), ("x", s("x")?)],
		"RSA" => vec![("e", s("e")?), ("kty", "RSA".into()), ("n", s("n")?)],
		"oct" => vec![("k", s("k")?), ("kty", "oct".into())],
		_ => return None,
	};
	// Built by hand so the member order holds under either `serde_json` map.
	let body = members.iter().map(|(k, v)| format!("{}:{}", Value::String((*k).into()), Value::String(v.clone()))).collect::<Vec<_>>().join(",");
	Some(B64.encode(sha2::Sha256::digest(format!("{{{body}}}").as_bytes())))
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::oauth2::jwks::verify_with_jwk;

	#[test]
	fn every_key_algorithm_signs_what_its_public_key_verifies() {
		for alg in KEY_ALGORITHMS {
			let pair = generate(alg, None).unwrap();
			let sig = sign(alg, &pair.private, b"payload").unwrap();
			assert!(verify_with_jwk(alg, &pair.public, b"payload", &sig), "{alg}");
			assert!(!verify_with_jwk(alg, &pair.public, b"tampered", &sig), "{alg}");
			assert_eq!(public_jwk(&pair.private), pair.public, "{alg}");
		}
	}

	#[test]
	fn thumbprint_matches_rfc_7638_example() {
		// RFC 7638 §3.1.
		let jwk = json!({
			"kty": "RSA",
			"n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
			"e": "AQAB",
			"alg": "RS256",
			"kid": "2011-04-29"
		});
		assert_eq!(thumbprint(&jwk).as_deref(), Some("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"));
	}
}
