//! Compact JWS (HS256) and JWE (`dir` + A256CBC-HS512), as `jose` writes
//! and checks them, for the cookie cache and account cookie.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use hmac::{Hmac, Mac};
use serde_json::{Map, Value, json};
use sha2::{Sha256, Sha512};

use crate::crypto::{SecretConfig, SymmetricKey, hmac_sha256, sha256};
use crate::id::{random_bytes, uuid_v4};
use crate::runtime;

fn now_s() -> i64 {
	runtime::now_ms() / 1000
}

fn b64json(v: &Value) -> String {
	B64.encode(v.to_string())
}

fn decode_json(part: &str) -> Option<Value> {
	serde_json::from_slice(&B64.decode(part).ok()?).ok()
}

/// Checks `exp`/`nbf`/`iat`-free claims the way `jose` does.
fn claims_valid(payload: &Map<String, Value>, tolerance: i64) -> bool {
	let now = now_s();
	if let Some(exp) = payload.get("exp") {
		match exp.as_f64() {
			Some(e) if (e as i64) > now - tolerance => {}
			_ => return false,
		}
	}
	if let Some(nbf) = payload.get("nbf") {
		match nbf.as_f64() {
			Some(n) if (n as i64) <= now + tolerance => {}
			_ => return false,
		}
	}
	true
}

/// `signJWT`: HS256 with `iat` and `exp`.
pub fn sign(payload: &Value, secret: &str, expires_in: i64) -> String {
	let mut p = payload.as_object().cloned().unwrap_or_default();
	let now = now_s();
	p.insert("iat".into(), json!(now));
	p.insert("exp".into(), json!(now + expires_in));
	let signing_input = format!("{}.{}", b64json(&json!({ "alg": "HS256" })), b64json(&Value::Object(p)));
	let sig = hmac_sha256(secret.as_bytes(), signing_input.as_bytes());
	format!("{signing_input}.{}", B64.encode(sig))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtError {
	Expired,
	Invalid,
}

/// `jwtVerify` with HS256, telling an expired token from an invalid one.
pub fn verify_detailed(token: &str, secret: &str) -> Result<Map<String, Value>, JwtError> {
	let parts: Vec<&str> = token.split('.').collect();
	if parts.len() != 3 {
		return Err(JwtError::Invalid);
	}
	let header = decode_json(parts[0]).ok_or(JwtError::Invalid)?;
	if header.get("alg").and_then(Value::as_str) != Some("HS256") {
		return Err(JwtError::Invalid);
	}
	let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).map_err(|_| JwtError::Invalid)?;
	mac.update(format!("{}.{}", parts[0], parts[1]).as_bytes());
	let sig = B64.decode(parts[2]).map_err(|_| JwtError::Invalid)?;
	mac.verify_slice(&sig).map_err(|_| JwtError::Invalid)?;
	let payload = decode_json(parts[1]).and_then(|v| v.as_object().cloned()).ok_or(JwtError::Invalid)?;
	if let Some(exp) = payload.get("exp") {
		match exp.as_f64() {
			Some(e) if (e as i64) > now_s() => {}
			Some(_) => return Err(JwtError::Expired),
			None => return Err(JwtError::Invalid),
		}
	}
	if !claims_valid(&payload, 0) {
		return Err(JwtError::Invalid);
	}
	Ok(payload)
}

/// `verifyJWT`: the payload of a valid, unexpired HS256 token.
pub fn verify(token: &str, secret: &str) -> Option<Map<String, Value>> {
	let parts: Vec<&str> = token.split('.').collect();
	if parts.len() != 3 {
		return None;
	}
	let header = decode_json(parts[0])?;
	if header.get("alg")?.as_str()? != "HS256" {
		return None;
	}
	let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).ok()?;
	mac.update(format!("{}.{}", parts[0], parts[1]).as_bytes());
	mac.verify_slice(&B64.decode(parts[2]).ok()?).ok()?;
	let payload = decode_json(parts[1])?.as_object()?.clone();
	claims_valid(&payload, 0).then_some(payload)
}

const HKDF_INFO: &[u8] = b"BetterAuth.js Generated Encryption Key";

fn derive(secret: &str, salt: &str) -> [u8; 64] {
	let hk = hkdf::Hkdf::<Sha256>::new(Some(salt.as_bytes()), secret.as_bytes());
	let mut out = [0u8; 64];
	hk.expand(HKDF_INFO, &mut out).expect("64 bytes is a valid HKDF length");
	out
}

/// RFC 7638 thumbprint of an `oct` JWK.
fn thumbprint(key: &[u8]) -> String {
	B64.encode(sha256(format!("{{\"k\":\"{}\",\"kty\":\"oct\"}}", B64.encode(key)).as_bytes()))
}

fn cbc_hs512_encrypt(key: &[u8; 64], aad: &[u8], plaintext: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
	use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
	let (mac_key, enc_key) = key.split_at(32);
	let iv = random_bytes::<16>();
	let ct = cbc::Encryptor::<aes::Aes256>::new(enc_key.into(), &iv.into()).encrypt_padded_vec_mut::<Pkcs7>(plaintext);
	let tag = cbc_hs512_tag(mac_key, aad, &iv, &ct);
	(iv.to_vec(), ct, tag)
}

fn cbc_hs512_tag(mac_key: &[u8], aad: &[u8], iv: &[u8], ct: &[u8]) -> Vec<u8> {
	let mut mac = Hmac::<Sha512>::new_from_slice(mac_key).expect("any key length");
	mac.update(aad);
	mac.update(iv);
	mac.update(ct);
	mac.update(&((aad.len() as u64) * 8).to_be_bytes());
	mac.finalize().into_bytes()[..32].to_vec()
}

fn cbc_hs512_decrypt(key: &[u8], aad: &[u8], iv: &[u8], ct: &[u8], tag: &[u8]) -> Option<Vec<u8>> {
	use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
	if key.len() != 64 || iv.len() != 16 {
		return None;
	}
	let (mac_key, enc_key) = key.split_at(32);
	let expected = cbc_hs512_tag(mac_key, aad, iv, ct);
	if expected.len() != tag.len() || !constant_eq(&expected, tag) {
		return None;
	}
	cbc::Decryptor::<aes::Aes256>::new(enc_key.into(), iv.into()).decrypt_padded_vec_mut::<Pkcs7>(ct).ok()
}

fn gcm_decrypt(key: &[u8], aad: &[u8], iv: &[u8], ct: &[u8], tag: &[u8]) -> Option<Vec<u8>> {
	use aes_gcm::aead::{Aead, KeyInit, Payload};
	if key.len() != 32 || iv.len() != 12 {
		return None;
	}
	let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).ok()?;
	let mut msg = ct.to_vec();
	msg.extend_from_slice(tag);
	cipher.decrypt(aes_gcm::Nonce::from_slice(iv), Payload { msg: &msg, aad }).ok()
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
	a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn current_secret<'a>(key: &'a SymmetricKey<'a>) -> Option<&'a str> {
	match key {
		SymmetricKey::Secret(s) => Some(s),
		SymmetricKey::Config(c) => c.current(),
	}
}

fn all_secrets(key: &SymmetricKey<'_>) -> Vec<String> {
	match key {
		SymmetricKey::Secret(s) => vec![s.to_string()],
		SymmetricKey::Config(SecretConfig { keys, legacy_secret, .. }) => {
			let mut out: Vec<String> = keys.iter().map(|(_, v)| v.clone()).collect();
			if let Some(l) = legacy_secret
				&& !out.contains(l)
			{
				out.push(l.clone());
			}
			out
		}
	}
}

/// `symmetricEncodeJWT`: an encrypted JWT with `iat`, `exp` and `jti`.
pub fn encrypt(payload: &Value, key: SymmetricKey<'_>, salt: &str, expires_in: i64) -> Option<String> {
	let secret = derive(current_secret(&key)?, salt);
	let header = json!({ "alg": "dir", "enc": "A256CBC-HS512", "kid": thumbprint(&secret) });
	let mut p = payload.as_object().cloned().unwrap_or_default();
	let now = now_s();
	p.insert("iat".into(), json!(now));
	p.insert("exp".into(), json!(now + expires_in));
	p.insert("jti".into(), json!(uuid_v4()));
	let protected = b64json(&header);
	let (iv, ct, tag) = cbc_hs512_encrypt(&secret, protected.as_bytes(), Value::Object(p).to_string().as_bytes());
	Some(format!("{protected}..{}.{}.{}", B64.encode(iv), B64.encode(ct), B64.encode(tag)))
}

fn decrypt_with(token_parts: &[&str], header: &Value, key: &[u8]) -> Option<Map<String, Value>> {
	let aad = token_parts[0].as_bytes();
	let iv = B64.decode(token_parts[2]).ok()?;
	let ct = B64.decode(token_parts[3]).ok()?;
	let tag = B64.decode(token_parts[4]).ok()?;
	let plain = match header.get("enc")?.as_str()? {
		"A256CBC-HS512" => cbc_hs512_decrypt(key, aad, &iv, &ct, &tag)?,
		"A256GCM" => gcm_decrypt(&key[..32.min(key.len())], aad, &iv, &ct, &tag)?,
		_ => return None,
	};
	let payload = serde_json::from_slice::<Value>(&plain).ok()?.as_object()?.clone();
	claims_valid(&payload, 15).then_some(payload)
}

/// `symmetricDecodeJWT`: tries the key whose thumbprint matches `kid`, or
/// for tokens without one, every configured secret.
pub fn decrypt(token: &str, key: SymmetricKey<'_>, salt: &str) -> Option<Map<String, Value>> {
	if token.is_empty() {
		return None;
	}
	let parts: Vec<&str> = token.split('.').collect();
	if parts.len() != 5 || !parts[1].is_empty() {
		return None;
	}
	let header = decode_json(parts[0])?;
	if header.get("alg").and_then(Value::as_str) != Some("dir") {
		return None;
	}
	let secrets = all_secrets(&key);
	if let Some(kid) = header.get("kid").and_then(Value::as_str) {
		let k = secrets.iter().map(|s| derive(s, salt)).find(|k| thumbprint(k) == kid)?;
		return decrypt_with(&parts, &header, &k);
	}
	secrets.iter().find_map(|s| decrypt_with(&parts, &header, &derive(s, salt)))
}
