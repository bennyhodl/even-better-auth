//! Cryptography with the exact formats upstream writes, so cookies, password
//! hashes and encrypted values interoperate with a TypeScript better-auth
//! sharing the same secret and database.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

use crate::callback::Callback;
use crate::error::{Error, Result};
use crate::id::random_bytes;

type HmacSha256 = Hmac<Sha256>;

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
	let mut mac = HmacSha256::new_from_slice(key).expect("hmac accepts any key length");
	mac.update(data);
	mac.finalize().into_bytes().into()
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
	Sha256::digest(data).into()
}

/// `constantTimeEqual`: compares without leaking where the strings differ.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
	a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// `makeSignature`: base64 (padded) HMAC-SHA256.
pub fn make_signature(value: &str, secret: &str) -> String {
	STANDARD.encode(hmac_sha256(secret.as_bytes(), value.as_bytes()))
}

/// `createHMAC("SHA-256", "base64urlnopad").sign`.
pub fn hmac_base64url(secret: &str, value: &str) -> String {
	URL_SAFE_NO_PAD.encode(hmac_sha256(secret.as_bytes(), value.as_bytes()))
}

/// `@better-auth/utils` base64 decoding: picks the URL-safe alphabet when
/// the input has `-` or `_`, stops at the first `=`, rejects anything else.
pub fn b64_decode_lenient(data: &str) -> Option<Vec<u8>> {
	let url = data.contains('-') || data.contains('_');
	let mut out = vec![];
	let (mut buf, mut bits) = (0u32, 0u32);
	for c in data.chars() {
		if c == '=' {
			break;
		}
		let v = match c {
			'A'..='Z' => c as u32 - 'A' as u32,
			'a'..='z' => c as u32 - 'a' as u32 + 26,
			'0'..='9' => c as u32 - '0' as u32 + 52,
			'-' if url => 62,
			'_' if url => 63,
			'+' if !url => 62,
			'/' if !url => 63,
			_ => return None,
		};
		buf = (buf << 6) | v;
		bits += 6;
		if bits >= 8 {
			bits -= 8;
			out.push(((buf >> bits) & 0xff) as u8);
		}
	}
	Some(out)
}

pub fn b64url_encode(data: &[u8]) -> String {
	URL_SAFE_NO_PAD.encode(data)
}

/// `createHMAC("SHA-256", "base64urlnopad").verify`.
pub fn verify_hmac_base64url(secret: &str, value: &str, signature: &str) -> bool {
	let Some(sig) = b64_decode_lenient(signature) else { return false };
	let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac accepts any key length");
	mac.update(value.as_bytes());
	mac.verify_slice(&sig).is_ok()
}

/// better-call's `verifySignature`: constant-time check of a base64 HMAC.
pub fn verify_signature(signature_b64: &str, value: &str, secret: &str) -> bool {
	let Ok(sig) = STANDARD.decode(signature_b64) else { return false };
	let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac accepts any key length");
	mac.update(value.as_bytes());
	mac.verify_slice(&sig).is_ok()
}

/// better-call's `signCookieValue`: `encodeURIComponent(value + "." + sig)`.
pub fn sign_cookie_value(value: &str, secret: &str) -> String {
	crate::url::encode_uri_component(&format!("{value}.{}", make_signature(value, secret)))
}

/// Reads a signed cookie value. `None` when it isn't signed, `Some(Err)`
/// when the signature is wrong (`false` upstream).
pub fn unsign_cookie_value(value: &str, secret: &str) -> Option<std::result::Result<String, ()>> {
	let pos = value.rfind('.')?;
	if pos < 1 {
		return None;
	}
	let (signed, signature) = (&value[..pos], &value[pos + 1..]);
	if signature.len() != 44 || !signature.ends_with('=') {
		return None;
	}
	Some(if verify_signature(signature, signed, secret) { Ok(signed.to_string()) } else { Err(()) })
}

// ---- passwords --------------------------------------------------------------

fn scrypt_key(password: &str, salt: &str) -> Result<[u8; 64]> {
	let params = scrypt::Params::new(14, 16, 1, 64).map_err(|e| Error::internal(e.to_string()))?;
	let mut out = [0u8; 64];
	let normalized: String = password.nfkc().collect();
	scrypt::scrypt(normalized.as_bytes(), salt.as_bytes(), &params, &mut out).map_err(|e| Error::internal(e.to_string()))?;
	Ok(out)
}

/// `hashPassword`: `<hex salt>:<hex scrypt key>`, N=16384 r=16 p=1.
pub fn hash_password(password: &str) -> Result<String> {
	let salt = hex::encode(random_bytes::<16>());
	Ok(format!("{salt}:{}", hex::encode(scrypt_key(password, &salt)?)))
}

pub fn verify_password(hash: &str, password: &str) -> Result<bool> {
	let mut parts = hash.split(':');
	let (Some(salt), Some(key)) = (parts.next(), parts.next()) else {
		return Err(Error::internal("Invalid password hash"));
	};
	if salt.is_empty() || key.is_empty() {
		return Err(Error::internal("Invalid password hash"));
	}
	Ok(hex::encode(scrypt_key(password, salt)?) == key)
}

/// Password hashing: the configured `emailAndPassword.password` functions,
/// or scrypt.
#[derive(Debug, Clone, Default)]
pub struct PasswordHasher {
	pub hash: Option<Callback>,
	pub verify: Option<Callback>,
}

impl PasswordHasher {
	pub async fn hash(&self, password: &str) -> Result<String> {
		match &self.hash {
			Some(f) => Ok(f.call(vec![json!(password)]).await?.as_str().unwrap_or_default().to_string()),
			None => hash_password(password),
		}
	}

	pub async fn verify(&self, hash: &str, password: &str) -> Result<bool> {
		match &self.verify {
			Some(f) => Ok(f.call(vec![json!({ "hash": hash, "password": password })]).await? == Value::Bool(true)),
			None => verify_password(hash, password),
		}
	}
}

// ---- symmetric encryption ---------------------------------------------------

/// Secrets with versions, for rotation (`secrets` option).
#[derive(Debug, Clone)]
pub struct SecretConfig {
	pub current_version: u32,
	pub keys: Vec<(u32, String)>,
	/// The unversioned secret, for values written before rotation.
	pub legacy_secret: Option<String>,
}

impl SecretConfig {
	pub fn key(&self, version: u32) -> Option<&str> {
		self.keys.iter().find(|(v, _)| *v == version).map(|(_, k)| k.as_str())
	}
	pub fn current(&self) -> Option<&str> {
		self.key(self.current_version)
	}
}

fn raw_encrypt(secret: &str, data: &str) -> Result<String> {
	use chacha20poly1305::aead::{Aead, KeyInit};
	let key = sha256(secret.as_bytes());
	let cipher = chacha20poly1305::XChaCha20Poly1305::new(&key.into());
	let nonce = random_bytes::<24>();
	let ct = cipher.encrypt(&nonce.into(), data.as_bytes()).map_err(|_| Error::internal("encryption failed"))?;
	let mut out = nonce.to_vec();
	out.extend(ct);
	Ok(hex::encode(out))
}

fn raw_decrypt(secret: &str, data: &str) -> Result<String> {
	use chacha20poly1305::aead::{Aead, KeyInit};
	let bytes = hex::decode(data).map_err(|_| Error::internal("invalid ciphertext"))?;
	if bytes.len() < 24 {
		return Err(Error::internal("invalid ciphertext"));
	}
	let key = sha256(secret.as_bytes());
	let cipher = chacha20poly1305::XChaCha20Poly1305::new(&key.into());
	let (nonce, ct) = bytes.split_at(24);
	let pt = cipher.decrypt(chacha20poly1305::XNonce::from_slice(nonce), ct).map_err(|_| Error::internal("invalid tag"))?;
	String::from_utf8(pt).map_err(|e| Error::internal(e.to_string()))
}

/// The key `symmetricEncrypt` takes: a bare secret or a rotation config.
pub enum SymmetricKey<'a> {
	Secret(&'a str),
	Config(&'a SecretConfig),
}

const ENVELOPE_PREFIX: &str = "$ba$";

pub fn parse_envelope(data: &str) -> Option<(u32, &str)> {
	let rest = data.strip_prefix(ENVELOPE_PREFIX)?;
	let (version, ct) = rest.split_once('$')?;
	Some((version.parse().ok()?, ct))
}

/// `symmetricEncrypt`: XChaCha20-Poly1305 with a SHA-256 of the secret as
/// key, hex `nonce || ciphertext`, wrapped in `$ba$<version>$` when the key
/// is versioned.
pub fn symmetric_encrypt(key: SymmetricKey<'_>, data: &str) -> Result<String> {
	match key {
		SymmetricKey::Secret(s) => raw_encrypt(s, data),
		SymmetricKey::Config(c) => {
			let secret = c.current().ok_or_else(|| Error::internal(format!("Secret version {} not found in keys", c.current_version)))?;
			Ok(format!("{ENVELOPE_PREFIX}{}${}", c.current_version, raw_encrypt(secret, data)?))
		}
	}
}

pub fn symmetric_decrypt(key: SymmetricKey<'_>, data: &str) -> Result<String> {
	match key {
		SymmetricKey::Secret(s) => raw_decrypt(s, data),
		SymmetricKey::Config(c) => {
			if let Some((version, ct)) = parse_envelope(data) {
				let secret = c
					.key(version)
					.ok_or_else(|| Error::internal(format!("Secret version {version} not found in keys (key may have been retired)")))?;
				return raw_decrypt(secret, ct);
			}
			match &c.legacy_secret {
				Some(s) => raw_decrypt(s, data),
				None => Err(Error::internal(
					"Cannot decrypt legacy bare-hex payload: no legacy secret available. Set BETTER_AUTH_SECRET for backwards compatibility.",
				)),
			}
		}
	}
}
