//! Random identifiers and tokens.

use serde_json::{Value, json};

use crate::callback::Callback;
use crate::error::Result;
use crate::options::{GenerateId, Options};

pub fn random_bytes<const N: usize>() -> [u8; N] {
	let mut b = [0u8; N];
	getrandom::fill(&mut b).expect("system randomness");
	b
}

pub fn random_vec(n: usize) -> Vec<u8> {
	let mut b = vec![0u8; n];
	getrandom::fill(&mut b).expect("system randomness");
	b
}

/// A random string over `alphabet`, without modulo bias.
pub fn random_string(size: usize, alphabet: &[u8]) -> String {
	let n = alphabet.len();
	let limit = 256 - (256 % n);
	let mut out = String::with_capacity(size);
	while out.len() < size {
		for b in random_vec(size * 2) {
			if (b as usize) < limit {
				out.push(alphabet[b as usize % n] as char);
				if out.len() == size {
					break;
				}
			}
		}
	}
	out
}

pub const ALPHANUMERIC: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
/// `generateRandomString`'s alphabet: a-z, 0-9, A-Z, `-_`.
pub const URL_SAFE: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-_";

/// `generateId(size = 32)`.
pub fn generate_id(size: usize) -> String {
	random_string(size, ALPHANUMERIC)
}

/// `crypto.randomUUID()`.
pub fn uuid_v4() -> String {
	let mut b = random_bytes::<16>();
	b[6] = (b[6] & 0x0f) | 0x40;
	b[8] = (b[8] & 0x3f) | 0x80;
	let h = hex::encode(b);
	format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

/// How record ids are made, `ctx.generateId` upstream.
#[derive(Debug, Clone)]
pub enum IdGenerator {
	Default,
	Uuid,
	/// The database assigns ids (`"serial"` or `false`).
	Database,
	Custom(Callback),
}

impl IdGenerator {
	pub fn new(options: &Options) -> Self {
		match &options.advanced.database.generate_id {
			Some(GenerateId::Fn(f)) => IdGenerator::Custom(f.clone()),
			Some(GenerateId::Named(n)) if n == "uuid" => IdGenerator::Uuid,
			Some(GenerateId::Named(n)) if n == "serial" => IdGenerator::Database,
			Some(GenerateId::Disabled(false)) => IdGenerator::Database,
			_ => IdGenerator::Default,
		}
	}

	/// `encodeDeterministicId`: an id derived from `digest`, for rows whose
	/// id enforces single use (a second insert of it fails). With
	/// database-assigned ids the derived id is still used, which upstream
	/// warns cannot enforce single use.
	pub fn deterministic(&self, digest: &[u8], logger: &crate::logger::Logger) -> String {
		static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
		match self {
			IdGenerator::Uuid => {
				let mut b = [0u8; 16];
				b.copy_from_slice(&digest[..16]);
				b[6] = (b[6] & 0x0f) | 0x50;
				b[8] = (b[8] & 0x3f) | 0x80;
				let h = hex::encode(b);
				format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
			}
			other => {
				if matches!(other, IdGenerator::Database) && !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
					logger.warn("Single-use checks (such as SAML assertion IDs, DPoP proofs, and private_key_jwt assertions) need string ids and are not enforced with `advanced.database.generateId: \"serial\"`.");
				}
				crate::crypto::b64url_encode(digest)
			}
		}
	}

	/// An id for a new `model` row, or `None` when the database assigns it.
	pub async fn generate(&self, model: &str, size: Option<usize>) -> Result<Option<String>> {
		Ok(match self {
			IdGenerator::Default => Some(generate_id(size.unwrap_or(32))),
			IdGenerator::Uuid => Some(uuid_v4()),
			IdGenerator::Database => None,
			IdGenerator::Custom(f) => {
				let mut arg = json!({ "model": model });
				if let Some(s) = size {
					arg["size"] = json!(s);
				}
				match f.call(vec![arg]).await? {
					Value::String(s) => Some(s),
					Value::Number(n) => Some(n.to_string()),
					_ => None,
				}
			}
		})
	}
}
