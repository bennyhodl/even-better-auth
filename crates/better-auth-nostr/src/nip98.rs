//! NIP-98 HTTP auth events, as nostr-tools 2.26 checks them (`nip98.ts`,
//! with `verifyEvent` from `pure.ts`).
//!
//! An event is the JSON object the client sent, kept as it is: its id is a
//! hash of its own serialization, so every check reads the fields the way
//! JavaScript does. Errors are the messages nostr-tools throws, which the
//! endpoints send to the client.

use base64::Engine;
use serde_json::{Number, Value, json};

const AUTHORIZATION_SCHEME: &str = "Nostr ";
const HTTP_AUTH: f64 = 27235.0;
/// Seconds an event's `created_at` may differ from the server's clock, in
/// either direction.
const MAX_CLOCK_DIFFERENCE: f64 = 60.0;

/// `unpackEventFromToken`: the event in an `Authorization` header value.
///
/// A token that is not base64 or not JSON gets `Invalid token`. nostr-tools
/// lets the decoder's own message through there, which depends on the
/// JavaScript runtime.
pub fn unpack(token: &str) -> Result<Value, String> {
	if token.is_empty() {
		return Err("Missing token".into());
	}
	let invalid = || "Invalid token".to_string();
	let bytes = base64::engine::general_purpose::STANDARD.decode(token.replacen(AUTHORIZATION_SCHEME, "", 1)).map_err(|_| invalid())?;
	// `TextDecoder`: malformed bytes become U+FFFD and a leading BOM is dropped.
	let text = String::from_utf8_lossy(&bytes);
	let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
	if !text.starts_with('{') {
		return Err(invalid());
	}
	serde_json::from_str(text).map_err(|_| invalid())
}

/// `validateEvent`: `event` is signed, fresh, and made for this `method`
/// request to `url` with `body`.
pub fn validate(event: &Value, url: &str, method: &str, body: &Value, now_ms: i64) -> Result<(), String> {
	let invalid = |what: &str| Err(format!("Invalid nostr event, {what}"));
	if !verify_event(event) {
		return invalid("signature invalid");
	}
	if event["kind"].as_f64() != Some(HTTP_AUTH) {
		return invalid("kind invalid");
	}
	// `Math.round(Date.now() / 1000)`.
	let now = (now_ms as f64 / 1000.0 + 0.5).floor();
	let created_at = event["created_at"].as_f64().unwrap_or_default();
	if created_at == 0.0 || (now - created_at).abs() >= MAX_CLOCK_DIFFERENCE {
		return invalid("created_at timestamp invalid");
	}
	if tag(event, "u").and_then(|t| t.get(1)).and_then(Value::as_str) != Some(url) {
		return invalid("url tag invalid");
	}
	let Some(method_tag) = tag(event, "method") else {
		return invalid("method tag invalid");
	};
	// A `method` tag without a value: nostr-tools calls `toLowerCase` on
	// `undefined`, and the client is sent Node's message for that.
	let Some(signed_method) = method_tag.get(1).and_then(Value::as_str) else {
		return Err("Cannot read properties of undefined (reading 'toLowerCase')".into());
	};
	if signed_method.to_lowercase() != method.to_lowercase() {
		return invalid("method tag invalid");
	}
	if tag(event, "payload").and_then(|t| t.get(1)).and_then(Value::as_str) != Some(hash_payload(body).as_str()) {
		return invalid("payload tag does not match request body hash");
	}
	Ok(())
}

/// `hashPayload`: the SHA-256 of the body as `JSON.stringify` writes it.
pub fn hash_payload(body: &Value) -> String {
	hex::encode(better_auth::crypto::sha256(body.to_string().as_bytes()))
}

/// `verifyEvent`: the id is the hash of the event, and the signature is the
/// pubkey's BIP-340 signature of it.
pub fn verify_event(event: &Value) -> bool {
	let Some(hash) = event_hash(event) else { return false };
	if event["id"].as_str() != Some(hex::encode(hash).as_str()) {
		return false;
	}
	let bytes = |field: &str| event[field].as_str().and_then(|s| hex::decode(s).ok());
	let (Some(signature), Some(pubkey)) = (bytes("sig"), bytes("pubkey")) else { return false };
	let (Ok(signature), Ok(key)) = (k256::schnorr::Signature::try_from(signature.as_slice()), k256::schnorr::VerifyingKey::from_bytes(&pubkey))
	else {
		return false;
	};
	key.verify_raw(&hash, &signature).is_ok()
}

/// `getEventHash`, or `None` where `serializeEvent` throws: a field is
/// missing or has the wrong type.
pub fn event_hash(event: &Value) -> Option<[u8; 32]> {
	let (kind, created_at) = (event.get("kind")?.as_number()?, event.get("created_at")?.as_number()?);
	let (pubkey, content) = (event.get("pubkey")?, event.get("content")?);
	let tags = event.get("tags")?;
	let is_hex32 = |s: &str| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
	let strings = |tag: &Value| tag.as_array().is_some_and(|t| t.iter().all(Value::is_string));
	if !pubkey.as_str().is_some_and(is_hex32) || !content.is_string() || !tags.as_array()?.iter().all(strings) {
		return None;
	}
	let serialized = format!("[0,{pubkey},{},{},{tags},{content}]", js_number(created_at), js_number(kind));
	Some(better_auth::crypto::sha256(serialized.as_bytes()))
}

/// The first tag named `name`.
fn tag<'a>(event: &'a Value, name: &str) -> Option<&'a Vec<Value>> {
	event["tags"].as_array()?.iter().filter_map(Value::as_array).find(|t| t.first() == Some(&json!(name)))
}

/// A number as `JSON.stringify` writes it (`Number::toString`): `27235.0`
/// is `27235`, and exponents start at 1e21 and 1e-7. The event id hashes
/// this text, so a number the client wrote another way still has to come
/// out as JavaScript prints it.
fn js_number(n: &Number) -> String {
	let f = n.as_f64().unwrap_or_default();
	if f == 0.0 {
		return "0".into();
	}
	// The shortest digits that read back as `f`, as `d.ddde<exponent>`.
	let scientific = format!("{:e}", f.abs());
	let (mantissa, exponent) = scientific.split_once('e').expect("an exponent");
	let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
	let (count, point) = (digits.len() as i32, exponent.parse::<i32>().expect("an integer exponent") + 1);
	let zeros = |n: i32| "0".repeat(n as usize);
	let text = if count <= point && point <= 21 {
		format!("{digits}{}", zeros(point - count))
	} else if 0 < point && point <= 21 {
		format!("{}.{}", &digits[..point as usize], &digits[point as usize..])
	} else if -6 < point && point <= 0 {
		format!("0.{}{digits}", zeros(-point))
	} else {
		let fraction = if count > 1 { format!(".{}", &digits[1..]) } else { String::new() };
		format!("{}{fraction}e{}{}", &digits[..1], if point > 0 { '+' } else { '-' }, (point - 1).abs())
	};
	if f < 0.0 { format!("-{text}") } else { text }
}

#[cfg(test)]
mod tests {
	use super::*;

	fn number(text: &str) -> String {
		js_number(&serde_json::from_str(text).unwrap())
	}

	#[test]
	fn numbers_print_as_javascript_prints_them() {
		for (written, printed) in [
			("27235", "27235"),
			("27235.0", "27235"),
			("1700000000.5", "1700000000.5"),
			("-0.5", "-0.5"),
			("1e3", "1000"),
			("0.000001", "0.000001"),
			("0.0000001", "1e-7"),
			("1.5e-9", "1.5e-9"),
			("100000000000000000000", "100000000000000000000"),
			("1e21", "1e+21"),
			("1234500000000000000000", "1.2345e+21"),
			("18446744073709551615", "18446744073709552000"),
			("0.0", "0"),
		] {
			assert_eq!(number(written), printed, "{written}");
		}
	}

	/// The NIP-01 serialization: a hand-made event hashes to the id a
	/// JavaScript client computes for it.
	#[test]
	fn the_event_hash_is_the_sha256_of_the_nip01_serialization() {
		let event = json!({
			"pubkey": "a".repeat(64),
			"created_at": 1700000000,
			"kind": 27235.0,
			"tags": [["u", "https://example.com/\"quoted\""], ["method", "post"]],
			"content": "line\nbreak",
		});
		let expected = format!(
			"[0,\"{}\",1700000000,27235,[[\"u\",\"https://example.com/\\\"quoted\\\"\"],[\"method\",\"post\"]],\"line\\nbreak\"]",
			"a".repeat(64)
		);
		assert_eq!(event_hash(&event), Some(better_auth::crypto::sha256(expected.as_bytes())));
	}
}
