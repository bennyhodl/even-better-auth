//! JS value semantics the port reproduces where upstream relies on them.

use serde_json::Value;

/// `parseInt(s, 10)`: the leading integer after optional whitespace and
/// sign, `None` where JS gives `NaN`.
pub fn parse_int(s: &str) -> Option<i64> {
	let t = s.trim_start();
	let (sign, digits) = match t.as_bytes().first() {
		Some(b'-') => (-1, &t[1..]),
		Some(b'+') => (1, &t[1..]),
		_ => (1, t),
	};
	let end = digits.bytes().take_while(u8::is_ascii_digit).count();
	digits[..end].parse::<i64>().ok().map(|n| sign * n)
}

/// `String(value)` for JSON values.
pub fn string(v: &Value) -> String {
	match v {
		Value::String(s) => s.clone(),
		Value::Null => "null".into(),
		Value::Array(a) => a.iter().map(|x| if x.is_null() { String::new() } else { string(x) }).collect::<Vec<_>>().join(","),
		Value::Object(_) => "[object Object]".into(),
		other => other.to_string(),
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use serde_json::json;

	#[test]
	fn parse_int_reads_the_leading_integer() {
		assert_eq!(parse_int(" 42px"), Some(42));
		assert_eq!(parse_int("-7"), Some(-7));
		assert_eq!(parse_int("1.5"), Some(1));
		assert_eq!(parse_int("0x1"), Some(0));
		assert_eq!(parse_int("abc"), None);
	}

	#[test]
	fn string_matches_js() {
		assert_eq!(string(&json!([1, null, "a"])), "1,,a");
		assert_eq!(string(&json!({ "a": 1 })), "[object Object]");
		assert_eq!(string(&json!(42)), "42");
	}
}
