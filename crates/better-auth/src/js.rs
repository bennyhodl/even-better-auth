//! JS value semantics the port reproduces where upstream relies on them.

use serde_json::{Number, Value};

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
		Value::Number(n) => number(n),
		other => other.to_string(),
	}
}

/// `Number.prototype.toString`, which `String(n)` and `JSON.stringify` use.
/// JavaScript has one number type, a double: `2601.0` prints as `2601`,
/// exponents start at 1e21 and 1e-7, and an integer past 2^53 prints as the
/// nearest double. Text that is hashed or compared with what a JavaScript
/// client wrote has to come out this way.
pub fn number(n: &Number) -> String {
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

/// `String.prototype.trim`: JavaScript's whitespace is Unicode's without
/// U+0085 and with U+FEFF.
pub fn trim(text: &str) -> &str {
	text.trim_matches(|c: char| (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}')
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
		assert_eq!(string(&json!(2601.0)), "2601", "a driver's error number read as a float");
		assert_eq!(string(&json!(1.5)), "1.5");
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
			assert_eq!(number(&serde_json::from_str(written).unwrap()), printed, "{written}");
		}
	}
}
