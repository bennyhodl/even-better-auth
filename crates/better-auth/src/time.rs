//! Dates as JS sees them: millisecond precision, `toISOString()` format.

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::Value;

use crate::runtime;

/// `date.toISOString()`.
pub fn iso(d: DateTime<Utc>) -> String {
	d.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// `new Date().toISOString()`.
pub fn now_iso() -> String {
	iso(runtime::now())
}

/// `new Date(Date.now() + seconds * 1000).toISOString()`.
pub fn iso_in(seconds: i64) -> String {
	iso(runtime::from_ms(runtime::now_ms() + seconds * 1000))
}

/// `new Date(value).getTime()` for the values records carry: ISO strings,
/// epoch milliseconds, or numeric strings. `None` where JS gets `NaN`.
pub fn to_ms(v: &Value) -> Option<i64> {
	match v {
		Value::Number(n) => n.as_f64().map(|f| f as i64),
		Value::String(s) => parse_ms(s),
		_ => None,
	}
}

pub fn parse_ms(s: &str) -> Option<i64> {
	if let Ok(d) = DateTime::parse_from_rfc3339(s) {
		return Some(d.timestamp_millis());
	}
	// SQL-style "2024-01-01 00:00:00" and date-only strings.
	for fmt in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S%.f"] {
		if let Ok(d) = chrono::NaiveDateTime::parse_from_str(s, fmt) {
			return Some(d.and_utc().timestamp_millis());
		}
	}
	if let Ok(d) = chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d") {
		return Some(d.and_hms_opt(0, 0, 0)?.and_utc().timestamp_millis());
	}
	None
}

/// Normalizes any date-ish value to the ISO string records carry.
pub fn normalize(v: &Value) -> Option<String> {
	to_ms(v).map(|ms| iso(runtime::from_ms(ms)))
}

/// `ms(value)` of upstream's `utils/time`: a time string such as `"15m"`,
/// `"7 days"`, `"-1h"` or `"2 weeks ago"`, in milliseconds.
pub fn duration_ms(value: &str) -> crate::error::Result<f64> {
	static RE: std::sync::OnceLock<regex_lite::Regex> = std::sync::OnceLock::new();
	let re = RE.get_or_init(|| {
		regex_lite::Regex::new(
			r"(?i)^(\+|-)? ?(\d+|\d+\.\d+) ?(seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h|days?|d|weeks?|w|months?|mo|years?|yrs?|y)(?: (ago|from now))?$",
		)
		.expect("a valid pattern")
	});
	let invalid =
		|| crate::error::Error::internal(format!("Invalid time string format: \"{value}\". Use formats like \"7d\", \"30m\", \"1 hour\", etc."));
	let m = re.captures(value).ok_or_else(invalid)?;
	let (sign, suffix) = (m.get(1).map(|x| x.as_str()), m.get(4).map(|x| x.as_str().to_ascii_lowercase()));
	if sign.is_some() && suffix.is_some() {
		return Err(invalid());
	}
	let n: f64 = m[2].parse().map_err(|_| invalid())?;
	const SEC: f64 = 1000.0;
	const DAY: f64 = SEC * 60.0 * 60.0 * 24.0;
	let scale = match m[3].to_ascii_lowercase().as_str() {
		"years" | "year" | "yrs" | "yr" | "y" => DAY * 365.25,
		"months" | "month" | "mo" => DAY * 30.0,
		"weeks" | "week" | "w" => DAY * 7.0,
		"days" | "day" | "d" => DAY,
		"hours" | "hour" | "hrs" | "hr" | "h" => SEC * 3600.0,
		"minutes" | "minute" | "mins" | "min" | "m" => SEC * 60.0,
		_ => SEC,
	};
	Ok(if sign == Some("-") || suffix.as_deref() == Some("ago") { -n * scale } else { n * scale })
}

/// `sec(value)`: [`duration_ms`] in whole seconds.
pub fn duration_secs(value: &str) -> crate::error::Result<i64> {
	Ok((duration_ms(value)? / 1000.0).round() as i64)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn time_strings_parse_as_upstream_does() {
		assert_eq!(duration_secs("15m").unwrap(), 900);
		assert_eq!(duration_secs("1 hour").unwrap(), 3600);
		assert_eq!(duration_secs("7D").unwrap(), 604_800);
		assert_eq!(duration_secs("-1h").unwrap(), -3600);
		assert_eq!(duration_secs("2 days ago").unwrap(), -172_800);
		assert_eq!(duration_secs("1.5h from now").unwrap(), 5400);
		assert!(duration_ms("-2 days ago").is_err());
		assert!(duration_ms("5 fortnights").is_err());
		assert!(duration_ms("m").is_err());
	}
}
