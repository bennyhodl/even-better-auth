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
