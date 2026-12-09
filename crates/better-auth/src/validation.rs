//! Request validation with zod v4's semantics and messages.
//!
//! Upstream validates bodies and queries with zod and better-call reports
//! issues as `[body.email] Invalid email address`. Clients and tests read
//! those messages, so this mirrors zod for the schema shapes endpoints use:
//! strict-typed fields, unknown keys stripped unless the object is loose.

use serde_json::{Map, Value};

#[derive(Debug, Clone)]
pub enum Schema {
	String {
		min: Option<usize>,
		max: Option<usize>,
		format: Option<Format>,
	},
	Boolean,
	/// `z.coerce.boolean()`: JS truthiness.
	CoerceBoolean,
	Number {
		int: bool,
	},
	/// `z.coerce.number()`.
	CoerceNumber,
	/// `z.coerce.string()`: JS `String(value)`.
	CoerceString,
	Any,
	Array(Box<Schema>),
	Enum(&'static [&'static str]),
	Object {
		fields: Vec<(&'static str, Schema)>,
		loose: bool,
	},
	/// `z.strictObject`: unknown keys are an error.
	Strict(Vec<(&'static str, Schema)>),
	/// `z.literal(value)`.
	Literal(Value),
	/// `z.record(z.string(), schema)`.
	Record(Box<Schema>),
	/// `z.record(key, value)`, for a key schema that is more than
	/// `z.string()`.
	KeyedRecord(Box<Schema>, Box<Schema>),
	Optional(Box<Schema>),
	Nullable(Box<Schema>),
	/// Either schema; the first that passes wins.
	Union(Vec<Schema>),
	/// The schema, then a check on the parsed value: `Some(message)` is an
	/// issue (zod's `.min()`, `.regex()`, `.int()`).
	Refine(Box<Schema>, fn(&Value) -> Option<&'static str>),
	/// The schema with zod's `.meta({ description })`. It validates as the
	/// schema does; the open-api plugin prints the description.
	Described(Box<Schema>, &'static str),
	/// `a.and(b)`: both must pass, and their object outputs merge.
	And(Box<Schema>, Box<Schema>),
	/// `z.xor([...])`: exactly one option passes.
	Xor(Vec<Schema>),
	/// `z.never({ error })`: any value is an issue with this message.
	Never(&'static str),
	/// `s.trim()` on a string schema: the string is trimmed (JavaScript's
	/// whitespace) before the schema checks it.
	Trimmed(Box<Schema>),
}

#[derive(Debug, Clone, Copy)]
pub enum Format {
	Email,
	Url,
}

pub fn string() -> Schema {
	Schema::String { min: None, max: None, format: None }
}
pub fn nonempty() -> Schema {
	Schema::String { min: Some(1), max: None, format: None }
}
pub fn email() -> Schema {
	Schema::String { min: None, max: None, format: Some(Format::Email) }
}
pub fn url() -> Schema {
	Schema::String { min: None, max: None, format: Some(Format::Url) }
}
pub fn boolean() -> Schema {
	Schema::Boolean
}
pub fn number() -> Schema {
	Schema::Number { int: false }
}
pub fn any() -> Schema {
	Schema::Any
}
pub fn optional(s: Schema) -> Schema {
	Schema::Optional(Box::new(s))
}
pub fn nullable(s: Schema) -> Schema {
	Schema::Nullable(Box::new(s))
}
pub fn array(s: Schema) -> Schema {
	Schema::Array(Box::new(s))
}
/// `s.meta({ description })`.
pub fn describe(s: Schema, description: &'static str) -> Schema {
	Schema::Described(Box::new(s), description)
}
/// `s.trim()`.
pub fn trimmed(s: Schema) -> Schema {
	Schema::Trimmed(Box::new(s))
}
/// `a.and(b)`.
pub fn and(a: Schema, b: Schema) -> Schema {
	Schema::And(Box::new(a), Box::new(b))
}
/// `z.record(z.string(), s)`.
pub fn record(s: Schema) -> Schema {
	Schema::Record(Box::new(s))
}
/// `z.record(key, value)`.
pub fn keyed_record(key: Schema, value: Schema) -> Schema {
	Schema::KeyedRecord(Box::new(key), Box::new(value))
}
pub fn object(fields: Vec<(&'static str, Schema)>) -> Schema {
	Schema::Object { fields, loose: false }
}
/// `z.object(...).and(z.record(z.string(), z.any()))`, `z.looseObject`.
pub fn loose(fields: Vec<(&'static str, Schema)>) -> Schema {
	Schema::Object { fields, loose: true }
}

#[derive(Debug, Clone)]
pub struct Issue {
	pub path: Vec<String>,
	pub message: String,
	pub code: IssueCode,
}

/// zod's issue `code`, for callers that answer each kind of failure with
/// their own error (the OAuth provider's RFC 6749 error codes).
#[derive(Debug, Clone, Default, PartialEq)]
pub enum IssueCode {
	/// `invalid_type`: the value is not an `expected`.
	InvalidType { expected: &'static str },
	/// `invalid_value`: the value is none of `values` (an enum or a literal).
	InvalidValue { values: Vec<Value> },
	/// Any other code: a format, a size or a refinement.
	#[default]
	Other,
}

impl Issue {
	/// An issue whose code callers don't tell apart.
	pub fn new(path: Vec<String>, message: impl Into<String>) -> Issue {
		Issue { path, message: message.into(), code: IssueCode::Other }
	}
}

fn type_name(v: Option<&Value>) -> &'static str {
	match v {
		None => "undefined",
		Some(Value::Null) => "null",
		Some(Value::Bool(_)) => "boolean",
		Some(Value::Number(_)) => "number",
		Some(Value::String(_)) => "string",
		Some(Value::Array(_)) => "array",
		Some(Value::Object(_)) => "object",
	}
}

fn expected(path: &[String], what: &'static str, v: Option<&Value>) -> Issue {
	Issue {
		path: path.to_vec(),
		message: format!("Invalid input: expected {what}, received {}", type_name(v)),
		code: IssueCode::InvalidType { expected: what },
	}
}

pub fn is_email(s: &str) -> bool {
	let Some((local, domain)) = s.rsplit_once('@') else { return false };
	if local.is_empty() || local.starts_with('.') || s.contains("..") {
		return false;
	}
	let ok_local = |c: char| c.is_ascii_alphanumeric() || "_'+-.".contains(c);
	if !local.chars().all(ok_local) {
		return false;
	}
	let last = local.chars().last().unwrap_or('.');
	if !(last.is_ascii_alphanumeric() || "_+-".contains(last)) {
		return false;
	}
	let labels: Vec<&str> = domain.split('.').collect();
	if labels.len() < 2 {
		return false;
	}
	let (tld, rest) = labels.split_last().unwrap();
	tld.len() >= 2
		&& tld.chars().all(|c| c.is_ascii_alphabetic())
		&& rest
			.iter()
			.all(|l| l.chars().next().is_some_and(|c| c.is_ascii_alphanumeric()) && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

/// zod's `mergeValues` for an intersection of objects: the keys of both.
fn merge(a: Value, b: Value) -> Value {
	match (a, b) {
		(Value::Object(mut a), Value::Object(b)) => {
			for (k, v) in b {
				let merged = match a.get(&k) {
					Some(shared) => merge(shared.clone(), v),
					None => v,
				};
				a.insert(k, merged);
			}
			Value::Object(a)
		}
		(a, _) => a,
	}
}

fn check(schema: &Schema, v: Option<&Value>, path: &mut Vec<String>, issues: &mut Vec<Issue>) -> Option<Value> {
	match schema {
		Schema::And(a, b) => {
			let before = issues.len();
			let left = check(a, v, path, issues);
			let right = check(b, v, path, issues);
			if issues.len() > before {
				return None;
			}
			match (left, right) {
				(Some(l), Some(r)) => Some(merge(l, r)),
				(l, r) => l.or(r),
			}
		}
		Schema::Xor(options) => {
			let mut matched = vec![];
			for o in options {
				let mut local = vec![];
				let r = check(o, v, path, &mut local);
				if local.is_empty() {
					matched.push(r);
				}
			}
			if matched.len() == 1 {
				return matched.pop().flatten();
			}
			let message = if matched.is_empty() { "Invalid input" } else { "Invalid input: more than one option matched" };
			issues.push(Issue::new(path.clone(), message));
			None
		}
		Schema::Optional(inner) => match v {
			None => None,
			Some(_) => check(inner, v, path, issues),
		},
		Schema::Nullable(inner) => match v {
			Some(Value::Null) => Some(Value::Null),
			_ => check(inner, v, path, issues),
		},
		Schema::Described(inner, _) => check(inner, v, path, issues),
		Schema::Any => v.cloned(),
		Schema::Never(message) => {
			issues.push(Issue { path: path.clone(), message: (*message).into(), code: IssueCode::InvalidType { expected: "never" } });
			None
		}
		Schema::Trimmed(inner) => match v {
			Some(Value::String(s)) => check(inner, Some(&Value::String(crate::js::trim(s).to_string())), path, issues),
			_ => check(inner, v, path, issues),
		},
		Schema::String { min, max, format } => {
			let Some(Value::String(s)) = v else {
				issues.push(expected(path, "string", v));
				return None;
			};
			let len = s.encode_utf16().count();
			match format {
				Some(Format::Email) if !is_email(s) => {
					issues.push(Issue::new(path.clone(), "Invalid email address"));
				}
				Some(Format::Url) if url::Url::parse(s).is_err() => {
					issues.push(Issue::new(path.clone(), "Invalid URL"));
				}
				_ => {}
			}
			if let Some(m) = min
				&& len < *m
			{
				issues.push(Issue::new(path.clone(), format!("Too small: expected string to have >={m} characters")));
			}
			if let Some(m) = max
				&& len > *m
			{
				issues.push(Issue::new(path.clone(), format!("Too big: expected string to have <={m} characters")));
			}
			v.cloned()
		}
		Schema::Boolean => match v {
			Some(Value::Bool(_)) => v.cloned(),
			_ => {
				issues.push(expected(path, "boolean", v));
				None
			}
		},
		Schema::CoerceBoolean => Some(Value::Bool(v.is_some_and(crate::db::schema::truthy))),
		Schema::Number { int } => match v {
			Some(Value::Number(n)) if !*int || n.as_f64().is_some_and(|f| f.fract() == 0.0) => v.cloned(),
			_ => {
				issues.push(expected(path, if *int { "int" } else { "number" }, v));
				None
			}
		},
		Schema::CoerceNumber => {
			let n = match v {
				Some(Value::Number(n)) => n.as_f64(),
				Some(Value::String(s)) if s.trim().is_empty() => Some(0.0),
				Some(Value::String(s)) => s.trim().parse::<f64>().ok(),
				Some(Value::Bool(b)) => Some(if *b { 1.0 } else { 0.0 }),
				Some(Value::Null) => Some(0.0),
				_ => None,
			};
			match n.and_then(serde_json::Number::from_f64) {
				Some(n) => {
					let f = n.as_f64().unwrap_or_default();
					Some(if f.fract() == 0.0 && f.abs() < 9e15 { Value::from(f as i64) } else { Value::Number(n) })
				}
				None => {
					issues.push(Issue {
						path: path.clone(),
						message: "Invalid input: expected number, received NaN".into(),
						code: IssueCode::InvalidType { expected: "number" },
					});
					None
				}
			}
		}
		Schema::CoerceString => Some(Value::String(v.map(crate::js::string).unwrap_or_else(|| "undefined".into()))),
		Schema::Enum(options) => match v {
			Some(Value::String(s)) if options.contains(&s.as_str()) => v.cloned(),
			_ => {
				let list = options.iter().map(|o| format!("\"{o}\"")).collect::<Vec<_>>().join("|");
				let values = options.iter().map(|o| Value::from(*o)).collect();
				issues.push(Issue {
					path: path.clone(),
					message: format!("Invalid option: expected one of {list}"),
					code: IssueCode::InvalidValue { values },
				});
				None
			}
		},
		Schema::Array(inner) => {
			let Some(Value::Array(items)) = v else {
				issues.push(expected(path, "array", v));
				return None;
			};
			let mut out = vec![];
			for (i, item) in items.iter().enumerate() {
				path.push(i.to_string());
				out.push(check(inner, Some(item), path, issues).unwrap_or(Value::Null));
				path.pop();
			}
			Some(Value::Array(out))
		}
		Schema::Record(inner) => check_record(None, inner, v, path, issues),
		Schema::KeyedRecord(key, inner) => check_record(Some(key), inner, v, path, issues),
		Schema::Object { fields, loose } => {
			let Some(Value::Object(m)) = v else {
				issues.push(expected(path, "object", v));
				if *loose {
					issues.push(expected(path, "record", v));
				}
				return None;
			};
			let mut out = if *loose { m.clone() } else { Map::new() };
			for (k, s) in fields {
				path.push((*k).to_string());
				let r = check(s, m.get(*k), path, issues);
				path.pop();
				match r {
					Some(x) => {
						out.insert((*k).to_string(), x);
					}
					None => {
						crate::db::take(&mut out, k);
					}
				}
			}
			Some(Value::Object(out))
		}
		Schema::Literal(expected) => {
			if v != Some(expected) {
				let code = IssueCode::InvalidValue { values: vec![expected.clone()] };
				issues.push(Issue { path: path.clone(), message: format!("Invalid input: expected {expected}"), code });
				return None;
			}
			v.cloned()
		}
		Schema::Strict(fields) => {
			let Some(Value::Object(m)) = v else {
				issues.push(expected(path, "object", v));
				return None;
			};
			let mut out = Map::new();
			for (k, s) in fields {
				path.push((*k).to_string());
				if let Some(x) = check(s, m.get(*k), path, issues) {
					out.insert((*k).to_string(), x);
				}
				path.pop();
			}
			let unknown: Vec<&String> = m.keys().filter(|k| !fields.iter().any(|(f, _)| f == k)).collect();
			if !unknown.is_empty() {
				let list = unknown.iter().map(|k| format!("\"{k}\"")).collect::<Vec<_>>().join(", ");
				let noun = if unknown.len() == 1 { "key" } else { "keys" };
				issues.push(Issue::new(path.clone(), format!("Unrecognized {noun}: {list}")));
			}
			Some(Value::Object(out))
		}
		Schema::Refine(inner, refinement) => {
			let before = issues.len();
			let out = check(inner, v, path, issues);
			if issues.len() == before
				&& let Some(message) = out.as_ref().and_then(refinement)
			{
				issues.push(Issue::new(path.clone(), message));
				return None;
			}
			out
		}
		Schema::Union(options) => {
			for o in options {
				let mut local = vec![];
				let r = check(o, v, path, &mut local);
				if local.is_empty() {
					return r;
				}
			}
			issues.push(Issue::new(path.clone(), "Invalid input"));
			None
		}
	}
}

/// A record: every value against `inner`, and with a `key` schema every key
/// against it. zod drops an entry whose key fails.
fn check_record(key: Option<&Schema>, inner: &Schema, v: Option<&Value>, path: &mut Vec<String>, issues: &mut Vec<Issue>) -> Option<Value> {
	let Some(Value::Object(m)) = v else {
		issues.push(expected(path, "record", v));
		return None;
	};
	let mut out = Map::new();
	for (k, val) in m {
		path.push(k.clone());
		let mut key_issues = vec![];
		if let Some(key) = key {
			check(key, Some(&Value::String(k.clone())), path, &mut key_issues);
		}
		if !key_issues.is_empty() {
			issues.push(Issue::new(path.clone(), "Invalid key in record"));
		} else if let Some(x) = check(inner, Some(val), path, issues) {
			out.insert(k.clone(), x);
		}
		path.pop();
	}
	Some(Value::Object(out))
}

/// Validates `value`, returning the parsed value (unknown keys stripped)
/// or zod's issues.
pub fn validate(schema: &Schema, value: Option<&Value>) -> Result<Option<Value>, Vec<Issue>> {
	let mut issues = vec![];
	let out = check(schema, value, &mut vec![], &mut issues);
	if issues.is_empty() { Ok(out) } else { Err(issues) }
}

/// better-call's `fromError`: `[body.email] Invalid email address; ...`.
pub fn format_issues(issues: &[Issue], validating: &str) -> String {
	issues
		.iter()
		.map(|i| {
			let at = if i.path.is_empty() { validating.to_string() } else { format!("{validating}.{}", i.path.join(".")) };
			format!("[{at}] {}", i.message)
		})
		.collect::<Vec<_>>()
		.join("; ")
}
