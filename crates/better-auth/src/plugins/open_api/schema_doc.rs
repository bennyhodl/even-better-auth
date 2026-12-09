//! The structure of a zod schema, as much of it as the generator reads.
//!
//! Upstream documents an endpoint from its zod schemas. Here a schema comes
//! from one of two places: a native endpoint has a [`Schema`], an endpoint
//! implemented in JavaScript has a zod schema the host describes as JSON.
//! Both become a [`SchemaDoc`], named after zod's own def, so the generator
//! is written once.

use serde::Deserialize;
use serde_json::Value;

use crate::validation::{Format, Schema};

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SchemaDoc {
	/// zod's `def.type`: `string`, `object`, `optional`, `union`, ...
	#[serde(rename = "type")]
	pub kind: String,
	/// The format of a string format schema (`z.email()`); `None` for
	/// `z.string()`, the only one whose length checks are documented.
	pub format: Option<String>,
	pub description: Option<String>,
	/// `_zod.optin`: `optional` or `defaulted` when an object may leave the
	/// key out.
	pub optin: Option<String>,
	pub min_length: Option<u64>,
	pub max_length: Option<u64>,
	/// What `optional`, `nullable`, `default`, `prefault`, `nonoptional`,
	/// `catch` and `readonly` wrap.
	pub inner_type: Option<Box<SchemaDoc>>,
	/// An object's keys, in the order they were declared.
	pub shape: Vec<(String, SchemaDoc)>,
	/// A union's options.
	pub options: Vec<SchemaDoc>,
	/// `false` for a union only one option of which may match.
	pub inclusive: Option<bool>,
	/// An intersection's sides.
	pub left: Option<Box<SchemaDoc>>,
	pub right: Option<Box<SchemaDoc>>,
	/// An array's element.
	pub element: Option<Box<SchemaDoc>>,
	/// A record's key and value.
	pub key_type: Option<Box<SchemaDoc>>,
	pub value_type: Option<Box<SchemaDoc>>,
	/// A pipe's sides.
	#[serde(rename = "in")]
	pub input: Option<Box<SchemaDoc>>,
	#[serde(rename = "out")]
	pub output: Option<Box<SchemaDoc>>,
	/// A literal's or an enum's values.
	pub values: Vec<Value>,
}

impl SchemaDoc {
	fn of(kind: &str) -> SchemaDoc {
		SchemaDoc { kind: kind.into(), ..Default::default() }
	}

	fn object(fields: &[(&'static str, Schema)]) -> SchemaDoc {
		SchemaDoc { shape: fields.iter().map(|(key, field)| (key.to_string(), field.into())).collect(), ..SchemaDoc::of("object") }
	}

	fn record(key: SchemaDoc, value: &Schema) -> SchemaDoc {
		SchemaDoc { key_type: Some(Box::new(key)), value_type: Some(Box::new(value.into())), ..SchemaDoc::of("record") }
	}
}

/// The zod schema a [`Schema`] stands for.
impl From<&Schema> for SchemaDoc {
	fn from(schema: &Schema) -> SchemaDoc {
		let boxed = |s: &Schema| Some(Box::new(SchemaDoc::from(s)));
		match schema {
			Schema::String { min, max, format } => SchemaDoc {
				min_length: min.map(|n| n as u64),
				max_length: max.map(|n| n as u64),
				format: format.map(|f| match f {
					Format::Email => "email".to_string(),
					Format::Url => "url".to_string(),
				}),
				..SchemaDoc::of("string")
			},
			Schema::CoerceString => SchemaDoc::of("string"),
			Schema::Boolean | Schema::CoerceBoolean => SchemaDoc::of("boolean"),
			Schema::Number { .. } | Schema::CoerceNumber => SchemaDoc::of("number"),
			Schema::Any => SchemaDoc::of("any"),
			Schema::Array(element) => SchemaDoc { element: boxed(element), ..SchemaDoc::of("array") },
			Schema::Enum(options) => SchemaDoc { values: options.iter().map(|o| Value::from(*o)).collect(), ..SchemaDoc::of("enum") },
			Schema::Object { fields, loose: false } | Schema::Strict(fields) => SchemaDoc::object(fields),
			// `z.object(...).and(z.record(z.string(), z.any()))`.
			Schema::Object { fields, loose: true } => SchemaDoc {
				left: Some(Box::new(SchemaDoc::object(fields))),
				right: Some(Box::new(SchemaDoc::record(SchemaDoc::of("string"), &Schema::Any))),
				..SchemaDoc::of("intersection")
			},
			Schema::Literal(value) => SchemaDoc { values: vec![value.clone()], ..SchemaDoc::of("literal") },
			Schema::Record(value) => SchemaDoc::record(SchemaDoc::of("string"), value),
			Schema::KeyedRecord(key, value) => SchemaDoc::record(key.as_ref().into(), value),
			Schema::Optional(inner) => SchemaDoc { inner_type: boxed(inner), optin: Some("optional".into()), ..SchemaDoc::of("optional") },
			Schema::Nullable(inner) => {
				let inner = SchemaDoc::from(inner.as_ref());
				SchemaDoc { optin: inner.optin.clone(), inner_type: Some(Box::new(inner)), ..SchemaDoc::of("nullable") }
			}
			Schema::And(left, right) => SchemaDoc { left: boxed(left), right: boxed(right), ..SchemaDoc::of("intersection") },
			// zod builds `z.xor` as a union that allows one match.
			Schema::Union(options) | Schema::Xor(options) => {
				let options: Vec<SchemaDoc> = options.iter().map(SchemaDoc::from).collect();
				let optional = options.iter().any(|o| o.optin.as_deref() == Some("optional"));
				SchemaDoc { optin: optional.then(|| "optional".to_string()), options, ..SchemaDoc::of("union") }
			}
			// A check is a clone of the schema it checks, description included.
			Schema::Refine(inner, _) | Schema::Trimmed(inner) => inner.as_ref().into(),
			Schema::Never(_) => SchemaDoc::of("never"),
			Schema::Described(inner, description) => SchemaDoc { description: Some(description.to_string()), ..inner.as_ref().into() },
		}
	}
}
