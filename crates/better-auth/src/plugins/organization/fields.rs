//! The additional fields of the plugin's tables, as request input.
//!
//! Upstream builds each body schema from the endpoint's own fields plus
//! `toZodSchema({ fields: additionalFields, isClientSide: true })`. An
//! endpoint's schema here is fixed, so it declares its own fields and lets
//! the rest through, and the handler finishes the job with [`parse`]: it
//! checks the additional fields and drops every other key, as zod does.

use serde_json::{Map, Value};

use super::options::Config;
use crate::options::{FieldAttribute, FieldType};
use crate::validation::{self as v, Issue, Schema};

fn date(value: &Value) -> Option<&'static str> {
	crate::time::to_ms(value).is_none().then_some("Invalid input: expected date, received Date")
}

/// `toZodSchema`'s schema for one field.
fn schema(field: &FieldAttribute, partial: bool) -> Schema {
	let base = match &field.kind {
		FieldType::Enum(_) => v::any(),
		FieldType::Named(kind) => match kind.as_str() {
			"json" => v::any(),
			"string[]" => v::array(v::string()),
			"number[]" => v::array(v::number()),
			"number" => v::number(),
			"boolean" => v::boolean(),
			"date" => Schema::Refine(Box::new(v::string()), date),
			_ => v::string(),
		},
	};
	let base = if field.required == Some(false) { v::optional(v::nullable(base)) } else { base };
	if partial { v::optional(base) } else { base }
}

/// What upstream's schema leaves of `value`: the keys in `own`, and the
/// additional fields of `model` a client may set, checked. `at` is where
/// `value` sits in the request (`["body"]`, `["body", "data"]`); `partial`
/// makes every additional field optional (`.partial()`).
pub(super) fn parse(
	config: &Config,
	model: &str,
	value: &Value,
	own: &[&str],
	partial: bool,
	at: &[&str],
) -> crate::error::Result<Map<String, Value>> {
	let empty = Map::new();
	let input = value.as_object().unwrap_or(&empty);
	let mut out: Map<String, Value> = input.iter().filter(|(k, _)| own.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect();
	let mut issues: Vec<Issue> = vec![];
	for (key, attr) in config.additional(model).into_iter().flatten() {
		if attr.input == Some(false) || own.contains(&key.as_str()) {
			continue;
		}
		match v::validate(&schema(attr, partial), input.get(key)) {
			Ok(Some(parsed)) => {
				out.insert(key.clone(), parsed);
			}
			Ok(None) => {}
			Err(found) => issues.extend(found.into_iter().map(|issue| {
				let path = at[1..].iter().map(|s| s.to_string()).chain([key.clone()]).chain(issue.path).collect();
				Issue { path, message: issue.message }
			})),
		}
	}
	if issues.is_empty() { Ok(out) } else { Err(crate::api::validation_error(&v::format_issues(&issues, at[0]))) }
}

/// [`parse`] on the request body, which it replaces.
pub(super) fn parse_body(ctx: &mut crate::api::Ctx, config: &Config, model: &str, own: &[&str]) -> crate::error::Result<()> {
	ctx.body = Value::Object(parse(config, model, &ctx.body, own, false, &["body"])?);
	Ok(())
}
