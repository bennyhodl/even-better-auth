//! The OpenAPI 3.1 document of a server, `generator.ts` upstream.
//!
//! An endpoint is documented from its `metadata.openapi` and, where that
//! says nothing, from its body and query schemas. The database models and
//! the user's additional fields come from the server's schema.

use std::collections::HashSet;

use indexmap::IndexMap;
use serde_json::{Map, Value, json};

use super::SchemaDoc;
use crate::api::{Endpoint, OpenApi};
use crate::context::AuthContext;
use crate::options::{DefaultValue, FieldAttribute, FieldType};

/// What an endpoint is documented from.
struct Documented {
	/// `metadata.openapi`, `Null` without one.
	openapi: Value,
	body: Option<SchemaDoc>,
	query: Option<SchemaDoc>,
}

impl Documented {
	/// A native endpoint describes itself; for one implemented outside Rust
	/// the host handed the description over.
	fn of(endpoint: &Endpoint) -> Documented {
		match &endpoint.external {
			Some(external) => Documented {
				openapi: external.openapi.clone().unwrap_or(Value::Null),
				body: external.body_doc.clone(),
				query: external.query_doc.clone(),
			},
			None => Documented {
				openapi: endpoint.openapi.as_ref().map(OpenApi::get).unwrap_or(Value::Null),
				body: endpoint.body.map(|f| SchemaDoc::from(&f())),
				query: endpoint.query.map(|f| SchemaDoc::from(&f())),
			},
		}
	}
}

fn capitalize(s: &str) -> String {
	let mut chars = s.chars();
	chars.next().map(|first| first.to_uppercase().chain(chars).collect()).unwrap_or_default()
}

// ---- models -----------------------------------------------------------------

/// `getFieldSchema`.
fn field_schema(field: &FieldAttribute) -> Value {
	let mut schema = match &field.kind {
		FieldType::Named(kind) if kind == "string[]" || kind == "number[]" => {
			json!({ "type": "array", "items": { "type": kind.trim_end_matches("[]") } })
		}
		FieldType::Named(kind) if kind == "date" => json!({ "type": "string", "format": "date-time" }),
		FieldType::Named(kind) => json!({ "type": kind }),
		// Upstream prints the allowed values as the type: it has no `enum`
		// form for these yet.
		FieldType::Enum(values) => json!({ "type": values }),
	};
	if let Some(DefaultValue::Value(default)) = &field.default_value {
		schema["default"] = default.clone();
	}
	if field.input == Some(false) {
		schema["readOnly"] = json!(true);
	}
	schema
}

/// `components.schemas`: one model per table.
fn models(auth: &AuthContext) -> Map<String, Value> {
	// The session table is documented even when sessions are not stored in
	// the database.
	let mut options = (*auth.options).clone();
	options.session.store_session_in_database = true;
	let schema = crate::db::schema::Schema::from_options(&options);
	let model = |table: &crate::db::schema::Table| {
		let mut properties = Map::new();
		properties.insert("id".into(), json!({ "type": "string", "readOnly": true }));
		let mut required = vec!["id"];
		for (name, field) in &table.fields {
			properties.insert(name.clone(), field_schema(field));
			if field.required == Some(true) && field.returned != Some(false) && !required.contains(&name.as_str()) {
				required.push(name.as_str());
			}
		}
		json!({ "type": "object", "properties": properties, "required": required })
	};
	schema.tables.iter().map(|(key, table)| (capitalize(key), model(table))).collect()
}

// ---- schemas ----------------------------------------------------------------

fn with_description(mut schema: Value, doc: &SchemaDoc) -> Value {
	if let (Some(description), Some(object)) = (doc.description.as_deref().filter(|d| !d.is_empty()), schema.as_object_mut()) {
		object.insert("description".into(), json!(description));
	}
	schema
}

/// A schema's `type` as a list.
fn types(schema: &Value) -> Vec<Value> {
	match schema.get("type") {
		Some(Value::Array(list)) => list.clone(),
		Some(Value::Null) | None => vec![],
		Some(one) => vec![one.clone()],
	}
}

/// `addNullType`: OpenAPI 3.1 has no `nullable`; `null` is one of the types.
fn add_null_type(mut schema: Value) -> Value {
	let mut list = types(&schema);
	if list.is_empty() {
		return json!({ "anyOf": [schema, { "type": "null" }] });
	}
	if !list.contains(&json!("null")) {
		list.push(json!("null"));
	}
	schema["type"] = Value::Array(list);
	schema
}

/// `getZodPipeSchema`: what a pipe takes as input. A transform takes
/// anything, so `z.preprocess` is documented by the schema it feeds.
fn pipe_schema(doc: &SchemaDoc) -> Option<&SchemaDoc> {
	match (doc.input.as_deref(), doc.output.as_deref()) {
		(Some(input), Some(output)) if input.kind == "transform" => Some(output),
		(input, _) => input,
	}
}

/// `schemaAcceptsUndefined`: whether a request may leave the body out.
fn accepts_undefined(doc: &SchemaDoc) -> bool {
	let inner = |child: Option<&SchemaDoc>| child.is_some_and(accepts_undefined);
	match doc.kind.as_str() {
		"optional" | "default" | "prefault" | "catch" | "any" | "unknown" | "undefined" | "void" => true,
		"nonoptional" => false,
		"nullable" | "readonly" => inner(doc.inner_type.as_deref()),
		"pipe" => inner(pipe_schema(doc)),
		"union" => doc.options.iter().any(accepts_undefined),
		"intersection" => inner(doc.left.as_deref()) && inner(doc.right.as_deref()),
		_ => false,
	}
}

/// `getZodInputOptionality`, zod's own rule for which keys of an object are
/// required: whether the key may be left out of the input.
fn may_be_omitted(doc: &SchemaDoc) -> bool {
	match doc.kind.as_str() {
		"pipe" if doc.input.as_deref().is_some_and(|input| input.kind == "transform") => doc.output.as_deref().is_some_and(may_be_omitted),
		"catch" => doc.inner_type.as_deref().is_some_and(may_be_omitted),
		_ => doc.optin.is_some(),
	}
}

fn has_object_type(schema: &Value) -> bool {
	types(schema).contains(&json!("object"))
}

/// `isMergeableObjectSchema`.
fn is_mergeable_object(schema: &Value) -> bool {
	has_object_type(schema) && ["$ref", "allOf", "anyOf"].iter().all(|key| schema.get(key).is_none())
}

fn allows_null(schema: &Value) -> bool {
	matches!(schema.get("type"), Some(Value::Array(list)) if list.contains(&json!("null")))
}

/// `mergeObjectSchemas`: the two sides of an intersection as one object
/// schema, `None` when they say different things about the same member.
fn merge_object_schemas(left: &Value, right: &Value, description: Option<&str>) -> Option<Value> {
	let object = |schema: &Value, key: &str| schema.get(key).and_then(Value::as_object).cloned().unwrap_or_default();
	let mut properties = object(left, "properties");
	for (key, value) in object(right, "properties") {
		if properties.get(&key).is_some_and(|existing| *existing != value) {
			return None;
		}
		properties.insert(key, value);
	}
	let list = |schema: &Value| schema.get("required").and_then(Value::as_array).cloned().unwrap_or_default();
	let mut required = list(left);
	for key in list(right) {
		if !required.contains(&key) {
			required.push(key);
		}
	}
	// A member only one side has is that side's; one both have must agree.
	let member = |key: &str| match (left.get(key), right.get(key)) {
		(Some(l), Some(r)) if l != r => Err(()),
		(l, r) => Ok(l.or(r).cloned()),
	};
	let additional_properties = member("additionalProperties").ok()?;
	let property_names = member("propertyNames").ok()?;
	let description = description
		.map(Value::from)
		.or_else(|| left.get("description").cloned())
		.or_else(|| right.get("description").cloned())
		.filter(|d| d.as_str().is_some_and(|d| !d.is_empty()));

	let mut merged = Map::new();
	merged.insert("type".into(), if allows_null(left) && allows_null(right) { json!(["object", "null"]) } else { json!("object") });
	if !properties.is_empty() {
		merged.insert("properties".into(), Value::Object(properties));
	}
	if !required.is_empty() {
		merged.insert("required".into(), Value::Array(required));
	}
	for (key, value) in [("additionalProperties", additional_properties), ("propertyNames", property_names), ("description", description)] {
		if let Some(value) = value {
			merged.insert(key.into(), value);
		}
	}
	Some(Value::Object(merged))
}

/// A request schema as the document shows it, for a plugin whose
/// endpoint documents a body it validates itself.
pub(crate) fn body_schema(schema: &crate::validation::Schema) -> Value {
	to_schema(&SchemaDoc::from(schema))
}

/// `toOpenApiSchema`.
pub(super) fn to_schema(doc: &SchemaDoc) -> Value {
	let child = |child: &Option<Box<SchemaDoc>>| child.as_deref().map(to_schema).unwrap_or_else(|| json!({}));
	match doc.kind.as_str() {
		"optional" | "default" | "prefault" | "nonoptional" => child(&doc.inner_type),
		"nullable" => add_null_type(child(&doc.inner_type)),
		"any" | "unknown" | "undefined" | "void" => with_description(json!({}), doc),
		"object" => {
			let properties: Map<String, Value> = doc.shape.iter().map(|(key, field)| (key.clone(), to_schema(field))).collect();
			let required: Vec<&str> = doc.shape.iter().filter(|(_, field)| !may_be_omitted(field)).map(|(key, _)| key.as_str()).collect();
			let mut schema = json!({ "type": "object", "properties": properties });
			if !required.is_empty() {
				schema["required"] = json!(required);
			}
			with_description(schema, doc)
		}
		"record" => {
			with_description(json!({ "type": "object", "propertyNames": child(&doc.key_type), "additionalProperties": child(&doc.value_type) }), doc)
		}
		"intersection" => {
			let (left, right) = (child(&doc.left), child(&doc.right));
			let merged = (is_mergeable_object(&left) && is_mergeable_object(&right))
				.then(|| merge_object_schemas(&left, &right, doc.description.as_deref()))
				.flatten();
			merged.unwrap_or_else(|| with_description(json!({ "allOf": [left, right] }), doc))
		}
		"union" => {
			// An option that only ever matches `undefined` is not a JSON value.
			let mut schemas: Vec<Value> = doc.options.iter().filter(|o| o.kind != "undefined" && o.kind != "void").map(to_schema).collect();
			let schema = match schemas.len() {
				0 => json!({}),
				1 => schemas.remove(0),
				_ if doc.inclusive == Some(false) => json!({ "oneOf": schemas }),
				_ => json!({ "anyOf": schemas }),
			};
			with_description(schema, doc)
		}
		"array" => with_description(json!({ "type": "array", "items": child(&doc.element) }), doc),
		"literal" => with_description(json!({ "enum": doc.values }), doc),
		"enum" => with_description(json!({ "type": "string", "enum": doc.values }), doc),
		"pipe" => with_description(pipe_schema(doc).map(to_schema).unwrap_or_else(|| json!({})), doc),
		"catch" | "readonly" => with_description(child(&doc.inner_type), doc),
		"null" => with_description(json!({ "type": "null" }), doc),
		// Only `z.string()` documents its length checks; a string format
		// (`z.email()`) is a different class upstream.
		"string" if doc.format.is_none() => {
			let mut schema = json!({ "type": "string" });
			for (key, length) in [("minLength", doc.min_length), ("maxLength", doc.max_length)] {
				if let Some(length) = length {
					schema[key] = json!(length);
				}
			}
			with_description(schema, doc)
		}
		kind @ ("number" | "boolean") => with_description(json!({ "type": kind }), doc),
		// Everything else (dates, string formats, custom schemas) is a string.
		_ => with_description(json!({ "type": "string" }), doc),
	}
}

// ---- operations -------------------------------------------------------------

/// `getParameters`: the documented parameters, or else one query parameter
/// per key of the query object.
fn parameters(openapi: &Value, query: Option<&SchemaDoc>) -> Vec<Value> {
	if let Some(documented) = openapi.get("parameters").filter(|p| !p.is_null()) {
		return documented.as_array().cloned().unwrap_or_default();
	}
	let query = match query {
		Some(doc) if doc.kind == "optional" => doc.inner_type.as_deref(),
		other => other,
	};
	match query {
		Some(doc) if doc.kind == "object" => {
			doc.shape.iter().map(|(name, field)| json!({ "name": name, "in": "query", "schema": to_schema(field) })).collect()
		}
		_ => vec![],
	}
}

/// `getPathParameters`: a parameter for each `:name` segment that
/// `documented` does not already cover.
fn path_parameters(path: &str, documented: &[Value]) -> Vec<Value> {
	let covered = |name: &str| documented.iter().any(|p| p["in"] == "path" && p["name"] == name);
	path.split('/')
		.filter_map(|part| part.strip_prefix(':'))
		.filter(|name| !covered(name))
		.map(|name| json!({ "name": name, "in": "path", "required": true, "schema": { "type": "string" } }))
		.collect()
}

/// `getRequestBody`.
fn request_body(openapi: &Value, body: Option<&SchemaDoc>) -> Option<Value> {
	if let Some(documented) = openapi.get("requestBody").filter(|b| !b.is_null()) {
		return Some(documented.clone());
	}
	let body = body?;
	Some(json!({
		"required": !accepts_undefined(body),
		"content": { "application/json": { "schema": to_schema(body) } },
	}))
}

/// `dbFieldToRequestBodyProperty`.
fn request_body_property(field: &FieldAttribute) -> Value {
	let kind = match &field.kind {
		FieldType::Enum(values) => return json!({ "type": "string", "enum": values }),
		FieldType::Named(kind) => kind.as_str(),
	};
	match kind {
		"date" => json!({ "type": "string", "format": "date-time" }),
		"json" => json!({}),
		"string[]" | "number[]" => json!({ "type": "array", "items": { "type": kind.trim_end_matches("[]") } }),
		_ => {
			let mut schema = json!({ "type": kind });
			if let Some(DefaultValue::Value(default)) = &field.default_value {
				schema["default"] = default.clone();
			}
			schema
		}
	}
}

/// `applyUserInputFieldsToRequestBody`: sign-up and update-user also take
/// the user's additional fields and the fields plugins add to the user, so
/// their documented bodies get those. Only sign-up requires any of them.
fn with_user_input_fields(path: &str, request_body: Option<Value>, fields: &IndexMap<String, FieldAttribute>) -> Option<Value> {
	if path != "/sign-up/email" && path != "/update-user" {
		return request_body;
	}
	let input: Vec<(&String, &FieldAttribute)> = fields.iter().filter(|(_, field)| field.input != Some(false)).collect();
	if input.is_empty() {
		return request_body;
	}
	let mut schema =
		request_body.as_ref().map(|body| body["content"]["application/json"]["schema"].clone()).filter(Value::is_object).unwrap_or_else(|| json!({}));
	let mut properties = schema.get("properties").and_then(Value::as_object).cloned().unwrap_or_default();
	let mut required = schema.get("required").and_then(Value::as_array).cloned().unwrap_or_default();
	for (key, field) in input {
		if !properties.contains_key(key) {
			properties.insert(key.clone(), request_body_property(field));
		}
		// As `parseUserInput` on create: required only when the field says
		// so and no default fills it.
		let must_send = path == "/sign-up/email" && field.required == Some(true) && field.default_value.is_none();
		if must_send && !required.contains(&json!(key)) {
			required.push(json!(key));
		}
	}
	if schema.get("type").is_none_or(Value::is_null) {
		schema["type"] = json!("object");
	}
	schema["properties"] = Value::Object(properties);
	if !required.is_empty() {
		schema["required"] = Value::Array(required);
	}
	let mut body = request_body.filter(Value::is_object).unwrap_or_else(|| json!({}));
	body["content"] = json!({ "application/json": { "schema": schema } });
	Some(body)
}

/// `getResponse`: the error responses every operation has, then the
/// documented ones.
fn responses(openapi: &Value) -> Value {
	let message = |required: bool| {
		let mut schema = json!({ "type": "object", "properties": { "message": { "type": "string" } } });
		if required {
			schema["required"] = json!(["message"]);
		}
		schema
	};
	let error =
		|required: bool, description: &str| json!({ "content": { "application/json": { "schema": message(required) } }, "description": description });
	let mut out = Map::new();
	out.insert("400".into(), error(true, "Bad Request. Usually due to missing parameters, or invalid parameters."));
	out.insert("401".into(), error(true, "Unauthorized. Due to missing or invalid authentication."));
	out.insert("403".into(), error(false, "Forbidden. You do not have permission to access this resource or to perform this action."));
	out.insert("404".into(), error(false, "Not Found. The requested resource was not found."));
	out.insert("429".into(), error(false, "Too Many Requests. You have exceeded the rate limit. Try again later."));
	out.insert("500".into(), error(false, "Internal Server Error. This is a problem with the server that you cannot fix."));
	for (status, response) in openapi.get("responses").and_then(Value::as_object).into_iter().flatten() {
		out.insert(status.clone(), response.clone());
	}
	Value::Object(out)
}

/// `toOpenApiPath`: `/reset-password/:token` is `/reset-password/{token}`.
fn openapi_path(path: &str) -> String {
	path.split('/')
		.map(|part| part.strip_prefix(':').map(|name| format!("{{{name}}}")).unwrap_or_else(|| part.to_string()))
		.collect::<Vec<_>>()
		.join("/")
}

/// `getOperationId`: an endpoint that answers several methods has one
/// `operationId`, and a document may use each only once, so later uses get
/// the method (`getSessionPost`) and then a number.
fn operation_id(openapi: &Value, method: &str, used: &mut HashSet<String>) -> Option<String> {
	let id = openapi.get("operationId").and_then(Value::as_str).filter(|id| !id.is_empty())?;
	if used.insert(id.to_string()) {
		return Some(id.to_string());
	}
	let suffix = capitalize(&method.to_lowercase());
	let mut candidate = format!("{id}{suffix}");
	let mut duplicate = 2;
	while !used.insert(candidate.clone()) {
		candidate = format!("{id}{suffix}{duplicate}");
		duplicate += 1;
	}
	Some(candidate)
}

/// Whose endpoint an operation documents.
enum Owner<'a> {
	/// The server's own: tagged `Default`, a writing method always has a
	/// request body, and two of them take the user's input fields.
	Core { user_fields: &'a IndexMap<String, FieldAttribute> },
	/// A plugin's: tagged with the plugin's name unless it names its tags.
	Plugin { id: &'a str },
}

/// Adds `endpoint`'s operations to `paths`.
fn document(auth: &AuthContext, endpoint: &Endpoint, owner: &Owner, paths: &mut Map<String, Value>, used: &mut HashSet<String>) {
	if endpoint.path.is_empty() || endpoint.server_only || auth.options.disabled_paths.iter().any(|p| p == endpoint.path.as_ref()) {
		return;
	}
	let Documented { openapi, body, query } = Documented::of(endpoint);
	let mut params = parameters(&openapi, query.as_ref());
	let in_path = path_parameters(&endpoint.path, &params);
	params.extend(in_path);
	let documented_tags = openapi.get("tags").and_then(Value::as_array);
	let tags: Vec<Value> = match owner {
		Owner::Core { .. } => std::iter::once(json!("Default")).chain(documented_tags.into_iter().flatten().cloned()).collect(),
		Owner::Plugin { id } => documented_tags.cloned().unwrap_or_else(|| vec![json!(capitalize(id))]),
	};

	// Upstream writes the reading methods first; an `operationId` used
	// twice goes to them.
	let reads = endpoint.methods.iter().filter(|m| matches!(**m, "GET" | "DELETE"));
	let writes = endpoint.methods.iter().filter(|m| matches!(**m, "POST" | "PATCH" | "PUT"));
	for method in reads.chain(writes) {
		let mut operation = Map::new();
		operation.insert("tags".into(), Value::Array(tags.clone()));
		if let Some(description) = openapi.get("description").filter(|d| !d.is_null()) {
			operation.insert("description".into(), description.clone());
		}
		if let Some(id) = operation_id(&openapi, method, used) {
			operation.insert("operationId".into(), json!(id));
		}
		operation.insert("security".into(), json!([{ "bearerAuth": [] }]));
		operation.insert("parameters".into(), Value::Array(params.clone()));
		if matches!(*method, "POST" | "PATCH" | "PUT") {
			let documented = request_body(&openapi, body.as_ref());
			let request_body = match owner {
				Owner::Core { user_fields } => Some(
					with_user_input_fields(&endpoint.path, documented, user_fields)
						.unwrap_or_else(|| json!({ "content": { "application/json": { "schema": { "type": "object", "properties": {} } } } })),
				),
				Owner::Plugin { .. } => documented,
			};
			if let Some(request_body) = request_body {
				operation.insert("requestBody".into(), request_body);
			}
		}
		operation.insert("responses".into(), responses(&openapi));
		let item = paths.entry(openapi_path(&endpoint.path)).or_insert_with(|| json!({}));
		item[method.to_lowercase()] = Value::Object(operation);
	}
}

/// `generator`.
pub fn generate(auth: &AuthContext) -> Value {
	let core = crate::api::routes::core_endpoints();
	let user_fields = auth.schema.input_fields("user");
	let mut paths = Map::new();
	let mut used = HashSet::new();
	for endpoint in &core {
		document(auth, endpoint, &Owner::Core { user_fields: &user_fields }, &mut paths, &mut used);
	}
	for plugin in auth.plugins.iter().filter(|p| p.id() != super::ID) {
		let owner = Owner::Plugin { id: plugin.id() };
		for endpoint in plugin.endpoints().iter().filter(|e| !core.iter().any(|c| c.key == e.key)) {
			document(auth, endpoint, &owner, &mut paths, &mut used);
		}
	}

	let mut components = Map::new();
	components.insert("schemas".into(), Value::Object(models(auth)));
	components.insert(
		"securitySchemes".into(),
		json!({
			"apiKeyCookie": { "type": "apiKey", "in": "cookie", "name": "apiKeyCookie", "description": "API Key authentication via cookie" },
			"bearerAuth": { "type": "http", "scheme": "bearer", "description": "Bearer token authentication" },
		}),
	);
	json!({
		"openapi": "3.1.1",
		"info": { "title": "Better Auth", "description": "API Reference for your Better Auth Instance", "version": "1.1.0" },
		"components": components,
		"security": [{ "apiKeyCookie": [], "bearerAuth": [] }],
		"servers": [{ "url": auth.base_url }],
		"tags": [{
			"name": "Default",
			"description": "Default endpoints that are included with Better Auth by default. These endpoints are not part of any plugin.",
		}],
		"paths": paths,
	})
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::validation::{self as v, Schema};

	fn doc(json: Value) -> SchemaDoc {
		serde_json::from_value(json).unwrap()
	}

	fn schema(s: Schema) -> Value {
		to_schema(&SchemaDoc::from(&s))
	}

	/// `z.object({ email: z.string() }).nullable().and(z.object({ otp: z.string() }).nullable())`.
	#[test]
	fn an_intersection_of_nullable_objects_is_one_nullable_object() {
		let side = |key: &str| json!({ "type": "nullable", "innerType": { "type": "object", "shape": [[key, { "type": "string" }]] } });
		let body = doc(json!({ "type": "intersection", "left": side("email"), "right": side("otp") }));
		assert_eq!(
			to_schema(&body),
			json!({
				"type": ["object", "null"],
				"properties": { "email": { "type": "string" }, "otp": { "type": "string" } },
				"required": ["email", "otp"],
			})
		);
		assert!(!accepts_undefined(&body));
	}

	/// An object and a record merge, keeping the record's key schema; a
	/// loose object is that intersection with any key and value.
	#[test]
	fn an_object_and_a_record_merge_into_one_object() {
		let body = doc(json!({
			"type": "intersection",
			"left": { "type": "object", "shape": [["knownField", { "type": "string" }]] },
			"right": {
				"type": "record",
				"keyType": { "type": "string", "minLength": 2, "description": "Custom field names must be at least two characters" },
				"valueType": { "type": "boolean" },
			},
		}));
		assert_eq!(
			to_schema(&body),
			json!({
				"type": "object",
				"properties": { "knownField": { "type": "string" } },
				"required": ["knownField"],
				"additionalProperties": { "type": "boolean" },
				"propertyNames": { "type": "string", "minLength": 2, "description": "Custom field names must be at least two characters" },
			})
		);
		assert_eq!(
			schema(v::loose(vec![("email", v::string()), ("name", v::optional(v::string()))])),
			json!({
				"type": "object",
				"properties": { "email": { "type": "string" }, "name": { "type": "string" } },
				"required": ["email"],
				"additionalProperties": {},
				"propertyNames": { "type": "string" },
			})
		);
	}

	/// An object and a union cannot merge: `allOf`.
	#[test]
	fn an_intersection_with_a_union_is_all_of() {
		let object = |key: &str, optin: Option<&str>| json!({ "type": "object", "shape": [[key, { "type": "string", "optin": optin }]] });
		let body = doc(json!({
			"type": "intersection",
			"left": { "type": "object", "shape": [["organizationId", { "type": "optional", "optin": "optional", "innerType": { "type": "string" } }]] },
			"right": { "type": "union", "options": [object("roleName", None), object("roleId", None)] },
		}));
		assert_eq!(
			to_schema(&body),
			json!({ "allOf": [
				{ "type": "object", "properties": { "organizationId": { "type": "string" } } },
				{ "anyOf": [
					{ "type": "object", "properties": { "roleName": { "type": "string" } }, "required": ["roleName"] },
					{ "type": "object", "properties": { "roleId": { "type": "string" } }, "required": ["roleId"] },
				] },
			] })
		);
	}

	/// The wrapper cases of upstream's "should compute required fields
	/// through Zod wrapper schemas".
	#[test]
	fn required_keys_follow_zods_input_optionality() {
		let string = || json!({ "type": "string" });
		let optional = || json!({ "type": "optional", "optin": "optional", "innerType": string() });
		let body = doc(json!({ "type": "object", "shape": [
			["optionalNullable", { "type": "nullable", "optin": "optional", "innerType": optional() }],
			["nullableDefault", { "type": "nullable", "optin": "defaulted", "innerType": { "type": "default", "optin": "defaulted", "innerType": string() } }],
			["prefaulted", { "type": "prefault", "optin": "optional", "innerType": string() }],
			["nonOptional", { "type": "nonoptional", "innerType": optional() }],
			["unionOptional", { "type": "union", "options": [string(), { "type": "undefined" }] }],
			["unknownPayload", { "type": "unknown" }],
			["undefinedPayload", { "type": "undefined" }],
			["caughtPayload", { "type": "catch", "optin": "optional", "innerType": string() }],
			["caughtOptional", { "type": "catch", "optin": "optional", "innerType": optional() }],
			["preprocessedOptional", { "type": "pipe", "in": { "type": "transform" }, "out": optional() }],
			["intersectionOptional", { "type": "intersection", "left": optional(), "right": optional() }],
		] }));
		let out = to_schema(&body);
		assert_eq!(
			out["required"],
			json!(["nonOptional", "unionOptional", "unknownPayload", "undefinedPayload", "caughtPayload", "intersectionOptional"])
		);
		assert_eq!(out["properties"]["optionalNullable"], json!({ "type": ["string", "null"] }));
		assert_eq!(out["properties"]["nullableDefault"], json!({ "type": ["string", "null"] }));
		assert_eq!(out["properties"]["unionOptional"], json!({ "type": "string" }));
		assert_eq!(out["properties"]["unknownPayload"], json!({}));
		assert_eq!(out["properties"]["preprocessedOptional"], json!({ "type": "string" }));
		assert_eq!(out["properties"]["intersectionOptional"], json!({ "allOf": [{ "type": "string" }, { "type": "string" }] }));
		assert!(!accepts_undefined(&body));
	}

	/// A body wrapped in a default may be left out, and the default is not
	/// documented (it may be a factory).
	#[test]
	fn a_defaulted_body_is_optional() {
		let body = doc(
			json!({ "type": "default", "optin": "defaulted", "innerType": { "type": "object", "shape": [["rememberMe", { "type": "boolean" }]] } }),
		);
		assert!(accepts_undefined(&body));
		assert_eq!(to_schema(&body), json!({ "type": "object", "properties": { "rememberMe": { "type": "boolean" } }, "required": ["rememberMe"] }));
	}

	#[test]
	fn query_parameters_come_from_the_query_object_even_when_optional() {
		let query = SchemaDoc::from(&v::optional(v::object(vec![
			("direct", Schema::String { min: Some(3), max: None, format: None }),
			("bounded", v::optional(Schema::String { min: Some(6), max: Some(12), format: None })),
		])));
		assert_eq!(
			parameters(&Value::Null, Some(&query)),
			vec![
				json!({ "name": "direct", "in": "query", "schema": { "type": "string", "minLength": 3 } }),
				json!({ "name": "bounded", "in": "query", "schema": { "type": "string", "minLength": 6, "maxLength": 12 } }),
			]
		);
		// Documented parameters replace them, even an empty list.
		assert!(parameters(&json!({ "parameters": [] }), Some(&query)).is_empty());
	}

	#[test]
	fn a_path_segment_is_a_parameter_unless_documented() {
		let id = json!({ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } });
		assert_eq!(path_parameters("/callback/:id", &[]), vec![id.clone()]);
		assert!(path_parameters("/callback/:id", &[id]).is_empty());
		assert_eq!(openapi_path("/reset-password/:token"), "/reset-password/{token}");
	}

	#[test]
	fn an_operation_id_is_used_once() {
		let openapi = json!({ "operationId": "getSession" });
		let mut used = HashSet::new();
		assert_eq!(operation_id(&openapi, "GET", &mut used).as_deref(), Some("getSession"));
		assert_eq!(operation_id(&openapi, "POST", &mut used).as_deref(), Some("getSessionPost"));
		assert_eq!(operation_id(&openapi, "POST", &mut used).as_deref(), Some("getSessionPost2"));
		assert_eq!(operation_id(&json!({}), "POST", &mut used), None);
	}

	#[test]
	fn user_input_fields_join_the_sign_up_and_update_bodies() {
		let field = |json: Value| serde_json::from_value::<FieldAttribute>(json).unwrap();
		let fields = IndexMap::from([
			("role".to_string(), field(json!({ "type": "string", "required": true, "defaultValue": "user" }))),
			("nickname".to_string(), field(json!({ "type": "string", "required": true }))),
			("metadata".to_string(), field(json!({ "type": "json" }))),
			("internal".to_string(), field(json!({ "type": "string", "input": false }))),
		]);
		let body = || {
			Some(
				json!({ "content": { "application/json": { "schema": { "type": "object", "properties": { "name": { "type": "string" } }, "required": ["name"] } } } }),
			)
		};
		let schema = |path: &str| with_user_input_fields(path, body(), &fields).unwrap()["content"]["application/json"]["schema"].clone();

		let sign_up = schema("/sign-up/email");
		assert_eq!(
			sign_up["properties"],
			json!({ "name": { "type": "string" }, "role": { "type": "string", "default": "user" }, "nickname": { "type": "string" }, "metadata": {} })
		);
		assert_eq!(sign_up["required"], json!(["name", "nickname"]));
		assert_eq!(schema("/update-user")["required"], json!(["name"]));
		assert_eq!(with_user_input_fields("/sign-in/email", body(), &fields), body());
	}
}
