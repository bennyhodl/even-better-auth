//! The tables better-auth stores, `getAuthTables` upstream, plus the
//! per-model field views used to filter input and output.

use indexmap::IndexMap;
use serde_json::{Value, json};

use super::Record;
use crate::callback::Callback;
use crate::error::{ApiError, Result, codes};
use crate::options::{DefaultValue, FieldAttribute, FieldReference, FieldType, Options, TableOptions};
use crate::runtime::boxed;
use crate::time;

#[derive(Debug, Clone)]
pub struct Table {
	/// The name the table is stored under.
	pub model_name: String,
	pub fields: IndexMap<String, FieldAttribute>,
	pub order: u32,
	/// A plugin table whose storage the plugin manages (`disableMigration`):
	/// neither migrated nor checked.
	pub disable_migrations: bool,
	/// Table-level indexes plugins declare.
	pub indexes: Vec<crate::db::indexes::TableIndex>,
}

impl Table {
	pub fn field(&self, name: &str) -> Option<&FieldAttribute> {
		self.fields.get(name)
	}
	/// The stored column name for a logical field.
	pub fn column(&self, field: &str) -> String {
		self.fields
			.get(field)
			.and_then(|f| f.field_name.clone())
			.unwrap_or_else(|| field.to_string())
	}
}

/// All tables, keyed by schema key (`user`, `session`, ...).
#[derive(Debug, Clone, Default)]
pub struct Schema {
	pub tables: IndexMap<String, Table>,
	/// Additional user/session/account fields, for input parsing.
	additional: IndexMap<String, IndexMap<String, FieldAttribute>>,
}

fn now_default() -> Option<DefaultValue> {
	Some(DefaultValue::Fn(Callback::new(|_| boxed(async { Ok(Value::String(time::now_iso())) }))))
}

fn field(kind: &str, required: bool) -> FieldAttribute {
	FieldAttribute { kind: FieldType::named(kind), required: Some(required), ..Default::default() }
}

fn named(mut f: FieldAttribute, table: &TableOptions, key: &str) -> FieldAttribute {
	f.field_name = Some(table.fields.get(key).cloned().unwrap_or_else(|| key.to_string()));
	f
}

/// Plugins' `schema`, merged in plugin order: fields accumulate, the last
/// `modelName` wins.
fn plugin_schema(options: &Options) -> IndexMap<String, crate::options::PluginTable> {
	let mut out: IndexMap<String, crate::options::PluginTable> = IndexMap::new();
	for p in &options.plugins {
		for (key, t) in &p.schema {
			let entry = out.entry(key.clone()).or_default();
			entry.fields.extend(t.fields.clone());
			entry.model_name = t.model_name.clone().or_else(|| Some(key.clone()));
			entry.disable_migration = t.disable_migration;
			// `mergeTableIndexes`: identical declarations count once.
			for index in &t.indexes {
				if !entry.indexes.contains(index) {
					entry.indexes.push(index.clone());
				}
			}
		}
	}
	out
}

fn user_ref() -> Option<FieldReference> {
	Some(FieldReference { model: "user".into(), field: "id".into(), on_delete: Some("cascade".into()) })
}

impl Schema {
	pub fn from_options(options: &Options) -> Schema {
		let mut tables = IndexMap::new();
		let plugin_tables = plugin_schema(options);
		let plugin_fields = |model: &str| plugin_tables.get(model).map(|t| t.fields.clone()).unwrap_or_default();
		let plugin_indexes = |model: &str| plugin_tables.get(model).map(|t| t.indexes.clone()).unwrap_or_default();

		let u = &options.user.table;
		let mut user = IndexMap::new();
		user.insert("name".into(), named(FieldAttribute { sortable: true, ..field("string", true) }, u, "name"));
		user.insert(
			"email".into(),
			named(FieldAttribute { unique: true, sortable: true, ..field("string", true) }, u, "email"),
		);
		user.insert(
			"emailVerified".into(),
			named(
				FieldAttribute {
					default_value: Some(DefaultValue::Value(json!(false))),
					input: Some(false),
					..field("boolean", true)
				},
				u,
				"emailVerified",
			),
		);
		user.insert("image".into(), named(field("string", false), u, "image"));
		user.insert(
			"createdAt".into(),
			named(FieldAttribute { default_value: now_default(), ..field("date", true) }, u, "createdAt"),
		);
		user.insert(
			"updatedAt".into(),
			named(
				FieldAttribute { default_value: now_default(), on_update: now_callback(), ..field("date", true) },
				u,
				"updatedAt",
			),
		);
		user.extend(plugin_fields("user"));
		user.extend(u.additional_fields.clone());
		tables.insert(
			"user".into(),
			Table { model_name: u.model_name.clone().unwrap_or_else(|| "user".into()), fields: user, order: 1, disable_migrations: false, indexes: plugin_indexes("user") },
		);

		if options.secondary_storage.is_none() || options.session.store_session_in_database {
			let s = &options.session.table;
			let mut session = IndexMap::new();
			session.insert("expiresAt".into(), named(field("date", true), s, "expiresAt"));
			session.insert(
				"token".into(),
				named(FieldAttribute { unique: true, ..field("string", true) }, s, "token"),
			);
			session.insert(
				"createdAt".into(),
				named(FieldAttribute { default_value: now_default(), ..field("date", true) }, s, "createdAt"),
			);
			session.insert(
				"updatedAt".into(),
				named(FieldAttribute { on_update: now_callback(), ..field("date", true) }, s, "updatedAt"),
			);
			session.insert("ipAddress".into(), named(field("string", false), s, "ipAddress"));
			session.insert("userAgent".into(), named(field("string", false), s, "userAgent"));
			session.insert(
				"userId".into(),
				named(FieldAttribute { references: user_ref(), index: true, ..field("string", true) }, s, "userId"),
			);
			session.extend(plugin_fields("session"));
			session.extend(s.additional_fields.clone());
			tables.insert(
				"session".into(),
				Table { model_name: s.model_name.clone().unwrap_or_else(|| "session".into()), fields: session, order: 2, disable_migrations: false, indexes: plugin_indexes("session") },
			);
		}

		let a = &options.account.table;
		let mut account = IndexMap::new();
		account.insert("accountId".into(), named(field("string", true), a, "accountId"));
		account.insert("providerId".into(), named(field("string", true), a, "providerId"));
		account.insert(
			"userId".into(),
			named(FieldAttribute { references: user_ref(), index: true, ..field("string", true) }, a, "userId"),
		);
		for (key, kind) in [
			("accessToken", "string"),
			("refreshToken", "string"),
			("idToken", "string"),
			("accessTokenExpiresAt", "date"),
			("refreshTokenExpiresAt", "date"),
		] {
			account.insert(key.into(), named(FieldAttribute { returned: Some(false), ..field(kind, false) }, a, key));
		}
		account.insert("scope".into(), named(field("string", false), a, "scope"));
		account.insert(
			"password".into(),
			named(FieldAttribute { returned: Some(false), ..field("string", false) }, a, "password"),
		);
		account.insert(
			"createdAt".into(),
			named(FieldAttribute { default_value: now_default(), ..field("date", true) }, a, "createdAt"),
		);
		account.insert(
			"updatedAt".into(),
			named(FieldAttribute { on_update: now_callback(), ..field("date", true) }, a, "updatedAt"),
		);
		account.extend(plugin_fields("account"));
		account.extend(a.additional_fields.clone());
		tables.insert(
			"account".into(),
			Table { model_name: a.model_name.clone().unwrap_or_else(|| "account".into()), fields: account, order: 3, disable_migrations: false, indexes: plugin_indexes("account") },
		);

		if options.secondary_storage.is_none() || options.verification.store_in_database {
			let v = &options.verification.table;
			let mut verification = IndexMap::new();
			verification.insert(
				"identifier".into(),
				named(FieldAttribute { index: true, ..field("string", true) }, v, "identifier"),
			);
			verification.insert("value".into(), named(field("string", true), v, "value"));
			verification.insert("expiresAt".into(), named(field("date", true), v, "expiresAt"));
			verification.insert(
				"createdAt".into(),
				named(FieldAttribute { default_value: now_default(), ..field("date", true) }, v, "createdAt"),
			);
			verification.insert(
				"updatedAt".into(),
				named(
					FieldAttribute { default_value: now_default(), on_update: now_callback(), ..field("date", true) },
					v,
					"updatedAt",
				),
			);
			verification.extend(plugin_fields("verification"));
			verification.extend(v.additional_fields.clone());
			tables.insert(
				"verification".into(),
				Table {
					model_name: v.model_name.clone().unwrap_or_else(|| "verification".into()),
					fields: verification,
					order: 4,
					disable_migrations: false,
					indexes: plugin_indexes("verification"),
				},
			);
		}

		for (i, (key, t)) in plugin_tables.iter().enumerate() {
			if ["user", "session", "account", "verification"].contains(&key.as_str()) {
				continue;
			}
			let model_name = t.model_name.clone().unwrap_or_else(|| key.clone());
			tables.insert(
				key.clone(),
				Table { model_name, fields: t.fields.clone(), order: 10 + i as u32, disable_migrations: t.disable_migration, indexes: t.indexes.clone() },
			);
		}

		if options.rate_limit.storage.as_deref() == Some("database") {
			let r = &options.rate_limit;
			let col = |k: &str| r.fields.get(k).cloned().unwrap_or_else(|| k.to_string());
			let mut rate = IndexMap::new();
			rate.insert(
				"key".into(),
				FieldAttribute { unique: true, field_name: Some(col("key")), ..field("string", true) },
			);
			rate.insert("count".into(), FieldAttribute { field_name: Some(col("count")), ..field("number", true) });
			rate.insert(
				"lastRequest".into(),
				FieldAttribute { bigint: true, field_name: Some(col("lastRequest")), ..field("number", true) },
			);
			tables.insert(
				"rateLimit".into(),
				Table {
					model_name: r.model_name.clone().unwrap_or_else(|| "rateLimit".into()),
					fields: rate,
					order: 5,
					disable_migrations: false,
					indexes: vec![],
				},
			);
		}

		// Input fields: additional fields, then plugin fields (`getFields`).
		let mut additional = IndexMap::new();
		for (model, own) in [
			("user", &options.user.table.additional_fields),
			("session", &options.session.table.additional_fields),
			("account", &options.account.table.additional_fields),
		] {
			let mut fields = own.clone();
			fields.extend(plugin_fields(model));
			additional.insert(model.to_string(), fields);
		}

		Schema { tables, additional }
	}

	pub fn table(&self, model: &str) -> Option<&Table> {
		self.tables.get(model)
	}

	/// The schema key for a model given by key or by stored model name.
	pub fn model_key<'a>(&'a self, model: &'a str) -> &'a str {
		if self.tables.contains_key(model) {
			return model;
		}
		self.tables
			.iter()
			.find(|(_, t)| t.model_name == model)
			.map(|(k, _)| k.as_str())
			.unwrap_or(model)
	}

	/// Fields a model accepts as input: its additional fields.
	pub fn input_fields(&self, model: &str) -> IndexMap<String, FieldAttribute> {
		self.additional.get(model).cloned().unwrap_or_default()
	}

	/// Fields a model returns: core fields plus additional fields.
	pub fn output_fields(&self, model: &str) -> IndexMap<String, FieldAttribute> {
		let mut fields = self.table(model).map(|t| t.fields.clone()).unwrap_or_default();
		fields.extend(self.input_fields(model));
		fields
	}

	/// Drops fields marked `returned: false`, `filterOutputFields` upstream.
	pub fn filter_output(&self, model: &str, record: &Record) -> Record {
		let fields = self.output_fields(model);
		record
			.iter()
			.filter(|(k, _)| fields.get(*k).and_then(|f| f.returned) != Some(false))
			.map(|(k, v)| (k.clone(), v.clone()))
			.collect()
	}

	/// `parseAccountOutput`: hides returned-false fields and every token.
	pub fn account_output(&self, record: &Record) -> Record {
		let mut out = self.filter_output("account", record);
		for k in ["accessToken", "refreshToken", "idToken", "accessTokenExpiresAt", "refreshTokenExpiresAt", "password"] {
			crate::db::take(&mut out, k);
		}
		out
	}

	/// Default values of the session's additional fields.
	pub async fn session_defaults(&self) -> Result<Record> {
		let mut out = Record::new();
		for (key, f) in self.input_fields("session") {
			if let Some(d) = &f.default_value {
				out.insert(key, default_of(d).await?);
			}
		}
		Ok(out)
	}

	/// `buildSyntheticUserOutput`: a user-shaped object for responses that
	/// must look like a fresh sign-up without creating one.
	pub async fn synthetic_user(&self, data: &Record) -> Result<Record> {
		let mut out = Record::new();
		for (key, f) in self.output_fields("user") {
			if f.returned == Some(false) {
				continue;
			}
			match data.get(&key) {
				Some(v) => {
					out.insert(key, v.clone());
				}
				None => {
					if let Some(d) = &f.default_value {
						out.insert(key, default_of(d).await?);
					} else if f.required != Some(true) {
						out.insert(key, Value::Null);
					}
				}
			}
		}
		if let Some(id) = data.get("id") {
			out.insert("id".into(), id.clone());
		}
		Ok(out)
	}
}

fn now_callback() -> Option<Callback> {
	Some(Callback::new(|_| boxed(async { Ok(Value::String(time::now_iso())) })))
}

pub async fn default_of(d: &DefaultValue) -> Result<Value> {
	match d {
		DefaultValue::Value(v) => Ok(v.clone()),
		DefaultValue::Fn(f) => f.call(vec![]).await,
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
	Create,
	Update,
}

/// `parseInputData`: keeps the schema's fields from `data`, applies
/// defaults, validators and input transforms, and rejects fields the client
/// may not set.
pub async fn parse_input(
	data: &Record,
	fields: &IndexMap<String, FieldAttribute>,
	action: Action,
) -> Result<Record> {
	let mut out = Record::new();
	for (key, f) in fields {
		if let Some(value) = data.get(key) {
			if f.input == Some(false) {
				if let Some(d) = &f.default_value
					&& action != Action::Update
				{
					// The raw default, not a call: upstream assigns it as-is.
					out.insert(key.clone(), match d {
						DefaultValue::Value(v) => v.clone(),
						DefaultValue::Fn(_) => default_of(d).await?,
					});
					continue;
				}
				if truthy(value) {
					return Err(ApiError::coded(
						"BAD_REQUEST",
						codes::FIELD_NOT_ALLOWED.code,
						format!("{key} is not allowed to be set"),
					)
					.into());
				}
				continue;
			}
			if let Some(validate) = &f.validator.input {
				// Returns `{ value }` or `{ issues: [{ message }] }`.
				let result = validate.call(vec![value.clone()]).await?;
				if let Some(issues) = result.get("issues").filter(|i| !i.is_null()) {
					let message = issues
						.get(0)
						.and_then(|i| i.get("message"))
						.and_then(Value::as_str)
						.unwrap_or("Validation Error");
					return Err(ApiError::coded("BAD_REQUEST", codes::VALIDATION_ERROR.code, message).into());
				}
				out.insert(key.clone(), result.get("value").cloned().unwrap_or(Value::Null));
				continue;
			}
			if let Some(transform) = &f.transform.input {
				out.insert(key.clone(), transform.call(vec![value.clone()]).await?);
				continue;
			}
			out.insert(key.clone(), value.clone());
			continue;
		}
		if action == Action::Create {
			if let Some(d) = &f.default_value {
				out.insert(key.clone(), default_of(d).await?);
				continue;
			}
			if f.required == Some(true) {
				return Err(ApiError::coded(
					"BAD_REQUEST",
					codes::MISSING_FIELD.code,
					format!("{key} is required"),
				)
				.into());
			}
		}
	}
	Ok(out)
}

/// JS truthiness.
pub fn truthy(v: &Value) -> bool {
	match v {
		Value::Null => false,
		Value::Bool(b) => *b,
		Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
		Value::String(s) => !s.is_empty(),
		Value::Array(_) | Value::Object(_) => true,
	}
}
