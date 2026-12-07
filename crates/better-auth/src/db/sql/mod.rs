//! A SQL [`Adapter`]: upstream's adapter factory (model and column names,
//! ids, defaults, value encoding) plus the Kysely adapter's queries, over a
//! small [`SqlExecutor`] that runs statements.
//!
//! Rows are stored the way the TypeScript Kysely adapter stores them, so a
//! Rust and a TypeScript server can share one database:
//!
//! - SQLite: dates as ISO-8601 text, booleans as 0/1, JSON and arrays as
//!   text;
//! - Postgres: `timestamptz`, `boolean`, `jsonb`;
//! - MySQL: `timestamp(3)`, `boolean`, `json`.

mod migrate;
#[cfg(any(feature = "sqlx-sqlite", feature = "sqlx-postgres", feature = "sqlx-mysql"))]
pub mod sqlx;

use std::sync::Arc;

use serde_json::{Map, Value, json};

use super::schema::{Schema, Table, default_of};
use super::schema_check;
use super::{Adapter, Connector, Direction, FindMany, Join, Operator, Record, TransactionWork, Where};
use crate::error::{Error, Result};
use crate::id::IdGenerator;
use crate::options::Options;
use crate::runtime::{BoxFuture, MaybeSend, MaybeSync};
use crate::time;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
	Sqlite,
	Postgres,
	Mysql,
}

/// A bound parameter.
#[derive(Debug, Clone, PartialEq)]
pub enum SqlValue {
	/// A null of the column's type (Postgres checks parameter types).
	Null(SqlType),
	Bool(bool),
	Int(i64),
	Float(f64),
	Text(String),
	/// A timestamp, as an ISO-8601 string.
	Timestamp(String),
	/// A JSON document.
	Json(Value),
	/// A Postgres `uuid`.
	Uuid(String),
}

/// A parameter's type, for typed nulls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlType {
	Bool,
	Int,
	Float,
	Text,
	Timestamp,
	Json,
	Uuid,
}

/// What a statement changed.
#[derive(Debug, Clone, Copy, Default)]
pub struct Executed {
	pub rows_affected: u64,
	/// The auto-increment id it assigned (MySQL).
	pub last_insert_id: Option<i64>,
}

/// Runs statements. Rows come back as column name to JSON value, with
/// timestamps as ISO strings and JSON columns as JSON.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait SqlExecutor: MaybeSend + MaybeSync {
	fn dialect(&self) -> Dialect;
	async fn fetch(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Map<String, Value>>>;
	async fn execute(&self, sql: &str, params: &[SqlValue]) -> Result<Executed>;
	/// Runs `work` against an executor bound to one transaction, committing
	/// when it succeeds and rolling back when it fails.
	async fn transaction(&self, work: ExecutorWork<'_>) -> Result<()>;
}

pub type ExecutorWork<'a> = Box<crate::dyn_send!(FnOnce(Arc<dyn SqlExecutor>) -> BoxFuture<'a, Result<()>> + 'a)>;

#[derive(Clone)]
pub struct SqlAdapter {
	exec: Arc<dyn SqlExecutor>,
	schema: Arc<Schema>,
	ids: IdGenerator,
	default_limit: i64,
	/// `advanced.database.validateSchema` is not `false`.
	validate: bool,
	/// The schema check's verdict, `createSchemaCheck` upstream: callers
	/// share one lookup; a mismatch is kept until [`migrate`](Self::migrate),
	/// a failure to reach the database is not.
	verdict: Arc<futures::lock::Mutex<Option<Vec<schema_check::SchemaFinding>>>>,
	/// Postgres: each column's type (`udt_name`) by table, read once. The
	/// types of parameters follow the columns, since Postgres won't take a
	/// `text` parameter for a `uuid` column (node-postgres sends parameters
	/// untyped, so upstream never meets this).
	column_types: Arc<std::sync::RwLock<Option<Arc<ColumnTypes>>>>,
}

type ColumnTypes = std::collections::HashMap<String, std::collections::HashMap<String, String>>;

impl SqlAdapter {
	/// An adapter for the tables `options` describes.
	pub fn new(exec: Arc<dyn SqlExecutor>, options: &Options) -> Self {
		SqlAdapter {
			exec,
			schema: Arc::new(Schema::from_options(options)),
			ids: IdGenerator::new(options),
			default_limit: options.advanced.database.default_find_many_limit.unwrap_or(100),
			validate: options.advanced.database.validate_schema != Some(false),
			verdict: Default::default(),
			column_types: Default::default(),
		}
	}

	/// Reads the Postgres column types, once. Other dialects take any
	/// parameter type.
	async fn load_column_types(&self) -> Result<()> {
		if self.dialect() != Dialect::Postgres || self.column_types.read().unwrap().is_some() {
			return Ok(());
		}
		let rows = self
			.exec
			.fetch("select table_name, column_name, udt_name from information_schema.columns where table_schema = current_schema()", &[])
			.await?;
		let mut types = ColumnTypes::new();
		for r in rows {
			let s = |k: &str| r.get(k).and_then(Value::as_str).map(String::from);
			if let (Some(t), Some(c), Some(ty)) = (s("table_name"), s("column_name"), s("udt_name")) {
				types.entry(t).or_default().insert(c, ty);
			}
		}
		*self.column_types.write().unwrap() = Some(Arc::new(types));
		Ok(())
	}

	/// The Postgres type of the column behind `field` of `table`, when known.
	fn stored_type(&self, table: &Table, field: &str) -> Option<String> {
		let column = if field == "id" { "id".to_string() } else { table.column(field) };
		let types = self.column_types.read().unwrap();
		types.as_ref()?.get(&table.model_name)?.get(&column).cloned()
	}

	/// Whether the database stores `field` of `table` as a `uuid`.
	fn is_uuid_column(&self, table: &Table, field: &str) -> bool {
		self.stored_type(table, field).as_deref() == Some("uuid")
	}

	/// Whether the database stores `field` as `json`/`jsonb` though the schema
	/// declares it otherwise (a `string` holding JSON, as upstream's
	/// `metadata` fields do).
	fn is_json_column(&self, table: &Table, field: &str) -> bool {
		matches!(self.stored_type(table, field).as_deref(), Some("json" | "jsonb"))
	}

	fn dialect(&self) -> Dialect {
		self.exec.dialect()
	}

	fn table(&self, model: &str) -> Result<(&str, &Table)> {
		let key = self.schema.model_key(model);
		self.schema
			.tables
			.get_key_value(key)
			.map(|(k, t)| (k.as_str(), t))
			.ok_or_else(|| Error::internal(format!("Model \"{model}\" not found in schema")))
	}

	fn q(&self, ident: &str) -> String {
		quote(self.dialect(), ident)
	}

	fn column(&self, table: &Table, field: &str) -> String {
		self.q(&if field == "id" { "id".into() } else { table.column(field) })
	}

	fn placeholder(&self, n: usize) -> String {
		match self.dialect() {
			Dialect::Postgres => format!("${n}"),
			_ => "?".into(),
		}
	}

	fn returning(&self) -> &'static str {
		match self.dialect() {
			Dialect::Mysql => "",
			_ => " returning *",
		}
	}

	/// Whether `field` holds a record id (the primary key or a reference to
	/// one), which `generateId: "serial" | "uuid"` store as numbers or uuids.
	fn is_id(table: &Table, field: &str) -> bool {
		field == "id" || table.field(field).and_then(|f| f.references.as_ref()).is_some_and(|r| r.field == "id")
	}

	/// The parameter type of `field` of `table`.
	fn sql_type(&self, table: &Table, field: &str) -> SqlType {
		let d = self.dialect();
		if self.is_uuid_column(table, field) {
			return SqlType::Uuid;
		}
		if self.is_json_column(table, field) {
			return SqlType::Json;
		}
		if Self::is_id(table, field) {
			return match (&self.ids, d) {
				(IdGenerator::Database, _) => SqlType::Int,
				(IdGenerator::Uuid, Dialect::Postgres) => SqlType::Uuid,
				_ => SqlType::Text,
			};
		}
		let Some(k) = table.field(field).map(|a| &a.kind) else { return SqlType::Text };
		match () {
			_ if k.is("date") && d != Dialect::Sqlite => SqlType::Timestamp,
			_ if k.is("boolean") => {
				if d == Dialect::Sqlite {
					SqlType::Int
				} else {
					SqlType::Bool
				}
			}
			_ if (k.is("json") || k.is("string[]") || k.is("number[]")) && d != Dialect::Sqlite => SqlType::Json,
			_ if k.is("number") => SqlType::Int,
			_ => SqlType::Text,
		}
	}

	/// Encodes a logical value for storage in `field` of `table`.
	fn encode(&self, table: &Table, field: &str, v: &Value) -> SqlValue {
		let d = self.dialect();
		if v.is_null() {
			return SqlValue::Null(self.sql_type(table, field));
		}
		if self.is_uuid_column(table, field) {
			return SqlValue::Uuid(plain(v));
		}
		if self.is_json_column(table, field) {
			// A string holding JSON is the document; any other string is a
			// JSON string.
			return SqlValue::Json(match v {
				Value::String(s) => serde_json::from_str(s).unwrap_or_else(|_| v.clone()),
				other => other.clone(),
			});
		}
		if Self::is_id(table, field) {
			match (&self.ids, d) {
				(IdGenerator::Database, _) => {
					let n = v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok()));
					return n.map(SqlValue::Int).unwrap_or_else(|| SqlValue::Text(plain(v)));
				}
				(IdGenerator::Uuid, Dialect::Postgres) => return SqlValue::Uuid(plain(v)),
				_ => return SqlValue::Text(plain(v)),
			}
		}
		let Some(attr) = table.field(field) else { return untyped(d, v) };
		let k = &attr.kind;
		if k.is("date") {
			let iso = time::normalize(v).unwrap_or_else(|| plain(v));
			return if d == Dialect::Sqlite { SqlValue::Text(iso) } else { SqlValue::Timestamp(iso) };
		}
		if k.is("boolean") {
			let b = super::schema::truthy(v);
			return if d == Dialect::Sqlite { SqlValue::Int(i64::from(b)) } else { SqlValue::Bool(b) };
		}
		if k.is("json") || k.is("string[]") || k.is("number[]") {
			let doc = match v {
				Value::String(s) => serde_json::from_str(s).unwrap_or_else(|_| v.clone()),
				_ => v.clone(),
			};
			return match d {
				Dialect::Sqlite => SqlValue::Text(doc.to_string()),
				_ => SqlValue::Json(doc),
			};
		}
		if k.is("number") {
			if let Some(n) = v.as_i64() {
				return SqlValue::Int(n);
			}
			if let Some(f) = v.as_f64().or_else(|| v.as_str().and_then(|s| s.parse().ok())) {
				return SqlValue::Float(f);
			}
		}
		untyped(d, v)
	}

	/// Decodes a stored row into a record keyed by logical field.
	fn decode(&self, table: &Table, mut row: Map<String, Value>) -> Record {
		let mut out = Record::new();
		if let Some(id) = crate::db::take(&mut row, "id") {
			out.insert("id".into(), id_out(id));
		}
		for (field, attr) in &table.fields {
			let Some(v) = crate::db::take(&mut row, &table.column(field)) else { continue };
			let k = &attr.kind;
			let decoded = match v {
				Value::Null => Value::Null,
				v if Self::is_id(table, field) => id_out(v),
				v if k.is("date") => time::normalize(&v).map(Value::String).unwrap_or(v),
				Value::Number(n) if k.is("boolean") => Value::Bool(n.as_i64() == Some(1)),
				Value::String(s) if k.is("json") || k.is("string[]") || k.is("number[]") => serde_json::from_str(&s).unwrap_or(Value::String(s)),
				Value::String(s) if k.is("number") => {
					s.parse::<f64>().ok().and_then(serde_json::Number::from_f64).map(Value::Number).unwrap_or(Value::String(s))
				}
				v => v,
			};
			out.insert(field.clone(), decoded);
		}
		out
	}

	/// ` where ...` for `where`, the ANDs grouped before the ORs as the
	/// Kysely adapter does: `(a and b) and (c or d)`.
	fn where_sql(&self, table: &Table, r#where: &[Where], params: &mut Vec<SqlValue>) -> String {
		let mut and = vec![];
		let mut or = vec![];
		for w in r#where {
			let expr = self.condition(table, w, params);
			match w.connector {
				Connector::Or => or.push(expr),
				Connector::And => and.push(expr),
			}
		}
		let mut parts = vec![];
		if !and.is_empty() {
			parts.push(format!("({})", and.join(" and ")));
		}
		if !or.is_empty() {
			parts.push(format!("({})", or.join(" or ")));
		}
		if parts.is_empty() { String::new() } else { format!(" where {}", parts.join(" and ")) }
	}

	fn condition(&self, table: &Table, w: &Where, params: &mut Vec<SqlValue>) -> String {
		let col = self.column(table, &w.field);
		let insensitive = w.mode.as_deref() == Some("insensitive") && !Self::is_id(table, &w.field);
		let lhs = if insensitive { format!("lower({col})") } else { col.clone() };
		// A pattern is text; a uuid column is matched as its text.
		let like_lhs = if self.is_uuid_column(table, &w.field) { format!("{col}::text") } else { lhs.clone() };
		let lower = |v: &Value| match v {
			Value::String(s) if insensitive => Value::String(s.to_lowercase()),
			_ => v.clone(),
		};
		let mut bind = |v: &Value, params: &mut Vec<SqlValue>| {
			params.push(self.encode(table, &w.field, &lower(v)));
			self.placeholder(params.len())
		};
		let cmp = |op: &str, params: &mut Vec<SqlValue>, bind: &mut dyn FnMut(&Value, &mut Vec<SqlValue>) -> String| {
			format!("{lhs} {op} {}", bind(&w.value, params))
		};
		match w.operator {
			Operator::Eq if w.value.is_null() => format!("{col} is null"),
			Operator::Ne if w.value.is_null() => format!("{col} is not null"),
			Operator::Eq => cmp("=", params, &mut bind),
			Operator::Ne => cmp("<>", params, &mut bind),
			Operator::Lt => cmp("<", params, &mut bind),
			Operator::Lte => cmp("<=", params, &mut bind),
			Operator::Gt => cmp(">", params, &mut bind),
			Operator::Gte => cmp(">=", params, &mut bind),
			Operator::In | Operator::NotIn => {
				let items = match &w.value {
					Value::Array(a) => a.clone(),
					other => vec![other.clone()],
				};
				let not = w.operator == Operator::NotIn;
				if items.is_empty() {
					return if not { "1 = 1".into() } else { "1 = 0".into() };
				}
				let ph: Vec<String> = items.iter().map(|v| bind(v, params)).collect();
				format!("{lhs} {}in ({})", if not { "not " } else { "" }, ph.join(", "))
			}
			Operator::Contains | Operator::StartsWith | Operator::EndsWith => {
				let s = plain(&lower(&w.value));
				let pattern = match w.operator {
					Operator::Contains => format!("%{s}%"),
					Operator::StartsWith => format!("{s}%"),
					_ => format!("%{s}"),
				};
				params.push(SqlValue::Text(pattern));
				format!("{like_lhs} like {}", self.placeholder(params.len()))
			}
		}
	}

	async fn select(&self, model: &str, q: &FindMany) -> Result<Vec<Record>> {
		let (_, table) = self.table(model)?;
		let mut params = vec![];
		let mut sql = format!("select * from {}", self.q(&table.model_name));
		sql.push_str(&self.where_sql(table, &q.r#where, &mut params));
		if let Some(s) = &q.sort_by {
			let dir = if s.direction == Direction::Desc { "desc" } else { "asc" };
			sql.push_str(&format!(" order by {} {dir}", self.column(table, &s.field)));
		}
		sql.push_str(&format!(" limit {}", q.limit.unwrap_or(self.default_limit)));
		if let Some(o) = q.offset.filter(|o| *o > 0) {
			sql.push_str(&format!(" offset {o}"));
		}
		let rows = self.exec.fetch(&sql, &params).await?;
		Ok(rows.into_iter().map(|r| self.decode(table, r)).collect())
	}

	async fn by_id(&self, model: &str, id: Value) -> Result<Option<Record>> {
		let q = FindMany { model: model.into(), r#where: vec![Where::eq("id", id)], limit: Some(1), ..Default::default() };
		Ok(self.select(model, &q).await?.into_iter().next())
	}

	/// Loads `join` relations into `rows` of `model`, one query per row and
	/// relation, the way the adapter factory's fallback join does.
	async fn join(&self, model: &str, rows: &mut [Record], join: Option<&Join>) -> Result<()> {
		let Some(join) = join else { return Ok(()) };
		let (model_key, table) = self.table(model)?;
		for (name, cfg) in join {
			if cfg == &Value::Bool(false) {
				continue;
			}
			let (join_key, join_table) = self.table(name)?;
			let refers_to = |t: &Table, target: &str| {
				t.fields
					.iter()
					.find(|(_, f)| f.references.as_ref().is_some_and(|r| self.schema.model_key(&r.model) == target))
					.map(|(k, f)| (k.clone(), f.unique))
			};
			// One-to-one: our field references the joined model.
			if let Some((field, _)) = refers_to(table, join_key) {
				for row in rows.iter_mut() {
					let found = match row.get(&field).cloned() {
						Some(id) if !id.is_null() => self.by_id(join_key, id).await?,
						_ => None,
					};
					row.insert(name.clone(), found.map(Value::Object).unwrap_or(Value::Null));
				}
				continue;
			}
			// One-to-many: the joined model references us.
			let Some((field, unique)) = refers_to(join_table, model_key) else { continue };
			let limit = if unique { 1 } else { cfg.get("limit").and_then(Value::as_i64).unwrap_or(self.default_limit) };
			for row in rows.iter_mut() {
				let id = row.get("id").cloned().unwrap_or(Value::Null);
				let q = FindMany { model: join_key.into(), r#where: vec![Where::eq(&field, id)], limit: Some(limit), ..Default::default() };
				let found = self.select(join_key, &q).await?.into_iter().map(Value::Object);
				let value = if unique { found.into_iter().next().unwrap_or(Value::Null) } else { Value::Array(found.collect()) };
				row.insert(name.clone(), value);
			}
		}
		Ok(())
	}

	/// `set` assignments for an update, with `onUpdate` fields filled in.
	async fn assignments(&self, table: &Table, update: &Record, params: &mut Vec<SqlValue>) -> Result<Vec<String>> {
		let mut data = update.clone();
		for (field, attr) in &table.fields {
			if let (false, Some(f)) = (data.contains_key(field), &attr.on_update) {
				data.insert(field.clone(), f.call(vec![]).await?);
			}
		}
		let mut out = vec![];
		for (k, v) in &data {
			if k == "id" || table.field(k).is_none() {
				continue;
			}
			params.push(self.encode(table, k, v));
			out.push(format!("{} = {}", self.column(table, k), self.placeholder(params.len())));
		}
		Ok(out)
	}

	async fn first_id(&self, table: &Table, r#where: &[Where]) -> Result<Option<Value>> {
		let mut params = vec![];
		let w = self.where_sql(table, r#where, &mut params);
		let rows = self.exec.fetch(&format!("select id from {}{w} limit 1", self.q(&table.model_name)), &params).await?;
		Ok(rows.into_iter().next().and_then(|mut r| crate::db::take(&mut r, "id")).map(id_out))
	}

	/// Runs a statement ending in `returning *` (or, on MySQL, re-reads the
	/// row by `id`). `conditional` statements may match no row; MySQL then
	/// reports no affected rows.
	async fn write_returning(&self, model: &str, sql: String, params: Vec<SqlValue>, id: Option<Value>, conditional: bool) -> Result<Option<Record>> {
		let (_, table) = self.table(model)?;
		if self.dialect() != Dialect::Mysql {
			let rows = self.exec.fetch(&sql, &params).await?;
			return Ok(rows.into_iter().next().map(|r| self.decode(table, r)));
		}
		let done = self.exec.execute(&sql, &params).await?;
		if conditional && done.rows_affected == 0 {
			return Ok(None);
		}
		match id.or_else(|| done.last_insert_id.map(|n| json!(n.to_string()))) {
			Some(id) => self.by_id(model, id).await,
			None => Ok(None),
		}
	}
}

/// Quotes an identifier for `d`.
fn quote(d: Dialect, ident: &str) -> String {
	match d {
		Dialect::Mysql => format!("`{}`", ident.replace('`', "``")),
		_ => format!("\"{}\"", ident.replace('"', "\"\"")),
	}
}

/// A string without JSON quotes.
fn plain(v: &Value) -> String {
	v.as_str().map(String::from).unwrap_or_else(|| v.to_string())
}

/// Ids are strings in records, whatever the column type.
fn id_out(v: Value) -> Value {
	match v {
		Value::Number(n) => Value::String(n.to_string()),
		other => other,
	}
}

fn untyped(d: Dialect, v: &Value) -> SqlValue {
	match v {
		Value::Null => SqlValue::Null(SqlType::Text),
		Value::Bool(b) if d == Dialect::Sqlite => SqlValue::Int(i64::from(*b)),
		Value::Bool(b) => SqlValue::Bool(*b),
		Value::Number(n) => n.as_i64().map(SqlValue::Int).unwrap_or_else(|| SqlValue::Float(n.as_f64().unwrap_or(0.0))),
		Value::String(s) => SqlValue::Text(s.clone()),
		other => SqlValue::Text(other.to_string()),
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Adapter for SqlAdapter {
	fn id(&self) -> &str {
		"kysely"
	}

	fn validates_schema(&self) -> bool {
		self.validate
	}

	async fn migrate(&self) -> Result<()> {
		SqlAdapter::migrate(self).await
	}

	async fn check_schema(&self) -> Result<()> {
		if !self.validate {
			return Ok(());
		}
		let mut verdict = self.verdict.lock().await;
		if verdict.is_none() {
			*verdict = Some(self.find_schema_problems().await?);
		}
		match verdict.as_deref() {
			Some(findings) if !findings.is_empty() => Err(schema_check::mismatch_error(findings, schema_check::SchemaSource::Database)),
			_ => Ok(()),
		}
	}

	async fn create(&self, model: &str, data: Record, force_allow_id: bool) -> Result<Record> {
		self.load_column_types().await?;
		let (key, table) = self.table(model)?;
		let mut row = Record::new();
		match data.get("id").filter(|v| force_allow_id && !v.is_null()) {
			Some(id) => {
				row.insert("id".into(), id.clone());
			}
			None => {
				if let Some(id) = self.ids.generate(key, None).await? {
					row.insert("id".into(), json!(id));
				}
			}
		}
		for (field, attr) in &table.fields {
			match (data.get(field), &attr.default_value) {
				(Some(v), _) => {
					row.insert(field.clone(), v.clone());
				}
				(None, Some(d)) => {
					row.insert(field.clone(), default_of(d).await?);
				}
				(None, None) => {}
			}
		}
		let mut cols = vec![];
		let mut params = vec![];
		for (k, v) in &row {
			cols.push(self.column(table, k));
			params.push(self.encode(table, k, v));
		}
		let ph: Vec<String> = (1..=params.len()).map(|n| self.placeholder(n)).collect();
		let sql = format!("insert into {} ({}) values ({}){}", self.q(&table.model_name), cols.join(", "), ph.join(", "), self.returning());
		self.write_returning(model, sql, params, row.get("id").cloned(), false)
			.await?
			.ok_or_else(|| Error::internal(format!("Failed to create {model}")))
	}

	async fn find_one(&self, model: &str, r#where: &[Where], join: Option<&Join>) -> Result<Option<Record>> {
		self.load_column_types().await?;
		let q = FindMany { model: model.into(), r#where: r#where.to_vec(), limit: Some(1), ..Default::default() };
		let mut rows = self.select(model, &q).await?;
		self.join(model, &mut rows, join).await?;
		Ok(rows.into_iter().next())
	}

	async fn find_many(&self, q: FindMany) -> Result<Vec<Record>> {
		self.load_column_types().await?;
		let mut rows = self.select(&q.model, &q).await?;
		self.join(&q.model, &mut rows, q.join.as_ref()).await?;
		Ok(rows)
	}

	async fn count(&self, model: &str, r#where: &[Where]) -> Result<i64> {
		self.load_column_types().await?;
		let (_, table) = self.table(model)?;
		let mut params = vec![];
		let w = self.where_sql(table, r#where, &mut params);
		let rows = self.exec.fetch(&format!("select count(*) as count from {}{w}", self.q(&table.model_name)), &params).await?;
		let n = rows.first().and_then(|r| r.get("count"));
		Ok(n.and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))).unwrap_or(0))
	}

	async fn update(&self, model: &str, r#where: &[Where], update: Record) -> Result<Option<Record>> {
		self.load_column_types().await?;
		let (_, table) = self.table(model)?;
		let Some(id) = self.first_id(table, r#where).await? else { return Ok(None) };
		let mut params = vec![];
		let sets = self.assignments(table, &update, &mut params).await?;
		if sets.is_empty() {
			return self.by_id(model, id).await;
		}
		let w = self.where_sql(table, &[Where::eq("id", id.clone())], &mut params);
		let sql = format!("update {} set {}{w}{}", self.q(&table.model_name), sets.join(", "), self.returning());
		self.write_returning(model, sql, params, Some(id), false).await
	}

	async fn update_many(&self, model: &str, r#where: &[Where], update: Record) -> Result<i64> {
		self.load_column_types().await?;
		let (_, table) = self.table(model)?;
		let mut params = vec![];
		let sets = self.assignments(table, &update, &mut params).await?;
		if sets.is_empty() {
			return Ok(0);
		}
		let w = self.where_sql(table, r#where, &mut params);
		let done = self.exec.execute(&format!("update {} set {}{w}", self.q(&table.model_name), sets.join(", ")), &params).await?;
		Ok(done.rows_affected as i64)
	}

	async fn delete(&self, model: &str, r#where: &[Where]) -> Result<()> {
		self.load_column_types().await?;
		self.delete_many(model, r#where).await.map(|_| ())
	}

	async fn delete_many(&self, model: &str, r#where: &[Where]) -> Result<i64> {
		self.load_column_types().await?;
		let (_, table) = self.table(model)?;
		let mut params = vec![];
		let w = self.where_sql(table, r#where, &mut params);
		let done = self.exec.execute(&format!("delete from {}{w}", self.q(&table.model_name)), &params).await?;
		Ok(done.rows_affected as i64)
	}

	async fn consume_one(&self, model: &str, r#where: &[Where]) -> Result<Option<Record>> {
		self.load_column_types().await?;
		let (_, table) = self.table(model)?;
		let Some(id) = self.first_id(table, r#where).await? else { return Ok(None) };
		let mut params = vec![];
		let w = self.where_sql(table, &[Where::eq("id", id.clone())], &mut params);
		let sql = format!("delete from {}{w}", self.q(&table.model_name));
		if self.dialect() == Dialect::Mysql {
			// No `returning`: read, then delete; only the deleting call wins.
			let found = self.by_id(model, id).await?;
			let done = self.exec.execute(&sql, &params).await?;
			return Ok(found.filter(|_| done.rows_affected > 0));
		}
		let rows = self.exec.fetch(&format!("{sql} returning *"), &params).await?;
		Ok(rows.into_iter().next().map(|r| self.decode(table, r)))
	}

	async fn increment_one(&self, model: &str, r#where: &[Where], increment: Map<String, Value>, set: Record) -> Result<Option<Record>> {
		self.load_column_types().await?;
		let (_, table) = self.table(model)?;
		let Some(id) = self.first_id(table, r#where).await? else { return Ok(None) };
		let mut params = vec![];
		let mut sets = vec![];
		for (k, v) in &increment {
			let col = self.column(table, k);
			params.push(self.encode(table, k, v));
			sets.push(format!("{col} = {col} + {}", self.placeholder(params.len())));
		}
		for (k, v) in &set {
			params.push(self.encode(table, k, v));
			sets.push(format!("{} = {}", self.column(table, k), self.placeholder(params.len())));
		}
		// The conditions are checked again in the update, so a row changed
		// since it was found is left alone.
		let mut conditions = r#where.to_vec();
		conditions.push(Where::eq("id", id.clone()));
		let w = self.where_sql(table, &conditions, &mut params);
		let sql = format!("update {} set {}{w}{}", self.q(&table.model_name), sets.join(", "), self.returning());
		self.write_returning(model, sql, params, Some(id), true).await
	}

	async fn transaction(&self, work: TransactionWork<'_>) -> Result<()> {
		let this = self.clone();
		self.exec
			.transaction(Box::new(move |exec| {
				let adapter: Arc<dyn Adapter> = Arc::new(SqlAdapter { exec, ..this });
				work(adapter)
			}))
			.await
	}
}
