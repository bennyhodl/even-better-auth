//! Database access.
//!
//! [`Adapter`] is the storage seam, `DBAdapter` upstream: logical model and
//! field names in, records out. Records are JSON objects whose date fields
//! hold JS-style ISO strings (`2024-01-01T00:00:00.000Z`); adapters convert
//! to and from their storage types using the [`Schema`].
//!
//! Above it, [`InternalAdapter`] holds the auth-specific queries (find a
//! session by token, link an account, ...) and runs database hooks and
//! secondary-storage mirroring, the way `internalAdapter` does upstream.

mod hooks;
pub mod indexes;
mod internal;
pub mod schema;
pub mod schema_check;
mod scope;
pub mod secondary;
pub mod sql;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub use internal::{AccountOwner, FoundUser, InternalAdapter, SessionWithUser};
pub use schema::{Schema, Table};
pub use scope::{Scope, Transaction};

use crate::error::Result;
use crate::runtime::{BoxFuture, MaybeSend, MaybeSync};

/// One row, keyed by logical field name.
pub type Record = Map<String, Value>;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Where {
	pub field: String,
	pub value: Value,
	#[serde(default, skip_serializing_if = "Operator::is_eq")]
	pub operator: Operator,
	#[serde(default, skip_serializing_if = "Connector::is_and")]
	pub connector: Connector,
	/// `"insensitive"` for case-insensitive string comparison.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub mode: Option<String>,
}

impl Where {
	pub fn eq(field: &str, value: impl Into<Value>) -> Self {
		Where::op(field, Operator::Eq, value)
	}
	pub fn op(field: &str, operator: Operator, value: impl Into<Value>) -> Self {
		Where { field: field.into(), value: value.into(), operator, connector: Connector::And, mode: None }
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operator {
	#[default]
	Eq,
	Ne,
	Lt,
	Lte,
	Gt,
	Gte,
	In,
	NotIn,
	Contains,
	StartsWith,
	EndsWith,
}

impl Operator {
	fn is_eq(&self) -> bool {
		*self == Operator::Eq
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Connector {
	#[default]
	And,
	Or,
}

impl Connector {
	fn is_and(&self) -> bool {
		*self == Connector::And
	}
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SortBy {
	pub field: String,
	pub direction: Direction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
	Asc,
	Desc,
}

/// Related models to load with the row, e.g. `{"user": true}` on a session.
pub type Join = Map<String, Value>;

#[derive(Debug, Clone, Default)]
pub struct FindMany {
	pub model: String,
	pub r#where: Vec<Where>,
	pub limit: Option<i64>,
	pub offset: Option<i64>,
	pub sort_by: Option<SortBy>,
	pub join: Option<Join>,
}

/// Storage, `DBAdapter` upstream.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait Adapter: MaybeSend + MaybeSync {
	fn id(&self) -> &str;
	/// Inserts a row. `force_allow_id` keeps an `id` present in `data`.
	async fn create(&self, model: &str, data: Record, force_allow_id: bool) -> Result<Record>;
	async fn find_one(&self, model: &str, r#where: &[Where], join: Option<&Join>) -> Result<Option<Record>>;
	async fn find_many(&self, query: FindMany) -> Result<Vec<Record>>;
	async fn count(&self, model: &str, r#where: &[Where]) -> Result<i64>;
	async fn update(&self, model: &str, r#where: &[Where], update: Record) -> Result<Option<Record>>;
	async fn update_many(&self, model: &str, r#where: &[Where], update: Record) -> Result<i64>;
	async fn delete(&self, model: &str, r#where: &[Where]) -> Result<()>;
	async fn delete_many(&self, model: &str, r#where: &[Where]) -> Result<i64>;
	/// Deletes one row and returns it, atomically.
	async fn consume_one(&self, model: &str, r#where: &[Where]) -> Result<Option<Record>>;
	/// Atomically adds `increment` to numeric fields and assigns `set` on the
	/// one row matching `where`, returning it, or `None` when none matches.
	async fn increment_one(&self, model: &str, r#where: &[Where], increment: Map<String, Value>, set: Record) -> Result<Option<Record>>;
	/// Runs `work` against a transaction. Adapters without transactions run
	/// it against themselves.
	async fn transaction(&self, work: TransactionWork<'_>) -> Result<()>;
	/// Whether [`transaction`](Adapter::transaction) can roll back.
	fn supports_transactions(&self) -> bool {
		true
	}
	/// An opaque reference to the transaction this adapter is bound to, for
	/// hosts whose hooks call back into the server mid-transaction.
	fn transaction_ref(&self) -> Option<Value> {
		None
	}
	/// Whether [`check_schema`](Adapter::check_schema) validates anything.
	fn validates_schema(&self) -> bool {
		false
	}
	/// Fails when the database schema cannot hold what better-auth writes.
	/// Runs before every request; adapters cache the verdict.
	async fn check_schema(&self) -> Result<()> {
		Ok(())
	}
	/// Creates or updates the tables better-auth needs.
	async fn migrate(&self) -> Result<()> {
		Err(crate::error::Error::config(format!("The {} adapter does not run migrations; create the tables with your migration tool.", self.id())))
	}
}

/// The body of a transaction: given the transaction's adapter, do the work.
pub type TransactionWork<'a> = Box<crate::dyn_send!(FnOnce(std::sync::Arc<dyn Adapter>) -> BoxFuture<'a, Result<()>> + 'a)>;

/// The properties of a database driver's error that say what failed.
pub const ERROR_IDENTIFIERS: [&str; 4] = ["code", "errcode", "errno", "number"];

/// `isUniqueConstraintError`: whether a write failed on a unique index, by
/// the driver's error identifier (kept as the error's cause when the adapter
/// is a host's) or its message.
pub fn is_unique_violation(e: &crate::error::Error) -> bool {
	const UNIQUE: [&str; 9] = ["11000", "1062", "2067", "23505", "2601", "2627", "ER_DUP_ENTRY", "P2002", "SQLITE_CONSTRAINT_UNIQUE"];
	let crate::error::Error::Internal { message, cause, .. } = e else { return false };
	let identified = |cause: &Value| ERROR_IDENTIFIERS.iter().filter_map(|k| cause.get(k)).any(|id| UNIQUE.contains(&crate::js::string(id).as_str()));
	if cause.as_deref().is_some_and(identified) {
		return true;
	}
	let message = message.to_lowercase();
	["unique constraint", "unique key constraint", "duplicate entry", "duplicate key", "e11000"].iter().any(|m| message.contains(m))
}

/// Takes `key` out of `map`. With `js-json` the other keys keep their
/// order, as after `delete` on a JavaScript object.
pub fn take(map: &mut Map<String, Value>, key: &str) -> Option<Value> {
	#[cfg(feature = "js-json")]
	{
		map.shift_remove(key)
	}
	#[cfg(not(feature = "js-json"))]
	{
		map.remove(key)
	}
}

/// Reads a string field.
pub fn str_field<'a>(r: &'a Record, key: &str) -> Option<&'a str> {
	r.get(key).and_then(Value::as_str)
}
