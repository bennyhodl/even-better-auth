//! [`SqlExecutor`]s over sqlx pools: SQLite, Postgres and MySQL behind the
//! `sqlx-sqlite`, `sqlx-postgres` and `sqlx-mysql` features.
//!
//! ```ignore
//! let pool = sqlx::PgPool::connect(url).await?;
//! let adapter = SqlAdapter::new(Arc::new(SqlxExecutor::new(pool)), &options);
//! adapter.migrate().await?;
//! ```

use std::sync::Arc;

use futures::lock::Mutex;
use serde_json::{Map, Value};
use sqlx::query::Query;
use sqlx::{Column, ColumnIndex, Database, Executor, IntoArguments, Pool, Row, Transaction, TypeInfo, ValueRef};

#[cfg(feature = "sqlx-postgres")]
use super::SqlType;
use super::{Dialect, Executed, ExecutorWork, SqlExecutor, SqlValue};
use crate::error::{Error, Result};

/// What differs between sqlx databases: binding, decoding, results.
pub trait Driver: Database {
	const DIALECT: Dialect;
	fn bind<'q>(q: Query<'q, Self, <Self as Database>::Arguments<'q>>, v: &SqlValue) -> Result<Query<'q, Self, <Self as Database>::Arguments<'q>>>;
	fn decode(row: &Self::Row, i: usize, type_name: &str) -> std::result::Result<Value, sqlx::Error>;
	fn executed(r: &Self::QueryResult) -> Executed;
}

/// A pool, or one transaction on it.
pub struct SqlxExecutor<DB: Database> {
	conn: Conn<DB>,
}

enum Conn<DB: Database> {
	Pool(Pool<DB>),
	Tx(Arc<Mutex<Option<Transaction<'static, DB>>>>),
}

impl<DB: Database> SqlxExecutor<DB> {
	pub fn new(pool: Pool<DB>) -> Self {
		SqlxExecutor { conn: Conn::Pool(pool) }
	}
}

fn db_error(e: sqlx::Error) -> Error {
	Error::internal(e.to_string())
}

fn finished() -> Error {
	Error::internal("The transaction has already finished")
}

fn to_json<DB: Driver>(row: &DB::Row) -> Result<Map<String, Value>>
where
	usize: ColumnIndex<DB::Row>,
{
	let mut out = Map::new();
	for (i, col) in row.columns().iter().enumerate() {
		let raw = row.try_get_raw(i).map_err(db_error)?;
		let value = if raw.is_null() {
			Value::Null
		} else {
			let type_name = raw.type_info().name().to_ascii_uppercase();
			drop(raw);
			DB::decode(row, i, &type_name).map_err(db_error)?
		};
		out.insert(col.name().to_string(), value);
	}
	Ok(out)
}

impl<DB: Driver> SqlxExecutor<DB>
where
	for<'q> <DB as Database>::Arguments<'q>: IntoArguments<'q, DB>,
	for<'c> &'c mut DB::Connection: Executor<'c, Database = DB>,
	usize: ColumnIndex<DB::Row>,
{
	fn query<'q>(sql: &'q str, params: &[SqlValue]) -> Result<Query<'q, DB, <DB as Database>::Arguments<'q>>> {
		let mut q = sqlx::query::<DB>(sql);
		for p in params {
			q = DB::bind(q, p)?;
		}
		Ok(q)
	}
}

#[async_trait::async_trait]
impl<DB: Driver> SqlExecutor for SqlxExecutor<DB>
where
	for<'q> <DB as Database>::Arguments<'q>: IntoArguments<'q, DB>,
	for<'c> &'c mut DB::Connection: Executor<'c, Database = DB>,
	usize: ColumnIndex<DB::Row>,
{
	fn dialect(&self) -> Dialect {
		DB::DIALECT
	}

	async fn fetch(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Map<String, Value>>> {
		let q = Self::query(sql, params)?;
		let rows = match &self.conn {
			Conn::Pool(pool) => q.fetch_all(pool).await,
			Conn::Tx(tx) => {
				let mut guard = tx.lock().await;
				let tx = guard.as_mut().ok_or_else(finished)?;
				q.fetch_all(&mut **tx).await
			}
		}
		.map_err(db_error)?;
		rows.iter().map(to_json::<DB>).collect()
	}

	async fn execute(&self, sql: &str, params: &[SqlValue]) -> Result<Executed> {
		let q = Self::query(sql, params)?;
		let done = match &self.conn {
			Conn::Pool(pool) => q.execute(pool).await,
			Conn::Tx(tx) => {
				let mut guard = tx.lock().await;
				let tx = guard.as_mut().ok_or_else(finished)?;
				q.execute(&mut **tx).await
			}
		}
		.map_err(db_error)?;
		Ok(DB::executed(&done))
	}

	async fn transaction(&self, work: ExecutorWork<'_>) -> Result<()> {
		let pool = match &self.conn {
			Conn::Pool(pool) => pool,
			// Already in a transaction: the work joins it.
			Conn::Tx(tx) => return work(Arc::new(SqlxExecutor { conn: Conn::Tx(tx.clone()) })).await,
		};
		let tx = Arc::new(Mutex::new(Some(pool.begin().await.map_err(db_error)?)));
		let result = work(Arc::new(SqlxExecutor { conn: Conn::Tx(tx.clone()) })).await;
		let tx = tx.lock().await.take().ok_or_else(finished)?;
		match result {
			Ok(()) => tx.commit().await.map_err(db_error),
			Err(e) => {
				tx.rollback().await.map_err(db_error)?;
				Err(e)
			}
		}
	}
}

#[cfg(any(feature = "sqlx-postgres", feature = "sqlx-mysql"))]
fn timestamp(iso: &str) -> Result<chrono::DateTime<chrono::Utc>> {
	chrono::DateTime::parse_from_rfc3339(iso)
		.map(|d| d.with_timezone(&chrono::Utc))
		.map_err(|e| Error::internal(format!("Invalid date \"{iso}\": {e}")))
}

fn number(f: f64) -> Value {
	serde_json::Number::from_f64(f).map(Value::Number).unwrap_or(Value::Null)
}

#[cfg(feature = "sqlx-sqlite")]
impl Driver for sqlx::Sqlite {
	const DIALECT: Dialect = Dialect::Sqlite;

	fn bind<'q>(q: Query<'q, Self, <Self as Database>::Arguments<'q>>, v: &SqlValue) -> Result<Query<'q, Self, <Self as Database>::Arguments<'q>>> {
		Ok(match v.clone() {
			SqlValue::Null(_) => q.bind(None::<String>),
			SqlValue::Bool(b) => q.bind(i64::from(b)),
			SqlValue::Int(n) => q.bind(n),
			SqlValue::Float(f) => q.bind(f),
			SqlValue::Text(s) | SqlValue::Timestamp(s) | SqlValue::Uuid(s) => q.bind(s),
			SqlValue::Json(j) => q.bind(j.to_string()),
		})
	}

	fn decode(row: &Self::Row, i: usize, type_name: &str) -> std::result::Result<Value, sqlx::Error> {
		// SQLite reports a value's storage class.
		Ok(match type_name {
			"INTEGER" | "BOOLEAN" => Value::from(row.try_get_unchecked::<i64, _>(i)?),
			"REAL" | "NUMERIC" => number(row.try_get_unchecked::<f64, _>(i)?),
			"BLOB" => Value::String(String::from_utf8_lossy(&row.try_get_unchecked::<Vec<u8>, _>(i)?).into_owned()),
			_ => Value::String(row.try_get_unchecked::<String, _>(i)?),
		})
	}

	fn executed(r: &Self::QueryResult) -> Executed {
		Executed { rows_affected: r.rows_affected(), last_insert_id: Some(r.last_insert_rowid()) }
	}
}

#[cfg(feature = "sqlx-postgres")]
impl Driver for sqlx::Postgres {
	const DIALECT: Dialect = Dialect::Postgres;

	fn bind<'q>(q: Query<'q, Self, <Self as Database>::Arguments<'q>>, v: &SqlValue) -> Result<Query<'q, Self, <Self as Database>::Arguments<'q>>> {
		Ok(match v.clone() {
			SqlValue::Null(t) => match t {
				SqlType::Bool => q.bind(None::<bool>),
				SqlType::Int => q.bind(None::<i64>),
				SqlType::Float => q.bind(None::<f64>),
				SqlType::Text => q.bind(None::<String>),
				SqlType::Timestamp => q.bind(None::<chrono::DateTime<chrono::Utc>>),
				SqlType::Json => q.bind(None::<sqlx::types::Json<Value>>),
				SqlType::Uuid => q.bind(None::<uuid::Uuid>),
			},
			SqlValue::Bool(b) => q.bind(b),
			SqlValue::Int(n) => q.bind(n),
			SqlValue::Float(f) => q.bind(f),
			SqlValue::Text(s) => q.bind(s),
			SqlValue::Timestamp(s) => q.bind(timestamp(&s)?),
			SqlValue::Json(j) => q.bind(sqlx::types::Json(j)),
			SqlValue::Uuid(s) => {
				q.bind(uuid::Uuid::parse_str(&s).map_err(|e| Error::internal(format!("invalid input syntax for type uuid: \"{s}\" ({e})")))?)
			}
		})
	}

	fn decode(row: &Self::Row, i: usize, type_name: &str) -> std::result::Result<Value, sqlx::Error> {
		Ok(match type_name {
			"BOOL" => Value::Bool(row.try_get(i)?),
			"INT2" => Value::from(row.try_get::<i16, _>(i)?),
			"INT4" => Value::from(row.try_get::<i32, _>(i)?),
			"INT8" => Value::from(row.try_get::<i64, _>(i)?),
			"FLOAT4" => number(f64::from(row.try_get::<f32, _>(i)?)),
			"FLOAT8" => number(row.try_get::<f64, _>(i)?),
			"TIMESTAMPTZ" => Value::String(crate::time::iso(row.try_get(i)?)),
			"TIMESTAMP" => Value::String(crate::time::iso(row.try_get::<chrono::NaiveDateTime, _>(i)?.and_utc())),
			"DATE" => Value::String(crate::time::iso(row.try_get::<chrono::NaiveDate, _>(i)?.and_hms_opt(0, 0, 0).unwrap_or_default().and_utc())),
			"JSON" | "JSONB" => row.try_get::<sqlx::types::Json<Value>, _>(i)?.0,
			"UUID" => Value::String(row.try_get::<uuid::Uuid, _>(i)?.to_string()),
			_ => Value::String(row.try_get_unchecked::<String, _>(i)?),
		})
	}

	fn executed(r: &Self::QueryResult) -> Executed {
		Executed { rows_affected: r.rows_affected(), last_insert_id: None }
	}
}

#[cfg(feature = "sqlx-mysql")]
impl Driver for sqlx::MySql {
	const DIALECT: Dialect = Dialect::Mysql;

	fn bind<'q>(q: Query<'q, Self, <Self as Database>::Arguments<'q>>, v: &SqlValue) -> Result<Query<'q, Self, <Self as Database>::Arguments<'q>>> {
		Ok(match v.clone() {
			SqlValue::Null(_) => q.bind(None::<String>),
			SqlValue::Bool(b) => q.bind(b),
			SqlValue::Int(n) => q.bind(n),
			SqlValue::Float(f) => q.bind(f),
			SqlValue::Text(s) | SqlValue::Uuid(s) => q.bind(s),
			SqlValue::Timestamp(s) => q.bind(timestamp(&s)?),
			SqlValue::Json(j) => q.bind(sqlx::types::Json(j)),
		})
	}

	fn decode(row: &Self::Row, i: usize, type_name: &str) -> std::result::Result<Value, sqlx::Error> {
		Ok(match type_name {
			"BOOLEAN" | "TINYINT" | "SMALLINT" | "MEDIUMINT" | "INT" | "BIGINT" => Value::from(row.try_get_unchecked::<i64, _>(i)?),
			"TINYINT UNSIGNED" | "SMALLINT UNSIGNED" | "MEDIUMINT UNSIGNED" | "INT UNSIGNED" | "BIGINT UNSIGNED" => {
				Value::from(row.try_get_unchecked::<u64, _>(i)?)
			}
			"FLOAT" | "DOUBLE" => number(row.try_get_unchecked::<f64, _>(i)?),
			"TIMESTAMP" => Value::String(crate::time::iso(row.try_get(i)?)),
			"DATETIME" => Value::String(crate::time::iso(row.try_get::<chrono::NaiveDateTime, _>(i)?.and_utc())),
			"JSON" => row.try_get::<sqlx::types::Json<Value>, _>(i)?.0,
			_ => Value::String(String::from_utf8_lossy(&row.try_get_unchecked::<Vec<u8>, _>(i)?).into_owned()),
		})
	}

	fn executed(r: &Self::QueryResult) -> Executed {
		Executed { rows_affected: r.rows_affected(), last_insert_id: Some(r.last_insert_id() as i64) }
	}
}
