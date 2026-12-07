//! Secondary storage (Redis and the like), `SecondaryStorage` upstream:
//! string values with an optional TTL in seconds.

use serde_json::{Value, json};

use crate::callback::Callback;
use crate::error::Result;
use crate::options::SecondaryStorageOptions;

#[derive(Debug, Clone)]
pub struct SecondaryStorage {
	get: Callback,
	set: Callback,
	delete: Callback,
	get_and_delete: Option<Callback>,
	increment: Option<Callback>,
}

impl SecondaryStorage {
	pub fn new(options: &SecondaryStorageOptions) -> Self {
		SecondaryStorage {
			get: options.get.clone(),
			set: options.set.clone(),
			delete: options.delete.clone(),
			get_and_delete: options.get_and_delete.clone(),
			increment: options.increment.clone(),
		}
	}

	/// The stored value. Storages may return parsed JSON instead of a
	/// string; that is passed through as its JSON text.
	pub async fn get(&self, key: &str) -> Result<Option<String>> {
		Ok(as_string(self.get.call(vec![json!(key)]).await?))
	}

	/// Atomically increments a counter, creating it with `ttl_seconds`.
	/// `None` when the storage has no `increment`.
	pub async fn increment(&self, key: &str, ttl_seconds: i64) -> Result<Option<i64>> {
		let Some(f) = &self.increment else { return Ok(None) };
		let v = f.call(vec![json!(key), json!(ttl_seconds)]).await?;
		Ok(v.as_f64().map(|n| n as i64))
	}

	pub async fn set(&self, key: &str, value: &str, ttl_seconds: Option<i64>) -> Result<()> {
		let mut args = vec![json!(key), json!(value)];
		if let Some(ttl) = ttl_seconds {
			args.push(json!(ttl));
		}
		self.set.call(args).await?;
		Ok(())
	}

	pub async fn delete(&self, key: &str) -> Result<()> {
		self.delete.call(vec![json!(key)]).await?;
		Ok(())
	}

	/// Reads and deletes a key, atomically when the storage supports it.
	pub async fn get_and_delete(&self, key: &str) -> Result<Option<String>> {
		if let Some(f) = &self.get_and_delete {
			return Ok(as_string(f.call(vec![json!(key)]).await?));
		}
		let v = self.get(key).await?;
		if v.is_some() {
			self.delete(key).await?;
		}
		Ok(v)
	}
}

fn as_string(v: Value) -> Option<String> {
	match v {
		Value::Null => None,
		Value::String(s) => Some(s),
		other => Some(other.to_string()),
	}
}
