//! The core models as Rust types: `User`, `Session`, `Account` and
//! `Verification`, each with the fields better-auth itself defines, plus the
//! columns your application adds.
//!
//! Extra columns are a type of your own, flattened into the model. Your
//! [`Auth`](crate::Auth) impl names those types once, and every typed API
//! call, hook and result uses them:
//!
//! ```
//! use better_auth::Auth;
//! use better_auth::models::{Fields, User};
//! use serde::{Deserialize, Serialize};
//!
//! #[derive(Debug, Serialize, Deserialize, Fields)]
//! struct UserExt {
//!     role: String,
//!     #[serde(rename = "favoriteColor")]
//!     favorite_color: Option<String>,
//! }
//!
//! struct App;
//! impl Auth for App {
//!     type User = UserExt;
//!     type Session = ();
//! }
//!
//! let user: User<UserExt> = serde_json::from_value(serde_json::json!({
//!     "id": "u1", "email": "a@example.com", "emailVerified": false, "name": "A",
//!     "createdAt": "2026-01-01T00:00:00.000Z", "updatedAt": "2026-01-01T00:00:00.000Z",
//!     "role": "admin",
//! })).unwrap();
//! assert_eq!(user.extra.role, "admin");
//! assert_eq!(user.extra.favorite_color, None);
//! assert_eq!(UserExt::fields()["favoriteColor"].required, Some(false));
//! ```

use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::options::FieldAttribute;

/// Columns no Rust type names: what a model carries beyond its core fields
/// when the schema is only known at runtime (plugins, a JS host).
pub type Extra = Map<String, Value>;

/// Column definitions, keyed by logical field name.
pub type FieldMap = IndexMap<String, FieldAttribute>;

/// The extra columns a model has, declared as the `additionalFields` the
/// migrations and input validation use. Derive it with
/// `#[derive(Fields)]` rather than writing it by hand.
pub trait Fields: Serialize + DeserializeOwned + Send + Sync + 'static {
	/// The columns, keyed by their logical field name.
	fn fields() -> FieldMap;
}

pub use better_auth_macros::Fields;

/// No extra columns.
impl Fields for () {
	fn fields() -> FieldMap {
		IndexMap::new()
	}
}

/// Columns declared in the options at runtime, so none are known statically.
impl Fields for Extra {
	fn fields() -> FieldMap {
		IndexMap::new()
	}
}

/// A user, `User` upstream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct User<X = Extra> {
	pub id: String,
	pub email: String,
	pub email_verified: bool,
	pub name: String,
	#[serde(default)]
	pub image: Option<String>,
	#[serde(with = "js_date")]
	pub created_at: DateTime<Utc>,
	#[serde(with = "js_date")]
	pub updated_at: DateTime<Utc>,
	#[serde(flatten)]
	pub extra: X,
}

/// A session, `Session` upstream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Session<X = Extra> {
	pub id: String,
	pub token: String,
	pub user_id: String,
	#[serde(with = "js_date")]
	pub expires_at: DateTime<Utc>,
	#[serde(default)]
	pub ip_address: Option<String>,
	#[serde(default)]
	pub user_agent: Option<String>,
	#[serde(with = "js_date")]
	pub created_at: DateTime<Utc>,
	#[serde(with = "js_date")]
	pub updated_at: DateTime<Utc>,
	#[serde(flatten)]
	pub extra: X,
}

/// A linked sign-in method, `Account` upstream: a social provider, or
/// `credential` for email and password.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Account {
	pub id: String,
	/// The user's id at the provider.
	pub account_id: String,
	pub provider_id: String,
	pub user_id: String,
	#[serde(default)]
	pub access_token: Option<String>,
	#[serde(default)]
	pub refresh_token: Option<String>,
	#[serde(default)]
	pub id_token: Option<String>,
	#[serde(default, with = "js_date::option")]
	pub access_token_expires_at: Option<DateTime<Utc>>,
	#[serde(default, with = "js_date::option")]
	pub refresh_token_expires_at: Option<DateTime<Utc>>,
	#[serde(default)]
	pub scope: Option<String>,
	/// The password hash, on `credential` accounts.
	#[serde(default)]
	pub password: Option<String>,
	#[serde(with = "js_date")]
	pub created_at: DateTime<Utc>,
	#[serde(with = "js_date")]
	pub updated_at: DateTime<Utc>,
	#[serde(flatten)]
	pub extra: Extra,
}

/// A pending verification (email, password reset, OAuth state),
/// `Verification` upstream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Verification {
	pub id: String,
	pub identifier: String,
	pub value: String,
	#[serde(with = "js_date")]
	pub expires_at: DateTime<Utc>,
	#[serde(with = "js_date")]
	pub created_at: DateTime<Utc>,
	#[serde(with = "js_date")]
	pub updated_at: DateTime<Utc>,
	#[serde(flatten)]
	pub extra: Extra,
}

/// A session with its user, what `getSession` returns. `U` and `S` are
/// the user's and session's extra columns.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionWithUser<U = Extra, S = Extra> {
	pub session: Session<S>,
	pub user: User<U>,
}

/// The session-with-user type of the schema `A`.
pub type SessionOf<A> = SessionWithUser<<A as crate::hooks::Auth>::User, <A as crate::hooks::Auth>::Session>;

/// Dates on the wire: `toISOString()` out; ISO strings, SQL timestamps or
/// epoch milliseconds in, as records carry them.
pub mod js_date {
	use chrono::{DateTime, Utc};
	use serde::de::Error;
	use serde::{Deserialize, Deserializer, Serializer};
	use serde_json::Value;

	pub fn serialize<S: Serializer>(d: &DateTime<Utc>, s: S) -> Result<S::Ok, S::Error> {
		s.serialize_str(&crate::time::iso(*d))
	}

	pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<DateTime<Utc>, D::Error> {
		let v = Value::deserialize(d)?;
		crate::time::to_ms(&v).map(crate::runtime::from_ms).ok_or_else(|| D::Error::custom(format!("invalid date: {v}")))
	}

	pub mod option {
		use super::*;

		pub fn serialize<S: Serializer>(d: &Option<DateTime<Utc>>, s: S) -> Result<S::Ok, S::Error> {
			match d {
				Some(d) => super::serialize(d, s),
				None => s.serialize_none(),
			}
		}

		pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<DateTime<Utc>>, D::Error> {
			match Value::deserialize(d)? {
				Value::Null => Ok(None),
				v => crate::time::to_ms(&v).map(crate::runtime::from_ms).map(Some).ok_or_else(|| D::Error::custom(format!("invalid date: {v}"))),
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use serde_json::json;

	fn user_json() -> Value {
		json!({
			"id": "u1", "email": "a@example.com", "emailVerified": true, "name": "A", "image": null,
			"createdAt": "2026-01-01T00:00:00.000Z", "updatedAt": "2026-01-02T00:00:00.000Z",
		})
	}

	#[test]
	fn a_user_without_extra_columns_round_trips() {
		let user: User<()> = serde_json::from_value(user_json()).unwrap();
		assert_eq!(user.created_at.to_rfc3339(), "2026-01-01T00:00:00+00:00");
		assert_eq!(serde_json::to_value(&user).unwrap(), user_json());
	}

	#[test]
	fn derived_fields_follow_types_and_attributes() {
		#[derive(Serialize, Deserialize, super::Fields)]
		#[serde(rename_all = "camelCase")]
		#[allow(dead_code)]
		struct Ext {
			#[field(default = "member", input = false)]
			role: String,
			last_seen_at: Option<DateTime<Utc>>,
			#[field(kind = "string", unique, field_name = "plan_tier")]
			plan: Plan,
			tags: Vec<String>,
		}
		#[derive(Serialize, Deserialize)]
		enum Plan {
			Free,
		}
		let f = Ext::fields();
		assert_eq!(f.keys().collect::<Vec<_>>(), ["role", "lastSeenAt", "plan", "tags"]);
		assert!(f["role"].kind.is("string") && f["role"].required == Some(true) && f["role"].input == Some(false));
		assert!(matches!(&f["role"].default_value, Some(crate::options::DefaultValue::Value(v)) if v == "member"));
		assert!(f["lastSeenAt"].kind.is_date() && f["lastSeenAt"].required == Some(false));
		assert!(f["plan"].unique && f["plan"].field_name.as_deref() == Some("plan_tier"));
		assert!(f["tags"].kind.is("string[]"));
	}

	#[test]
	fn unknown_columns_land_in_extra() {
		let mut v = user_json();
		v["role"] = json!("admin");
		let user: User = serde_json::from_value(v.clone()).unwrap();
		assert_eq!(user.extra.get("role"), Some(&json!("admin")));
		assert_eq!(serde_json::to_value(&user).unwrap(), v);
	}
}
