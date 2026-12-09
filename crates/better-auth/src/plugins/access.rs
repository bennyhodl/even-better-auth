//! Access control: statements (the actions each resource has), roles (the
//! actions a role may take), and the check of a request against a role.
//! `plugins/access` upstream.
//!
//! A role is its statements. Across the JavaScript boundary a role arrives
//! as `{ statements, authorize }`; the port reads `statements` and runs
//! [`Role::authorize`] itself.

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Error, Result};

/// The actions of each resource: `{ project: ["create", "update"] }`.
pub type Statements = IndexMap<String, Vec<String>>;

/// How the parts of a request combine: all of them, or any one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Connector {
	#[default]
	And,
	Or,
}

impl Connector {
	/// `"OR"` is [`Connector::Or`]; anything else is `And`, as upstream
	/// reads a connector.
	pub fn parse(v: Option<&Value>) -> Connector {
		if v.and_then(Value::as_str) == Some("OR") { Connector::Or } else { Connector::And }
	}
}

/// What [`Role::authorize`] decided: `{ success: true }`, or
/// `{ success: false, error }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthorizeResponse {
	pub success: bool,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub error: Option<String>,
}

impl AuthorizeResponse {
	fn allowed() -> Self {
		AuthorizeResponse { success: true, error: None }
	}
	fn denied(error: String) -> Self {
		AuthorizeResponse { success: false, error: Some(error) }
	}
}

/// `createAccessControl(statements)`: every resource and its actions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessControl {
	pub statements: Statements,
}

impl AccessControl {
	pub fn new<R: Into<String>, A: Into<String>>(statements: impl IntoIterator<Item = (R, Vec<A>)>) -> Self {
		AccessControl { statements: collect(statements) }
	}

	/// `ac.newRole(statements)`.
	pub fn new_role<R: Into<String>, A: Into<String>>(&self, statements: impl IntoIterator<Item = (R, Vec<A>)>) -> Role {
		Role::new(statements)
	}
}

/// A role: the actions it may take on each resource.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
	pub statements: Statements,
}

fn collect<R: Into<String>, A: Into<String>>(statements: impl IntoIterator<Item = (R, Vec<A>)>) -> Statements {
	statements.into_iter().map(|(r, a)| (r.into(), a.into_iter().map(Into::into).collect())).collect()
}

/// `normalizeActionRequest`: the actions asked of one resource, and how
/// they combine.
fn actions(requested: &Value) -> Result<(&[Value], Connector)> {
	match requested {
		Value::Array(a) => Ok((a, Connector::And)),
		Value::Object(o) => {
			let list = o.get("actions").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
			Ok((list, Connector::parse(o.get("connector"))))
		}
		_ => Err(Error::Internal { name: "BetterAuthError".into(), message: "Invalid access control request".into(), cause: None }),
	}
}

impl Role {
	pub fn new<R: Into<String>, A: Into<String>>(statements: impl IntoIterator<Item = (R, Vec<A>)>) -> Self {
		Role { statements: collect(statements) }
	}

	/// `role.authorize(request, connector)`. `request` maps a resource to
	/// the actions asked of it: a list (all of them), or
	/// `{ actions, connector }`. `connector` combines the resources.
	pub fn authorize(&self, request: &Value, connector: Connector) -> Result<AuthorizeResponse> {
		let mut any = false;
		for (resource, requested) in request.as_object().into_iter().flatten() {
			let Some(allowed) = self.statements.get(resource) else {
				if connector == Connector::And {
					return Ok(AuthorizeResponse::denied(format!("You are not allowed to access resource: {resource}")));
				}
				continue;
			};
			let (list, within) = actions(requested)?;
			let has = |a: &Value| a.as_str().is_some_and(|a| allowed.iter().any(|x| x == a));
			let authorized = !list.is_empty()
				&& match within {
					Connector::Or => list.iter().any(has),
					Connector::And => list.iter().all(has),
				};
			any |= authorized;
			match (authorized, connector) {
				(true, Connector::Or) => return Ok(AuthorizeResponse::allowed()),
				(false, Connector::And) => return Ok(AuthorizeResponse::denied(format!("unauthorized to access resource \"{resource}\""))),
				_ => {}
			}
		}
		Ok(if any { AuthorizeResponse::allowed() } else { AuthorizeResponse::denied("Not authorized".into()) })
	}

	/// Whether the role may take every one of `permissions`' actions.
	pub fn allows(&self, permissions: &Value) -> bool {
		self.authorize(permissions, Connector::And).is_ok_and(|r| r.success)
	}
}

#[cfg(test)]
mod tests {
	use serde_json::json;

	use super::*;

	fn role() -> Role {
		AccessControl::new([("project", vec!["create", "update", "delete", "delete-many"]), ("ui", vec!["view", "edit"])])
			.new_role([("project", vec!["create", "update"]), ("ui", vec!["view"])])
	}

	#[test]
	fn every_resource_must_pass_unless_the_connector_is_or() {
		let r = role();
		assert!(r.allows(&json!({ "project": ["create"], "ui": ["view"] })));
		assert!(!r.allows(&json!({ "project": ["create", "delete"] })));
		let or = r.authorize(&json!({ "project": ["delete"], "ui": ["view"] }), Connector::Or).unwrap();
		assert!(or.success);
		let within = r.authorize(&json!({ "project": { "actions": ["create", "delete"], "connector": "OR" } }), Connector::And).unwrap();
		assert!(within.success);
	}

	#[test]
	fn denials_name_the_resource() {
		let r = role();
		let unknown = r.authorize(&json!({ "audit": ["read"] }), Connector::And).unwrap();
		assert_eq!(unknown.error.as_deref(), Some("You are not allowed to access resource: audit"));
		let denied = r.authorize(&json!({ "project": ["delete"] }), Connector::And).unwrap();
		assert_eq!(denied.error.as_deref(), Some("unauthorized to access resource \"project\""));
		assert_eq!(r.authorize(&json!({ "project": [] }), Connector::Or).unwrap().error.as_deref(), Some("Not authorized"));
		assert!(r.authorize(&json!({ "project": "create" }), Connector::And).is_err());
	}
}
