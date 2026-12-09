//! Roles and what they may do: `roles.ts`, `access/statement.ts`,
//! `permission.ts` and `has-permission.ts` upstream.

use indexmap::IndexMap;
use serde_json::{Value, json};

use super::adapter::{db, field};
use super::options::Config;
use super::{active_organization, codes, config, fail, given, success};
use crate::api::session::session_middleware;
use crate::api::{Ctx, Endpoint, Reply};
use crate::db::{FindMany, Operator, Record, Where, str_field};
use crate::error::{ApiError, Result};
use crate::plugins::access::{AccessControl, Role, Statements};
use crate::runtime::boxed;
use crate::validation as v;

/// `parseRoleList`: a role or roles (`"admin, owner"`, or an array), as
/// trimmed, non-empty names.
pub fn parse_role_list(roles: &Value) -> Vec<String> {
	let list: Vec<&str> = match roles {
		Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
		Value::String(s) => vec![s.as_str()],
		_ => vec![],
	};
	list.iter().flat_map(|r| r.split(',')).map(str::trim).filter(|r| !r.is_empty()).map(String::from).collect()
}

/// `parseRoles`: a role or roles, as the stored comma-separated string.
pub fn parse_roles(roles: &Value) -> String {
	parse_role_list(roles).join(",")
}

fn roles_of(record: &Record) -> Vec<String> {
	parse_role_list(record.get("role").unwrap_or(&Value::Null))
}

/// Whether `record`'s `role` includes `role`.
pub(super) fn has_role(record: &Record, role: &str) -> bool {
	roles_of(record).iter().any(|r| r == role)
}

/// `defaultStatements` (`defaultAc`): the plugin's own resources.
pub fn default_statements() -> AccessControl {
	AccessControl::new([
		("organization", vec!["update", "delete"]),
		("member", vec!["create", "update", "delete"]),
		("invitation", vec!["create", "cancel"]),
		("team", vec!["create", "update", "delete"]),
		("ac", vec!["create", "read", "update", "delete"]),
	])
}

/// `adminAc`.
pub fn admin_role() -> Role {
	Role::new([
		("organization", vec!["update"]),
		("invitation", vec!["create", "cancel"]),
		("member", vec!["create", "update", "delete"]),
		("team", vec!["create", "update", "delete"]),
		("ac", vec!["create", "read", "update", "delete"]),
	])
}

/// `ownerAc`.
pub fn owner_role() -> Role {
	Role { statements: default_statements().statements }
}

/// `memberAc`: members may only see their organization's roles.
pub fn member_role() -> Role {
	Role::new([("organization", vec![]), ("member", vec![]), ("invitation", vec![]), ("team", vec![]), ("ac", vec!["read"])])
}

/// `defaultRoles`: `admin`, `owner` and `member`.
pub fn default_roles() -> IndexMap<String, Role> {
	IndexMap::from([("admin".to_string(), admin_role()), ("owner".to_string(), owner_role()), ("member".to_string(), member_role())])
}

/// The names a role may not take or lose: the configured roles', or the
/// defaults'.
pub(super) fn predefined_role_names(config: &Config) -> Vec<String> {
	match &config.roles {
		Some(roles) => roles.keys().cloned().collect(),
		None => vec!["owner".into(), "admin".into(), "member".into()],
	}
}

/// Every static role name: the defaults and the configured ones.
pub(super) fn static_role_names(config: &Config) -> Vec<String> {
	let mut names: Vec<String> = default_roles().into_keys().collect();
	names.extend(config.roles.iter().flat_map(|r| r.keys().cloned()));
	names
}

/// The names in `roles` that are no role of the organization: neither
/// static, nor (with dynamic access control) one it defined.
pub(super) async fn unknown_roles(ctx: &Ctx, config: &Config, organization_id: &str, roles: &[String]) -> Result<Vec<String>> {
	let known = static_role_names(config);
	let unknown: Vec<String> = roles.iter().filter(|r| !known.contains(r)).cloned().collect();
	if unknown.is_empty() || config.dynamic.is_none() {
		return Ok(unknown);
	}
	let r#where = vec![Where::eq("organizationId", organization_id), Where::op("role", Operator::In, json!(unknown))];
	let found = ctx.scope().adapter().find_many(FindMany { model: "organizationRole".into(), r#where, ..Default::default() }).await?;
	Ok(unknown.into_iter().filter(|r| !found.iter().any(|f| str_field(f, "role") == Some(r.as_str()))).collect())
}

/// The roles an organization's members can hold: the configured (or
/// default) ones, with the organization's own from the `organizationRole`
/// table on top when dynamic access control is on.
pub(super) async fn organization_roles(ctx: &Ctx, config: &Config, organization_id: &str) -> Result<IndexMap<String, Role>> {
	let mut roles = config.roles.clone().unwrap_or_else(default_roles);
	if organization_id.is_empty() || config.dynamic.is_none() || config.ac.is_none() {
		return Ok(roles);
	}
	let q = FindMany { model: "organizationRole".into(), r#where: vec![Where::eq("organizationId", organization_id)], ..Default::default() };
	for row in ctx.scope().adapter().find_many(q).await? {
		let name = str_field(&row, "role").unwrap_or_default().to_string();
		let permissions = stored_permission(&row)?;
		let Ok(parsed) = serde_json::from_value::<Statements>(permissions.clone()) else {
			ctx.auth.logger.log(
				crate::logger::Level::Error,
				&format!("[hasPermission] Invalid permissions for role {name}"),
				vec![json!({ "permissions": permissions })],
			);
			return Err(ApiError::msg("INTERNAL_SERVER_ERROR", format!("Invalid permissions for role {name}")).into());
		};
		let merged = roles.entry(name).or_default();
		for (resource, actions) in parsed {
			let all = merged.statements.entry(resource).or_default();
			for action in actions {
				if !all.contains(&action) {
					all.push(action);
				}
			}
		}
	}
	Ok(roles)
}

/// A stored role's `permission`: JSON text, or the document a `json`
/// column holds.
pub(super) fn stored_permission(row: &Record) -> Result<Value> {
	match row.get("permission") {
		Some(Value::String(s)) => Ok(serde_json::from_str(s)?),
		other => Ok(other.cloned().unwrap_or(Value::Null)),
	}
}

/// `hasPermissionFn`: whether one of `role`'s roles allows `permissions`.
pub(super) fn role_allows(
	config: &Config,
	roles: &IndexMap<String, Role>,
	role: &Value,
	permissions: &Value,
	allow_creator_all_permissions: bool,
) -> Result<bool> {
	if !crate::db::schema::truthy(permissions) {
		return Ok(false);
	}
	let held = parse_role_list(role);
	if allow_creator_all_permissions && held.iter().any(|r| r == config.creator_role()) {
		return Ok(true);
	}
	for name in &held {
		if let Some(role) = roles.get(name)
			&& role.authorize(permissions, Default::default())?.success
		{
			return Ok(true);
		}
	}
	Ok(false)
}

/// `hasPermission`: whether `member` may do `permissions` in the
/// organization.
pub(super) async fn has_permission(ctx: &Ctx, config: &Config, organization_id: &str, member: &Record, permissions: Value) -> Result<bool> {
	let roles = organization_roles(ctx, config, organization_id).await?;
	role_allows(config, &roles, member.get("role").unwrap_or(&Value::Null), &permissions, false)
}

/// Whether a member may see the organization's pending invitations.
///
/// Invitation ids act as invitation links. Members who can create
/// invitations can mint such links anyway; any other role, including one
/// that may only cancel, must not see them.
pub(super) async fn can_view_invitations(ctx: &Ctx, config: &Config, organization_id: &str, member: &Record) -> Result<bool> {
	has_permission(ctx, config, organization_id, member, json!({ "invitation": ["create"] })).await
}

/// Drops invitations that grant the creator role unless the member holds
/// it: only the creator role can hand it out.
pub(super) fn without_creator_role_invitations(invitations: Vec<Record>, config: &Config, member: &Record) -> Vec<Record> {
	let creator = config.creator_role();
	if has_role(member, creator) {
		return invitations;
	}
	invitations.into_iter().filter(|i| !has_role(i, creator)).collect()
}

async fn has_permission_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.current_session().clone();
	let Some(organization_id) = given(&ctx.body, "organizationId").or_else(|| active_organization(&session)) else {
		return Err(fail("BAD_REQUEST", codes::NO_ACTIVE_ORGANIZATION));
	};
	let Some(member) = db(ctx, &config).find_member_by_org_id(&field(&session.user, "id"), &organization_id).await? else {
		return Err(fail("UNAUTHORIZED", codes::USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION));
	};
	let permissions = ctx.body.get("permissions").cloned().unwrap_or(Value::Null);
	let allowed = has_permission(ctx, &config, &organization_id, &member, permissions).await?;
	ctx.json(json!({ "error": null, "success": allowed }))
}

/// `hasPermission`: `POST /organization/has-permission`.
pub(super) fn endpoint() -> Endpoint {
	Endpoint {
		body: Some(|| {
			let permissions = || v::record(v::array(v::string()));
			v::and(
				v::object(vec![("organizationId", v::optional(v::string()))]),
				v::Schema::Xor(vec![v::object(vec![("permission", permissions())]), v::object(vec![("permissions", permissions())])]),
			)
		}),
		require_headers: true,
		middleware: &[session_middleware],
		openapi: Some(crate::api::OpenApi::new(|| {
			json!({
				"description": "Check if the user has permission",
				"requestBody": { "content": { "application/json": { "schema": {
					"type": "object",
					"properties": {
						"permission": { "type": "object", "description": "The permission to check", "deprecated": true },
						"permissions": { "type": "object", "description": "The permission to check" },
					},
					"required": ["permissions"],
				} } } },
				"responses": success(
					"Success",
					json!({
						"type": "object",
						"properties": { "error": { "type": "string" }, "success": { "type": "boolean" } },
						"required": ["success"],
					}),
				),
			})
		})),
		..Endpoint::new("hasPermission", "/organization/has-permission", &["POST"], |ctx| boxed(has_permission_endpoint(ctx)))
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn roles_are_stored_trimmed_and_comma_separated() {
		assert_eq!(parse_roles(&json!(["admin", " owner"])), "admin,owner");
		assert_eq!(parse_roles(&json!("admin, owner,")), "admin,owner");
		assert_eq!(parse_role_list(&json!(["admin, member", "", "owner"])), ["admin", "member", "owner"]);
	}

	#[test]
	fn the_default_roles_differ_in_what_they_may_delete() {
		let roles = default_roles();
		assert!(roles["owner"].allows(&json!({ "organization": ["delete"] })));
		assert!(!roles["admin"].allows(&json!({ "organization": ["delete"] })));
		assert!(roles["admin"].allows(&json!({ "member": ["delete"], "invitation": ["create"] })));
		assert!(!roles["member"].allows(&json!({ "invitation": ["create"] })));
		assert!(roles["member"].allows(&json!({ "ac": ["read"] })));
	}
}
