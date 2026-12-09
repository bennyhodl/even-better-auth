//! Dynamic access control: the roles an organization defines for itself,
//! in the `organizationRole` table. `routes/crud-access-control.ts`
//! upstream.

use indexmap::IndexMap;
use serde_json::{Map, Value, json};

use super::adapter::field;
use super::options::Config;
use super::permission::{has_role, organization_roles, predefined_role_names, role_allows, stored_permission};
use super::{codes, config, fail, fields, given};
use crate::api::session::session_middleware;
use crate::api::{Ctx, Endpoint, Reply};
use crate::db::{FindMany, Operator, Record, Where};
use crate::error::{ApiError, ErrorCode, Result};
use crate::logger::Level;
use crate::plugins::access::{AccessControl, Role};
use crate::runtime::boxed;
use crate::validation as v;

const TABLE: &str = "organizationRole";

fn log(ctx: &Ctx, message: &str, detail: Value) {
	let args = if detail.is_null() { vec![] } else { vec![detail] };
	ctx.auth.logger.log(Level::Error, &format!("[Dynamic Access Control] {message}"), args);
}

/// `organizationId ?? session.activeOrganizationId`: an id given wins,
/// even an empty one.
fn organization_of(ctx: &Ctx, given: Option<&Value>) -> Option<String> {
	let id = match given.and_then(Value::as_str) {
		Some(id) => id.to_string(),
		None => field(&ctx.current_session().session, "activeOrganizationId"),
	};
	(!id.is_empty()).then_some(id)
}

/// The caller in an organization: its id, their membership, and the roles
/// the organization has.
struct Caller {
	organization_id: String,
	member: Record,
	roles: IndexMap<String, Role>,
}

impl Caller {
	fn may(&self, config: &Config, permissions: Value) -> Result<bool> {
		role_allows(config, &self.roles, self.member.get("role").unwrap_or(&Value::Null), &permissions, false)
	}
}

/// The caller's membership of `organization_id`, allowed `action` on
/// roles (`ac`). `doing` names the action in the log.
async fn caller(ctx: &Ctx, config: &Config, organization_id: String, action: &str, doing: &str, denied: ErrorCode) -> Result<Caller> {
	let user_id = field(&ctx.current_session().user, "id");
	let r#where = [Where::eq("organizationId", organization_id.as_str()), Where::eq("userId", user_id.as_str())];
	let Some(member) = ctx.scope().adapter().find_one("member", &r#where, None).await? else {
		log(
			ctx,
			&format!("The user is not a member of the organization to {doing}."),
			json!({ "userId": user_id, "organizationId": organization_id }),
		);
		return Err(fail("FORBIDDEN", codes::YOU_ARE_NOT_A_MEMBER_OF_THIS_ORGANIZATION));
	};
	let roles = organization_roles(ctx, config, &organization_id).await?;
	let caller = Caller { organization_id, member, roles };
	if !caller.may(config, json!({ "ac": [action] }))? {
		log(
			ctx,
			&format!("The user is not permitted to {doing}."),
			json!({ "userId": user_id, "organizationId": caller.organization_id, "role": caller.member.get("role") }),
		);
		return Err(fail("FORBIDDEN", denied));
	}
	Ok(caller)
}

/// The role a call names, by `roleName` or by `roleId`.
fn named(input: &Value) -> Option<Where> {
	if let Some(name) = input.get("roleName").and_then(Value::as_str).filter(|n| !n.is_empty()) {
		return Some(Where::eq("role", name));
	}
	input.get("roleId").and_then(Value::as_str).filter(|id| !id.is_empty()).map(|id| Where::eq("id", id))
}

/// The stored role a call names, with the query that found it.
async fn named_role(ctx: &Ctx, organization_id: &str, input: &Value, at: &str) -> Result<(Record, Vec<Where>)> {
	let Some(condition) = named(input) else {
		log(ctx, &format!("The role name/id is not provided in the request {at}."), Value::Null);
		return Err(fail("BAD_REQUEST", codes::ROLE_NOT_FOUND));
	};
	let r#where = vec![Where::eq("organizationId", organization_id), condition];
	let Some(role) = ctx.scope().adapter().find_one(TABLE, &r#where, None).await? else {
		let mut detail = Map::new();
		let key = if input.get("roleName").is_some() { "roleName" } else { "roleId" };
		detail.insert(key.into(), input.get(key).cloned().unwrap_or(Value::Null));
		detail.insert("organizationId".into(), json!(organization_id));
		log(ctx, "The role name/id does not exist in the database.", Value::Object(detail));
		return Err(fail("BAD_REQUEST", codes::ROLE_NOT_FOUND));
	};
	Ok((role, r#where))
}

fn with_permission(mut role: Record) -> Result<Record> {
	let permission = stored_permission(&role)?;
	role.insert("permission".into(), permission);
	Ok(role)
}

fn missing_ac(ctx: &Ctx) -> crate::error::Error {
	ctx.auth.logger.log(
		Level::Error,
		"[Dynamic Access Control] The organization plugin is missing a pre-defined ac instance.",
		vec![json!("\nPlease refer to the documentation here: https://better-auth.com/docs/plugins/organization#dynamic-access-control")],
	);
	fail("NOT_IMPLEMENTED", codes::MISSING_AC_INSTANCE)
}

/// `checkForInvalidResources`: a role may only name the resources the
/// access control declares.
fn check_resources(ctx: &Ctx, ac: &AccessControl, permission: &Value) -> Result<()> {
	let provided: Vec<&String> = permission.as_object().into_iter().flat_map(|p| p.keys()).collect();
	if provided.iter().all(|r| ac.statements.contains_key(*r)) {
		return Ok(());
	}
	log(
		ctx,
		"The provided permission includes an invalid resource.",
		json!({ "providedResources": provided, "validResources": ac.statements.keys().collect::<Vec<_>>() }),
	);
	Err(fail("BAD_REQUEST", codes::INVALID_RESOURCE))
}

/// `checkIfMemberHasPermission`: a member may only hand out permissions
/// they hold themselves.
fn check_holds(ctx: &Ctx, config: &Config, caller: &Caller, permission: &Value, action: &str, denied: ErrorCode) -> Result<()> {
	let mut missing: Vec<String> = vec![];
	for (resource, actions) in permission.as_object().into_iter().flatten() {
		for action in actions.as_array().into_iter().flatten() {
			let mut one = Map::new();
			one.insert(resource.clone(), json!([action]));
			if !caller.may(config, Value::Object(one))? {
				missing.push(format!("{resource}:{}", action.as_str().unwrap_or_default()));
			}
		}
	}
	if missing.is_empty() {
		return Ok(());
	}
	log(
		ctx,
		&format!("The user is missing permissions necessary to {action} a role with those set of permissions.\n"),
		json!({
			"userId": ctx.current_session().user.get("id"),
			"organizationId": caller.organization_id,
			"role": caller.member.get("role"),
			"missingPermissions": missing,
		}),
	);
	let mut extra = Map::new();
	extra.insert("missingPermissions".into(), json!(missing));
	Err(ApiError::from_code("FORBIDDEN", denied).extend_body(extra).into())
}

/// A new role name may not be a pre-defined role's, nor one the
/// organization already has.
async fn check_name_free(ctx: &Ctx, config: &Config, organization_id: &str, name: &str, stored: bool) -> Result<()> {
	if stored {
		let r#where = [Where::eq("organizationId", organization_id), Where::eq("role", name)];
		if ctx.scope().adapter().find_one(TABLE, &r#where, None).await?.is_none() {
			return Ok(());
		}
		log(
			ctx,
			&format!("The role name \"{name}\" is already taken by a role in the database."),
			json!({ "role": name, "organizationId": organization_id }),
		);
	} else {
		let predefined = predefined_role_names(config);
		if !predefined.iter().any(|r| r == name) {
			return Ok(());
		}
		log(
			ctx,
			&format!("The role name \"{name}\" is already taken by a pre-defined role."),
			json!({ "role": name, "organizationId": organization_id, "defaultRoles": predefined }),
		);
	}
	Err(fail("BAD_REQUEST", codes::ROLE_NAME_IS_ALREADY_TAKEN))
}

async fn create_org_role(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let additional = match ctx.body.get("additionalFields") {
		Some(given) => fields::parse(&config, TABLE, given, &[], false, &["body", "additionalFields"])?,
		None => Map::new(),
	};
	let permission = ctx.body.get("permission").cloned().unwrap_or(Value::Null);
	let Some(ac) = &config.ac else { return Err(missing_ac(ctx)) };
	let Some(organization_id) = organization_of(ctx, ctx.body.get("organizationId")) else {
		log(
			ctx,
			"The session is missing an active organization id to create a role. Either set an active org id, or pass an organizationId in the request body.",
			Value::Null,
		);
		return Err(fail("BAD_REQUEST", codes::YOU_MUST_BE_IN_AN_ORGANIZATION_TO_CREATE_A_ROLE));
	};
	let name = ctx.body_str("role").unwrap_or_default().to_lowercase();
	check_name_free(ctx, &config, &organization_id, &name, false).await?;
	let caller = caller(ctx, &config, organization_id, "create", "create a role", codes::YOU_ARE_NOT_ALLOWED_TO_CREATE_A_ROLE).await?;
	let organization_id = caller.organization_id.as_str();

	let maximum = match config.dynamic.as_ref().and_then(|d| d.maximum_roles_per_organization.as_ref()) {
		Some(limit) => limit.get(|| vec![json!(organization_id)]).await?.as_f64(),
		None => None,
	};
	let stored = ctx.scope().adapter().count(TABLE, &[Where::eq("organizationId", organization_id)]).await?;
	if let Some(maximum) = maximum.filter(|maximum| stored as f64 >= *maximum) {
		log(
			ctx,
			&format!("Failed to create a new role, the organization has too many roles. Maximum allowed roles is {maximum}."),
			json!({ "organizationId": organization_id, "maximumRolesPerOrganization": maximum, "rolesInDB": stored }),
		);
		return Err(fail("BAD_REQUEST", codes::TOO_MANY_ROLES));
	}
	check_resources(ctx, ac, &permission)?;
	check_holds(ctx, &config, &caller, &permission, "create", codes::YOU_ARE_NOT_ALLOWED_TO_CREATE_A_ROLE)?;
	check_name_free(ctx, &config, organization_id, &name, true).await?;

	let mut data = Record::new();
	data.insert("createdAt".into(), json!(crate::time::now_iso()));
	data.insert("organizationId".into(), json!(organization_id));
	data.insert("permission".into(), json!(serde_json::to_string(&permission)?));
	data.insert("role".into(), json!(name));
	data.extend(additional);
	let mut role = ctx.scope().adapter().create(TABLE, data, false).await?;
	role.insert("permission".into(), permission.clone());
	ctx.json(json!({ "success": true, "roleData": role, "statements": permission }))
}

async fn delete_org_role(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let Some(organization_id) = organization_of(ctx, ctx.body.get("organizationId")) else {
		log(
			ctx,
			"The session is missing an active organization id to delete a role. Either set an active org id, or pass an organizationId in the request body.",
			Value::Null,
		);
		return Err(fail("BAD_REQUEST", codes::NO_ACTIVE_ORGANIZATION));
	};
	let caller = caller(ctx, &config, organization_id, "delete", "delete a role", codes::YOU_ARE_NOT_ALLOWED_TO_DELETE_A_ROLE).await?;
	let organization_id = caller.organization_id.as_str();
	if let Some(name) = given(&ctx.body, "roleName") {
		let predefined = predefined_role_names(&config);
		if predefined.contains(&name) {
			log(ctx, "Cannot delete a pre-defined role.", json!({ "roleName": name, "organizationId": organization_id, "defaultRoles": predefined }));
			return Err(fail("BAD_REQUEST", codes::CANNOT_DELETE_A_PRE_DEFINED_ROLE));
		}
	}
	let (role, r#where) = named_role(ctx, organization_id, &ctx.body, "body").await?;
	let name = field(&role, "role");
	// `contains` also finds longer names; the role list decides.
	let holders = ctx
		.scope()
		.adapter()
		.find_many(FindMany {
			model: "member".into(),
			r#where: vec![Where::eq("organizationId", organization_id), Where::op("role", Operator::Contains, name.as_str())],
			..Default::default()
		})
		.await?;
	if holders.iter().any(|m| has_role(m, &name)) {
		log(ctx, "Cannot delete a role that is assigned to members.", json!({ "role": name, "organizationId": organization_id }));
		return Err(fail("BAD_REQUEST", codes::ROLE_IS_ASSIGNED_TO_MEMBERS));
	}
	ctx.scope().adapter().delete(TABLE, &r#where).await?;
	ctx.json(json!({ "success": true }))
}

async fn list_org_roles(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let Some(organization_id) = organization_of(ctx, ctx.query.get("organizationId")) else {
		log(
			ctx,
			"The session is missing an active organization id to list roles. Either set an active org id, or pass an organizationId in the request query.",
			Value::Null,
		);
		return Err(fail("BAD_REQUEST", codes::NO_ACTIVE_ORGANIZATION));
	};
	let caller = caller(ctx, &config, organization_id, "read", "list roles", codes::YOU_ARE_NOT_ALLOWED_TO_LIST_A_ROLE).await?;
	let q = FindMany { model: TABLE.into(), r#where: vec![Where::eq("organizationId", caller.organization_id.as_str())], ..Default::default() };
	let roles = ctx.scope().adapter().find_many(q).await?.into_iter().map(with_permission).collect::<Result<Vec<_>>>()?;
	ctx.json(json!(roles))
}

async fn get_org_role(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let Some(organization_id) = organization_of(ctx, ctx.query.get("organizationId")) else {
		log(
			ctx,
			"The session is missing an active organization id to read a role. Either set an active org id, or pass an organizationId in the request query.",
			Value::Null,
		);
		return Err(fail("BAD_REQUEST", codes::NO_ACTIVE_ORGANIZATION));
	};
	let caller = caller(ctx, &config, organization_id, "read", "read a role", codes::YOU_ARE_NOT_ALLOWED_TO_READ_A_ROLE).await?;
	let (role, _) = named_role(ctx, &caller.organization_id, &ctx.query, "query").await?;
	ctx.json(Value::Object(with_permission(role)?))
}

async fn update_org_role(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let additional = fields::parse(&config, TABLE, &ctx.body["data"], &[], true, &["body", "data"])?;
	let Some(ac) = &config.ac else { return Err(missing_ac(ctx)) };
	let Some(organization_id) = organization_of(ctx, ctx.body.get("organizationId")) else {
		log(
			ctx,
			"The session is missing an active organization id to update a role. Either set an active org id, or pass an organizationId in the request body.",
			Value::Null,
		);
		return Err(fail("BAD_REQUEST", codes::NO_ACTIVE_ORGANIZATION));
	};
	let caller = caller(ctx, &config, organization_id, "update", "update a role", codes::YOU_ARE_NOT_ALLOWED_TO_UPDATE_A_ROLE).await?;
	let organization_id = caller.organization_id.as_str();
	let (role, r#where) = named_role(ctx, organization_id, &ctx.body, "body").await?;
	let role = with_permission(role)?;

	let mut update: Record = additional;
	let new_permission = ctx.body["data"].get("permission").filter(|p| crate::db::schema::truthy(p)).cloned();
	if let Some(permission) = &new_permission {
		check_resources(ctx, ac, permission)?;
		check_holds(ctx, &config, &caller, permission, "update", codes::YOU_ARE_NOT_ALLOWED_TO_UPDATE_A_ROLE)?;
		update.insert("permission".into(), json!(serde_json::to_string(permission)?));
	}
	if let Some(name) = ctx.body["data"].get("roleName").and_then(Value::as_str).filter(|n| !n.is_empty()) {
		let name = name.to_lowercase();
		check_name_free(ctx, &config, organization_id, &name, false).await?;
		check_name_free(ctx, &config, organization_id, &name, true).await?;
		update.insert("role".into(), json!(name));
	}
	// `updateMany` applies the organization + role filter on every adapter.
	ctx.scope().adapter().update_many(TABLE, &r#where, update.clone()).await?;
	let current = role.get("permission").filter(|p| crate::db::schema::truthy(p)).cloned();
	let mut data = role;
	data.extend(update);
	data.insert("permission".into(), new_permission.or(current).unwrap_or(Value::Null));
	ctx.json(json!({ "success": true, "roleData": data }))
}

fn permission() -> v::Schema {
	v::record(v::array(v::string()))
}

/// `z.union([z.object({ roleName }), z.object({ roleId })])`.
fn name_or_id(name: &'static str, id: &'static str) -> v::Schema {
	v::Schema::Union(vec![
		v::object(vec![("roleName", v::describe(v::nonempty(), name))]),
		v::object(vec![("roleId", v::describe(v::nonempty(), id))]),
	])
}

fn organization_id(description: &'static str) -> (&'static str, v::Schema) {
	("organizationId", v::describe(v::optional(v::string()), description))
}

pub(super) fn endpoints() -> Vec<Endpoint> {
	vec![
		Endpoint {
			body: Some(|| {
				v::object(vec![
					organization_id(
						"The id of the organization to create the role in. If not provided, the user's active organization will be used.",
					),
					("role", v::describe(v::string(), "The name of the role to create")),
					("permission", v::describe(permission(), "The permission to assign to the role")),
					("additionalFields", v::optional(v::loose(vec![]))),
				])
			}),
			require_headers: true,
			middleware: &[session_middleware],
			..Endpoint::new("createOrgRole", "/organization/create-role", &["POST"], |ctx| boxed(create_org_role(ctx)))
		},
		Endpoint {
			body: Some(|| {
				v::and(
					v::object(vec![organization_id(
						"The id of the organization to create the role in. If not provided, the user's active organization will be used.",
					)]),
					name_or_id("The name of the role to delete", "The id of the role to delete"),
				)
			}),
			require_headers: true,
			middleware: &[session_middleware],
			..Endpoint::new("deleteOrgRole", "/organization/delete-role", &["POST"], |ctx| boxed(delete_org_role(ctx)))
		},
		Endpoint {
			query: Some(|| {
				v::optional(v::object(vec![organization_id(
					"The id of the organization to list roles for. If not provided, the user's active organization will be used.",
				)]))
			}),
			require_headers: true,
			middleware: &[session_middleware],
			..Endpoint::new("listOrgRoles", "/organization/list-roles", &["GET"], |ctx| boxed(list_org_roles(ctx)))
		},
		Endpoint {
			query: Some(|| {
				v::optional(v::and(
					v::object(vec![organization_id(
						"The id of the organization to read a role for. If not provided, the user's active organization will be used.",
					)]),
					name_or_id("The name of the role to read", "The id of the role to read"),
				))
			}),
			require_headers: true,
			middleware: &[session_middleware],
			..Endpoint::new("getOrgRole", "/organization/get-role", &["GET"], |ctx| boxed(get_org_role(ctx)))
		},
		Endpoint {
			body: Some(|| {
				v::and(
					v::object(vec![
						organization_id(
							"The id of the organization to update the role in. If not provided, the user's active organization will be used.",
						),
						(
							"data",
							v::loose(vec![
								("permission", v::describe(v::optional(permission()), "The permission to update the role with")),
								("roleName", v::describe(v::optional(v::string()), "The name of the role to update")),
							]),
						),
					]),
					name_or_id("The name of the role to update", "The id of the role to update"),
				)
			}),
			require_headers: true,
			middleware: &[session_middleware],
			..Endpoint::new("updateOrgRole", "/organization/update-role", &["POST"], |ctx| boxed(update_org_role(ctx)))
		},
	]
}
