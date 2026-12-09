//! Members. `routes/crud-members.ts` upstream.

use serde_json::{Value, json};

use super::adapter::{ListMembers, db, field, sort_by};
use super::options::{Computed, Config};
use super::permission::{has_permission, has_role, organization_roles, parse_role_list, parse_roles, role_allows, unknown_roles};
use super::{active_organization, codes, config, fail, fields, given, success, teams};
use crate::api::session::session_middleware;
use crate::api::{Ctx, Endpoint, Reply};
use crate::db::{Operator, Record, SessionWithUser, Where};
use crate::error::{ApiError, Result, codes as base};
use crate::runtime::boxed;
use crate::validation as v;

/// Whether the organization is at its `membershipLimit` (default 100) for
/// `user` joining it.
pub(super) async fn membership_limit_reached(ctx: &Ctx, config: &Config, user: &Record, organization: &Record) -> Result<bool> {
	let count = db(ctx, config).count_members(&field(organization, "id")).await?;
	let limit = match &config.membership_limit {
		Some(Computed::Fn(f)) => f.call(vec![Value::Object(user.clone()), Value::Object(organization.clone())]).await?.as_f64(),
		Some(Computed::Value(v)) if crate::db::schema::truthy(v) => v.as_f64(),
		_ => Some(100.0),
	};
	Ok(limit.is_some_and(|limit| count as f64 >= limit))
}

async fn add_member(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	fields::parse_body(ctx, &config, "member", &["userId", "role", "organizationId", "teamId"])?;
	let body_user_id = given(&ctx.body, "userId");
	let session = match &body_user_id {
		Some(_) => ctx.session_from_ctx(false, false).await.ok().flatten(),
		None => None,
	};
	let Some(organization_id) = given(&ctx.body, "organizationId").or_else(|| session.as_ref().and_then(active_organization)) else {
		return Err(fail("BAD_REQUEST", codes::NO_ACTIVE_ORGANIZATION));
	};
	let team_id = given(&ctx.body, "teamId");
	if team_id.is_some() && config.teams.is_none() {
		ctx.auth.logger.error("Teams are not enabled");
		return Err(ApiError::msg("BAD_REQUEST", "Teams are not enabled").into());
	}
	let Some(user) = ctx.internal().find_user_by_id(ctx.scope(), body_user_id.as_deref().unwrap_or_default()).await? else {
		return Err(fail("BAD_REQUEST", base::USER_NOT_FOUND));
	};
	let user_id = field(&user, "id");
	if db(ctx, &config).find_member_by_email(&field(&user, "email"), &organization_id).await?.is_some() {
		return Err(fail("BAD_REQUEST", codes::USER_IS_ALREADY_A_MEMBER_OF_THIS_ORGANIZATION));
	}
	if let Some(team_id) = &team_id {
		let team = db(ctx, &config).find_team_by_id(team_id, Some(&organization_id), false).await?;
		if team.is_none_or(|t| field(&t, "organizationId") != organization_id) {
			return Err(fail("BAD_REQUEST", codes::TEAM_NOT_FOUND));
		}
	}
	let Some(organization) = db(ctx, &config).find_organization_by_id(&organization_id).await? else {
		return Err(fail("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND));
	};
	if membership_limit_reached(ctx, &config, &user, &organization).await? {
		return Err(fail("FORBIDDEN", codes::ORGANIZATION_MEMBERSHIP_LIMIT_REACHED));
	}
	let role = parse_roles(&ctx.body["role"]);
	let additional: Record = ctx
		.body
		.as_object()
		.into_iter()
		.flatten()
		.filter(|(k, _)| !["role", "userId", "organizationId"].contains(&k.as_str()))
		.map(|(k, v)| (k.clone(), v.clone()))
		.collect();
	let mut hook_member = Record::new();
	hook_member.insert("userId".into(), json!(user_id));
	hook_member.insert("organizationId".into(), json!(organization_id));
	hook_member.insert("role".into(), json!(role));
	hook_member.extend(additional.clone());
	let mut member_data = Record::new();
	member_data.insert("organizationId".into(), json!(organization_id));
	member_data.insert("userId".into(), json!(user_id));
	member_data.insert("role".into(), json!(role));
	member_data.extend(additional);
	if let Some(data) = config.hook("beforeAddMember", json!({ "member": hook_member, "user": user, "organization": organization })).await? {
		member_data.extend(data);
	}
	let member = db(ctx, &config).create_member(member_data).await?;
	if let Some(team_id) = &team_id
		&& let Err(e) = teams::join_team(ctx, &config, team_id, &user_id, session.as_ref(), &organization_id).await
	{
		db(ctx, &config).delete_member(&field(&member, "id"), &organization_id, &user_id).await?;
		return Err(e);
	}
	config.hook("afterAddMember", json!({ "member": member, "user": user, "organization": organization })).await?;
	ctx.json(Value::Object(member))
}

/// The organization's members who hold the creator role.
fn owners<'a>(config: &Config, members: &'a [Record]) -> impl Iterator<Item = &'a Record> {
	let creator = config.creator_role().to_string();
	members.iter().filter(move |m| has_role(m, &creator))
}

async fn remove_member(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.current_session().clone();
	let Some(organization_id) = given(&ctx.body, "organizationId").or_else(|| active_organization(&session)) else {
		return Err(fail("BAD_REQUEST", codes::NO_ACTIVE_ORGANIZATION));
	};
	let user_id = field(&session.user, "id");
	let Some(member) = db(ctx, &config).find_member_by_org_id(&user_id, &organization_id).await? else {
		return Err(fail("BAD_REQUEST", codes::MEMBER_NOT_FOUND));
	};
	let target = ctx.body_str("memberIdOrEmail").unwrap_or_default().to_string();
	let found = if target.contains('@') {
		db(ctx, &config).find_member_by_email(&target, &organization_id).await?
	} else {
		db(ctx, &config).find_member_by_id(&target).await?.map(|mut m| {
			crate::db::take(&mut m, "user");
			m
		})
	};
	let Some(removed) = found else { return Err(fail("BAD_REQUEST", codes::MEMBER_NOT_FOUND)) };
	let creator = config.creator_role();
	if has_role(&removed, creator) {
		if !has_role(&member, creator) {
			return Err(fail("BAD_REQUEST", codes::YOU_CANNOT_LEAVE_THE_ORGANIZATION_AS_THE_ONLY_OWNER));
		}
		let (members, _) = db(ctx, &config).list_members(ListMembers { organization_id: organization_id.clone(), ..Default::default() }).await?;
		if owners(&config, &members).count() <= 1 {
			return Err(fail("BAD_REQUEST", codes::YOU_CANNOT_LEAVE_THE_ORGANIZATION_AS_THE_ONLY_OWNER));
		}
	}
	if !has_permission(ctx, &config, &organization_id, &member, json!({ "member": ["delete"] })).await? {
		return Err(fail("UNAUTHORIZED", codes::YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_MEMBER));
	}
	if field(&removed, "organizationId") != organization_id {
		return Err(fail("BAD_REQUEST", codes::MEMBER_NOT_FOUND));
	}
	let Some(organization) = db(ctx, &config).find_organization_by_id(&organization_id).await? else {
		return Err(fail("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND));
	};
	let removed_user_id = field(&removed, "userId");
	let Some(removed_user) = ctx.internal().find_user_by_id(ctx.scope(), &removed_user_id).await? else {
		return Err(ApiError::msg("BAD_REQUEST", "User not found").into());
	};
	let hook_arg = json!({ "member": removed, "user": removed_user, "organization": organization });
	config.hook("beforeRemoveMember", hook_arg.clone()).await?;
	db(ctx, &config).delete_member(&field(&removed, "id"), &organization_id, &removed_user_id).await?;
	if user_id == removed_user_id && active_organization(&session).as_deref() == Some(organization_id.as_str()) {
		db(ctx, &config).set_active_organization(&field(&session.session, "token"), None).await?;
	}
	config.hook("afterRemoveMember", hook_arg).await?;
	ctx.json(json!({ "member": removed }))
}

async fn update_member_role(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.current_session().clone();
	let bad_request = || crate::error::Error::from(ApiError::new("BAD_REQUEST", None));
	let role = ctx.body.get("role").cloned().unwrap_or(Value::Null);
	if !crate::db::schema::truthy(&role) {
		return Err(bad_request());
	}
	let Some(organization_id) = given(&ctx.body, "organizationId").or_else(|| active_organization(&session)) else {
		return Err(fail("BAD_REQUEST", codes::NO_ACTIVE_ORGANIZATION));
	};
	let role_to_set = parse_role_list(&role);
	if role_to_set.is_empty() {
		return Err(bad_request());
	}
	let Some(member) = db(ctx, &config).find_member_by_org_id(&field(&session.user, "id"), &organization_id).await? else {
		return Err(fail("BAD_REQUEST", codes::MEMBER_NOT_FOUND));
	};
	let member_id = ctx.body_str("memberId").unwrap_or_default().to_string();
	let found = if field(&member, "id") != member_id { db(ctx, &config).find_member_by_id(&member_id).await? } else { Some(member.clone()) };
	let Some(updated_member) = found else { return Err(fail("BAD_REQUEST", codes::MEMBER_NOT_FOUND)) };
	let not_allowed = || fail("FORBIDDEN", codes::YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_MEMBER);
	if field(&updated_member, "organizationId") != organization_id {
		return Err(not_allowed());
	}
	let creator = config.creator_role();
	let updater_is_creator = has_role(&member, creator);
	let setting_creator_role = role_to_set.iter().any(|r| r == creator);
	if (has_role(&updated_member, creator) || setting_creator_role) && !updater_is_creator {
		return Err(not_allowed());
	}
	if updater_is_creator && field(&member, "id") == field(&updated_member, "id") {
		let members = db(ctx, &config).list_all_members(&organization_id).await?;
		if owners(&config, &members).count() <= 1 && !setting_creator_role {
			return Err(fail("BAD_REQUEST", codes::YOU_CANNOT_LEAVE_THE_ORGANIZATION_WITHOUT_AN_OWNER));
		}
	}
	let roles = organization_roles(ctx, &config, &organization_id).await?;
	if !role_allows(&config, &roles, member.get("role").unwrap_or(&Value::Null), &json!({ "member": ["update"] }), true)? {
		return Err(not_allowed());
	}
	let unknown = unknown_roles(ctx, &config, &organization_id, &role_to_set).await?;
	if !unknown.is_empty() {
		let body = json!({ "code": codes::ROLE_NOT_FOUND.code, "message": format!("{}: {}", codes::ROLE_NOT_FOUND.code, unknown.join(", ")) });
		return Err(ApiError::new("BAD_REQUEST", Some(body)).into());
	}
	let Some(organization) = db(ctx, &config).find_organization_by_id(&organization_id).await? else {
		return Err(fail("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND));
	};
	let Some(user) = ctx.internal().find_user_by_id(ctx.scope(), &field(&updated_member, "userId")).await? else {
		return Err(ApiError::msg("BAD_REQUEST", "User not found").into());
	};
	let previous_role = updated_member.get("role").cloned().unwrap_or(Value::Null);
	let mut new_role = role_to_set.join(",");
	let hook_arg = json!({ "member": updated_member, "newRole": new_role, "user": user, "organization": organization });
	if let Some(data) = config.hook("beforeUpdateMemberRole", hook_arg).await?
		&& let Some(role) = data.get("role").and_then(Value::as_str).filter(|r| !r.is_empty())
	{
		new_role = role.to_string();
	}
	let Some(updated) = db(ctx, &config).update_member(&member_id, &new_role).await? else {
		return Err(fail("BAD_REQUEST", codes::MEMBER_NOT_FOUND));
	};
	config
		.hook("afterUpdateMemberRole", json!({ "member": updated, "previousRole": previous_role, "user": user, "organization": organization }))
		.await?;
	ctx.json(Value::Object(updated))
}

async fn get_active_member(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.current_session().clone();
	let Some(organization_id) = active_organization(&session) else { return Err(fail("BAD_REQUEST", codes::NO_ACTIVE_ORGANIZATION)) };
	let Some(member) = db(ctx, &config).find_member_by_org_id(&field(&session.user, "id"), &organization_id).await? else {
		return Err(fail("BAD_REQUEST", codes::MEMBER_NOT_FOUND));
	};
	ctx.json(Value::Object(member))
}

async fn leave_organization(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.current_session().clone();
	let organization_id = ctx.body_str("organizationId").unwrap_or_default().to_string();
	let user_id = field(&session.user, "id");
	let Some(member) = db(ctx, &config).find_member_by_org_id(&user_id, &organization_id).await? else {
		return Err(fail("BAD_REQUEST", codes::MEMBER_NOT_FOUND));
	};
	if has_role(&member, config.creator_role()) {
		let members = db(ctx, &config).list_all_members(&organization_id).await?;
		if owners(&config, &members).count() <= 1 {
			return Err(fail("BAD_REQUEST", codes::YOU_CANNOT_LEAVE_THE_ORGANIZATION_AS_THE_ONLY_OWNER));
		}
	}
	db(ctx, &config).delete_member(&field(&member, "id"), &organization_id, &user_id).await?;
	if active_organization(&session).as_deref() == Some(organization_id.as_str()) {
		db(ctx, &config).set_active_organization(&field(&session.session, "token"), None).await?;
	}
	ctx.json(Value::Object(member))
}

/// The organization a member query is about (its slug, its id, or the
/// active one), and the caller's membership of it.
async fn queried_membership(ctx: &Ctx, config: &Config, session: &SessionWithUser) -> Result<(String, Record)> {
	let mut organization_id = given(&ctx.query, "organizationId").or_else(|| active_organization(session));
	if let Some(slug) = given(&ctx.query, "organizationSlug") {
		let Some(organization) = db(ctx, config).find_organization_by_slug(&slug).await? else {
			return Err(fail("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND));
		};
		organization_id = Some(field(&organization, "id"));
	}
	let Some(organization_id) = organization_id else { return Err(fail("BAD_REQUEST", codes::NO_ACTIVE_ORGANIZATION)) };
	let Some(member) = db(ctx, config).find_member_by_org_id(&field(&session.user, "id"), &organization_id).await? else {
		return Err(fail("FORBIDDEN", codes::YOU_ARE_NOT_A_MEMBER_OF_THIS_ORGANIZATION));
	};
	Ok((organization_id, member))
}

/// `value ? Number(value) : undefined`, for a whole number.
fn number(value: Option<&Value>) -> Option<i64> {
	let number = match value? {
		Value::Number(n) => n.as_f64(),
		Value::String(s) if !s.is_empty() => s.trim().parse::<f64>().ok(),
		_ => None,
	};
	number.filter(|n| n.is_finite()).map(|n| n as i64)
}

async fn list_members(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.current_session().clone();
	let (organization_id, _) = queried_membership(ctx, &config, &session).await?;
	let filter = given(&ctx.query, "filterField").map(|name| Where {
		operator: ctx.query.get("filterOperator").and_then(|o| serde_json::from_value::<Operator>(o.clone()).ok()).unwrap_or_default(),
		..Where::eq(&name, ctx.query.get("filterValue").cloned().unwrap_or(Value::Null))
	});
	let args = ListMembers {
		organization_id,
		limit: number(ctx.query.get("limit")),
		offset: number(ctx.query.get("offset")),
		sort_by: sort_by(ctx.query_str("sortBy"), ctx.query_str("sortDirection")),
		filter,
	};
	let (members, total) = db(ctx, &config).list_members(args).await?;
	ctx.json(json!({ "members": members, "total": total }))
}

async fn get_active_member_role(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.current_session().clone();
	let (organization_id, member) = queried_membership(ctx, &config, &session).await?;
	let Some(user_id) = given(&ctx.query, "userId") else { return ctx.json(json!({ "role": member.get("role") })) };
	let Some(other) = db(ctx, &config).find_member_by_org_id(&user_id, &organization_id).await? else {
		return Err(fail("FORBIDDEN", codes::YOU_ARE_NOT_A_MEMBER_OF_THIS_ORGANIZATION));
	};
	ctx.json(json!({ "role": other.get("role") }))
}

fn roles_schema() -> v::Schema {
	v::Schema::Union(vec![v::string(), v::array(v::string())])
}

fn member_response() -> Value {
	json!({
		"type": "object",
		"properties": {
			"id": { "type": "string" },
			"userId": { "type": "string" },
			"organizationId": { "type": "string" },
			"role": { "type": "string" },
		},
		"required": ["id", "userId", "organizationId", "role"],
	})
}

fn wrapped_member_response() -> Value {
	json!({ "type": "object", "properties": { "member": member_response() }, "required": ["member"] })
}

const ORGANIZATION_ID: &str =
	"The organization ID to list members for. If not provided, will default to the user's active organization. Eg: \"organization-id\"";
const ORGANIZATION_SLUG: &str =
	"The organization slug to list members for. If not provided, will default to the user's active organization. Eg: \"organization-slug\"";

pub(super) fn endpoints() -> Vec<Endpoint> {
	vec![
		Endpoint {
			operation_id: Some("addOrganizationMember"),
			server_only: true,
			body: Some(|| {
				v::loose(vec![
					("userId", v::describe(v::Schema::CoerceString, "The ID of the user to add as a member. Eg: \"user-id\"")),
					("role", v::describe(roles_schema(), "The role(s) to assign to the new member. Eg: [\"admin\", \"sale\"]")),
					(
						"organizationId",
						v::optional(v::describe(
							v::string(),
							"An optional organization ID to pass. If not provided, will default to the user's active organization. Eg: \"org-id\"",
						)),
					),
					("teamId", v::optional(v::describe(v::string(), "An optional team ID to add the member to. Eg: \"team-id\""))),
				])
			}),
			openapi: Some(crate::api::OpenApi::new(
				|| json!({ "operationId": "addOrganizationMember", "description": "Add a member to an organization" }),
			)),
			..Endpoint::new("addMember", "", &["POST"], |ctx| boxed(add_member(ctx)))
		},
		Endpoint {
			body: Some(|| {
				v::object(vec![
					("memberIdOrEmail", v::describe(v::string(), "The ID or email of the member to remove")),
					(
						"organizationId",
						v::optional(v::describe(
							v::string(),
							"The ID of the organization to remove the member from. If not provided, the active organization will be used. Eg: \"org-id\"",
						)),
					),
				])
			}),
			require_headers: true,
			middleware: &[session_middleware],
			openapi: Some(crate::api::OpenApi::new(
				|| json!({ "description": "Remove a member from an organization", "responses": success("Success", wrapped_member_response()) }),
			)),
			..Endpoint::new("removeMember", "/organization/remove-member", &["POST"], |ctx| boxed(remove_member(ctx)))
		},
		Endpoint {
			operation_id: Some("updateOrganizationMemberRole"),
			body: Some(|| {
				v::object(vec![
					(
						"role",
						v::describe(
							roles_schema(),
							"The new role to be applied. This can be a string or array of strings representing the roles. Eg: [\"admin\", \"sale\"]",
						),
					),
					("memberId", v::describe(v::string(), "The member id to apply the role update to. Eg: \"member-id\"")),
					(
						"organizationId",
						v::optional(v::describe(
							v::string(),
							"An optional organization ID which the member is a part of to apply the role update. If not provided, you must provide session headers to get the active organization. Eg: \"organization-id\"",
						)),
					),
				])
			}),
			require_headers: true,
			middleware: &[session_middleware],
			openapi: Some(crate::api::OpenApi::new(|| {
				json!({
					"operationId": "updateOrganizationMemberRole",
					"description": "Update the role of a member in an organization",
					"responses": success("Success", wrapped_member_response()),
				})
			})),
			..Endpoint::new("updateMemberRole", "/organization/update-member-role", &["POST"], |ctx| boxed(update_member_role(ctx)))
		},
		Endpoint {
			require_headers: true,
			middleware: &[session_middleware],
			openapi: Some(crate::api::OpenApi::new(
				|| json!({ "description": "Get the member details of the active organization", "responses": success("Success", member_response()) }),
			)),
			..Endpoint::new("getActiveMember", "/organization/get-active-member", &["GET"], |ctx| boxed(get_active_member(ctx)))
		},
		Endpoint {
			body: Some(|| {
				v::object(vec![("organizationId", v::describe(v::string(), "The organization Id for the member to leave. Eg: \"organization-id\""))])
			}),
			require_headers: true,
			middleware: &[session_middleware],
			..Endpoint::new("leaveOrganization", "/organization/leave", &["POST"], |ctx| boxed(leave_organization(ctx)))
		},
		Endpoint {
			query: Some(|| {
				let or_number = |description| v::optional(v::Schema::Union(vec![v::describe(v::string(), description), v::number()]));
				v::optional(v::object(vec![
					("limit", or_number("The number of users to return")),
					("offset", or_number("The offset to start from")),
					("sortBy", v::optional(v::describe(v::string(), "The field to sort by"))),
					("sortDirection", v::optional(v::describe(v::Schema::Enum(&["asc", "desc"]), "The direction to sort by"))),
					("filterField", v::optional(v::describe(v::string(), "The field to filter by"))),
					(
						"filterValue",
						v::optional(v::Schema::Union(vec![
							v::describe(v::string(), "The value to filter by"),
							v::number(),
							v::boolean(),
							v::array(v::string()),
							v::array(v::number()),
						])),
					),
					(
						"filterOperator",
						v::optional(v::describe(
							v::Schema::Enum(&["eq", "ne", "lt", "lte", "gt", "gte", "in", "not_in", "contains", "starts_with", "ends_with"]),
							"The operator to use for the filter",
						)),
					),
					("organizationId", v::optional(v::describe(v::string(), ORGANIZATION_ID))),
					("organizationSlug", v::optional(v::describe(v::string(), ORGANIZATION_SLUG))),
				]))
			}),
			require_headers: true,
			middleware: &[session_middleware],
			..Endpoint::new("listMembers", "/organization/list-members", &["GET"], |ctx| boxed(list_members(ctx)))
		},
		Endpoint {
			query: Some(|| {
				v::optional(v::object(vec![
					(
						"userId",
						v::optional(v::describe(v::string(), "The user ID to get the role for. If not provided, will default to the current user's")),
					),
					("organizationId", v::optional(v::describe(v::string(), ORGANIZATION_ID))),
					("organizationSlug", v::optional(v::describe(v::string(), ORGANIZATION_SLUG))),
				]))
			}),
			require_headers: true,
			middleware: &[session_middleware],
			..Endpoint::new("getActiveMemberRole", "/organization/get-active-member-role", &["GET"], |ctx| boxed(get_active_member_role(ctx)))
		},
	]
}
