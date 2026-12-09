//! Teams. `routes/crud-team.ts` upstream.

use std::sync::Arc;

use serde_json::{Value, json};

use super::adapter::{db, field, present};
use super::options::{Computed, Config};
use super::permission::has_permission;
use super::{active_organization, codes, config, fail, fields, given, success, unauthorized};
use crate::api::session::session_middleware;
use crate::api::{Ctx, Endpoint, Reply};
use crate::db::{Record, SessionWithUser};
use crate::error::{ApiError, Result};
use crate::options::CookieAttributes;
use crate::runtime::boxed;
use crate::validation as v;

/// `teams.maximumMembersPerTeam` for a team: `None` when teams have no
/// size limit. A limit given as a function needs the caller's session.
pub(super) async fn maximum_members(
	config: &Config,
	team_id: &str,
	session: Option<&SessionWithUser>,
	organization_id: &str,
) -> Result<Option<Value>> {
	let Some(limit) = config.teams.as_ref().and_then(|t| t.maximum_members_per_team.as_ref()) else { return Ok(None) };
	match (limit, session) {
		(Computed::Fn(_), None) => Err(unauthorized()),
		(limit, session) => {
			let session = session.map(SessionWithUser::to_json).unwrap_or(Value::Null);
			Ok(Some(limit.get(|| vec![json!({ "teamId": team_id, "session": session, "organizationId": organization_id })]).await?))
		}
	}
}

/// Adds the user to the team, within its size limit.
pub(super) async fn join_team(
	ctx: &Ctx,
	config: &Config,
	team_id: &str,
	user_id: &str,
	session: Option<&SessionWithUser>,
	organization_id: &str,
) -> Result<Record> {
	let Some(maximum) = maximum_members(config, team_id, session, organization_id).await? else {
		return db(ctx, config).find_or_create_team_member(team_id, user_id).await;
	};
	db(ctx, config).add_team_member_with_limit(team_id, user_id, &maximum).await?.ok_or_else(|| fail("FORBIDDEN", codes::TEAM_MEMBER_LIMIT_REACHED))
}

fn active_team(session: &SessionWithUser) -> Option<String> {
	present(&session.session, "activeTeamId")
}

fn user_of(session: &Option<SessionWithUser>) -> Value {
	session.as_ref().map_or(Value::Null, |s| Value::Object(s.user.clone()))
}

async fn create_team(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	fields::parse_body(ctx, &config, "team", &["name", "organizationId"])?;
	let session = ctx.session_from_ctx(false, false).await?;
	if session.is_none() && (ctx.request.is_some() || ctx.headers.is_some()) {
		return Err(unauthorized());
	}
	let Some(organization_id) = given(&ctx.body, "organizationId").or_else(|| session.as_ref().and_then(active_organization)) else {
		return Err(fail("BAD_REQUEST", codes::NO_ACTIVE_ORGANIZATION));
	};
	if let Some(session) = &session {
		let Some(member) = db(ctx, &config).find_member_by_org_id(&field(&session.user, "id"), &organization_id).await? else {
			return Err(fail("FORBIDDEN", codes::YOU_ARE_NOT_ALLOWED_TO_INVITE_USERS_TO_THIS_ORGANIZATION));
		};
		if !has_permission(ctx, &config, &organization_id, &member, json!({ "team": ["create"] })).await? {
			return Err(fail("FORBIDDEN", codes::YOU_ARE_NOT_ALLOWED_TO_CREATE_TEAMS_IN_THIS_ORGANIZATION));
		}
	}
	let existing = db(ctx, &config).list_teams(&organization_id).await?;
	let maximum = match config.teams.as_ref().and_then(|t| t.maximum_teams.as_ref()) {
		Some(limit) => {
			let session = session.as_ref().map(SessionWithUser::to_json).unwrap_or(Value::Null);
			limit.get(|| vec![json!({ "organizationId": organization_id, "session": session }), ctx.view()]).await?
		}
		None => Value::Null,
	};
	if maximum.as_f64().is_some_and(|maximum| maximum != 0.0 && existing.len() as f64 >= maximum) {
		return Err(fail("BAD_REQUEST", codes::YOU_HAVE_REACHED_THE_MAXIMUM_NUMBER_OF_TEAMS));
	}
	let Some(organization) = db(ctx, &config).find_organization_by_id(&organization_id).await? else {
		return Err(fail("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND));
	};
	let mut hook_team = Record::new();
	hook_team.insert("name".into(), ctx.body["name"].clone());
	hook_team.insert("organizationId".into(), json!(organization_id));
	let additional = ctx.body.as_object().into_iter().flatten().filter(|(k, _)| !["name", "organizationId"].contains(&k.as_str()));
	hook_team.extend(additional.map(|(k, v)| (k.clone(), v.clone())));
	let now = crate::time::now_iso();
	let mut team_data = hook_team.clone();
	team_data.insert("createdAt".into(), json!(now));
	team_data.insert("updatedAt".into(), json!(now));
	let user = user_of(&session);
	if let Some(data) = config.hook("beforeCreateTeam", json!({ "team": hook_team, "user": user, "organization": organization })).await? {
		team_data.extend(data);
	}
	let team = db(ctx, &config).create_team(team_data).await?;
	config.hook("afterCreateTeam", json!({ "team": team, "user": user, "organization": organization })).await?;
	ctx.json(Value::Object(team))
}

/// Deletes the team, and drops it from the pending invitations so they
/// stay acceptable; one left with no team becomes an organization-level
/// invitation.
async fn delete_team(ctx: &mut Ctx, config: Arc<Config>, team_id: String, organization_id: String) -> Result<()> {
	db(ctx, &config).delete_team(&team_id).await?;
	for invitation in db(ctx, &config).find_pending_invitations(&organization_id).await? {
		let Some(invited_to) = present(&invitation, "teamId") else { continue };
		let ids: Vec<&str> = invited_to.split(',').collect();
		if !ids.contains(&team_id.as_str()) {
			continue;
		}
		let remaining: Vec<&str> = ids.into_iter().filter(|id| *id != team_id).collect();
		let mut update = Record::new();
		update.insert("teamId".into(), if remaining.is_empty() { Value::Null } else { json!(remaining.join(",")) });
		db(ctx, &config).set_invitation(&field(&invitation, "id"), update).await?;
	}
	Ok(())
}

async fn remove_team(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.session_from_ctx(false, false).await?;
	let Some(organization_id) = given(&ctx.body, "organizationId").or_else(|| session.as_ref().and_then(active_organization)) else {
		return Err(fail("BAD_REQUEST", codes::NO_ACTIVE_ORGANIZATION));
	};
	if session.is_none() && (ctx.request.is_some() || ctx.headers.is_some()) {
		return Err(unauthorized());
	}
	let team_id = ctx.body_str("teamId").unwrap_or_default().to_string();
	if let Some(session) = &session {
		let member = db(ctx, &config).find_member_by_org_id(&field(&session.user, "id"), &organization_id).await?;
		let Some(member) = member.filter(|_| active_team(session).as_deref() != Some(team_id.as_str())) else {
			return Err(fail("FORBIDDEN", codes::YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_TEAM));
		};
		if !has_permission(ctx, &config, &organization_id, &member, json!({ "team": ["delete"] })).await? {
			return Err(fail("FORBIDDEN", codes::YOU_ARE_NOT_ALLOWED_TO_DELETE_TEAMS_IN_THIS_ORGANIZATION));
		}
	}
	let found = db(ctx, &config).find_team_by_id(&team_id, Some(&organization_id), false).await?;
	let Some(team) = found.filter(|t| field(t, "organizationId") == organization_id) else {
		return Err(fail("BAD_REQUEST", codes::TEAM_NOT_FOUND));
	};
	let allow_removing_all = config.teams.as_ref().is_some_and(|t| t.allow_removing_all_teams);
	if !allow_removing_all && db(ctx, &config).list_teams(&organization_id).await?.len() <= 1 {
		return Err(fail("BAD_REQUEST", codes::UNABLE_TO_REMOVE_LAST_TEAM));
	}
	let Some(organization) = db(ctx, &config).find_organization_by_id(&organization_id).await? else {
		return Err(fail("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND));
	};
	let hook_arg = json!({ "team": team, "user": user_of(&session), "organization": organization });
	config.hook("beforeDeleteTeam", hook_arg.clone()).await?;
	let work = (config.clone(), field(&team, "id"), organization_id);
	ctx.in_transaction(move |ctx| boxed(delete_team(ctx, work.0, work.1, work.2))).await?;
	config.hook("afterDeleteTeam", hook_arg).await?;
	ctx.json(json!({ "message": "Team removed successfully." }))
}

async fn update_team(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let data = fields::parse(&config, "team", &ctx.body["data"], &["name", "organizationId"], true, &["body", "data"])?;
	let session = ctx.current_session().clone();
	let Some(organization_id) = present(&data, "organizationId").or_else(|| active_organization(&session)) else {
		return Err(fail("BAD_REQUEST", codes::NO_ACTIVE_ORGANIZATION));
	};
	let not_allowed = || fail("FORBIDDEN", codes::YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_TEAM);
	let Some(member) = db(ctx, &config).find_member_by_org_id(&field(&session.user, "id"), &organization_id).await? else {
		return Err(not_allowed());
	};
	if !has_permission(ctx, &config, &organization_id, &member, json!({ "team": ["update"] })).await? {
		return Err(not_allowed());
	}
	let team_id = ctx.body_str("teamId").unwrap_or_default().to_string();
	let found = db(ctx, &config).find_team_by_id(&team_id, Some(&organization_id), false).await?;
	let Some(team) = found.filter(|t| field(t, "organizationId") == organization_id) else {
		return Err(fail("BAD_REQUEST", codes::TEAM_NOT_FOUND));
	};
	let Some(organization) = db(ctx, &config).find_organization_by_id(&organization_id).await? else {
		return Err(fail("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND));
	};
	let mut updates: Record = data.into_iter().filter(|(k, _)| k != "organizationId").collect();
	let hook_arg = json!({ "team": team, "updates": updates, "user": session.user, "organization": organization });
	// A hook's `data` replaces the updates.
	if let Some(replaced) = config.hook("beforeUpdateTeam", hook_arg).await? {
		updates = replaced;
	}
	let updated = db(ctx, &config).update_team(&field(&team, "id"), updates).await?;
	config.hook("afterUpdateTeam", json!({ "team": updated, "user": session.user, "organization": organization })).await?;
	ctx.json(json!(updated))
}

async fn list_organization_teams(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.current_session().clone();
	let Some(organization_id) = given(&ctx.query, "organizationId").or_else(|| active_organization(&session)) else {
		return Err(fail("BAD_REQUEST", codes::NO_ACTIVE_ORGANIZATION));
	};
	if db(ctx, &config).find_member_by_org_id(&field(&session.user, "id"), &organization_id).await?.is_none() {
		return Err(fail("FORBIDDEN", codes::YOU_ARE_NOT_ALLOWED_TO_ACCESS_THIS_ORGANIZATION));
	}
	ctx.json(json!(db(ctx, &config).list_teams(&organization_id).await?))
}

/// Sets the session's active team and refreshes its cookie.
async fn activate(ctx: &mut Ctx, config: &Config, session: &SessionWithUser, team_id: Option<&str>) -> Result<()> {
	let updated = db(ctx, config).set_active_team(&field(&session.session, "token"), team_id).await?;
	let session = SessionWithUser { session: updated.unwrap_or_else(|| session.session.clone()), user: session.user.clone() };
	ctx.set_session_cookie(&session, None, CookieAttributes::default()).await
}

async fn set_active_team(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.current_session().clone();
	let current = active_team(&session);
	if ctx.body.get("teamId") == Some(&Value::Null) {
		if current.is_some() {
			activate(ctx, &config, &session, None).await?;
		}
		return ctx.json(Value::Null);
	}
	let Some(team_id) = given(&ctx.body, "teamId").or(current) else { return ctx.json(Value::Null) };
	let Some(organization_id) = active_organization(&session) else { return Err(fail("BAD_REQUEST", codes::NO_ACTIVE_ORGANIZATION)) };
	let Some(team) = db(ctx, &config).find_team_by_id(&team_id, Some(&organization_id), false).await? else {
		return Err(fail("BAD_REQUEST", codes::TEAM_NOT_FOUND));
	};
	if db(ctx, &config).find_team_member(&team_id, &field(&session.user, "id")).await?.is_none() {
		return Err(fail("FORBIDDEN", codes::USER_IS_NOT_A_MEMBER_OF_THE_TEAM));
	}
	activate(ctx, &config, &session, Some(&field(&team, "id"))).await?;
	ctx.json(Value::Object(team))
}

fn in_organization(teams: Vec<Record>, organization_id: &str) -> Value {
	json!(teams.into_iter().filter(|t| field(t, "organizationId") == organization_id).collect::<Vec<_>>())
}

async fn list_user_teams(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.current_session().clone();
	let caller = field(&session.user, "id");
	let target = given(&ctx.query, "userId").unwrap_or_else(|| caller.clone());
	let explicit = given(&ctx.query, "organizationId");
	let organization_id = explicit.clone().or_else(|| active_organization(&session));
	let not_a_member = || fail("FORBIDDEN", codes::YOU_ARE_NOT_A_MEMBER_OF_THIS_ORGANIZATION);

	if target != caller {
		let Some(organization_id) = organization_id else { return Err(fail("BAD_REQUEST", codes::NO_ACTIVE_ORGANIZATION)) };
		let Some(requester) = db(ctx, &config).find_member_by_org_id(&caller, &organization_id).await? else { return Err(not_a_member()) };
		// Another member's teams are membership data: only roles that can
		// manage members may see them.
		if !has_permission(ctx, &config, &organization_id, &requester, json!({ "member": ["update"] })).await? {
			return Err(fail("FORBIDDEN", codes::YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_MEMBER));
		}
		if db(ctx, &config).find_member_by_org_id(&target, &organization_id).await?.is_none() {
			return Err(fail("BAD_REQUEST", codes::USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION));
		}
		let teams = db(ctx, &config).list_teams_by_user(&target).await?;
		return ctx.json(in_organization(teams, &organization_id));
	}
	// The caller's own teams: of one organization when it is named, else of
	// every organization they belong to.
	if let Some(organization_id) = explicit {
		if db(ctx, &config).find_member_by_org_id(&caller, &organization_id).await?.is_none() {
			return Err(not_a_member());
		}
		let teams = db(ctx, &config).list_teams_by_user(&caller).await?;
		return ctx.json(in_organization(teams, &organization_id));
	}
	// A team membership alone is not enough: a stray row could otherwise
	// surface another organization's team.
	let teams = db(ctx, &config).list_teams_by_user(&caller).await?;
	let mut member_of: Vec<String> = vec![];
	let mut checked: Vec<String> = vec![];
	for team in &teams {
		let organization_id = field(team, "organizationId");
		if checked.contains(&organization_id) {
			continue;
		}
		if db(ctx, &config).check_membership(&caller, &organization_id).await?.is_some() {
			member_of.push(organization_id.clone());
		}
		checked.push(organization_id);
	}
	ctx.json(json!(teams.into_iter().filter(|t| member_of.contains(&field(t, "organizationId"))).collect::<Vec<_>>()))
}

async fn list_team_members(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.current_session().clone();
	let Some(team_id) = given(&ctx.query, "teamId").or_else(|| active_team(&session)) else {
		return Err(fail("BAD_REQUEST", codes::YOU_DO_NOT_HAVE_AN_ACTIVE_TEAM));
	};
	// The caller must belong to the team's organization: a team membership
	// alone could point at another organization's team.
	let Some(team) = db(ctx, &config).find_team_by_id(&team_id, None, false).await? else {
		return Err(fail("BAD_REQUEST", codes::TEAM_NOT_FOUND));
	};
	let user_id = field(&session.user, "id");
	let not_a_member = || fail("BAD_REQUEST", codes::USER_IS_NOT_A_MEMBER_OF_THE_TEAM);
	if db(ctx, &config).check_membership(&user_id, &field(&team, "organizationId")).await?.is_none() {
		return Err(not_a_member());
	}
	if db(ctx, &config).find_team_member(&team_id, &user_id).await?.is_none() {
		return Err(not_a_member());
	}
	ctx.json(json!(db(ctx, &config).list_team_members(&team_id).await?))
}

/// What adding to and removing from a team both establish first.
struct TeamChange {
	session: SessionWithUser,
	organization_id: String,
	team_id: String,
	user_id: String,
	team: Record,
	organization: Record,
	user: Record,
}

/// Checks the caller may do `permission` on members, and that the user
/// and the team in the body belong to the organization.
async fn team_change(ctx: &Ctx, config: &Config, permission: &str, denied: crate::error::ErrorCode) -> Result<TeamChange> {
	let session = ctx.current_session().clone();
	let Some(organization_id) = given(&ctx.body, "organizationId").or_else(|| active_organization(&session)) else {
		return Err(fail("BAD_REQUEST", codes::NO_ACTIVE_ORGANIZATION));
	};
	let not_in_organization = || fail("BAD_REQUEST", codes::USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION);
	let Some(current) = db(ctx, config).find_member_by_org_id(&field(&session.user, "id"), &organization_id).await? else {
		return Err(not_in_organization());
	};
	if !has_permission(ctx, config, &organization_id, &current, json!({ "member": [permission] })).await? {
		return Err(fail("FORBIDDEN", denied));
	}
	let user_id = ctx.body_str("userId").unwrap_or_default().to_string();
	if db(ctx, config).find_member_by_org_id(&user_id, &organization_id).await?.is_none() {
		return Err(not_in_organization());
	}
	let team_id = ctx.body_str("teamId").unwrap_or_default().to_string();
	let Some(team) = db(ctx, config).find_team_by_id(&team_id, Some(&organization_id), false).await? else {
		return Err(fail("BAD_REQUEST", codes::TEAM_NOT_FOUND));
	};
	let Some(organization) = db(ctx, config).find_organization_by_id(&organization_id).await? else {
		return Err(fail("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND));
	};
	let Some(user) = ctx.internal().find_user_by_id(ctx.scope(), &user_id).await? else {
		return Err(ApiError::msg("BAD_REQUEST", "User not found").into());
	};
	Ok(TeamChange { session, organization_id, team_id, user_id, team, organization, user })
}

async fn add_team_member(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let c = team_change(ctx, &config, "update", codes::YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_TEAM_MEMBER).await?;
	let requested = json!({ "teamId": c.team_id, "userId": c.user_id });
	config.hook("beforeAddTeamMember", json!({ "teamMember": requested, "team": c.team, "user": c.user, "organization": c.organization })).await?;
	let team_member = join_team(ctx, &config, &c.team_id, &c.user_id, Some(&c.session), &c.organization_id).await?;
	config.hook("afterAddTeamMember", json!({ "teamMember": team_member, "team": c.team, "user": c.user, "organization": c.organization })).await?;
	ctx.json(Value::Object(team_member))
}

async fn remove_team_member(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let c = team_change(ctx, &config, "delete", codes::YOU_ARE_NOT_ALLOWED_TO_REMOVE_A_TEAM_MEMBER).await?;
	let Some(team_member) = db(ctx, &config).find_team_member(&c.team_id, &c.user_id).await? else {
		return Err(fail("BAD_REQUEST", codes::USER_IS_NOT_A_MEMBER_OF_THE_TEAM));
	};
	let hook_arg = json!({ "teamMember": team_member, "team": c.team, "user": c.user, "organization": c.organization });
	config.hook("beforeRemoveTeamMember", hook_arg.clone()).await?;
	db(ctx, &config).remove_team_member(&c.team_id, &c.user_id).await?;
	config.hook("afterRemoveTeamMember", hook_arg).await?;
	ctx.json(json!({ "message": "Team member removed successfully." }))
}

fn date_time(description: &str) -> Value {
	json!({ "type": "string", "format": "date-time", "description": description })
}

fn described(description: &str) -> Value {
	json!({ "type": "string", "description": description })
}

fn team_response(id: &str, name: &str) -> Value {
	json!({
		"type": "object",
		"properties": {
			"id": described(id),
			"name": described(name),
			"organizationId": described("ID of the organization the team belongs to"),
			"createdAt": date_time("Timestamp when the team was created"),
			"updatedAt": date_time("Timestamp when the team was last updated"),
		},
		"required": ["id", "name", "organizationId", "createdAt", "updatedAt"],
	})
}

fn team_member_response() -> Value {
	json!({
		"type": "object",
		"description": "The team member",
		"properties": {
			"id": described("Unique identifier of the team member"),
			"userId": described("The user ID of the team member"),
			"teamId": described("The team ID of the team the team member is in"),
			"createdAt": date_time("Timestamp when the team member was created"),
		},
		"required": ["id", "userId", "teamId", "createdAt"],
	})
}

fn message_response(message: &str) -> Value {
	json!({
		"type": "object",
		"properties": {
			"message": { "type": "string", "description": "Confirmation message indicating successful removal", "enum": [message] },
		},
		"required": ["message"],
	})
}

fn team_ref() -> Value {
	json!({ "type": "object", "description": "The team", "$ref": "#/components/schemas/Team" })
}

fn team_member_body(team: &'static str, user: &'static str) -> v::Schema {
	v::object(vec![
		("teamId", v::describe(v::string(), team)),
		("userId", v::describe(v::Schema::CoerceString, user)),
		(
			"organizationId",
			v::optional(v::describe(
				v::string(),
				"The organization ID which the team falls under. If not provided, it will default to the user's active organization.",
			)),
		),
	])
}

pub(super) fn endpoints() -> Vec<Endpoint> {
	vec![
		Endpoint {
			body: Some(|| {
				v::loose(vec![
					("name", v::describe(v::string(), "The name of the team. Eg: \"my-team\"")),
					(
						"organizationId",
						v::optional(v::describe(
							v::string(),
							"The organization ID which the team will be created in. Defaults to the active organization. Eg: \"organization-id\"",
						)),
					),
				])
			}),
			openapi: Some(crate::api::OpenApi::new(|| {
				json!({
					"description": "Create a new team within an organization",
					"responses": success("Team created successfully", team_response("Unique identifier of the created team", "Name of the team")),
				})
			})),
			..Endpoint::new("createTeam", "/organization/create-team", &["POST"], |ctx| boxed(create_team(ctx)))
		},
		Endpoint {
			query: Some(|| {
				v::optional(v::object(vec![(
					"organizationId",
					v::optional(v::describe(
						v::string(),
						"The organization ID which the teams are under to list. Defaults to the users active organization. Eg: \"organization-id\"",
					)),
				)]))
			}),
			require_headers: true,
			middleware: &[session_middleware],
			openapi: Some(crate::api::OpenApi::new(|| {
				let schema = json!({
					"type": "array",
					"items": team_response("Unique identifier of the team", "Name of the team"),
					"description": "Array of team objects within the organization",
				});
				json!({ "description": "List all teams in an organization", "responses": success("Teams retrieved successfully", schema) })
			})),
			..Endpoint::new("listOrganizationTeams", "/organization/list-teams", &["GET"], |ctx| boxed(list_organization_teams(ctx)))
		},
		Endpoint {
			body: Some(|| {
				v::object(vec![
					("teamId", v::describe(v::string(), "The team ID of the team to remove. Eg: \"team-id\"")),
					(
						"organizationId",
						v::optional(v::describe(
							v::string(),
							"The organization ID which the team falls under. If not provided, it will default to the user's active organization. Eg: \"organization-id\"",
						)),
					),
				])
			}),
			openapi: Some(crate::api::OpenApi::new(|| {
				json!({
					"description": "Remove a team from an organization",
					"responses": success("Team removed successfully", message_response("Team removed successfully.")),
				})
			})),
			..Endpoint::new("removeTeam", "/organization/remove-team", &["POST"], |ctx| boxed(remove_team(ctx)))
		},
		Endpoint {
			body: Some(|| {
				v::object(vec![
					("teamId", v::describe(v::string(), "The ID of the team to be updated. Eg: \"team-id\"")),
					("data", v::loose(vec![("name", v::optional(v::nonempty())), ("organizationId", v::optional(v::string()))])),
				])
			}),
			require_headers: true,
			middleware: &[session_middleware],
			openapi: Some(crate::api::OpenApi::new(|| {
				json!({
					"description": "Update an existing team in an organization",
					"responses": success("Team updated successfully", team_response("Unique identifier of the updated team", "Updated name of the team")),
				})
			})),
			..Endpoint::new("updateTeam", "/organization/update-team", &["POST"], |ctx| boxed(update_team(ctx)))
		},
		Endpoint {
			body: Some(|| {
				v::object(vec![(
					"teamId",
					v::optional(v::nullable(v::describe(v::string(), "The team id to set as active. It can be null to unset the active team"))),
				)])
			}),
			require_headers: true,
			middleware: &[session_middleware],
			openapi: Some(crate::api::OpenApi::new(
				|| json!({ "description": "Set the active team for the current active organization", "responses": success("Success", team_ref()) }),
			)),
			..Endpoint::new("setActiveTeam", "/organization/set-active-team", &["POST"], |ctx| boxed(set_active_team(ctx)))
		},
		Endpoint {
			query: Some(|| {
				v::optional(v::object(vec![
					("userId", v::describe(v::optional(v::string()), "The user ID to list teams for. Defaults to the current session user.")),
					(
						"organizationId",
						v::describe(
							v::optional(v::string()),
							"The organization ID to scope the team list to. When omitted on a self-query, teams are returned across every organization the user belongs to. When querying another user, falls back to the session's active organization and is required if there is no active organization.",
						),
					),
				]))
			}),
			require_headers: true,
			middleware: &[session_middleware],
			openapi: Some(crate::api::OpenApi::new(|| {
				let schema = json!({ "type": "array", "items": team_ref(), "description": "Array of team objects within the organization" });
				json!({
					"description": "List teams for a user. Without parameters, returns teams for the current user across every organization they belong to. Pass `organizationId` to scope the result to a specific organization. Pass `userId` to list teams for another member; this requires `member:update` permission in the target organization (the explicit `organizationId` if provided, otherwise the session's active organization).",
					"responses": success("Teams retrieved successfully", schema),
				})
			})),
			..Endpoint::new("listUserTeams", "/organization/list-user-teams", &["GET"], |ctx| boxed(list_user_teams(ctx)))
		},
		Endpoint {
			query: Some(|| {
				v::optional(v::object(vec![(
					"teamId",
					v::describe(
						v::optional(v::string()),
						"The team whose members we should return. If this is not provided the members of the current active team get returned.",
					),
				)]))
			}),
			require_headers: true,
			middleware: &[session_middleware],
			openapi: Some(crate::api::OpenApi::new(|| {
				let schema =
					json!({ "type": "array", "items": team_member_response(), "description": "Array of team member objects within the team" });
				json!({ "description": "List the members of the given team.", "responses": success("Teams retrieved successfully", schema) })
			})),
			..Endpoint::new("listTeamMembers", "/organization/list-team-members", &["GET"], |ctx| boxed(list_team_members(ctx)))
		},
		Endpoint {
			body: Some(|| {
				team_member_body("The team the user should be a member of.", "The user Id which represents the user to be added as a member.")
			}),
			require_headers: true,
			middleware: &[session_middleware],
			openapi: Some(crate::api::OpenApi::new(
				|| json!({ "description": "The newly created member", "responses": success("Team member created successfully", team_member_response()) }),
			)),
			..Endpoint::new("addTeamMember", "/organization/add-team-member", &["POST"], |ctx| boxed(add_team_member(ctx)))
		},
		Endpoint {
			body: Some(|| team_member_body("The team the user should be removed from.", "The user which should be removed from the team.")),
			require_headers: true,
			middleware: &[session_middleware],
			openapi: Some(crate::api::OpenApi::new(|| {
				json!({
					"description": "Remove a member from a team",
					"responses": success("Team member removed successfully", message_response("Team member removed successfully.")),
				})
			})),
			..Endpoint::new("removeTeamMember", "/organization/remove-team-member", &["POST"], |ctx| boxed(remove_team_member(ctx)))
		},
	]
}
