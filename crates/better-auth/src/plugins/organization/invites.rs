//! Invitations. `routes/crud-invites.ts` upstream.

use std::sync::Arc;

use serde_json::{Value, json};

use super::adapter::{db, field, has_opaque_ids, present};
use super::members::membership_limit_reached;
use super::options::Config;
use super::permission::{
	can_view_invitations, has_permission, has_role, parse_role_list, parse_roles, unknown_roles, without_creator_role_invitations,
};
use super::{active_organization, codes, config, fail, fields, given, success, teams};
use crate::api::session::session_middleware;
use crate::api::{Ctx, Endpoint, Reply};
use crate::db::{Record, SessionWithUser};
use crate::error::{ApiError, Result, codes as base};
use crate::options::CookieAttributes;
use crate::runtime::boxed;
use crate::validation as v;

/// `shouldRequireVerifiedEmailForInvitationIdAction`: whether knowing an
/// invitation's id is not proof enough of owning its address.
fn requires_verified_email(ctx: &Ctx, config: &Config) -> bool {
	config.require_email_verification_on_invitation.unwrap_or_else(|| !has_opaque_ids(&ctx.auth))
}

fn email_verified(session: &SessionWithUser) -> bool {
	session.user.get("emailVerified").is_some_and(crate::db::schema::truthy)
}

fn expired(invitation: &Record) -> bool {
	invitation.get("expiresAt").and_then(crate::time::to_ms).is_some_and(|at| at < crate::runtime::now_ms())
}

fn is_pending(invitation: &Record) -> bool {
	invitation.get("status").and_then(Value::as_str) == Some("pending")
}

fn sent_to(invitation: &Record, session: &SessionWithUser) -> bool {
	field(invitation, "email").to_lowercase() == field(&session.user, "email").to_lowercase()
}

/// `teamId` of a body: one id, or several.
fn team_ids(body: &Value) -> Vec<String> {
	match body.get("teamId") {
		Some(Value::String(s)) => vec![s.clone()],
		Some(Value::Array(a)) => a.iter().filter_map(|t| t.as_str().map(String::from)).collect(),
		_ => vec![],
	}
}

async fn send_invitation_email(ctx: &Ctx, config: &Config, invitation: &Record, organization: &Record, member: &Record, session: &SessionWithUser) {
	let Some(send) = &config.send_invitation_email else { return };
	let mut inviter = member.clone();
	inviter.insert("user".into(), Value::Object(session.user.clone()));
	let data = json!({
		"id": invitation.get("id"),
		"role": invitation.get("role"),
		"email": field(invitation, "email").to_lowercase(),
		"organization": organization,
		"inviter": inviter,
		"invitation": invitation,
	});
	crate::api::routes::run_callback(ctx, send, vec![data, ctx.request_json()]).await;
}

async fn create_invitation(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	fields::parse_body(ctx, &config, "invitation", &["email", "role", "organizationId", "resend", "teamId"])?;
	let session = ctx.current_session().clone();
	let Some(organization_id) = given(&ctx.body, "organizationId").or_else(|| active_organization(&session)) else {
		return Err(fail("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND));
	};
	let email = ctx.body_str("email").unwrap_or_default().to_lowercase();
	if !v::is_email(&email) {
		return Err(fail("BAD_REQUEST", base::INVALID_EMAIL));
	}
	let Some(member) = db(ctx, &config).find_member_by_org_id(&field(&session.user, "id"), &organization_id).await? else {
		return Err(fail("BAD_REQUEST", codes::MEMBER_NOT_FOUND));
	};
	if !has_permission(ctx, &config, &organization_id, &member, json!({ "invitation": ["create"] })).await? {
		return Err(fail("FORBIDDEN", codes::YOU_ARE_NOT_ALLOWED_TO_INVITE_USERS_TO_THIS_ORGANIZATION));
	}
	let creator = config.creator_role();
	// Validate, guard and store the same normalized list, so every later
	// role check sees the roles checked here.
	let roles = parse_role_list(&ctx.body["role"]);
	if roles.is_empty() {
		return Err(fail("BAD_REQUEST", codes::ROLE_NOT_FOUND));
	}
	let unknown = unknown_roles(ctx, &config, &organization_id, &roles).await?;
	if !unknown.is_empty() {
		return Err(ApiError::msg("BAD_REQUEST", format!("{}: {}", codes::ROLE_NOT_FOUND.code, unknown.join(", "))).into());
	}
	let may_grant_creator = has_role(&member, creator);
	let not_this_role = || fail("FORBIDDEN", codes::YOU_ARE_NOT_ALLOWED_TO_INVITE_USER_WITH_THIS_ROLE);
	if !may_grant_creator && roles.iter().any(|r| r == creator) {
		return Err(not_this_role());
	}
	if db(ctx, &config).find_member_by_email(&email, &organization_id).await?.is_some() {
		return Err(fail("BAD_REQUEST", codes::USER_IS_ALREADY_A_MEMBER_OF_THIS_ORGANIZATION));
	}
	let already_invited = db(ctx, &config).find_pending_invitation(&email, &organization_id).await?;
	let resend = ctx.body.get("resend").is_some_and(crate::db::schema::truthy);
	if !already_invited.is_empty() && !resend && !config.cancel_pending_invitations_on_re_invite {
		return Err(fail("BAD_REQUEST", codes::USER_IS_ALREADY_INVITED_TO_THIS_ORGANIZATION));
	}
	let Some(organization) = db(ctx, &config).find_organization_by_id(&organization_id).await? else {
		return Err(fail("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND));
	};

	// A resend reuses the pending invitation, with a new expiry.
	if let Some(existing) = already_invited.first().filter(|_| resend) {
		if !may_grant_creator && has_role(existing, creator) {
			return Err(not_this_role());
		}
		let mut update = Record::new();
		update.insert("expiresAt".into(), json!(config.invitation_expiry()));
		db(ctx, &config).set_invitation(&field(existing, "id"), update.clone()).await?;
		let mut updated = existing.clone();
		updated.extend(update);
		send_invitation_email(ctx, &config, &updated, &organization, &member, &session).await;
		return ctx.json(Value::Object(updated));
	}
	if let Some(earlier) = already_invited.first().filter(|_| config.cancel_pending_invitations_on_re_invite) {
		db(ctx, &config).update_invitation(&field(earlier, "id"), "canceled", None).await?;
	}

	let limit = match &config.invitation_limit {
		Some(limit) => limit.get(|| vec![json!({ "user": session.user, "organization": organization, "member": member }), ctx.view()]).await?,
		None => json!(100),
	};
	let pending = db(ctx, &config).find_pending_invitations(&organization_id).await?;
	if limit.as_f64().is_some_and(|limit| pending.len() as f64 >= limit) {
		return Err(fail("FORBIDDEN", codes::INVITATION_LIMIT_REACHED));
	}

	let team_ids = team_ids(&ctx.body);
	if let Some(team_options) = config.teams.as_ref().filter(|_| !team_ids.is_empty()) {
		if team_ids.iter().any(|id| id.contains(',')) {
			return Err(fail("BAD_REQUEST", codes::INVALID_TEAM_ID));
		}
		// Every team must belong to the organization the invitation is for,
		// whether or not teams have a size limit.
		for team_id in &team_ids {
			if db(ctx, &config).find_team_by_id(team_id, Some(&organization_id), false).await?.is_none() {
				return Err(fail("BAD_REQUEST", codes::TEAM_NOT_FOUND));
			}
		}
		for team_id in team_ids.iter().filter(|_| team_options.maximum_members_per_team.is_some()) {
			let Some(team) = db(ctx, &config).find_team_by_id(team_id, Some(&organization_id), true).await? else {
				return Err(fail("BAD_REQUEST", codes::TEAM_NOT_FOUND));
			};
			let maximum = teams::maximum_members(&config, team_id, Some(&session), &organization_id).await?;
			let members = team.get("members").and_then(Value::as_array).map_or(0, Vec::len);
			if maximum.and_then(|m| m.as_f64()).is_some_and(|maximum| members as f64 >= maximum) {
				return Err(fail("FORBIDDEN", codes::TEAM_MEMBER_LIMIT_REACHED));
			}
		}
	}

	let mut invitation_data = Record::new();
	invitation_data.insert("role".into(), json!(roles.join(",")));
	invitation_data.insert("email".into(), json!(email));
	invitation_data.insert("organizationId".into(), json!(organization_id));
	invitation_data.insert("teamIds".into(), json!(team_ids));
	let own = ["email", "role", "organizationId", "resend"];
	invitation_data
		.extend(ctx.body.as_object().into_iter().flatten().filter(|(k, _)| !own.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())));

	let mut hook_invitation = invitation_data.clone();
	hook_invitation.insert("inviterId".into(), session.user.get("id").cloned().unwrap_or(Value::Null));
	match team_ids.first() {
		Some(first) => hook_invitation.insert("teamId".into(), json!(first)),
		None => crate::db::take(&mut hook_invitation, "teamId"),
	};
	let hook_arg = json!({ "invitation": hook_invitation, "inviter": session.user, "organization": organization });
	if let Some(data) = config.hook("beforeCreateInvitation", hook_arg).await? {
		invitation_data.extend(data);
	}
	let inviter_id = session.user.get("id").cloned().unwrap_or(Value::Null);
	let invitation = db(ctx, &config).create_invitation(invitation_data, &inviter_id).await?;
	send_invitation_email(ctx, &config, &invitation, &organization, &member, &session).await;
	config.hook("afterCreateInvitation", json!({ "invitation": invitation, "inviter": session.user, "organization": organization })).await?;
	ctx.json(Value::Object(invitation))
}

/// The membership an accepted invitation grants: its teams, the member
/// row, and the organization as the session's active one.
async fn join_organization(ctx: &mut Ctx, config: Arc<Config>, session: SessionWithUser, invitation: Record) -> Result<Record> {
	let token = field(&session.session, "token");
	let user_id = field(&session.user, "id");
	let organization_id = field(&invitation, "organizationId");
	if let Some(team_ids) = present(&invitation, "teamId").filter(|_| config.teams.is_some()) {
		let team_ids: Vec<&str> = team_ids.split(',').collect();
		for team_id in &team_ids {
			// The team may have moved or gone since the invitation was sent.
			if db(ctx, &config).find_team_by_id(team_id, Some(&organization_id), false).await?.is_none() {
				return Err(fail("BAD_REQUEST", codes::TEAM_NOT_FOUND));
			}
			teams::join_team(ctx, &config, team_id, &user_id, Some(&session), &organization_id).await?;
		}
		if let [only] = team_ids[..] {
			let updated = db(ctx, &config).set_active_team(&token, Some(only)).await?;
			let session = SessionWithUser { session: updated.unwrap_or_else(|| session.session.clone()), user: session.user.clone() };
			ctx.set_session_cookie(&session, None, CookieAttributes::default()).await?;
		}
	}
	// Normalized again, for invitations stored before roles were trimmed.
	let mut member = Record::new();
	member.insert("organizationId".into(), json!(organization_id));
	member.insert("userId".into(), json!(user_id));
	member.insert("role".into(), json!(parse_roles(invitation.get("role").unwrap_or(&Value::Null))));
	let member = db(ctx, &config).create_member(member).await?;
	db(ctx, &config).set_active_organization(&token, Some(&organization_id)).await?;
	Ok(member)
}

async fn accept_invitation(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.current_session().clone();
	let invitation_id = ctx.body_str("invitationId").unwrap_or_default().to_string();
	let found = db(ctx, &config).find_invitation_by_id(&invitation_id).await?;
	let Some(invitation) = found.filter(|i| !expired(i) && is_pending(i)) else {
		return Err(fail("BAD_REQUEST", codes::INVITATION_NOT_FOUND));
	};
	if !sent_to(&invitation, &session) {
		return Err(fail("FORBIDDEN", codes::YOU_ARE_NOT_THE_RECIPIENT_OF_THE_INVITATION));
	}
	if requires_verified_email(ctx, &config) && !email_verified(&session) {
		return Err(fail("FORBIDDEN", codes::EMAIL_VERIFICATION_REQUIRED_BEFORE_ACCEPTING_OR_REJECTING_INVITATION));
	}
	let Some(organization) = db(ctx, &config).find_organization_by_id(&field(&invitation, "organizationId")).await? else {
		return Err(fail("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND));
	};
	if membership_limit_reached(ctx, &config, &session.user, &organization).await? {
		return Err(fail("FORBIDDEN", codes::ORGANIZATION_MEMBERSHIP_LIMIT_REACHED));
	}
	config.hook("beforeAcceptInvitation", json!({ "invitation": invitation, "user": session.user, "organization": organization })).await?;

	// The guarded update claims the invitation: of concurrent accepts, one
	// wins the pending -> accepted transition. The membership work then runs
	// in a transaction, and if it fails the claim is released, so the invitee
	// can retry instead of being left accepted with no membership.
	let Some(accepted) = db(ctx, &config).update_invitation(&invitation_id, "accepted", Some("pending")).await? else {
		return Err(fail("BAD_REQUEST", codes::INVITATION_NOT_FOUND));
	};
	let work = (config.clone(), session.clone(), accepted.clone());
	let joined = ctx.in_transaction(move |ctx| boxed(join_organization(ctx, work.0, work.1, work.2))).await;
	let member = match joined {
		Ok(member) => member,
		Err(e) => {
			db(ctx, &config).update_invitation(&invitation_id, "pending", Some("accepted")).await?;
			return Err(e);
		}
	};
	let hook_arg = json!({ "invitation": accepted, "member": member, "user": session.user, "organization": organization });
	config.hook("afterAcceptInvitation", hook_arg).await?;
	ctx.json(json!({ "invitation": accepted, "member": member }))
}

async fn reject_invitation(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.current_session().clone();
	let invitation_id = ctx.body_str("invitationId").unwrap_or_default().to_string();
	let Some(invitation) = db(ctx, &config).find_invitation_by_id(&invitation_id).await?.filter(is_pending) else {
		return Err(ApiError::coded("BAD_REQUEST", "INVITATION_NOT_FOUND", "Invitation not found!").into());
	};
	if !sent_to(&invitation, &session) {
		return Err(fail("FORBIDDEN", codes::YOU_ARE_NOT_THE_RECIPIENT_OF_THE_INVITATION));
	}
	if requires_verified_email(ctx, &config) && !email_verified(&session) {
		return Err(fail("FORBIDDEN", codes::EMAIL_VERIFICATION_REQUIRED_BEFORE_ACCEPTING_OR_REJECTING_INVITATION));
	}
	let Some(organization) = db(ctx, &config).find_organization_by_id(&field(&invitation, "organizationId")).await? else {
		return Err(fail("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND));
	};
	config.hook("beforeRejectInvitation", json!({ "invitation": invitation, "user": session.user, "organization": organization })).await?;
	let rejected = db(ctx, &config).update_invitation(&invitation_id, "rejected", None).await?;
	let hook_invitation = rejected.clone().unwrap_or(invitation);
	config.hook("afterRejectInvitation", json!({ "invitation": hook_invitation, "user": session.user, "organization": organization })).await?;
	ctx.json(json!({ "invitation": rejected, "member": null }))
}

async fn cancel_invitation(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.current_session().clone();
	let invitation_id = ctx.body_str("invitationId").unwrap_or_default().to_string();
	let Some(invitation) = db(ctx, &config).find_invitation_by_id(&invitation_id).await? else {
		return Err(fail("BAD_REQUEST", codes::INVITATION_NOT_FOUND));
	};
	let organization_id = field(&invitation, "organizationId");
	let Some(member) = db(ctx, &config).find_member_by_org_id(&field(&session.user, "id"), &organization_id).await? else {
		return Err(fail("BAD_REQUEST", codes::MEMBER_NOT_FOUND));
	};
	if !has_permission(ctx, &config, &organization_id, &member, json!({ "invitation": ["cancel"] })).await? {
		return Err(fail("FORBIDDEN", codes::YOU_ARE_NOT_ALLOWED_TO_CANCEL_THIS_INVITATION));
	}
	let Some(organization) = db(ctx, &config).find_organization_by_id(&organization_id).await? else {
		return Err(fail("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND));
	};
	config.hook("beforeCancelInvitation", json!({ "invitation": invitation, "cancelledBy": session.user, "organization": organization })).await?;
	let canceled = db(ctx, &config).update_invitation(&invitation_id, "canceled", None).await?;
	let hook_invitation = canceled.clone().unwrap_or(invitation);
	config.hook("afterCancelInvitation", json!({ "invitation": hook_invitation, "cancelledBy": session.user, "organization": organization })).await?;
	ctx.json(json!(canceled))
}

async fn get_invitation(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let Some(session) = ctx.session_from_ctx(false, false).await? else {
		return Err(ApiError::msg("UNAUTHORIZED", "Not authenticated").into());
	};
	let id = ctx.query_str("id").unwrap_or_default().to_string();
	let Some(invitation) = db(ctx, &config).find_invitation_by_id(&id).await?.filter(|i| is_pending(i) && !expired(i)) else {
		return Err(fail("BAD_REQUEST", codes::INVITATION_NOT_FOUND));
	};
	if !sent_to(&invitation, &session) {
		return Err(fail("FORBIDDEN", codes::YOU_ARE_NOT_THE_RECIPIENT_OF_THE_INVITATION));
	}
	if requires_verified_email(ctx, &config) && !email_verified(&session) {
		return Err(fail("FORBIDDEN", codes::EMAIL_VERIFICATION_REQUIRED_FOR_INVITATION));
	}
	let organization_id = field(&invitation, "organizationId");
	let Some(organization) = db(ctx, &config).find_organization_by_id(&organization_id).await? else {
		return Err(fail("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND));
	};
	let Some(inviter) = db(ctx, &config).find_member_by_org_id(&field(&invitation, "inviterId"), &organization_id).await? else {
		return Err(fail("BAD_REQUEST", codes::INVITER_IS_NO_LONGER_A_MEMBER_OF_THE_ORGANIZATION));
	};
	let mut out = invitation;
	out.insert("organizationName".into(), organization.get("name").cloned().unwrap_or(Value::Null));
	out.insert("organizationSlug".into(), organization.get("slug").cloned().unwrap_or(Value::Null));
	out.insert("inviterEmail".into(), inviter.get("user").and_then(|u| u.get("email")).cloned().unwrap_or(Value::Null));
	ctx.json(Value::Object(out))
}

async fn list_invitations(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.current_session().clone();
	let Some(organization_id) = given(&ctx.query, "organizationId").or_else(|| active_organization(&session)) else {
		return Err(ApiError::msg("BAD_REQUEST", "Organization ID is required").into());
	};
	let Some(member) = db(ctx, &config).find_member_by_org_id(&field(&session.user, "id"), &organization_id).await? else {
		return Err(ApiError::msg("FORBIDDEN", "You are not a member of this organization").into());
	};
	if !can_view_invitations(ctx, &config, &organization_id, &member).await? {
		return Err(fail("FORBIDDEN", codes::YOU_ARE_NOT_ALLOWED_TO_LIST_INVITATIONS));
	}
	let invitations = db(ctx, &config).list_invitations(&organization_id).await?;
	ctx.json(json!(without_creator_role_invitations(invitations, &config, &member)))
}

async fn list_user_invitations(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.session_from_ctx(false, false).await?;
	let query_email = given(&ctx.query, "email");
	if ctx.request.is_some() && query_email.is_some() {
		return Err(ApiError::msg("BAD_REQUEST", "User email cannot be passed for client side API calls.").into());
	}
	// A session must show more than the email string before the invitations
	// sent to it are listed. A server-side call without one is trusted.
	if session.as_ref().is_some_and(|s| !email_verified(s)) {
		return Err(fail("FORBIDDEN", codes::EMAIL_VERIFICATION_REQUIRED_FOR_INVITATION));
	}
	let Some(email) = session.as_ref().and_then(|s| present(&s.user, "email")).or(query_email) else {
		return Err(ApiError::msg("BAD_REQUEST", "Missing session headers, or email query parameter.").into());
	};
	let invitations = db(ctx, &config).list_user_invitations(&email).await?;
	ctx.json(json!(invitations.into_iter().filter(is_pending).collect::<Vec<_>>()))
}

fn strings(names: &[&str]) -> Value {
	Value::Object(names.iter().map(|n| (n.to_string(), json!({ "type": "string" }))).collect())
}

fn invitation_id_body(description: &'static str) -> v::Schema {
	v::object(vec![("invitationId", v::describe(v::string(), description))])
}

pub(super) fn endpoints() -> Vec<Endpoint> {
	vec![
		Endpoint {
			operation_id: Some("createOrganizationInvitation"),
			body: Some(|| {
				v::loose(vec![
					("email", v::describe(v::string(), "The email address of the user to invite")),
					(
						"role",
						v::describe(
							v::Schema::Union(vec![
								v::describe(v::string(), "The role to assign to the user"),
								v::array(v::describe(v::string(), "The roles to assign to the user")),
							]),
							"The role(s) to assign to the user. It can be `admin`, `member`, owner. Eg: \"member\"",
						),
					),
					("organizationId", v::optional(v::describe(v::string(), "The organization ID to invite the user to"))),
					("resend", v::optional(v::describe(v::boolean(), "Resend the invitation email, if the user is already invited. Eg: true"))),
					(
						"teamId",
						v::Schema::Union(vec![
							v::optional(v::describe(v::string(), "The team ID to invite the user to")),
							v::optional(v::describe(v::array(v::string()), "The team IDs to invite the user to")),
						]),
					),
				])
			}),
			require_headers: true,
			middleware: &[session_middleware],
			openapi: Some(crate::api::OpenApi::new(|| {
				let names = ["id", "email", "role", "organizationId", "inviterId", "status", "expiresAt", "createdAt"];
				json!({
					"operationId": "createOrganizationInvitation",
					"description": "Create an invitation to an organization",
					"responses": success("Success", json!({ "type": "object", "properties": strings(&names), "required": names })),
				})
			})),
			..Endpoint::new("createInvitation", "/organization/invite-member", &["POST"], |ctx| boxed(create_invitation(ctx)))
		},
		// Upstream writes this endpoint's `openapi` beside `metadata`, where
		// nothing reads it, so it has no `metadata.openapi`.
		Endpoint {
			body: Some(|| invitation_id_body("The ID of the invitation to cancel")),
			require_headers: true,
			middleware: &[session_middleware],
			..Endpoint::new("cancelInvitation", "/organization/cancel-invitation", &["POST"], |ctx| boxed(cancel_invitation(ctx)))
		},
		Endpoint {
			body: Some(|| invitation_id_body("The ID of the invitation to accept")),
			require_headers: true,
			middleware: &[session_middleware],
			openapi: Some(crate::api::OpenApi::new(|| {
				let schema = json!({ "type": "object", "properties": { "invitation": { "type": "object" }, "member": { "type": "object" } } });
				json!({ "description": "Accept an invitation to an organization", "responses": success("Success", schema) })
			})),
			..Endpoint::new("acceptInvitation", "/organization/accept-invitation", &["POST"], |ctx| boxed(accept_invitation(ctx)))
		},
		Endpoint {
			query: Some(|| v::object(vec![("id", v::describe(v::string(), "The ID of the invitation to get"))])),
			require_headers: true,
			openapi: Some(crate::api::OpenApi::new(|| {
				let names = [
					"id",
					"email",
					"role",
					"organizationId",
					"inviterId",
					"status",
					"expiresAt",
					"organizationName",
					"organizationSlug",
					"inviterEmail",
				];
				json!({
					"description": "Get an invitation by ID",
					"responses": success("Success", json!({ "type": "object", "properties": strings(&names), "required": names })),
				})
			})),
			..Endpoint::new("getInvitation", "/organization/get-invitation", &["GET"], |ctx| boxed(get_invitation(ctx)))
		},
		Endpoint {
			body: Some(|| invitation_id_body("The ID of the invitation to reject")),
			require_headers: true,
			middleware: &[session_middleware],
			openapi: Some(crate::api::OpenApi::new(|| {
				let schema = json!({
					"type": "object",
					"properties": { "invitation": { "type": "object" }, "member": { "type": "object", "nullable": true } },
				});
				json!({ "description": "Reject an invitation to an organization", "responses": success("Success", schema) })
			})),
			..Endpoint::new("rejectInvitation", "/organization/reject-invitation", &["POST"], |ctx| boxed(reject_invitation(ctx)))
		},
		Endpoint {
			query: Some(|| {
				v::optional(v::object(vec![(
					"organizationId",
					v::optional(v::describe(v::string(), "The ID of the organization to list invitations for")),
				)]))
			}),
			require_headers: true,
			middleware: &[session_middleware],
			..Endpoint::new("listInvitations", "/organization/list-invitations", &["GET"], |ctx| boxed(list_invitations(ctx)))
		},
		Endpoint {
			query: Some(|| {
				v::optional(v::object(vec![(
					"email",
					v::optional(v::describe(
						v::string(),
						"The email of the user to list invitations for. This only works for server side API calls.",
					)),
				)]))
			}),
			openapi: Some(crate::api::OpenApi::new(|| {
				let mut properties = strings(&["id", "email", "role", "organizationId", "organizationName"]);
				properties["inviterId"] = json!({ "type": "string", "description": "The ID of the user who created the invitation" });
				properties["teamId"] =
					json!({ "type": "string", "description": "The ID of the team associated with the invitation", "nullable": true });
				for name in ["status", "expiresAt", "createdAt"] {
					properties[name] = json!({ "type": "string" });
				}
				let required = ["id", "email", "role", "organizationId", "organizationName", "inviterId", "status", "expiresAt", "createdAt"];
				json!({
					"description": "List all invitations a user has received",
					"responses": success(
						"Success",
						json!({ "type": "array", "items": { "type": "object", "properties": properties, "required": required } }),
					),
				})
			})),
			..Endpoint::new("listUserInvitations", "/organization/list-user-invitations", &["GET"], |ctx| boxed(list_user_invitations(ctx)))
		},
	]
}
