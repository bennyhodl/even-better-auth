//! The organization plugin: organizations, their members and invitations,
//! teams, and what each role may do.
//!
//! The modules follow upstream's files: [`options`] (`types.ts`), `schema`
//! (the tables), `adapter` (the queries), `permission` (roles and
//! `hasPermission`), and one module per `routes/crud-*.ts`: `org`,
//! `members`, `invites`, `teams` and `access_control`. `api` holds the
//! typed calls.

mod access_control;
mod adapter;
mod api;
mod fields;
mod invites;
mod members;
mod options;
mod org;
mod permission;
mod schema;
mod teams;

use std::sync::Arc;

use serde_json::{Value, json};

use super::Plugin;
use crate::api::{Ctx, Endpoint};
use crate::db::SessionWithUser;
use crate::error::{ApiError, Error, ErrorCode};
use crate::options::PluginOptions;

pub use api::*;
pub use options::{DefaultTeam, DynamicAccessControl, Options, OrganizationHooks, SchemaOptions, Setting, TableMapping, Teams};
pub use permission::{admin_role, default_roles, default_statements, member_role, owner_role, parse_role_list, parse_roles};
pub use schema::schema;

crate::error::error_codes! {
	/// `ORGANIZATION_ERROR_CODES` upstream.
	YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_ORGANIZATION = "You are not allowed to create a new organization",
	YOU_HAVE_REACHED_THE_MAXIMUM_NUMBER_OF_ORGANIZATIONS = "You have reached the maximum number of organizations",
	ORGANIZATION_ALREADY_EXISTS = "Organization already exists",
	ORGANIZATION_SLUG_ALREADY_TAKEN = "Organization slug already taken",
	ORGANIZATION_NOT_FOUND = "Organization not found",
	USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION = "User is not a member of the organization",
	YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_ORGANIZATION = "You are not allowed to update this organization",
	YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_ORGANIZATION = "You are not allowed to delete this organization",
	NO_ACTIVE_ORGANIZATION = "No active organization",
	USER_IS_ALREADY_A_MEMBER_OF_THIS_ORGANIZATION = "User is already a member of this organization",
	MEMBER_NOT_FOUND = "Member not found",
	ROLE_NOT_FOUND = "Role not found",
	YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_TEAM = "You are not allowed to create a new team",
	TEAM_ALREADY_EXISTS = "Team already exists",
	TEAM_NOT_FOUND = "Team not found",
	YOU_CANNOT_LEAVE_THE_ORGANIZATION_AS_THE_ONLY_OWNER = "You cannot leave the organization as the only owner",
	YOU_CANNOT_LEAVE_THE_ORGANIZATION_WITHOUT_AN_OWNER = "You cannot leave the organization without an owner",
	YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_MEMBER = "You are not allowed to delete this member",
	YOU_ARE_NOT_ALLOWED_TO_INVITE_USERS_TO_THIS_ORGANIZATION = "You are not allowed to invite users to this organization",
	USER_IS_ALREADY_INVITED_TO_THIS_ORGANIZATION = "User is already invited to this organization",
	INVITATION_NOT_FOUND = "Invitation not found",
	YOU_ARE_NOT_THE_RECIPIENT_OF_THE_INVITATION = "You are not the recipient of the invitation",
	EMAIL_VERIFICATION_REQUIRED_BEFORE_ACCEPTING_OR_REJECTING_INVITATION = "Email verification required before accepting or rejecting invitation",
	EMAIL_VERIFICATION_REQUIRED_FOR_INVITATION = "Email verification required to view or list invitations for the session email",
	YOU_ARE_NOT_ALLOWED_TO_CANCEL_THIS_INVITATION = "You are not allowed to cancel this invitation",
	YOU_ARE_NOT_ALLOWED_TO_LIST_INVITATIONS = "You are not allowed to list invitations for this organization",
	INVITER_IS_NO_LONGER_A_MEMBER_OF_THE_ORGANIZATION = "Inviter is no longer a member of the organization",
	YOU_ARE_NOT_ALLOWED_TO_INVITE_USER_WITH_THIS_ROLE = "You are not allowed to invite a user with this role",
	FAILED_TO_RETRIEVE_INVITATION = "Failed to retrieve invitation",
	YOU_HAVE_REACHED_THE_MAXIMUM_NUMBER_OF_TEAMS = "You have reached the maximum number of teams",
	UNABLE_TO_REMOVE_LAST_TEAM = "Unable to remove last team",
	YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_MEMBER = "You are not allowed to update this member",
	ORGANIZATION_MEMBERSHIP_LIMIT_REACHED = "Organization membership limit reached",
	YOU_ARE_NOT_ALLOWED_TO_CREATE_TEAMS_IN_THIS_ORGANIZATION = "You are not allowed to create teams in this organization",
	YOU_ARE_NOT_ALLOWED_TO_DELETE_TEAMS_IN_THIS_ORGANIZATION = "You are not allowed to delete teams in this organization",
	YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_TEAM = "You are not allowed to update this team",
	YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_TEAM = "You are not allowed to delete this team",
	INVITATION_LIMIT_REACHED = "Invitation limit reached",
	TEAM_MEMBER_LIMIT_REACHED = "Team member limit reached",
	USER_IS_NOT_A_MEMBER_OF_THE_TEAM = "User is not a member of the team",
	YOU_CAN_NOT_ACCESS_THE_MEMBERS_OF_THIS_TEAM = "You are not allowed to list the members of this team",
	YOU_DO_NOT_HAVE_AN_ACTIVE_TEAM = "You do not have an active team",
	YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_TEAM_MEMBER = "You are not allowed to create a new member",
	YOU_ARE_NOT_ALLOWED_TO_REMOVE_A_TEAM_MEMBER = "You are not allowed to remove a team member",
	YOU_ARE_NOT_ALLOWED_TO_ACCESS_THIS_ORGANIZATION = "You are not allowed to access this organization as an owner",
	YOU_ARE_NOT_A_MEMBER_OF_THIS_ORGANIZATION = "You are not a member of this organization",
	MISSING_AC_INSTANCE = "Dynamic Access Control requires a pre-defined ac instance on the server auth plugin. Read server logs for more information",
	YOU_MUST_BE_IN_AN_ORGANIZATION_TO_CREATE_A_ROLE = "You must be in an organization to create a role",
	YOU_ARE_NOT_ALLOWED_TO_CREATE_A_ROLE = "You are not allowed to create a role",
	YOU_ARE_NOT_ALLOWED_TO_UPDATE_A_ROLE = "You are not allowed to update a role",
	YOU_ARE_NOT_ALLOWED_TO_DELETE_A_ROLE = "You are not allowed to delete a role",
	YOU_ARE_NOT_ALLOWED_TO_READ_A_ROLE = "You are not allowed to read a role",
	YOU_ARE_NOT_ALLOWED_TO_LIST_A_ROLE = "You are not allowed to list a role",
	YOU_ARE_NOT_ALLOWED_TO_GET_A_ROLE = "You are not allowed to get a role",
	TOO_MANY_ROLES = "This organization has too many roles",
	INVALID_RESOURCE = "The provided permission includes an invalid resource",
	ROLE_NAME_IS_ALREADY_TAKEN = "That role name is already taken",
	CANNOT_DELETE_A_PRE_DEFINED_ROLE = "Cannot delete a pre-defined role",
	ROLE_IS_ASSIGNED_TO_MEMBERS = "Cannot delete a role that is assigned to members. Please reassign the members to a different role first",
	INVALID_TEAM_ID = "Team id contains a reserved character",
}

pub struct Organization(Arc<options::Config>);

impl Organization {
	pub fn new(p: &PluginOptions) -> Self {
		Organization(options::Config::new(p))
	}
}

fn config(ctx: &Ctx) -> Arc<options::Config> {
	super::find::<Organization>(&ctx.auth).expect("the organization plugin serves its own endpoints").0.clone()
}

/// `APIError.from(status, code)`.
fn fail(status: &'static str, code: ErrorCode) -> Error {
	ApiError::from_code(status, code).into()
}

/// `APIError.fromStatus("UNAUTHORIZED")`.
fn unauthorized() -> Error {
	ApiError::new("UNAUTHORIZED", None).into()
}

/// A string of a body or query, when it is there and not empty.
fn given(input: &Value, key: &str) -> Option<String> {
	input.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from)
}

fn active_organization(session: &SessionWithUser) -> Option<String> {
	adapter::present(&session.session, "activeOrganizationId")
}

/// An OpenAPI `responses` object with one JSON `200`.
fn success(description: &str, schema: Value) -> Value {
	json!({ "200": { "description": description, "content": { "application/json": { "schema": schema } } } })
}

fn organization_ref(description: &str) -> Value {
	json!({ "type": "object", "description": description, "$ref": "#/components/schemas/Organization" })
}

/// The keys of upstream's `endpoints` object, in its order, before the
/// team and role endpoints.
const ENDPOINTS: [&str; 22] = [
	"createOrganization",
	"updateOrganization",
	"deleteOrganization",
	"setActiveOrganization",
	"getOrganization",
	"getFullOrganization",
	"listOrganizations",
	"createInvitation",
	"cancelInvitation",
	"acceptInvitation",
	"getInvitation",
	"rejectInvitation",
	"listInvitations",
	"getActiveMember",
	"checkOrganizationSlug",
	"addMember",
	"removeMember",
	"updateMemberRole",
	"leaveOrganization",
	"listUserInvitations",
	"listMembers",
	"getActiveMemberRole",
];

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for Organization {
	fn id(&self) -> &str {
		"organization"
	}

	fn endpoints(&self) -> Vec<Endpoint> {
		let mut all = org::endpoints();
		all.extend(invites::endpoints());
		all.extend(members::endpoints());
		all.sort_by_key(|e| ENDPOINTS.iter().position(|key| e.key == *key));
		// The team and role endpoints exist only when the feature is on.
		if self.0.teams.is_some() {
			all.extend(teams::endpoints());
		}
		if self.0.dynamic.is_some() {
			all.extend(access_control::endpoints());
		}
		all.push(permission::endpoint());
		all
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// Upstream's team and role endpoint keys, then `hasPermission`, which
	/// it adds last.
	const TEAMS_AND_ROLES: [&str; 15] = [
		"createTeam",
		"listOrganizationTeams",
		"removeTeam",
		"updateTeam",
		"setActiveTeam",
		"listUserTeams",
		"listTeamMembers",
		"addTeamMember",
		"removeTeamMember",
		"createOrgRole",
		"deleteOrgRole",
		"listOrgRoles",
		"getOrgRole",
		"updateOrgRole",
		"hasPermission",
	];

	fn keys(options: Options) -> Vec<String> {
		Organization::new(&options.into()).endpoints().iter().map(|e| e.key.to_string()).collect()
	}

	#[test]
	fn the_endpoints_are_upstreams_in_its_order() {
		let base = keys(Options::default());
		assert_eq!(base[..22], ENDPOINTS);
		assert_eq!(base[22..], ["hasPermission"]);
		let all = keys(Options {
			teams: Teams { enabled: true, ..Default::default() },
			dynamic_access_control: DynamicAccessControl { enabled: true, ..Default::default() },
			..Default::default()
		});
		assert_eq!(all[22..], TEAMS_AND_ROLES);
	}

	/// A JavaScript host hands over upstream's plugin: its options, and every
	/// endpoint as a function handle. The native plugin has them all, so
	/// none is left to run as JavaScript.
	#[test]
	fn a_javascript_host_lends_no_endpoint() {
		let handle = json!({ "$endpoint": { "handler": { "$fn": 1 }, "path": "/organization/x", "options": { "method": "POST" } } });
		let upstream = ENDPOINTS.iter().chain(&TEAMS_AND_ROLES).map(|key| (key.to_string(), handle.clone())).collect::<serde_json::Map<_, _>>();
		let mut plugin = PluginOptions { id: "organization".into(), ..Default::default() };
		plugin.rest.insert("options".into(), json!({ "teams": { "enabled": true }, "dynamicAccessControl": { "enabled": true } }));
		plugin.rest.insert("endpoints".into(), Value::Object(upstream));
		plugin.callbacks.insert(1, crate::callback::Callback::new(|_| crate::runtime::boxed(async { Ok(Value::Null) })));

		let ported: Vec<String> = Organization::new(&plugin).endpoints().iter().map(|e| e.key.to_string()).collect();
		assert_eq!(ported.len(), 37);
		assert!(crate::plugins::external::ExternalPlugin::endpoints_only(&plugin, &ported).is_none());
		let built = crate::plugins::build(&crate::options::Options { plugins: vec![plugin], ..Default::default() });
		assert_eq!(built.iter().map(|p| (p.id().to_string(), p.endpoints().len())).collect::<Vec<_>>(), [("organization".to_string(), 37)]);
	}

	#[test]
	fn the_schema_follows_the_options() {
		let mut options = Options::default();
		options.schema.member.model_name = Some("members".into());
		options.schema.member.fields.insert("userId".into(), "user_id".into());
		let tables = schema(&options);
		assert_eq!(tables["member"].model_name.as_deref(), Some("members"));
		assert_eq!(tables["member"].fields["userId"].field_name.as_deref(), Some("user_id"));
		assert!(tables["session"].fields.contains_key("activeOrganizationId"));
		assert!(!tables.contains_key("team") && !tables.contains_key("organizationRole"));
		assert!(!tables["invitation"].fields.contains_key("teamId"));

		options.teams.enabled = true;
		options.dynamic_access_control.enabled = true;
		let tables = schema(&options);
		assert_eq!(tables.keys().collect::<Vec<_>>(), ["organization", "organizationRole", "team", "teamMember", "member", "invitation", "session"]);
		assert!(tables["invitation"].fields.contains_key("teamId"));
		assert!(tables["session"].fields.contains_key("activeTeamId"));
		assert_eq!(tables["team"].fields["memberCount"].returned, Some(false));
	}
}
