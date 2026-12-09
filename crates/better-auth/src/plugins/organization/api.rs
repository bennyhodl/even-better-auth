//! The typed calls: [`BetterAuth::organization`].

use chrono::{DateTime, Utc};
use http::HeaderMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::BetterAuth;
use crate::endpoints::Call;
use crate::hooks::Auth;
use crate::models::{Extra, js_date};
use crate::plugins::access::Statements;

/// An organization.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationRow<X = Extra> {
	pub id: String,
	pub name: String,
	pub slug: String,
	#[serde(default)]
	pub logo: Option<String>,
	/// An object where the endpoint parses it (create, update), else as
	/// stored: JSON text.
	#[serde(default)]
	pub metadata: Option<Value>,
	#[serde(with = "js_date")]
	pub created_at: DateTime<Utc>,
	#[serde(flatten)]
	pub extra: X,
}

/// A membership.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Member<X = Extra> {
	pub id: String,
	pub organization_id: String,
	pub user_id: String,
	/// Comma-separated roles.
	pub role: String,
	#[serde(with = "js_date")]
	pub created_at: DateTime<Utc>,
	/// The member's additional fields, and `user` on the calls that return
	/// one ([`MemberUser`]).
	#[serde(flatten)]
	pub extra: X,
}

/// The user a member is returned with.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberUser {
	pub id: String,
	pub name: String,
	pub email: String,
	#[serde(default)]
	pub image: Option<String>,
}

/// A member and who they are.
#[derive(Debug, Clone, Deserialize)]
pub struct MemberWithUser {
	pub user: MemberUser,
	#[serde(flatten)]
	pub member: Member,
}

/// An invitation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Invitation<X = Extra> {
	pub id: String,
	pub organization_id: String,
	pub email: String,
	/// Comma-separated roles.
	#[serde(default)]
	pub role: Option<String>,
	/// `pending`, `accepted`, `rejected` or `canceled`.
	pub status: String,
	pub inviter_id: String,
	/// The teams the invitation is for, comma-separated.
	#[serde(default)]
	pub team_id: Option<String>,
	#[serde(with = "js_date")]
	pub expires_at: DateTime<Utc>,
	#[serde(with = "js_date")]
	pub created_at: DateTime<Utc>,
	#[serde(flatten)]
	pub extra: X,
}

/// A team.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Team<X = Extra> {
	pub id: String,
	pub name: String,
	pub organization_id: String,
	#[serde(with = "js_date")]
	pub created_at: DateTime<Utc>,
	#[serde(default, with = "js_date::option")]
	pub updated_at: Option<DateTime<Utc>>,
	#[serde(flatten)]
	pub extra: X,
}

/// A user's membership of a team.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamMember {
	pub id: String,
	pub team_id: String,
	pub user_id: String,
	#[serde(default, with = "js_date::option")]
	pub created_at: Option<DateTime<Utc>>,
}

/// A new organization and its creator's membership.
#[derive(Debug, Clone, Deserialize)]
pub struct CreatedOrganization {
	pub members: Vec<Member>,
	#[serde(flatten)]
	pub organization: OrganizationRow,
}

/// An organization with its members, the invitations the caller may see,
/// and its teams when teams are enabled.
#[derive(Debug, Clone, Deserialize)]
pub struct FullOrganization {
	pub members: Vec<MemberWithUser>,
	pub invitations: Vec<Invitation>,
	#[serde(default)]
	pub teams: Option<Vec<Team>>,
	#[serde(flatten)]
	pub organization: OrganizationRow,
}

/// `POST /organization/create`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateOrganization {
	pub name: String,
	pub slug: String,
	/// Create it for this user, with no session (server only).
	#[serde(skip_serializing_if = "Option::is_none")]
	pub user_id: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub logo: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub metadata: Option<Map<String, Value>>,
	/// Leave the caller's session on its current organization.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub keep_current_active_organization: Option<bool>,
}

/// Which organization: by id, by slug, or (neither) the active one.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WhichOrganization {
	#[serde(skip_serializing_if = "Option::is_none")]
	pub organization_id: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub organization_slug: Option<String>,
}

/// `POST /organization/update`: the fields to change.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateOrganization {
	/// Defaults to the active organization.
	#[serde(skip)]
	pub organization_id: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub name: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub slug: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub logo: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub metadata: Option<Map<String, Value>>,
}

/// `auth.api.addMember` (server only).
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AddMember {
	pub user_id: String,
	/// A role, or several comma-separated.
	pub role: String,
	/// Defaults to the caller's active organization.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub organization_id: Option<String>,
	/// A team to add the member to, with teams enabled.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub team_id: Option<String>,
}

/// `POST /organization/invite-member`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteMember {
	pub email: String,
	/// A role, or several comma-separated.
	pub role: String,
	/// Defaults to the active organization.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub organization_id: Option<String>,
	/// Send the pending invitation again, with a new expiry.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub resend: Option<bool>,
	/// The teams the user joins on accepting, with teams enabled.
	#[serde(rename = "teamId", skip_serializing_if = "Vec::is_empty")]
	pub team_ids: Vec<String>,
}

/// `POST /organization/accept-invitation`'s answer.
#[derive(Debug, Clone, Deserialize)]
pub struct AcceptedInvitation {
	pub invitation: Invitation,
	pub member: Member,
}

/// `POST /organization/reject-invitation`'s answer.
#[derive(Debug, Clone, Deserialize)]
pub struct RejectedInvitation {
	pub invitation: Option<Invitation>,
}

/// `GET /organization/list-members`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListMembers {
	/// Defaults to the active organization.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub organization_id: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub limit: Option<u64>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub offset: Option<u64>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub sort_by: Option<String>,
	/// `asc` or `desc`.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub sort_direction: Option<String>,
}

/// A page of members, and how many there are in all.
#[derive(Debug, Clone, Deserialize)]
pub struct MemberList {
	pub members: Vec<MemberWithUser>,
	pub total: u64,
}

/// `POST /organization/update-member-role`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateMemberRole {
	pub member_id: String,
	/// A role, or several comma-separated.
	pub role: String,
	/// Defaults to the active organization.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub organization_id: Option<String>,
}

/// `POST /organization/remove-member`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoveMember {
	pub member_id_or_email: String,
	/// Defaults to the active organization.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub organization_id: Option<String>,
}

/// `POST /organization/remove-member`'s answer.
#[derive(Debug, Clone, Deserialize)]
pub struct RemovedMember {
	pub member: Member,
}

/// `POST /organization/has-permission`'s answer.
#[derive(Debug, Clone, Deserialize)]
pub struct PermissionCheck {
	pub success: bool,
	#[serde(default)]
	pub error: Option<String>,
}

/// `POST /organization/create-team`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateTeam {
	pub name: String,
	/// Defaults to the active organization.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub organization_id: Option<String>,
}

/// A user and a team, for adding to and removing from it.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamMembership {
	pub team_id: String,
	pub user_id: String,
	/// Defaults to the active organization.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub organization_id: Option<String>,
}

/// `{ message }`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Removed {
	pub message: String,
}

/// `{ key: value }`, or `{}` for `None`: an optional query value is left
/// out, since `null` is not a string.
fn optional(key: &str, value: Option<&str>) -> Value {
	Value::Object(value.map(|v| (key.to_string(), json!(v))).into_iter().collect())
}

/// The organization plugin's calls; see [`BetterAuth::organization`]. Each
/// takes the caller's headers (their session cookie), except the two the
/// server makes for a user.
pub struct Api<'a, A: Auth> {
	auth: &'a BetterAuth<A>,
}

impl<'a, A: Auth> Api<'a, A> {
	fn authed<T: serde::de::DeserializeOwned + 'a>(&self, key: &'static str, headers: &HeaderMap) -> Call<'a, A, T> {
		Call::new(self.auth, key).headers(headers)
	}

	/// `POST /organization/create`: for the session in the call's headers,
	/// or with [`CreateOrganization::user_id`] and no headers, for that user.
	pub fn create(&self, body: CreateOrganization) -> Call<'a, A, CreatedOrganization> {
		Call::new(self.auth, "createOrganization").body(body)
	}

	/// `GET /organization/list`: the organizations the caller belongs to.
	pub fn list(&self, headers: &HeaderMap) -> Call<'a, A, Vec<OrganizationRow>> {
		self.authed("listOrganizations", headers)
	}

	/// `GET /organization/get-full-organization`; `None` when the caller
	/// names no organization and has no active one.
	pub fn get_full(&self, headers: &HeaderMap, which: WhichOrganization) -> Call<'a, A, Option<FullOrganization>> {
		self.authed("getFullOrganization", headers).query(which)
	}

	/// `POST /organization/update`.
	pub fn update(&self, headers: &HeaderMap, body: UpdateOrganization) -> Call<'a, A, Option<OrganizationRow>> {
		let mut request = optional("organizationId", body.organization_id.as_deref());
		request["data"] = json!(body);
		self.authed("updateOrganization", headers).body(request)
	}

	/// `POST /organization/delete`: answers with the organization deleted.
	pub fn delete(&self, headers: &HeaderMap, organization_id: &str) -> Call<'a, A, OrganizationRow> {
		self.authed("deleteOrganization", headers).body(json!({ "organizationId": organization_id }))
	}

	/// `POST /organization/set-active`; `None` clears it.
	pub fn set_active(&self, headers: &HeaderMap, organization_id: Option<&str>) -> Call<'a, A, Option<OrganizationRow>> {
		self.authed("setActiveOrganization", headers).body(json!({ "organizationId": organization_id }))
	}

	/// `auth.api.addMember`: adds a user without an invitation. It checks
	/// no session or permission; the caller authorizes it.
	pub fn add_member(&self, body: AddMember) -> Call<'a, A, Member> {
		Call::new(self.auth, "addMember").body(body)
	}

	/// `GET /organization/list-members`.
	pub fn list_members(&self, headers: &HeaderMap, query: ListMembers) -> Call<'a, A, MemberList> {
		self.authed("listMembers", headers).query(query)
	}

	/// `POST /organization/update-member-role`.
	pub fn update_member_role(&self, headers: &HeaderMap, body: UpdateMemberRole) -> Call<'a, A, Member> {
		self.authed("updateMemberRole", headers).body(body)
	}

	/// `POST /organization/remove-member`.
	pub fn remove_member(&self, headers: &HeaderMap, body: RemoveMember) -> Call<'a, A, RemovedMember> {
		self.authed("removeMember", headers).body(body)
	}

	/// `POST /organization/leave`: answers with the membership given up.
	pub fn leave(&self, headers: &HeaderMap, organization_id: &str) -> Call<'a, A, MemberWithUser> {
		self.authed("leaveOrganization", headers).body(json!({ "organizationId": organization_id }))
	}

	/// `POST /organization/invite-member`.
	pub fn invite_member(&self, headers: &HeaderMap, body: InviteMember) -> Call<'a, A, Invitation> {
		self.authed("createInvitation", headers).body(body)
	}

	/// `POST /organization/accept-invitation`, as the invited user.
	pub fn accept_invitation(&self, headers: &HeaderMap, invitation_id: &str) -> Call<'a, A, AcceptedInvitation> {
		self.authed("acceptInvitation", headers).body(json!({ "invitationId": invitation_id }))
	}

	/// `POST /organization/reject-invitation`, as the invited user.
	pub fn reject_invitation(&self, headers: &HeaderMap, invitation_id: &str) -> Call<'a, A, RejectedInvitation> {
		self.authed("rejectInvitation", headers).body(json!({ "invitationId": invitation_id }))
	}

	/// `POST /organization/cancel-invitation`, as a member who may.
	pub fn cancel_invitation(&self, headers: &HeaderMap, invitation_id: &str) -> Call<'a, A, Option<Invitation>> {
		self.authed("cancelInvitation", headers).body(json!({ "invitationId": invitation_id }))
	}

	/// `GET /organization/list-invitations`: an organization's, the active
	/// one's by default.
	pub fn list_invitations(&self, headers: &HeaderMap, organization_id: Option<&str>) -> Call<'a, A, Vec<Invitation>> {
		self.authed("listInvitations", headers).query(optional("organizationId", organization_id))
	}

	/// `GET /organization/list-user-invitations`: the pending invitations
	/// sent to the caller.
	pub fn list_user_invitations(&self, headers: &HeaderMap) -> Call<'a, A, Vec<Invitation>> {
		self.authed("listUserInvitations", headers)
	}

	/// `POST /organization/has-permission`: whether the caller may take
	/// every action in `permissions` (`{ resource: [actions] }`) in the
	/// organization, the active one by default.
	pub fn has_permission(&self, headers: &HeaderMap, permissions: &Statements, organization_id: Option<&str>) -> Call<'a, A, PermissionCheck> {
		let mut body = optional("organizationId", organization_id);
		body["permissions"] = json!(permissions);
		self.authed("hasPermission", headers).body(body)
	}

	/// `POST /organization/create-team`.
	pub fn create_team(&self, headers: &HeaderMap, body: CreateTeam) -> Call<'a, A, Team> {
		self.authed("createTeam", headers).body(body)
	}

	/// `GET /organization/list-teams`: an organization's, the active one's
	/// by default.
	pub fn list_teams(&self, headers: &HeaderMap, organization_id: Option<&str>) -> Call<'a, A, Vec<Team>> {
		self.authed("listOrganizationTeams", headers).query(optional("organizationId", organization_id))
	}

	/// `POST /organization/update-team`: renames a team.
	pub fn update_team(&self, headers: &HeaderMap, team_id: &str, name: &str) -> Call<'a, A, Option<Team>> {
		self.authed("updateTeam", headers).body(json!({ "teamId": team_id, "data": { "name": name } }))
	}

	/// `POST /organization/remove-team`.
	pub fn remove_team(&self, headers: &HeaderMap, team_id: &str, organization_id: Option<&str>) -> Call<'a, A, Removed> {
		let mut body = optional("organizationId", organization_id);
		body["teamId"] = json!(team_id);
		self.authed("removeTeam", headers).body(body)
	}

	/// `POST /organization/set-active-team`; `None` clears it.
	pub fn set_active_team(&self, headers: &HeaderMap, team_id: Option<&str>) -> Call<'a, A, Option<Team>> {
		self.authed("setActiveTeam", headers).body(json!({ "teamId": team_id }))
	}

	/// `GET /organization/list-user-teams`: the caller's teams.
	pub fn list_user_teams(&self, headers: &HeaderMap) -> Call<'a, A, Vec<Team>> {
		self.authed("listUserTeams", headers)
	}

	/// `GET /organization/list-team-members`: a team's, the active one's
	/// by default.
	pub fn list_team_members(&self, headers: &HeaderMap, team_id: Option<&str>) -> Call<'a, A, Vec<TeamMember>> {
		self.authed("listTeamMembers", headers).query(optional("teamId", team_id))
	}

	/// `POST /organization/add-team-member`.
	pub fn add_team_member(&self, headers: &HeaderMap, body: TeamMembership) -> Call<'a, A, TeamMember> {
		self.authed("addTeamMember", headers).body(body)
	}

	/// `POST /organization/remove-team-member`.
	pub fn remove_team_member(&self, headers: &HeaderMap, body: TeamMembership) -> Call<'a, A, Removed> {
		self.authed("removeTeamMember", headers).body(body)
	}
}

impl<A: Auth> BetterAuth<A> {
	/// The organization plugin's endpoints.
	pub fn organization(&self) -> Api<'_, A> {
		Api { auth: self }
	}
}
