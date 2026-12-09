//! `organization({ ... })`: the options as an application writes them
//! ([`Options`]), and as the endpoints read them ([`Config`]).
//!
//! Both hosts hand the plugin the same JSON: a JavaScript host its options
//! object with functions as handles, a Rust application [`Options`]
//! converted by `From<Options> for PluginOptions`. [`Config`] is read from
//! that JSON, so there is one reader.

use std::sync::Arc;

use indexmap::IndexMap;
use serde_json::{Map, Value, json};

use super::schema::{BASE_FIELDS, schema};
use crate::callback::Callback;
use crate::error::Result;
use crate::models::FieldMap;
use crate::options::PluginOptions;
use crate::plugins::access::{AccessControl, Role};

/// A table's names: `schema.<table>` upstream.
#[derive(Debug, Clone, Default)]
pub struct TableMapping {
	pub model_name: Option<String>,
	/// Logical field name → column.
	pub fields: IndexMap<String, String>,
	pub additional_fields: FieldMap,
}

/// `schema` upstream: the names of the plugin's tables and fields.
#[derive(Debug, Clone, Default)]
pub struct SchemaOptions {
	pub organization: TableMapping,
	pub member: TableMapping,
	pub invitation: TableMapping,
	/// `activeOrganizationId` and `activeTeamId` on the session.
	pub session: TableMapping,
	/// With [`Teams::enabled`].
	pub team: TableMapping,
	/// With [`Teams::enabled`]. It takes no additional fields.
	pub team_member: TableMapping,
	/// With [`DynamicAccessControl::enabled`].
	pub organization_role: TableMapping,
}

/// An option given as a value, or as a function computing it. The
/// function takes upstream's arguments as JSON.
#[derive(Debug, Clone)]
pub enum Setting<T> {
	Value(T),
	Fn(Callback),
}

impl<T> From<T> for Setting<T> {
	fn from(value: T) -> Self {
		Setting::Value(value)
	}
}

/// `teams.defaultTeam`.
#[derive(Debug, Clone)]
pub struct DefaultTeam {
	/// A team for every new organization. Default true.
	pub enabled: bool,
	/// `customCreateDefaultTeam(organization, ctx)`: makes the team itself
	/// and returns it.
	pub custom_create_default_team: Option<Callback>,
}

impl Default for DefaultTeam {
	fn default() -> Self {
		DefaultTeam { enabled: true, custom_create_default_team: None }
	}
}

/// `teams`.
#[derive(Debug, Clone, Default)]
pub struct Teams {
	pub enabled: bool,
	pub default_team: DefaultTeam,
	/// Teams one organization may have. The function takes
	/// `({ organizationId, session }, ctx)`.
	pub maximum_teams: Option<Setting<u64>>,
	/// Members one team may have. The function takes
	/// `{ teamId, session, organizationId }`.
	pub maximum_members_per_team: Option<Setting<u64>>,
	/// Let an organization's last team be removed.
	pub allow_removing_all_teams: bool,
}

/// `dynamicAccessControl`: roles an organization defines at runtime,
/// stored in the `organizationRole` table. Needs [`Options::ac`].
#[derive(Debug, Clone, Default)]
pub struct DynamicAccessControl {
	pub enabled: bool,
	/// The function takes the organization id.
	pub maximum_roles_per_organization: Option<Setting<u64>>,
}

macro_rules! organization_hooks {
	($($(#[$doc:meta])* $field:ident = $name:literal,)*) => {
		/// `organizationHooks`: functions around the plugin's writes, each
		/// taking upstream's argument as JSON. A `before` hook may return
		/// `{ data }` to change what is written.
		#[derive(Debug, Clone, Default)]
		pub struct OrganizationHooks {
			$($(#[$doc])* pub $field: Option<Callback>,)*
		}

		impl OrganizationHooks {
			/// The hooks that are set, by upstream name.
			fn into_named(self) -> Vec<(&'static str, Callback)> {
				[$(($name, self.$field)),*].into_iter().filter_map(|(name, f)| Some((name, f?))).collect()
			}
		}

		/// Upstream's hook names.
		const HOOKS: &[&str] = &[$($name),*];
	};
}

organization_hooks! {
	/// `{ organization, user }`.
	before_create_organization = "beforeCreateOrganization",
	/// `{ organization, member, user }`.
	after_create_organization = "afterCreateOrganization",
	/// `{ organization, user, member }`.
	before_update_organization = "beforeUpdateOrganization",
	after_update_organization = "afterUpdateOrganization",
	/// `({ organization, user }, ctx)`.
	before_delete_organization = "beforeDeleteOrganization",
	after_delete_organization = "afterDeleteOrganization",
	/// `{ member, user, organization }`.
	before_add_member = "beforeAddMember",
	after_add_member = "afterAddMember",
	before_remove_member = "beforeRemoveMember",
	after_remove_member = "afterRemoveMember",
	/// `{ member, newRole, user, organization }`.
	before_update_member_role = "beforeUpdateMemberRole",
	/// `{ member, previousRole, user, organization }`.
	after_update_member_role = "afterUpdateMemberRole",
	/// `{ invitation, inviter, organization }`.
	before_create_invitation = "beforeCreateInvitation",
	after_create_invitation = "afterCreateInvitation",
	/// `{ invitation, user, organization }`.
	before_accept_invitation = "beforeAcceptInvitation",
	/// `{ invitation, member, user, organization }`.
	after_accept_invitation = "afterAcceptInvitation",
	before_reject_invitation = "beforeRejectInvitation",
	after_reject_invitation = "afterRejectInvitation",
	/// `{ invitation, cancelledBy, organization }`.
	before_cancel_invitation = "beforeCancelInvitation",
	after_cancel_invitation = "afterCancelInvitation",
	/// `{ team, user, organization }`.
	before_create_team = "beforeCreateTeam",
	after_create_team = "afterCreateTeam",
	/// `{ team, updates, user, organization }`.
	before_update_team = "beforeUpdateTeam",
	after_update_team = "afterUpdateTeam",
	before_delete_team = "beforeDeleteTeam",
	after_delete_team = "afterDeleteTeam",
	/// `{ teamMember, team, user, organization }`.
	before_add_team_member = "beforeAddTeamMember",
	after_add_team_member = "afterAddTeamMember",
	before_remove_team_member = "beforeRemoveTeamMember",
	after_remove_team_member = "afterRemoveTeamMember",
}

/// `organization({ ... })`.
#[derive(Debug, Clone, Default)]
pub struct Options {
	/// Whether users may create organizations. Default true; the server
	/// creating one for a user (`userId`, no session) always may. The
	/// function takes the user.
	pub allow_user_to_create_organization: Option<Setting<bool>>,
	/// Organizations one user may belong to. The function takes the user
	/// and returns whether the limit is reached.
	pub organization_limit: Option<Setting<u64>>,
	/// The creator's role. Default `owner`.
	pub creator_role: Option<String>,
	/// Members one organization may have. Default 100. The function takes
	/// `(user, organization)`.
	pub membership_limit: Option<Setting<u64>>,
	/// The resources and actions roles are made of. Default
	/// [`default_statements`](super::default_statements).
	pub ac: Option<AccessControl>,
	/// The roles, by name. Default [`default_roles`](super::default_roles).
	pub roles: Option<IndexMap<String, Role>>,
	pub dynamic_access_control: DynamicAccessControl,
	pub teams: Teams,
	/// Seconds an invitation stays valid. Default 48 hours.
	pub invitation_expires_in: Option<u64>,
	/// Pending invitations one organization may have. Default 100. The
	/// function takes `({ user, organization, member }, ctx)`.
	pub invitation_limit: Option<Setting<u64>>,
	/// Inviting an invited address again cancels the earlier invitation.
	pub cancel_pending_invitations_on_re_invite: bool,
	/// Whether accepting, rejecting or reading an invitation by id needs a
	/// verified email. Default: only when ids are not the built-in opaque
	/// ones.
	pub require_email_verification_on_invitation: Option<bool>,
	/// `sendInvitationEmail(data, request)`.
	pub send_invitation_email: Option<Callback>,
	pub disable_organization_deletion: bool,
	pub organization_hooks: OrganizationHooks,
	pub schema: SchemaOptions,
}

fn setting<T: Into<Value>>(p: &mut PluginOptions, path: &[&str], s: Option<Setting<T>>) {
	match s {
		None => {}
		Some(Setting::Fn(f)) => p.set_callback(path, f),
		Some(Setting::Value(v)) => set(p, path, v.into()),
	}
}

/// Puts `value` at `path` in `p.rest`.
fn set(p: &mut PluginOptions, path: &[&str], value: Value) {
	let (last, parents) = path.split_last().expect("a path");
	let (first, middle) = parents.split_first().expect("a path under `options`");
	let mut at = p.rest.entry(first.to_string()).or_insert_with(|| json!({}));
	for key in middle {
		at = at.as_object_mut().expect("an object").entry(key.to_string()).or_insert_with(|| json!({}));
	}
	at.as_object_mut().expect("an object").insert(last.to_string(), value);
}

impl From<Options> for PluginOptions {
	fn from(o: Options) -> PluginOptions {
		let schema = schema(&o);
		let mut p = PluginOptions { id: "organization".into(), schema, ..Default::default() };
		p.rest.insert("options".into(), json!({}));
		setting(&mut p, &["options", "allowUserToCreateOrganization"], o.allow_user_to_create_organization);
		setting(&mut p, &["options", "organizationLimit"], o.organization_limit);
		setting(&mut p, &["options", "membershipLimit"], o.membership_limit);
		setting(&mut p, &["options", "invitationLimit"], o.invitation_limit);
		if let Some(role) = o.creator_role {
			set(&mut p, &["options", "creatorRole"], json!(role));
		}
		if let Some(ac) = o.ac {
			set(&mut p, &["options", "ac"], json!(ac));
		}
		if let Some(roles) = o.roles {
			set(&mut p, &["options", "roles"], json!(roles));
		}
		if o.dynamic_access_control.enabled {
			set(&mut p, &["options", "dynamicAccessControl", "enabled"], json!(true));
			setting(
				&mut p,
				&["options", "dynamicAccessControl", "maximumRolesPerOrganization"],
				o.dynamic_access_control.maximum_roles_per_organization,
			);
		}
		if o.teams.enabled {
			set(&mut p, &["options", "teams", "enabled"], json!(true));
			set(&mut p, &["options", "teams", "defaultTeam", "enabled"], json!(o.teams.default_team.enabled));
			if let Some(f) = o.teams.default_team.custom_create_default_team {
				p.set_callback(&["options", "teams", "defaultTeam", "customCreateDefaultTeam"], f);
			}
			setting(&mut p, &["options", "teams", "maximumTeams"], o.teams.maximum_teams);
			setting(&mut p, &["options", "teams", "maximumMembersPerTeam"], o.teams.maximum_members_per_team);
			set(&mut p, &["options", "teams", "allowRemovingAllTeams"], json!(o.teams.allow_removing_all_teams));
		}
		if let Some(secs) = o.invitation_expires_in {
			set(&mut p, &["options", "invitationExpiresIn"], json!(secs));
		}
		set(&mut p, &["options", "cancelPendingInvitationsOnReInvite"], json!(o.cancel_pending_invitations_on_re_invite));
		if let Some(required) = o.require_email_verification_on_invitation {
			set(&mut p, &["options", "requireEmailVerificationOnInvitation"], json!(required));
		}
		if let Some(f) = o.send_invitation_email {
			p.set_callback(&["options", "sendInvitationEmail"], f);
		}
		set(&mut p, &["options", "disableOrganizationDeletion"], json!(o.disable_organization_deletion));
		for (name, f) in o.organization_hooks.into_named() {
			p.set_callback(&["options", "organizationHooks", name], f);
		}
		p
	}
}

// ---- the options as the endpoints read them -----------------------------------

/// An option that is a value or a function, as it arrived.
#[derive(Clone)]
pub(super) enum Computed {
	Value(Value),
	Fn(Callback),
}

impl Computed {
	fn read(p: &PluginOptions, v: Option<&Value>) -> Option<Computed> {
		match v? {
			Value::Null => None,
			f if crate::callback::is_fn(f) => p.callback(f).map(Computed::Fn),
			other => Some(Computed::Value(other.clone())),
		}
	}

	/// The value, calling the function with `args` when it is one.
	pub(super) async fn get(&self, args: impl FnOnce() -> Vec<Value>) -> Result<Value> {
		match self {
			Computed::Value(v) => Ok(v.clone()),
			Computed::Fn(f) => f.call(args()).await,
		}
	}
}

/// `teams`, when enabled.
pub(super) struct TeamsConfig {
	pub(super) default_team: bool,
	pub(super) custom_create_default_team: Option<Callback>,
	pub(super) maximum_teams: Option<Computed>,
	pub(super) maximum_members_per_team: Option<Computed>,
	pub(super) allow_removing_all_teams: bool,
}

/// `dynamicAccessControl`, when enabled.
pub(super) struct DynamicConfig {
	pub(super) maximum_roles_per_organization: Option<Computed>,
}

pub(super) struct Config {
	pub(super) allow_create: Option<Computed>,
	pub(super) organization_limit: Option<Computed>,
	pub(super) membership_limit: Option<Computed>,
	creator_role: Option<String>,
	pub(super) ac: Option<AccessControl>,
	/// `roles`, as given: `None` when the option is absent.
	pub(super) roles: Option<IndexMap<String, Role>>,
	pub(super) dynamic: Option<DynamicConfig>,
	pub(super) teams: Option<TeamsConfig>,
	/// Seconds.
	invitation_expires_in: Option<f64>,
	pub(super) invitation_limit: Option<Computed>,
	pub(super) cancel_pending_invitations_on_re_invite: bool,
	pub(super) require_email_verification_on_invitation: Option<bool>,
	pub(super) send_invitation_email: Option<Callback>,
	pub(super) disable_organization_deletion: bool,
	hooks: IndexMap<&'static str, Callback>,
	/// `schema.<model>.additionalFields`, by model.
	additional: IndexMap<String, FieldMap>,
}

impl Config {
	pub(super) fn new(p: &PluginOptions) -> Arc<Config> {
		let raw = p.rest.get("options").cloned().unwrap_or(Value::Null);
		let f = |v: &Value| p.callback(v);
		let truthy = |v: Option<&Value>| v.is_some_and(crate::db::schema::truthy);
		let computed = |v: Option<&Value>| Computed::read(p, v);
		let teams = raw.get("teams").filter(|t| truthy(t.get("enabled"))).map(|t| TeamsConfig {
			default_team: t.get("defaultTeam").and_then(|d| d.get("enabled")) != Some(&Value::Bool(false)),
			custom_create_default_team: t.get("defaultTeam").and_then(|d| d.get("customCreateDefaultTeam")).and_then(f),
			maximum_teams: computed(t.get("maximumTeams")),
			maximum_members_per_team: computed(t.get("maximumMembersPerTeam")),
			allow_removing_all_teams: truthy(t.get("allowRemovingAllTeams")),
		});
		let dynamic = raw
			.get("dynamicAccessControl")
			.filter(|d| truthy(d.get("enabled")))
			.map(|d| DynamicConfig { maximum_roles_per_organization: computed(d.get("maximumRolesPerOrganization")) });
		let statements = |v: &Value| serde_json::from_value(v.get("statements").cloned().unwrap_or_else(|| json!({}))).unwrap_or_default();
		let roles = raw
			.get("roles")
			.and_then(Value::as_object)
			.map(|m| m.iter().filter(|(_, r)| !r.is_null()).map(|(name, r)| (name.clone(), Role { statements: statements(r) })).collect());
		let hooks = HOOKS.iter().filter_map(|name| Some((*name, f(raw.get("organizationHooks")?.get(*name)?)?))).collect();
		let additional = p
			.schema
			.iter()
			.map(|(model, table)| {
				let base = BASE_FIELDS.iter().find(|(m, _)| *m == model.as_str()).map(|(_, fields)| *fields).unwrap_or_default();
				(model.clone(), table.fields.iter().filter(|(k, _)| !base.contains(&k.as_str())).map(|(k, f)| (k.clone(), f.clone())).collect())
			})
			.collect();
		Arc::new(Config {
			allow_create: computed(raw.get("allowUserToCreateOrganization")),
			organization_limit: computed(raw.get("organizationLimit")),
			membership_limit: computed(raw.get("membershipLimit")),
			creator_role: raw.get("creatorRole").and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from),
			ac: raw.get("ac").filter(|v| v.is_object()).map(|v| AccessControl { statements: statements(v) }),
			roles,
			dynamic,
			teams,
			invitation_expires_in: raw.get("invitationExpiresIn").and_then(Value::as_f64).filter(|n| *n != 0.0),
			invitation_limit: computed(raw.get("invitationLimit")),
			cancel_pending_invitations_on_re_invite: truthy(raw.get("cancelPendingInvitationsOnReInvite")),
			require_email_verification_on_invitation: raw
				.get("requireEmailVerificationOnInvitation")
				.filter(|v| !v.is_null())
				.map(crate::db::schema::truthy),
			send_invitation_email: raw.get("sendInvitationEmail").and_then(f),
			disable_organization_deletion: truthy(raw.get("disableOrganizationDeletion")),
			hooks,
			additional,
		})
	}

	/// `creatorRole || "owner"`.
	pub(super) fn creator_role(&self) -> &str {
		self.creator_role.as_deref().unwrap_or("owner")
	}

	/// When an invitation made now expires.
	pub(super) fn invitation_expiry(&self) -> String {
		const DEFAULT: f64 = 60.0 * 60.0 * 48.0;
		crate::time::iso(crate::runtime::from_ms(crate::runtime::now_ms() + (self.invitation_expires_in.unwrap_or(DEFAULT) * 1000.0) as i64))
	}

	/// `schema.<model>.additionalFields`.
	pub(super) fn additional(&self, model: &str) -> Option<&FieldMap> {
		self.additional.get(model)
	}

	/// Runs `organizationHooks.<name>` with `args`; returns the `data` a
	/// `before` hook answered with.
	pub(super) async fn hook_with(&self, name: &str, args: Vec<Value>) -> Result<Option<Map<String, Value>>> {
		let Some(f) = self.hooks.get(name) else { return Ok(None) };
		let out = f.call(args).await?;
		Ok(out.get("data").and_then(Value::as_object).cloned())
	}

	pub(super) async fn hook(&self, name: &str, arg: Value) -> Result<Option<Map<String, Value>>> {
		self.hook_with(name, vec![arg]).await
	}
}
