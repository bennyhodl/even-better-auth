//! The organization plugin: organizations, their members, and the active
//! organization on a session.
//!
//! Ported: `createOrganization`, `addMember` (server-only),
//! `setActiveOrganization`, the schema (organizations, members,
//! invitations, `session.activeOrganizationId`), the organization hooks
//! those run, and their team side (the default team, adding a member to a
//! team) when a JavaScript host enables teams. Not yet: the other endpoints
//! (invitations, member, team and role management, access control).

use std::sync::Arc;

use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::Plugin;
use crate::BetterAuth;
use crate::api::session::session_middleware;
use crate::api::{Ctx, Endpoint, Reply};
use crate::callback::Callback;
use crate::db::{Operator, Record, Scope, SessionWithUser, Where, str_field};
use crate::endpoints::Call;
use crate::error::{ApiError, Result, codes as base};
use crate::hooks::Auth;
use crate::models::{Extra, FieldMap, js_date};
use crate::options::{CookieAttributes, PluginOptions, PluginTable};
use crate::runtime::boxed;
use crate::validation as v;

crate::error::error_codes! {
	/// `ORGANIZATION_ERROR_CODES` upstream (the ones the ported endpoints
	/// raise).
	YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_ORGANIZATION = "You are not allowed to create a new organization",
	YOU_HAVE_REACHED_THE_MAXIMUM_NUMBER_OF_ORGANIZATIONS = "You have reached the maximum number of organizations",
	ORGANIZATION_ALREADY_EXISTS = "Organization already exists",
	ORGANIZATION_NOT_FOUND = "Organization not found",
	USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION = "User is not a member of the organization",
	NO_ACTIVE_ORGANIZATION = "No active organization",
	USER_IS_ALREADY_A_MEMBER_OF_THIS_ORGANIZATION = "User is already a member of this organization",
	ORGANIZATION_MEMBERSHIP_LIMIT_REACHED = "Organization membership limit reached",
	TEAM_NOT_FOUND = "Team not found",
	TEAM_MEMBER_LIMIT_REACHED = "Team member limit reached",
}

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
	/// `activeOrganizationId` on the session.
	pub session: TableMapping,
}

/// `organization({ ... })`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Options {
	/// Whether users may create organizations. Default true; the server
	/// creating one for a user (`userId`, no session) always may.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub allow_user_to_create_organization: Option<bool>,
	/// Organizations one user may belong to.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub organization_limit: Option<u64>,
	/// The creator's role. Default `owner`.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub creator_role: Option<String>,
	/// Members one organization may have. Default 100.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub membership_limit: Option<u64>,
	#[serde(skip)]
	pub schema: SchemaOptions,
}

impl From<Options> for PluginOptions {
	fn from(o: Options) -> PluginOptions {
		let schema = schema(&o.schema);
		let mut rest = IndexMap::new();
		rest.insert("options".into(), serde_json::to_value(&o).expect("options serialize"));
		PluginOptions { id: "organization".into(), rest, schema, ..Default::default() }
	}
}

/// The plugin's tables, as upstream declares them (without teams or
/// dynamic access control), named by `mapping`.
pub fn schema(mapping: &SchemaOptions) -> IndexMap<String, PluginTable> {
	let user = json!({ "model": "user", "field": "id" });
	let organization = json!({ "model": "organization", "field": "id" });
	let base = json!({
		"organization": { "fields": {
			"name": { "type": "string", "required": true, "sortable": true },
			"slug": { "type": "string", "required": true, "unique": true, "sortable": true, "index": true },
			"logo": { "type": "string", "required": false },
			"createdAt": { "type": "date", "required": true },
			"metadata": { "type": "string", "required": false },
		}},
		"member": { "fields": {
			"organizationId": { "type": "string", "required": true, "references": organization, "index": true },
			"userId": { "type": "string", "required": true, "references": user, "index": true },
			"role": { "type": "string", "required": true, "sortable": true, "defaultValue": "member" },
			"createdAt": { "type": "date", "required": true },
		}},
		"invitation": { "fields": {
			"organizationId": { "type": "string", "required": true, "references": organization, "index": true },
			"email": { "type": "string", "required": true, "sortable": true, "index": true },
			"role": { "type": "string", "required": false, "sortable": true },
			"status": { "type": "string", "required": true, "sortable": true, "defaultValue": "pending" },
			"expiresAt": { "type": "date", "required": true },
			"createdAt": { "type": "date", "required": true },
			"inviterId": { "type": "string", "required": true, "references": user },
		}},
		"session": { "fields": {
			"activeOrganizationId": { "type": "string", "required": false, "input": false },
		}},
	});
	let mut tables: IndexMap<String, PluginTable> = serde_json::from_value(base).expect("the organization schema parses");
	for (key, m) in
		[("organization", &mapping.organization), ("member", &mapping.member), ("invitation", &mapping.invitation), ("session", &mapping.session)]
	{
		let table = tables.get_mut(key).expect("a declared table");
		table.model_name = m.model_name.clone();
		for (field, column) in &m.fields {
			if let Some(f) = table.fields.get_mut(field) {
				f.field_name = Some(column.clone());
			}
		}
		table.fields.extend(m.additional_fields.clone());
	}
	tables
}

struct Config {
	allow_create: Option<ComputedBool>,
	organization_limit: Option<ComputedLimit>,
	membership_limit: Option<ComputedLimit>,
	creator_role: String,
	hooks: IndexMap<String, Callback>,
	teams: Option<Teams>,
}

/// `teams` upstream.
struct Teams {
	/// `defaultTeam.enabled`: a team for every new organization.
	default_team: bool,
	custom_create_default_team: Option<Callback>,
	maximum_members_per_team: Option<ComputedLimit>,
}

#[derive(Clone)]
enum ComputedBool {
	Value(bool),
	Fn(Callback),
}

#[derive(Clone)]
enum ComputedLimit {
	Value(f64),
	Fn(Callback),
}

pub struct Organization(Arc<Config>);

const HOOKS: [&str; 6] =
	["beforeCreateOrganization", "afterCreateOrganization", "beforeAddMember", "afterAddMember", "beforeCreateTeam", "afterCreateTeam"];

impl Organization {
	pub fn new(p: &PluginOptions) -> Self {
		let raw = p.rest.get("options").cloned().unwrap_or(Value::Null);
		let f = |v: &Value| p.callback(v);
		let allow_create = raw.get("allowUserToCreateOrganization").and_then(|v| match v {
			Value::Bool(b) => Some(ComputedBool::Value(*b)),
			other => f(other).map(ComputedBool::Fn),
		});
		let limit = |key: &str| {
			raw.get(key).and_then(|v| match v {
				Value::Number(n) => n.as_f64().map(ComputedLimit::Value),
				other => f(other).map(ComputedLimit::Fn),
			})
		};
		let hooks = HOOKS.iter().filter_map(|name| Some((name.to_string(), f(raw.get("organizationHooks")?.get(*name)?)?))).collect();
		let computed_limit = |v: &Value| match v {
			Value::Number(n) => n.as_f64().map(ComputedLimit::Value),
			other => f(other).map(ComputedLimit::Fn),
		};
		let teams = raw.get("teams").filter(|t| t.get("enabled").is_some_and(crate::db::schema::truthy)).map(|t| Teams {
			default_team: t.get("defaultTeam").and_then(|d| d.get("enabled")) != Some(&Value::Bool(false)),
			custom_create_default_team: t.get("defaultTeam").and_then(|d| d.get("customCreateDefaultTeam")).and_then(f),
			maximum_members_per_team: t.get("maximumMembersPerTeam").and_then(computed_limit),
		});
		Organization(Arc::new(Config {
			allow_create,
			organization_limit: limit("organizationLimit"),
			membership_limit: limit("membershipLimit"),
			creator_role: raw.get("creatorRole").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or("owner").to_string(),
			hooks,
			teams,
		}))
	}
}

impl Config {
	/// Runs `organizationHooks.<name>`; returns the `data` a `before` hook
	/// replaced.
	async fn hook(&self, name: &str, arg: Value) -> Result<Option<Map<String, Value>>> {
		let Some(f) = self.hooks.get(name) else { return Ok(None) };
		let out = f.call(vec![arg]).await?;
		Ok(out.get("data").and_then(Value::as_object).cloned())
	}
}

fn config(ctx: &Ctx) -> Arc<Config> {
	super::find::<Organization>(&ctx.auth).expect("the organization plugin serves its own endpoints").0.clone()
}

/// `parseRoles`: a role or roles, as the stored comma-separated string.
pub fn parse_roles(roles: &Value) -> String {
	let list: Vec<&str> = match roles {
		Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
		Value::String(s) => vec![s.as_str()],
		_ => vec![],
	};
	list.iter().flat_map(|r| r.split(',')).map(str::trim).filter(|r| !r.is_empty()).collect::<Vec<_>>().join(",")
}

/// The request's values for the additional fields of a plugin `model`:
/// the declared fields beyond `base` that input may set.
fn additional_input(ctx: &Ctx, model: &str, base: &[&str]) -> Map<String, Value> {
	let Some(table) = ctx.auth.schema.table(model) else { return Map::new() };
	let Some(body) = ctx.body.as_object() else { return Map::new() };
	table
		.fields
		.iter()
		.filter(|(k, f)| !base.contains(&k.as_str()) && f.input != Some(false))
		.filter_map(|(k, _)| Some((k.clone(), body.get(k)?.clone())))
		.collect()
}

const ORGANIZATION_FIELDS: &[&str] = &["name", "slug", "logo", "createdAt", "metadata"];
const MEMBER_FIELDS: &[&str] = &["organizationId", "userId", "role", "createdAt", "teamId"];

/// Metadata as an object: stored as JSON text, or as the document a `json`
/// column holds.
fn parse_metadata(org: &mut Record) {
	let parsed = match org.get("metadata") {
		Some(Value::String(s)) if !s.is_empty() => serde_json::from_str(s).ok(),
		Some(v @ Value::Object(_)) => Some(v.clone()),
		_ => None,
	};
	org.insert("metadata".into(), parsed.unwrap_or(Value::Null));
}

async fn find_organization(ctx: &Ctx, field: &str, value: &str) -> Result<Option<Record>> {
	let row = ctx.scope().adapter().find_one("organization", &[Where::eq(field, value)], None).await?;
	Ok(row.map(|r| ctx.auth.schema.filter_output("organization", &r)))
}

async fn find_member(ctx: &Ctx, user_id: &str, organization_id: &str) -> Result<Option<Record>> {
	ctx.scope().adapter().find_one("member", &[Where::eq("userId", user_id), Where::eq("organizationId", organization_id)], None).await
}

/// `adapter.setActiveOrganization`: the session with the organization set.
async fn set_active(ctx: &Ctx, token: &str, organization_id: Option<&str>) -> Result<Option<Record>> {
	let mut data = Record::new();
	data.insert("activeOrganizationId".into(), json!(organization_id));
	let scope = ctx.scope().clone();
	ctx.internal().update_session(&scope, token, data).await
}

fn unauthorized() -> crate::error::Error {
	ApiError::new("UNAUTHORIZED", None).into()
}

async fn create_organization(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.session_from_ctx(false, false).await?;
	if session.is_none() && (ctx.request.is_some() || ctx.headers.is_some()) {
		return Err(unauthorized());
	}
	let scope = ctx.scope().clone();
	let body_user_id = ctx.body.get("userId").filter(|v| !v.is_null()).map(|v| match v {
		Value::String(s) => s.clone(),
		other => other.to_string(),
	});
	let user = match &session {
		Some(s) => s.user.clone(),
		None => {
			let Some(id) = &body_user_id else { return Err(unauthorized()) };
			ctx.internal().find_user_by_id(&scope, id).await?.ok_or_else(unauthorized)?
		}
	};
	let user_id = str_field(&user, "id").unwrap_or_default().to_string();
	let can_create = match &config.allow_create {
		None => true,
		Some(ComputedBool::Value(b)) => *b,
		Some(ComputedBool::Fn(f)) => crate::db::schema::truthy(&f.call(vec![Value::Object(user.clone())]).await?),
	};
	let system_action = session.is_none() && body_user_id.is_some();
	if !can_create && !system_action {
		return Err(ApiError::from_code("FORBIDDEN", codes::YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_ORGANIZATION).into());
	}
	let reached = match &config.organization_limit {
		None => false,
		Some(ComputedLimit::Value(limit)) => {
			let count = scope.adapter().count("member", &[Where::eq("userId", user_id.as_str())]).await?;
			count as f64 >= *limit
		}
		Some(ComputedLimit::Fn(f)) => crate::db::schema::truthy(&f.call(vec![Value::Object(user.clone())]).await?),
	};
	if reached {
		return Err(ApiError::from_code("FORBIDDEN", codes::YOU_HAVE_REACHED_THE_MAXIMUM_NUMBER_OF_ORGANIZATIONS).into());
	}
	let slug = ctx.body_str("slug").unwrap_or_default().to_string();
	if find_organization(ctx, "slug", &slug).await?.is_some() {
		return Err(ApiError::from_code("BAD_REQUEST", codes::ORGANIZATION_ALREADY_EXISTS).into());
	}
	let mut org_data = additional_input(ctx, "organization", ORGANIZATION_FIELDS);
	for key in ["name", "slug", "logo", "metadata"] {
		if let Some(v) = ctx.body.get(key) {
			org_data.insert(key.into(), v.clone());
		}
	}
	if let Some(data) = config.hook("beforeCreateOrganization", json!({ "organization": org_data, "user": user })).await? {
		let mut merged = ctx.body.as_object().cloned().unwrap_or_default();
		merged.extend(data);
		org_data = merged;
	}
	org_data.insert("createdAt".into(), json!(crate::time::now_iso()));
	match org_data.get("metadata") {
		Some(m) if crate::db::schema::truthy(m) => {
			let s = serde_json::to_string(m)?;
			org_data.insert("metadata".into(), json!(s));
		}
		_ => {
			org_data.remove("metadata");
		}
	}
	let mut organization = scope.adapter().create("organization", org_data, true).await?;
	parse_metadata(&mut organization);
	let organization = ctx.auth.schema.filter_output("organization", &organization);
	let organization_id = str_field(&organization, "id").unwrap_or_default().to_string();
	let mut member_data = Map::new();
	member_data.insert("userId".into(), json!(user_id));
	member_data.insert("organizationId".into(), json!(organization_id));
	member_data.insert("role".into(), json!(config.creator_role));
	if let Some(data) = config.hook("beforeAddMember", json!({ "member": member_data, "user": user, "organization": organization })).await? {
		member_data.extend(data);
	}
	member_data.insert("createdAt".into(), json!(crate::time::now_iso()));
	let member = scope.adapter().create("member", member_data, false).await?;
	config.hook("afterAddMember", json!({ "member": member, "user": user, "organization": organization })).await?;
	let mut team_member = None;
	if let Some(teams) = config.teams.as_ref().filter(|t| t.default_team) {
		let mut team_data = Map::new();
		team_data.insert("organizationId".into(), json!(organization_id));
		team_data.insert("name".into(), organization.get("name").cloned().unwrap_or(Value::Null));
		let hook_team = Value::Object(team_data.clone());
		team_data.insert("createdAt".into(), json!(crate::time::now_iso()));
		if let Some(data) = config.hook("beforeCreateTeam", json!({ "team": hook_team, "user": user, "organization": organization })).await? {
			team_data.extend(data);
		}
		let custom = match &teams.custom_create_default_team {
			Some(f) => f.call(vec![Value::Object(organization.clone()), ctx.view()]).await?.as_object().cloned(),
			None => None,
		};
		let team = match custom {
			Some(t) => t,
			None => create_team(ctx, team_data).await?,
		};
		let team_id = str_field(&team, "id").unwrap_or_default().to_string();
		team_member = Some(find_or_create_team_member(&scope, &team_id, &user_id).await?);
		config.hook("afterCreateTeam", json!({ "team": team, "user": user, "organization": organization })).await?;
	}
	config.hook("afterCreateOrganization", json!({ "organization": organization, "user": user, "member": member })).await?;
	let keep_current = ctx.body.get("keepCurrentActiveOrganization").is_some_and(crate::db::schema::truthy);
	if let Some(s) = ctx.session.clone()
		&& !keep_current
	{
		let token = str_field(&s.session, "token").unwrap_or_default().to_string();
		set_active(ctx, &token, Some(&organization_id)).await?;
		if let Some(tm) = &team_member {
			let mut data = Record::new();
			data.insert("activeTeamId".into(), tm.get("teamId").cloned().unwrap_or(Value::Null));
			ctx.internal().update_session(&scope, &token, data).await?;
		}
	}
	let mut out = organization;
	out.insert("members".into(), json!([member]));
	ctx.json(Value::Object(out))
}

async fn add_member(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.session_from_ctx(false, false).await.ok().flatten();
	let organization_id = ctx
		.body_str("organizationId")
		.filter(|s| !s.is_empty())
		.map(String::from)
		.or_else(|| session.as_ref().and_then(|s| str_field(&s.session, "activeOrganizationId")).map(String::from));
	let Some(organization_id) = organization_id else {
		return Err(ApiError::from_code("BAD_REQUEST", codes::NO_ACTIVE_ORGANIZATION).into());
	};
	let team_id = ctx.body_str("teamId").filter(|t| !t.is_empty()).map(String::from);
	if team_id.is_some() && config.teams.is_none() {
		ctx.auth.logger.error("Teams are not enabled");
		return Err(ApiError::msg("BAD_REQUEST", "Teams are not enabled").into());
	}
	let scope = ctx.scope().clone();
	let user_id = match ctx.body.get("userId") {
		Some(Value::String(s)) => s.clone(),
		Some(other) => other.to_string(),
		None => String::new(),
	};
	let Some(user) = ctx.internal().find_user_by_id(&scope, &user_id).await? else {
		return Err(ApiError::from_code("BAD_REQUEST", base::USER_NOT_FOUND).into());
	};
	let user_id = str_field(&user, "id").unwrap_or_default().to_string();
	if find_member(ctx, &user_id, &organization_id).await?.is_some() {
		return Err(ApiError::from_code("BAD_REQUEST", codes::USER_IS_ALREADY_A_MEMBER_OF_THIS_ORGANIZATION).into());
	}
	if let Some(team_id) = &team_id {
		let team = scope
			.adapter()
			.find_one("team", &[Where::eq("id", team_id.as_str()), Where::eq("organizationId", organization_id.as_str())], None)
			.await?;
		if team.is_none_or(|t| str_field(&t, "organizationId") != Some(organization_id.as_str())) {
			return Err(ApiError::from_code("BAD_REQUEST", codes::TEAM_NOT_FOUND).into());
		}
	}
	let count = scope.adapter().count("member", &[Where::eq("organizationId", organization_id.as_str())]).await?;
	let Some(organization) = find_organization(ctx, "id", &organization_id).await? else {
		return Err(ApiError::from_code("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND).into());
	};
	let limit = match &config.membership_limit {
		Some(ComputedLimit::Value(l)) if *l != 0.0 => *l,
		Some(ComputedLimit::Fn(f)) => f.call(vec![Value::Object(user.clone()), Value::Object(organization.clone())]).await?.as_f64().unwrap_or(100.0),
		_ => 100.0,
	};
	if count as f64 >= limit {
		return Err(ApiError::from_code("FORBIDDEN", codes::ORGANIZATION_MEMBERSHIP_LIMIT_REACHED).into());
	}
	let role = parse_roles(ctx.body.get("role").unwrap_or(&Value::Null));
	let additional = additional_input(ctx, "member", MEMBER_FIELDS);
	let mut member_data = Map::new();
	member_data.insert("organizationId".into(), json!(organization_id));
	member_data.insert("userId".into(), json!(user_id));
	member_data.insert("role".into(), json!(role));
	member_data.insert("createdAt".into(), json!(crate::time::now_iso()));
	member_data.extend(additional.clone());
	let mut hook_member = Map::new();
	hook_member.insert("userId".into(), json!(user_id));
	hook_member.insert("organizationId".into(), json!(organization_id));
	hook_member.insert("role".into(), json!(role));
	hook_member.extend(additional);
	if let Some(data) = config.hook("beforeAddMember", json!({ "member": hook_member, "user": user, "organization": organization })).await? {
		member_data.extend(data);
	}
	let member = scope.adapter().create("member", member_data, false).await?;
	if let (Some(team_id), Some(teams)) = (&team_id, &config.teams) {
		let added = add_to_team(&scope, teams, session.as_ref(), team_id, &user_id, &organization_id).await;
		if let Err(e) = added {
			let member_id = str_field(&member, "id").unwrap_or_default().to_string();
			delete_member(&scope, &member_id, &organization_id, &user_id, true).await?;
			return Err(e);
		}
	}
	config.hook("afterAddMember", json!({ "member": member, "user": user, "organization": organization })).await?;
	ctx.json(Value::Object(member))
}

// ---- teams -----------------------------------------------------------------------

async fn create_team(ctx: &Ctx, mut data: Map<String, Value>) -> Result<Record> {
	data.insert("memberCount".into(), json!(0));
	let mut team = ctx.scope().adapter().create("team", data, true).await?;
	team.remove("memberCount");
	Ok(ctx.auth.schema.filter_output("team", &team))
}

/// `computeTeamMembershipKey`: one key per (team, user), unique in the table.
fn membership_key(team_id: &str, user_id: &str) -> String {
	let pair = serde_json::to_string(&[team_id, user_id]).expect("strings serialize");
	crate::crypto::b64url_encode(&crate::crypto::sha256(pair.as_bytes()))
}

async fn find_team_member(scope: &Scope, team_id: &str, user_id: &str, key: &str) -> Result<Option<Record>> {
	let db = scope.adapter();
	if let Some(m) = db.find_one("teamMember", &[Where::eq("membershipKey", key)], None).await? {
		return Ok(Some(m));
	}
	db.find_one("teamMember", &[Where::eq("teamId", team_id), Where::eq("userId", user_id)], None).await
}

fn strip_key(mut member: Record) -> Record {
	member.remove("membershipKey");
	member
}

async fn sync_team_member_count(scope: &Scope, team_id: &str) -> Result<()> {
	let count = scope.adapter().count("teamMember", &[Where::eq("teamId", team_id)]).await?;
	let mut set = Record::new();
	set.insert("memberCount".into(), json!(count));
	scope.adapter().increment_one("team", &[Where::eq("id", team_id), Where::op("memberCount", Operator::Lt, json!(count))], Map::new(), set).await?;
	Ok(())
}

async fn change_member_count(scope: &Scope, team_id: &str, by: i64, guard: Option<Where>) -> Result<bool> {
	let mut r#where = vec![Where::eq("id", team_id)];
	r#where.extend(guard);
	let mut increment = Map::new();
	increment.insert("memberCount".into(), json!(by));
	Ok(scope.adapter().increment_one("team", &r#where, increment, Record::new()).await?.is_some())
}

async fn release_team_seats(scope: &Scope, team_id: &str, count: i64) -> Result<()> {
	if count > 0 {
		change_member_count(scope, team_id, -count, Some(Where::op("memberCount", Operator::Gte, json!(count)))).await?;
	}
	Ok(())
}

/// `createTeamMemberWithKey`: `Ok((member, created))`.
async fn create_team_member(scope: &Scope, team_id: &str, user_id: &str, key: &str) -> Result<(Record, bool)> {
	let mut data = Record::new();
	data.insert("teamId".into(), json!(team_id));
	data.insert("userId".into(), json!(user_id));
	data.insert("membershipKey".into(), json!(key));
	data.insert("createdAt".into(), json!(crate::time::now_iso()));
	match scope.adapter().create("teamMember", data, false).await {
		Ok(m) => Ok((m, true)),
		Err(e) => match find_team_member(scope, team_id, user_id, key).await? {
			Some(existing) => Ok((existing, false)),
			None => Err(e),
		},
	}
}

/// `findOrCreateTeamMember`.
async fn find_or_create_team_member(scope: &Scope, team_id: &str, user_id: &str) -> Result<Record> {
	let (team_id, user_id) = (team_id.to_string(), user_id.to_string());
	scope
		.transaction(move |scope| async move {
			let key = membership_key(&team_id, &user_id);
			if let Some(existing) = find_team_member(&scope, &team_id, &user_id, &key).await? {
				return Ok(strip_key(existing));
			}
			sync_team_member_count(&scope, &team_id).await?;
			let (member, created) = create_team_member(&scope, &team_id, &user_id, &key).await?;
			if created {
				change_member_count(&scope, &team_id, 1, None).await?;
			}
			Ok(strip_key(member))
		})
		.await
}

/// `addTeamMemberWithLimit`: reserves a seat on the team row, then adds
/// the membership. `None` when the team is full.
async fn add_team_member_with_limit(scope: &Scope, team_id: &str, user_id: &str, maximum: f64) -> Result<Option<Record>> {
	let (team_id, user_id) = (team_id.to_string(), user_id.to_string());
	scope
		.transaction(move |scope| async move {
			let key = membership_key(&team_id, &user_id);
			if let Some(existing) = find_team_member(&scope, &team_id, &user_id, &key).await? {
				return Ok(Some(strip_key(existing)));
			}
			sync_team_member_count(&scope, &team_id).await?;
			if !change_member_count(&scope, &team_id, 1, Some(Where::op("memberCount", Operator::Lt, json!(maximum)))).await? {
				return Ok(None);
			}
			let (member, created) = match create_team_member(&scope, &team_id, &user_id, &key).await {
				Ok(r) => r,
				Err(e) => {
					release_team_seats(&scope, &team_id, 1).await?;
					return Err(e);
				}
			};
			if !created {
				release_team_seats(&scope, &team_id, 1).await?;
			}
			Ok(Some(strip_key(member)))
		})
		.await
}

/// Adds a new member to a team, within its size limit.
async fn add_to_team(
	scope: &Scope,
	teams: &Teams,
	session: Option<&SessionWithUser>,
	team_id: &str,
	user_id: &str,
	organization_id: &str,
) -> Result<()> {
	let Some(limit) = &teams.maximum_members_per_team else {
		find_or_create_team_member(scope, team_id, user_id).await?;
		return Ok(());
	};
	let maximum = match limit {
		ComputedLimit::Value(m) => *m,
		ComputedLimit::Fn(f) => {
			let Some(s) = session else { return Err(unauthorized()) };
			let arg = json!({ "teamId": team_id, "session": { "user": s.user, "session": s.session }, "organizationId": organization_id });
			f.call(vec![arg]).await?.as_f64().unwrap_or(0.0)
		}
	};
	if add_team_member_with_limit(scope, team_id, user_id, maximum).await?.is_none() {
		return Err(ApiError::from_code("FORBIDDEN", codes::TEAM_MEMBER_LIMIT_REACHED).into());
	}
	Ok(())
}

/// `adapter.deleteMember`: the membership and the user's team seats in the
/// organization.
async fn delete_member(scope: &Scope, member_id: &str, organization_id: &str, user_id: &str, teams: bool) -> Result<()> {
	let (member_id, organization_id, user_id) = (member_id.to_string(), organization_id.to_string(), user_id.to_string());
	scope
		.transaction(move |scope| async move {
			let db = scope.adapter().clone();
			db.delete("member", &[Where::eq("id", member_id.as_str())]).await?;
			if teams {
				let all = db
					.find_many(crate::db::FindMany {
						model: "team".into(),
						r#where: vec![Where::eq("organizationId", organization_id.as_str())],
						..Default::default()
					})
					.await?;
				for team in all {
					let team_id = str_field(&team, "id").unwrap_or_default().to_string();
					let deleted =
						db.delete_many("teamMember", &[Where::eq("userId", user_id.as_str()), Where::eq("teamId", team_id.as_str())]).await?;
					release_team_seats(&scope, &team_id, deleted).await?;
				}
			}
			Ok(())
		})
		.await
}

async fn set_active_organization(ctx: &mut Ctx) -> Result<Reply> {
	let session = ctx.current_session().clone();
	let token = str_field(&session.session, "token").unwrap_or_default().to_string();
	let active = str_field(&session.session, "activeOrganizationId").filter(|s| !s.is_empty()).map(String::from);
	let mut organization_id = match ctx.body.get("organizationId") {
		Some(Value::Null) => {
			if active.is_none() {
				return ctx.json(Value::Null);
			}
			let updated = set_active(ctx, &token, None).await?;
			let session = SessionWithUser { session: updated.unwrap_or(session.session), user: session.user };
			ctx.set_session_cookie(&session, None, CookieAttributes::default()).await?;
			return ctx.json(Value::Null);
		}
		Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
		_ => None,
	};
	let slug = ctx.body_str("organizationSlug").filter(|s| !s.is_empty()).map(String::from);
	if organization_id.is_none() && slug.is_none() {
		let Some(active) = active else { return ctx.json(Value::Null) };
		organization_id = Some(active);
	}
	if let (Some(slug), None) = (&slug, &organization_id) {
		let Some(org) = find_organization(ctx, "slug", slug).await? else {
			return Err(ApiError::from_code("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND).into());
		};
		organization_id = str_field(&org, "id").map(String::from);
	}
	let Some(organization_id) = organization_id else {
		return Err(ApiError::from_code("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND).into());
	};
	let user_id = str_field(&session.user, "id").unwrap_or_default().to_string();
	if find_member(ctx, &user_id, &organization_id).await?.is_none() {
		set_active(ctx, &token, None).await?;
		return Err(ApiError::from_code("FORBIDDEN", codes::USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION).into());
	}
	let Some(organization) = find_organization(ctx, "id", &organization_id).await? else {
		return Err(ApiError::from_code("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND).into());
	};
	let updated = set_active(ctx, &token, Some(&organization_id)).await?;
	let session = SessionWithUser { session: updated.unwrap_or(session.session), user: session.user };
	ctx.set_session_cookie(&session, None, CookieAttributes::default()).await?;
	ctx.json(Value::Object(organization))
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for Organization {
	fn id(&self) -> &str {
		"organization"
	}

	fn endpoints(&self) -> Vec<Endpoint> {
		vec![
			Endpoint {
				body: Some(|| {
					v::loose(vec![
						("name", v::Schema::String { min: Some(1), max: None, format: None }),
						("slug", v::Schema::String { min: Some(1), max: None, format: None }),
						("userId", v::optional(v::any())),
						("logo", v::optional(v::nullable(v::string()))),
						("metadata", v::optional(v::Schema::Record(Box::new(v::any())))),
						("keepCurrentActiveOrganization", v::optional(v::boolean())),
					])
				}),
				..Endpoint::new("createOrganization", "/organization/create", &["POST"], |ctx| boxed(create_organization(ctx)))
			},
			Endpoint {
				operation_id: Some("addOrganizationMember"),
				server_only: true,
				body: Some(|| {
					v::loose(vec![
						("userId", v::any()),
						("role", v::any()),
						("organizationId", v::optional(v::string())),
						("teamId", v::optional(v::string())),
					])
				}),
				..Endpoint::new("addMember", "", &["POST"], |ctx| boxed(add_member(ctx)))
			},
			Endpoint {
				operation_id: Some("setActiveOrganization"),
				require_headers: true,
				middleware: &[session_middleware],
				body: Some(|| {
					v::object(vec![("organizationId", v::optional(v::nullable(v::string()))), ("organizationSlug", v::optional(v::string()))])
				}),
				..Endpoint::new("setActiveOrganization", "/organization/set-active", &["POST"], |ctx| boxed(set_active_organization(ctx)))
			},
		]
	}
}

// ---- typed calls ---------------------------------------------------------------

/// An organization.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationRow<X = Extra> {
	pub id: String,
	pub name: String,
	pub slug: String,
	#[serde(default)]
	pub logo: Option<String>,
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
	#[serde(flatten)]
	pub extra: X,
}

/// A new organization and its creator's membership.
#[derive(Debug, Clone, Deserialize)]
pub struct CreatedOrganization {
	pub members: Vec<Member>,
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
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SetActive<'a> {
	organization_id: Option<&'a str>,
}

/// The organization plugin's calls; see [`BetterAuth::organization`].
pub struct Api<'a, A: Auth> {
	auth: &'a BetterAuth<A>,
}

impl<'a, A: Auth> Api<'a, A> {
	/// `POST /organization/create`: for the session in the call's headers,
	/// or with [`CreateOrganization::user_id`] and no headers, for that user.
	pub fn create(&self, body: CreateOrganization) -> Call<'a, A, CreatedOrganization> {
		Call::new(self.auth, "createOrganization").body(body)
	}

	/// `auth.api.addMember`.
	pub fn add_member(&self, body: AddMember) -> Call<'a, A, Member> {
		Call::new(self.auth, "addMember").body(body)
	}

	/// `POST /organization/set-active`; `None` clears it.
	pub fn set_active(&self, headers: &http::HeaderMap, organization_id: Option<&str>) -> Call<'a, A, Option<OrganizationRow>> {
		Call::new(self.auth, "setActiveOrganization").headers(headers).body(SetActive { organization_id })
	}
}

impl<A: Auth> BetterAuth<A> {
	/// The organization plugin's endpoints.
	pub fn organization(&self) -> Api<'_, A> {
		Api { auth: self }
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn roles_are_stored_trimmed_and_comma_separated() {
		assert_eq!(parse_roles(&json!(["admin", " owner"])), "admin,owner");
		assert_eq!(parse_roles(&json!("admin, owner,")), "admin,owner");
	}

	#[test]
	fn the_schema_takes_the_mapping() {
		let mut mapping = SchemaOptions::default();
		mapping.member.model_name = Some("members".into());
		mapping.member.fields.insert("userId".into(), "user_id".into());
		let tables = schema(&mapping);
		assert_eq!(tables["member"].model_name.as_deref(), Some("members"));
		assert_eq!(tables["member"].fields["userId"].field_name.as_deref(), Some("user_id"));
		assert!(tables["session"].fields.contains_key("activeOrganizationId"));
	}
}
