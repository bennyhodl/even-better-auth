//! Organizations. `routes/crud-org.ts` upstream.

use serde_json::{Value, json};

use super::adapter::{db, field, present};
use super::options::Computed;
use super::permission::{can_view_invitations, has_permission, without_creator_role_invitations};
use super::{active_organization, codes, config, fail, fields, given, organization_ref, success, unauthorized};
use crate::api::session::{request_only_session_middleware, session_middleware};
use crate::api::{Ctx, Endpoint, Reply};
use crate::db::{Record, SessionWithUser};
use crate::error::{ApiError, Result};
use crate::options::CookieAttributes;
use crate::runtime::boxed;
use crate::validation as v;

const ORGANIZATION_INPUT: &[&str] = &["name", "slug", "userId", "logo", "metadata", "keepCurrentActiveOrganization"];
const ORGANIZATION_UPDATE: &[&str] = &["name", "slug", "logo", "metadata"];

async fn create_organization(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	fields::parse_body(ctx, &config, "organization", ORGANIZATION_INPUT)?;
	let session = ctx.session_from_ctx(false, false).await?;
	if session.is_none() && (ctx.request.is_some() || ctx.headers.is_some()) {
		return Err(unauthorized());
	}
	let body_user_id = given(&ctx.body, "userId");
	let user = match &session {
		Some(s) => s.user.clone(),
		None => {
			let Some(id) = &body_user_id else { return Err(unauthorized()) };
			ctx.internal().find_user_by_id(ctx.scope(), id).await?.ok_or_else(unauthorized)?
		}
	};
	let user_id = field(&user, "id");
	let can_create = match &config.allow_create {
		None => true,
		Some(allow) => crate::db::schema::truthy(&allow.get(|| vec![Value::Object(user.clone())]).await?),
	};
	let system_action = session.is_none() && body_user_id.is_some();
	if !can_create && !system_action {
		return Err(fail("FORBIDDEN", codes::YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_ORGANIZATION));
	}
	let organizations = db(ctx, &config).list_organizations(&user_id).await?;
	let reached = match &config.organization_limit {
		Some(Computed::Value(limit)) => limit.as_f64().is_some_and(|l| organizations.len() as f64 >= l),
		Some(Computed::Fn(f)) => crate::db::schema::truthy(&f.call(vec![Value::Object(user.clone())]).await?),
		None => false,
	};
	if reached {
		return Err(fail("FORBIDDEN", codes::YOU_HAVE_REACHED_THE_MAXIMUM_NUMBER_OF_ORGANIZATIONS));
	}
	let slug = ctx.body_str("slug").unwrap_or_default().to_string();
	if db(ctx, &config).find_organization_by_slug(&slug).await?.is_some() {
		return Err(fail("BAD_REQUEST", codes::ORGANIZATION_ALREADY_EXISTS));
	}
	let body = ctx.body.as_object().cloned().unwrap_or_default();
	let mut org_data: Record = body
		.iter()
		.filter(|(k, _)| !["keepCurrentActiveOrganization", "userId"].contains(&k.as_str()))
		.map(|(k, v)| (k.clone(), v.clone()))
		.collect();
	if let Some(data) = config.hook("beforeCreateOrganization", json!({ "organization": org_data, "user": user })).await? {
		org_data = body.clone();
		org_data.extend(data);
	}
	org_data.insert("createdAt".into(), json!(crate::time::now_iso()));
	let organization = db(ctx, &config).create_organization(org_data).await?;
	let organization_id = field(&organization, "id");

	let mut member_data = Record::new();
	member_data.insert("userId".into(), json!(user_id));
	member_data.insert("organizationId".into(), json!(organization_id));
	member_data.insert("role".into(), json!(config.creator_role()));
	if let Some(data) = config.hook("beforeAddMember", json!({ "member": member_data, "user": user, "organization": organization })).await? {
		member_data.extend(data);
	}
	let member = db(ctx, &config).create_member(member_data).await?;
	config.hook("afterAddMember", json!({ "member": member, "user": user, "organization": organization })).await?;

	let mut team_member = None;
	if let Some(teams) = config.teams.as_ref().filter(|t| t.default_team) {
		let mut team_data = Record::new();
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
			Some(team) => team,
			None => db(ctx, &config).create_team(team_data).await?,
		};
		team_member = Some(db(ctx, &config).find_or_create_team_member(&field(&team, "id"), &user_id).await?);
		config.hook("afterCreateTeam", json!({ "team": team, "user": user, "organization": organization })).await?;
	}
	config.hook("afterCreateOrganization", json!({ "organization": organization, "user": user, "member": member })).await?;

	let keep_current = ctx.body.get("keepCurrentActiveOrganization").is_some_and(crate::db::schema::truthy);
	if let Some(s) = ctx.session.clone().filter(|_| !keep_current) {
		let token = field(&s.session, "token");
		db(ctx, &config).set_active_organization(&token, Some(&organization_id)).await?;
		if let Some(team_member) = &team_member {
			db(ctx, &config).set_active_team(&token, str_of(team_member, "teamId")).await?;
		}
	}
	let mut out = organization;
	out.insert("members".into(), json!([member]));
	ctx.json(Value::Object(out))
}

fn str_of<'a>(record: &'a Record, key: &str) -> Option<&'a str> {
	record.get(key).and_then(Value::as_str)
}

async fn check_organization_slug(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let slug = ctx.body_str("slug").unwrap_or_default().to_string();
	if db(ctx, &config).find_organization_by_slug(&slug).await?.is_some() {
		return Err(fail("BAD_REQUEST", codes::ORGANIZATION_SLUG_ALREADY_TAKEN));
	}
	ctx.json(json!({ "status": true }))
}

async fn update_organization(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let mut data = fields::parse(&config, "organization", &ctx.body["data"], ORGANIZATION_UPDATE, true, &["body", "data"])?;
	let Some(session) = ctx.session_from_ctx(false, false).await? else {
		return Err(ApiError::msg("UNAUTHORIZED", "User not found").into());
	};
	let Some(organization_id) = given(&ctx.body, "organizationId").or_else(|| active_organization(&session)) else {
		return Err(fail("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND));
	};
	let Some(member) = db(ctx, &config).find_member_by_org_id(&field(&session.user, "id"), &organization_id).await? else {
		return Err(fail("BAD_REQUEST", codes::USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION));
	};
	if !has_permission(ctx, &config, &organization_id, &member, json!({ "organization": ["update"] })).await? {
		return Err(fail("FORBIDDEN", codes::YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_ORGANIZATION));
	}
	// A slug may only move to one no other organization holds.
	if let Some(slug) = str_of(&data, "slug")
		&& let Some(existing) = db(ctx, &config).find_organization_by_slug(slug).await?
		&& field(&existing, "id") != organization_id
	{
		return Err(fail("BAD_REQUEST", codes::ORGANIZATION_SLUG_ALREADY_TAKEN));
	}
	if let Some(changed) = config.hook("beforeUpdateOrganization", json!({ "organization": data, "user": session.user, "member": member })).await? {
		data.extend(changed);
	}
	let updated = db(ctx, &config).update_organization(&organization_id, data).await?;
	config.hook("afterUpdateOrganization", json!({ "organization": updated, "user": session.user, "member": member })).await?;
	ctx.json(json!(updated))
}

async fn delete_organization(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	if config.disable_organization_deletion {
		return Err(ApiError::coded("NOT_FOUND", "ORGANIZATION_DELETION_DISABLED", "Organization deletion is disabled").into());
	}
	let Some(session) = ctx.session_from_ctx(false, false).await? else { return Err(unauthorized()) };
	let Some(organization_id) = given(&ctx.body, "organizationId") else {
		return Err(fail("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND));
	};
	let Some(member) = db(ctx, &config).find_member_by_org_id(&field(&session.user, "id"), &organization_id).await? else {
		return Err(fail("BAD_REQUEST", codes::USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION));
	};
	if !has_permission(ctx, &config, &organization_id, &member, json!({ "organization": ["delete"] })).await? {
		return Err(fail("FORBIDDEN", codes::YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_ORGANIZATION));
	}
	let Some(organization) = db(ctx, &config).find_organization_by_id(&organization_id).await? else {
		return Err(ApiError::new("BAD_REQUEST", None).into());
	};
	let hook_arg = json!({ "organization": organization, "user": session.user });
	config.hook_with("beforeDeleteOrganization", vec![hook_arg.clone(), ctx.view()]).await?;
	db(ctx, &config).delete_organization(&organization_id).await?;
	if active_organization(&session).as_deref() == Some(organization_id.as_str()) {
		db(ctx, &config).set_active_organization(&field(&session.session, "token"), None).await?;
	}
	config.hook_with("afterDeleteOrganization", vec![hook_arg, ctx.view()]).await?;
	ctx.json(Value::Object(organization))
}

/// The organization a `get` asks for: by slug, by id, or the active one.
fn requested(ctx: &Ctx, session: &SessionWithUser) -> Option<(String, bool)> {
	match given(&ctx.query, "organizationSlug") {
		Some(slug) => Some((slug, true)),
		None => given(&ctx.query, "organizationId").or_else(|| active_organization(session)).map(|id| (id, false)),
	}
}

/// The caller's membership of `organization`. A caller who is not a
/// member loses the organization as their active one.
async fn membership(ctx: &Ctx, config: &super::options::Config, session: &SessionWithUser, organization: &Record) -> Result<Record> {
	let found = db(ctx, config).check_membership(&field(&session.user, "id"), &field(organization, "id")).await?;
	match found {
		Some(member) => Ok(member),
		None => {
			db(ctx, config).set_active_organization(&field(&session.session, "token"), None).await?;
			Err(fail("FORBIDDEN", codes::USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION))
		}
	}
}

async fn get_organization(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.current_session().clone();
	// No organization to look up is a usual case, not an error.
	let Some((key, is_slug)) = requested(ctx, &session) else { return ctx.json(Value::Null) };
	let found =
		if is_slug { db(ctx, &config).find_organization_by_slug(&key).await? } else { db(ctx, &config).find_organization_by_id(&key).await? };
	let Some(organization) = found else { return Err(fail("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND)) };
	membership(ctx, &config, &session, &organization).await?;
	ctx.json(Value::Object(organization))
}

/// `parseInt`.
fn parse_int(s: &str) -> Option<i64> {
	let s = s.trim_start();
	let end = s.char_indices().take_while(|(i, c)| c.is_ascii_digit() || (*i == 0 && (*c == '-' || *c == '+'))).count();
	s[..end].parse().ok()
}

async fn get_full_organization(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.current_session().clone();
	let Some((key, is_slug)) = requested(ctx, &session) else { return ctx.json(Value::Null) };
	let members_limit = match ctx.query.get("membersLimit") {
		Some(Value::Number(n)) => n.as_f64().map(|f| f as i64),
		Some(Value::String(s)) => parse_int(s),
		_ => None,
	}
	.filter(|n| *n != 0);
	let found = db(ctx, &config).find_full_organization(&key, is_slug, config.teams.is_some(), members_limit).await?;
	let Some(mut organization) = found else { return Err(fail("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND)) };
	let member = membership(ctx, &config, &session, &organization).await?;
	let invitations: Vec<Record> =
		organization.get("invitations").and_then(Value::as_array).into_iter().flatten().filter_map(|i| i.as_object().cloned()).collect();
	let organization_id = field(&organization, "id");
	let shown = if !invitations.is_empty() && can_view_invitations(ctx, &config, &organization_id, &member).await? {
		without_creator_role_invitations(invitations, &config, &member)
	} else {
		vec![]
	};
	organization.insert("invitations".into(), json!(shown));
	ctx.json(Value::Object(organization))
}

async fn set_active_organization(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let session = ctx.current_session().clone();
	let token = field(&session.session, "token");
	let active = active_organization(&session);
	let mut organization_id = match ctx.body.get("organizationId") {
		Some(Value::Null) => {
			if active.is_none() {
				return ctx.json(Value::Null);
			}
			let updated = db(ctx, &config).set_active_organization(&token, None).await?;
			let session = SessionWithUser { session: updated.unwrap_or(session.session), user: session.user };
			ctx.set_session_cookie(&session, None, CookieAttributes::default()).await?;
			return ctx.json(Value::Null);
		}
		_ => given(&ctx.body, "organizationId"),
	};
	let slug = given(&ctx.body, "organizationSlug");
	if organization_id.is_none() && slug.is_none() {
		let Some(active) = active else { return ctx.json(Value::Null) };
		organization_id = Some(active);
	}
	if let (Some(slug), None) = (&slug, &organization_id) {
		let Some(organization) = db(ctx, &config).find_organization_by_slug(slug).await? else {
			return Err(fail("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND));
		};
		organization_id = present(&organization, "id");
	}
	let Some(organization_id) = organization_id else { return Err(fail("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND)) };
	if db(ctx, &config).check_membership(&field(&session.user, "id"), &organization_id).await?.is_none() {
		db(ctx, &config).set_active_organization(&token, None).await?;
		return Err(fail("FORBIDDEN", codes::USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION));
	}
	let Some(organization) = db(ctx, &config).find_organization_by_id(&organization_id).await? else {
		return Err(fail("BAD_REQUEST", codes::ORGANIZATION_NOT_FOUND));
	};
	let updated = db(ctx, &config).set_active_organization(&token, Some(&organization_id)).await?;
	let session = SessionWithUser { session: updated.unwrap_or(session.session), user: session.user };
	ctx.set_session_cookie(&session, None, CookieAttributes::default()).await?;
	ctx.json(Value::Object(organization))
}

async fn list_organizations(ctx: &mut Ctx) -> Result<Reply> {
	let config = config(ctx);
	let user_id = field(&ctx.current_session().user, "id");
	let organizations = db(ctx, &config).list_organizations(&user_id).await?;
	ctx.json(json!(organizations))
}

fn name() -> v::Schema {
	v::describe(v::nonempty(), "The name of the organization")
}
fn slug() -> v::Schema {
	v::describe(v::nonempty(), "The slug of the organization")
}
fn logo() -> v::Schema {
	v::optional(v::nullable(v::describe(v::string(), "The logo of the organization")))
}
fn metadata() -> v::Schema {
	v::optional(v::describe(v::record(v::any()), "The metadata of the organization"))
}

fn organization_query() -> Vec<(&'static str, v::Schema)> {
	vec![
		("organizationId", v::optional(v::describe(v::string(), "The organization id to get"))),
		("organizationSlug", v::optional(v::describe(v::string(), "The organization slug to get"))),
	]
}

pub(super) fn endpoints() -> Vec<Endpoint> {
	vec![
		Endpoint {
			body: Some(|| {
				v::loose(vec![
					("name", name()),
					("slug", slug()),
					(
						"userId",
						v::optional(v::describe(
							v::Schema::CoerceString,
							"The user id of the organization creator. If not provided, the current user will be used. Should only be used by admins or when called by the server. server-only. Eg: \"user-id\"",
						)),
					),
					("logo", logo()),
					("metadata", metadata()),
					(
						"keepCurrentActiveOrganization",
						v::optional(v::describe(
							v::boolean(),
							"Whether to keep the current active organization active after creating a new one. Eg: true",
						)),
					),
				])
			}),
			openapi: Some(crate::api::OpenApi::new(|| {
				json!({
					"description": "Create an organization",
					"responses": success("Success", organization_ref("The organization that was created")),
				})
			})),
			..Endpoint::new("createOrganization", "/organization/create", &["POST"], |ctx| boxed(create_organization(ctx)))
		},
		Endpoint {
			body: Some(|| {
				v::object(vec![
					(
						"data",
						v::loose(vec![("name", v::optional(name())), ("slug", v::optional(slug())), ("logo", logo()), ("metadata", metadata())]),
					),
					("organizationId", v::optional(v::describe(v::string(), "The organization ID. Eg: \"org-id\""))),
				])
			}),
			require_headers: true,
			openapi: Some(crate::api::OpenApi::new(|| {
				json!({
					"description": "Update an organization",
					"responses": success("Success", organization_ref("The updated organization")),
				})
			})),
			..Endpoint::new("updateOrganization", "/organization/update", &["POST"], |ctx| boxed(update_organization(ctx)))
		},
		Endpoint {
			body: Some(|| v::object(vec![("organizationId", v::describe(v::string(), "The organization id to delete"))])),
			require_headers: true,
			openapi: Some(crate::api::OpenApi::new(|| {
				json!({
					"description": "Delete an organization",
					"responses": success("Success", json!({ "type": "string", "description": "The organization id that was deleted" })),
				})
			})),
			..Endpoint::new("deleteOrganization", "/organization/delete", &["POST"], |ctx| boxed(delete_organization(ctx)))
		},
		Endpoint {
			operation_id: Some("setActiveOrganization"),
			body: Some(|| {
				v::object(vec![
					(
						"organizationId",
						v::optional(v::nullable(v::describe(
							v::string(),
							"The organization id to set as active. It can be null to unset the active organization. Eg: \"org-id\"",
						))),
					),
					(
						"organizationSlug",
						v::optional(v::describe(
							v::string(),
							"The organization slug to set as active. It can be null to unset the active organization if organizationId is not provided. Eg: \"org-slug\"",
						)),
					),
				])
			}),
			require_headers: true,
			middleware: &[session_middleware],
			openapi: Some(crate::api::OpenApi::new(|| {
				json!({
					"operationId": "setActiveOrganization",
					"description": "Set the active organization",
					"responses": success("Success", organization_ref("The organization")),
				})
			})),
			..Endpoint::new("setActiveOrganization", "/organization/set-active", &["POST"], |ctx| boxed(set_active_organization(ctx)))
		},
		Endpoint {
			operation_id: Some("getOrganization"),
			query: Some(|| v::optional(v::object(organization_query()))),
			require_headers: true,
			middleware: &[session_middleware],
			openapi: Some(crate::api::OpenApi::new(|| {
				json!({
					"operationId": "getOrganization",
					"description": "Get the organization metadata",
					"responses": success("Success", organization_ref("The organization")),
				})
			})),
			..Endpoint::new("getOrganization", "/organization/get-organization", &["GET"], |ctx| boxed(get_organization(ctx)))
		},
		Endpoint {
			operation_id: Some("getFullOrganization"),
			query: Some(|| {
				let mut fields = organization_query();
				fields.push((
					"membersLimit",
					v::optional(v::describe(
						v::Schema::Union(vec![v::number(), v::string()]),
						"The limit of members to get. By default, it uses the membershipLimit option.",
					)),
				));
				v::optional(v::object(fields))
			}),
			require_headers: true,
			middleware: &[session_middleware],
			openapi: Some(crate::api::OpenApi::new(|| {
				json!({
					"operationId": "getFullOrganization",
					"description": "Get the full organization",
					"responses": success("Success", organization_ref("The organization")),
				})
			})),
			..Endpoint::new("getFullOrganization", "/organization/get-full-organization", &["GET"], |ctx| boxed(get_full_organization(ctx)))
		},
		Endpoint {
			require_headers: true,
			middleware: &[session_middleware],
			openapi: Some(crate::api::OpenApi::new(|| {
				json!({
					"description": "List all organizations",
					"responses": success("Success", json!({ "type": "array", "items": { "$ref": "#/components/schemas/Organization" } })),
				})
			})),
			..Endpoint::new("listOrganizations", "/organization/list", &["GET"], |ctx| boxed(list_organizations(ctx)))
		},
		Endpoint {
			body: Some(|| v::object(vec![("slug", v::describe(v::string(), "The organization slug to check. Eg: \"my-org\""))])),
			middleware: &[request_only_session_middleware],
			..Endpoint::new("checkOrganizationSlug", "/organization/check-slug", &["POST"], |ctx| boxed(check_organization_slug(ctx)))
		},
	]
}
