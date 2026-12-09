//! The plugin's queries. `adapter.ts` upstream (`getOrgAdapter`).

use serde_json::{Map, Value, json};

use super::options::Config;
use crate::api::Ctx;
use crate::context::AuthContext;
use crate::db::{Direction, FindMany, Join, Operator, Record, Scope, SortBy, Where, str_field};
use crate::error::{Error, Result};
use crate::options::GenerateId;

/// A record's string field, or `""`.
pub(super) fn field(r: &Record, key: &str) -> String {
	str_field(r, key).unwrap_or_default().to_string()
}

/// A record's string field, when it is set and not empty.
pub(super) fn present(r: &Record, key: &str) -> Option<String> {
	str_field(r, key).filter(|s| !s.is_empty()).map(String::from)
}

fn better_auth_error(message: &str) -> Error {
	Error::Internal { name: "BetterAuthError".into(), message: message.into(), cause: None }
}

/// The user a member row is returned with.
fn public_user(user: &Record) -> Value {
	json!({ "id": user.get("id"), "name": user.get("name"), "email": user.get("email"), "image": user.get("image") })
}

fn join(models: &[&str]) -> Join {
	models.iter().map(|m| (m.to_string(), Value::Bool(true))).collect()
}

fn many(model: &str, r#where: Vec<Where>) -> FindMany {
	FindMany { model: model.into(), r#where, ..Default::default() }
}

fn unexpired(rows: Vec<Record>) -> Vec<Record> {
	let now = crate::runtime::now_ms();
	rows.into_iter().filter(|r| r.get("expiresAt").and_then(crate::time::to_ms).is_some_and(|at| at > now)).collect()
}

/// `client/parser`'s `parseJSON` for stored metadata: the JSON a string
/// holds, or the value as it is.
fn parse_json(v: &Value) -> Value {
	match v {
		Value::String(s) => serde_json::from_str(s.trim()).unwrap_or_else(|_| v.clone()),
		other => other.clone(),
	}
}

fn without(mut r: Record, key: &str) -> Record {
	crate::db::take(&mut r, key);
	r
}

// ---- team membership: the seat counter and the membership key ---------------------

/// `computeTeamMembershipKey`: one key per (team, user), unique in the table.
fn membership_key(team_id: &str, user_id: &str) -> String {
	let pair = serde_json::to_string(&[team_id, user_id]).expect("strings serialize");
	crate::crypto::b64url_encode(&crate::crypto::sha256(pair.as_bytes()))
}

async fn find_team_member_by_key_or_pair(scope: &Scope, team_id: &str, user_id: &str, key: &str) -> Result<Option<Record>> {
	let db = scope.adapter();
	if let Some(m) = db.find_one("teamMember", &[Where::eq("membershipKey", key)], None).await? {
		return Ok(Some(m));
	}
	db.find_one("teamMember", &[Where::eq("teamId", team_id), Where::eq("userId", user_id)], None).await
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
		Err(e) => match find_team_member_by_key_or_pair(scope, team_id, user_id, key).await? {
			Some(existing) => Ok((existing, false)),
			None => Err(e),
		},
	}
}

/// The plugin's queries against the database the call runs in.
pub(super) struct Db<'a> {
	scope: &'a Scope,
	auth: &'a AuthContext,
	config: &'a Config,
}

pub(super) fn db<'a>(ctx: &'a Ctx, config: &'a Config) -> Db<'a> {
	Db { scope: ctx.scope(), auth: &ctx.auth, config }
}

/// `listMembers`' arguments.
#[derive(Default)]
pub(super) struct ListMembers {
	pub(super) organization_id: String,
	pub(super) limit: Option<i64>,
	pub(super) offset: Option<i64>,
	pub(super) sort_by: Option<SortBy>,
	pub(super) filter: Option<Where>,
}

impl Db<'_> {
	/// `filterOutputFields`: without the additional fields of `model`
	/// declared `returned: false`.
	pub(super) fn output(&self, model: &str, record: Record) -> Record {
		let Some(fields) = self.config.additional(model) else { return record };
		record.into_iter().filter(|(k, _)| fields.get(k).and_then(|f| f.returned) != Some(false)).collect()
	}

	/// `membershipLimit` when it is a number, else 100.
	fn static_membership_limit(&self) -> i64 {
		match &self.config.membership_limit {
			Some(super::options::Computed::Value(v)) => v.as_i64().filter(|n| *n != 0).unwrap_or(100),
			_ => 100,
		}
	}

	async fn users(&self, members: &[Record], limit: i64) -> Result<Vec<Record>> {
		let ids: Vec<Value> = members.iter().filter_map(|m| m.get("userId").cloned()).collect();
		// An empty `in` list is a syntax error on Postgres and MSSQL.
		if ids.is_empty() {
			return Ok(vec![]);
		}
		let q = FindMany { limit: Some(limit), ..many("user", vec![Where::op("id", Operator::In, Value::Array(ids))]) };
		self.scope.adapter().find_many(q).await
	}

	fn with_user(member: Record, users: &[Record]) -> Result<Record> {
		let user = users
			.iter()
			.find(|u| u.get("id") == member.get("userId"))
			.ok_or_else(|| better_auth_error("Unexpected error: User not found for member"))?;
		let mut out = member;
		out.insert("user".into(), public_user(user));
		Ok(out)
	}

	/// A row with its joined `user`, as upstream returns a member.
	fn joined_member(row: Record) -> Option<Record> {
		let user = row.get("user").and_then(Value::as_object).cloned()?;
		let mut member = without(row, "user");
		member.insert("user".into(), public_user(&user));
		Some(member)
	}

	// ---- organizations ---------------------------------------------------------

	pub(super) async fn find_organization_by_slug(&self, slug: &str) -> Result<Option<Record>> {
		let row = self.scope.adapter().find_one("organization", &[Where::eq("slug", slug)], None).await?;
		Ok(row.map(|r| self.output("organization", r)))
	}

	pub(super) async fn find_organization_by_id(&self, id: &str) -> Result<Option<Record>> {
		let row = self.scope.adapter().find_one("organization", &[Where::eq("id", id)], None).await?;
		Ok(row.map(|r| self.output("organization", r)))
	}

	pub(super) async fn create_organization(&self, mut data: Record) -> Result<Record> {
		match data.get("metadata") {
			Some(m) if crate::db::schema::truthy(m) => {
				let text = serde_json::to_string(m)?;
				data.insert("metadata".into(), json!(text));
			}
			_ => {
				crate::db::take(&mut data, "metadata");
			}
		}
		let mut organization = self.scope.adapter().create("organization", data, true).await?;
		// Stored as JSON text, or as the document a `json` column holds.
		let parsed = match organization.get("metadata") {
			Some(Value::String(s)) if !s.is_empty() => serde_json::from_str(s).ok(),
			Some(v @ Value::Object(_)) => Some(v.clone()),
			_ => None,
		};
		match parsed {
			Some(v) => {
				organization.insert("metadata".into(), v);
			}
			None => {
				crate::db::take(&mut organization, "metadata");
			}
		}
		Ok(self.output("organization", organization))
	}

	pub(super) async fn update_organization(&self, id: &str, mut data: Record) -> Result<Option<Record>> {
		if let Some(m) = data.get("metadata").filter(|m| m.is_object() || m.is_null()) {
			let text = serde_json::to_string(m)?;
			data.insert("metadata".into(), json!(text));
		}
		let Some(mut organization) = self.scope.adapter().update("organization", &[Where::eq("id", id)], data).await? else { return Ok(None) };
		match organization.get("metadata").filter(|m| crate::db::schema::truthy(m)).map(parse_json) {
			Some(v) => {
				organization.insert("metadata".into(), v);
			}
			None => {
				crate::db::take(&mut organization, "metadata");
			}
		}
		Ok(Some(self.output("organization", organization)))
	}

	pub(super) async fn delete_organization(&self, id: &str) -> Result<()> {
		let id = id.to_string();
		self.scope
			.transaction(move |scope| async move {
				let db = scope.adapter();
				db.delete_many("member", &[Where::eq("organizationId", id.as_str())]).await?;
				db.delete_many("invitation", &[Where::eq("organizationId", id.as_str())]).await?;
				db.delete("organization", &[Where::eq("id", id.as_str())]).await
			})
			.await
	}

	/// The session with the organization set.
	pub(super) async fn set_active_organization(&self, token: &str, organization_id: Option<&str>) -> Result<Option<Record>> {
		let mut data = Record::new();
		data.insert("activeOrganizationId".into(), json!(organization_id));
		self.auth.internal.update_session(self.scope, token, data).await
	}

	pub(super) async fn find_full_organization(
		&self,
		id_or_slug: &str,
		is_slug: bool,
		include_teams: bool,
		members_limit: Option<i64>,
	) -> Result<Option<Record>> {
		let mut relations = Join::new();
		relations.insert("invitation".into(), json!(true));
		relations.insert("member".into(), members_limit.map_or(json!(true), |limit| json!({ "limit": limit })));
		if include_teams {
			relations.insert("team".into(), json!(true));
		}
		let key = if is_slug { "slug" } else { "id" };
		let Some(mut org) = self.scope.adapter().find_one("organization", &[Where::eq(key, id_or_slug)], Some(&relations)).await? else {
			return Ok(None);
		};
		let list = |v: Option<Value>| -> Vec<Record> {
			v.and_then(|v| v.as_array().cloned()).unwrap_or_default().into_iter().filter_map(|x| x.as_object().cloned()).collect()
		};
		let invitations = list(crate::db::take(&mut org, "invitation"));
		let members = list(crate::db::take(&mut org, "member"));
		let teams = crate::db::take(&mut org, "team").filter(Value::is_array).map(|t| list(Some(t)));
		let users = self.users(&members, self.static_membership_limit()).await?;
		let members = members.into_iter().map(|m| Self::with_user(self.output("member", m), &users)).collect::<Result<Vec<_>>>()?;
		let mut out = self.output("organization", org);
		out.insert("invitations".into(), json!(invitations.into_iter().map(|i| self.output("invitation", i)).collect::<Vec<_>>()));
		out.insert("members".into(), json!(members));
		if let Some(teams) = teams {
			out.insert("teams".into(), json!(teams.into_iter().map(|t| self.output("team", t)).collect::<Vec<_>>()));
		}
		Ok(Some(out))
	}

	pub(super) async fn list_organizations(&self, user_id: &str) -> Result<Vec<Record>> {
		let q = FindMany { join: Some(join(&["organization"])), ..many("member", vec![Where::eq("userId", user_id)]) };
		let rows = self.scope.adapter().find_many(q).await?;
		Ok(rows
			.into_iter()
			.filter_map(|m| m.get("organization").and_then(Value::as_object).cloned())
			.map(|o| self.output("organization", o))
			.collect())
	}

	// ---- members ----------------------------------------------------------------

	pub(super) async fn find_member_by_email(&self, email: &str, organization_id: &str) -> Result<Option<Record>> {
		let db = self.scope.adapter();
		let Some(user) = db.find_one("user", &[Where::eq("email", email.to_lowercase())], None).await? else { return Ok(None) };
		let user_id = user.get("id").cloned().unwrap_or(Value::Null);
		let Some(mut member) = db.find_one("member", &[Where::eq("organizationId", organization_id), Where::eq("userId", user_id)], None).await?
		else {
			return Ok(None);
		};
		member.insert("user".into(), public_user(&user));
		Ok(Some(member))
	}

	pub(super) async fn list_members(&self, args: ListMembers) -> Result<(Vec<Record>, i64)> {
		let db = self.scope.adapter();
		let mut r#where = vec![Where::eq("organizationId", args.organization_id.as_str())];
		r#where.extend(args.filter);
		let q = FindMany {
			limit: Some(args.limit.filter(|l| *l != 0).unwrap_or_else(|| self.static_membership_limit())),
			offset: Some(args.offset.unwrap_or(0)),
			sort_by: args.sort_by,
			..many("member", r#where.clone())
		};
		let members = db.find_many(q).await?;
		let total = db.count("member", &r#where).await?;
		// Bound by the members found, so every joined user row is fetched.
		let users = self.users(&members, members.len() as i64).await?;
		let members = members.into_iter().map(|m| Self::with_user(m, &users)).collect::<Result<Vec<_>>>()?;
		Ok((members, total))
	}

	pub(super) async fn find_member_by_org_id(&self, user_id: &str, organization_id: &str) -> Result<Option<Record>> {
		let r#where = [Where::eq("userId", user_id), Where::eq("organizationId", organization_id)];
		let row = self.scope.adapter().find_one("member", &r#where, Some(&join(&["user"]))).await?;
		Ok(row.and_then(Self::joined_member))
	}

	pub(super) async fn find_member_by_id(&self, member_id: &str) -> Result<Option<Record>> {
		let Some(row) = self.scope.adapter().find_one("member", &[Where::eq("id", member_id)], Some(&join(&["user"]))).await? else {
			return Ok(None);
		};
		Ok(Self::joined_member(row))
	}

	pub(super) async fn create_member(&self, mut data: Record) -> Result<Record> {
		data.insert("createdAt".into(), json!(crate::time::now_iso()));
		self.scope.adapter().create("member", data, false).await
	}

	pub(super) async fn update_member(&self, member_id: &str, role: &str) -> Result<Option<Record>> {
		let mut update = Record::new();
		update.insert("role".into(), json!(role));
		self.scope.adapter().update("member", &[Where::eq("id", member_id)], update).await
	}

	/// The membership and the user's team seats in the organization.
	pub(super) async fn delete_member(&self, member_id: &str, organization_id: &str, user_id: &str) -> Result<()> {
		let (member_id, organization_id, user_id) = (member_id.to_string(), organization_id.to_string(), user_id.to_string());
		let teams = self.config.teams.is_some();
		self.scope
			.transaction(move |scope| async move {
				let db = scope.adapter().clone();
				db.delete("member", &[Where::eq("id", member_id.as_str())]).await?;
				if teams {
					for team in db.find_many(many("team", vec![Where::eq("organizationId", organization_id.as_str())])).await? {
						let team_id = field(&team, "id");
						let deleted =
							db.delete_many("teamMember", &[Where::eq("userId", user_id.as_str()), Where::eq("teamId", team_id.as_str())]).await?;
						release_team_seats(&scope, &team_id, deleted).await?;
					}
				}
				Ok(())
			})
			.await
	}

	pub(super) async fn check_membership(&self, user_id: &str, organization_id: &str) -> Result<Option<Record>> {
		self.scope.adapter().find_one("member", &[Where::eq("userId", user_id), Where::eq("organizationId", organization_id)], None).await
	}

	pub(super) async fn list_all_members(&self, organization_id: &str) -> Result<Vec<Record>> {
		self.scope.adapter().find_many(many("member", vec![Where::eq("organizationId", organization_id)])).await
	}

	pub(super) async fn count_members(&self, organization_id: &str) -> Result<i64> {
		self.scope.adapter().count("member", &[Where::eq("organizationId", organization_id)]).await
	}

	// ---- teams ---------------------------------------------------------------------

	fn team_output(&self, team: Record) -> Record {
		self.output("team", without(team, "memberCount"))
	}

	pub(super) async fn create_team(&self, mut data: Record) -> Result<Record> {
		data.insert("memberCount".into(), json!(0));
		let team = self.scope.adapter().create("team", data, true).await?;
		Ok(self.team_output(team))
	}

	/// The team, with its `members` when `include_members`.
	pub(super) async fn find_team_by_id(&self, team_id: &str, organization_id: Option<&str>, include_members: bool) -> Result<Option<Record>> {
		let mut r#where = vec![Where::eq("id", team_id)];
		r#where.extend(organization_id.filter(|o| !o.is_empty()).map(|o| Where::eq("organizationId", o)));
		let relations = if include_members { join(&["teamMember"]) } else { Join::new() };
		let Some(mut team) = self.scope.adapter().find_one("team", &r#where, Some(&relations)).await? else { return Ok(None) };
		let members = crate::db::take(&mut team, "teamMember");
		let mut out = self.team_output(team);
		if include_members {
			let members: Vec<Value> = members
				.and_then(|m| m.as_array().cloned())
				.unwrap_or_default()
				.into_iter()
				.filter_map(|m| m.as_object().cloned())
				.map(|m| Value::Object(without(m, "membershipKey")))
				.collect();
			out.insert("members".into(), Value::Array(members));
		}
		Ok(Some(out))
	}

	pub(super) async fn update_team(&self, team_id: &str, mut data: Record) -> Result<Option<Record>> {
		crate::db::take(&mut data, "id");
		let team = self.scope.adapter().update("team", &[Where::eq("id", team_id)], data).await?;
		Ok(team.map(|t| self.team_output(t)))
	}

	pub(super) async fn delete_team(&self, team_id: &str) -> Result<()> {
		let db = self.scope.adapter();
		db.delete_many("teamMember", &[Where::eq("teamId", team_id)]).await?;
		db.delete("team", &[Where::eq("id", team_id)]).await
	}

	pub(super) async fn list_teams(&self, organization_id: &str) -> Result<Vec<Record>> {
		let teams = self.scope.adapter().find_many(many("team", vec![Where::eq("organizationId", organization_id)])).await?;
		Ok(teams.into_iter().map(|t| self.team_output(t)).collect())
	}

	/// The session with the team set.
	pub(super) async fn set_active_team(&self, token: &str, team_id: Option<&str>) -> Result<Option<Record>> {
		let mut data = Record::new();
		data.insert("activeTeamId".into(), json!(team_id));
		self.auth.internal.update_session(self.scope, token, data).await
	}

	pub(super) async fn list_team_members(&self, team_id: &str) -> Result<Vec<Record>> {
		let members = self.scope.adapter().find_many(many("teamMember", vec![Where::eq("teamId", team_id)])).await?;
		Ok(members.into_iter().map(|m| without(m, "membershipKey")).collect())
	}

	pub(super) async fn list_teams_by_user(&self, user_id: &str) -> Result<Vec<Record>> {
		let q = FindMany { join: Some(join(&["team"])), ..many("teamMember", vec![Where::eq("userId", user_id)]) };
		let rows = self.scope.adapter().find_many(q).await?;
		Ok(rows.into_iter().filter_map(|r| r.get("team").and_then(Value::as_object).cloned()).map(|t| self.team_output(t)).collect())
	}

	pub(super) async fn find_team_member(&self, team_id: &str, user_id: &str) -> Result<Option<Record>> {
		let row = self.scope.adapter().find_one("teamMember", &[Where::eq("teamId", team_id), Where::eq("userId", user_id)], None).await?;
		Ok(row.map(|m| without(m, "membershipKey")))
	}

	pub(super) async fn find_or_create_team_member(&self, team_id: &str, user_id: &str) -> Result<Record> {
		let (team_id, user_id) = (team_id.to_string(), user_id.to_string());
		self.scope
			.transaction(move |scope| async move {
				let key = membership_key(&team_id, &user_id);
				if let Some(existing) = find_team_member_by_key_or_pair(&scope, &team_id, &user_id, &key).await? {
					return Ok(without(existing, "membershipKey"));
				}
				sync_team_member_count(&scope, &team_id).await?;
				let (member, created) = create_team_member(&scope, &team_id, &user_id, &key).await?;
				if created {
					change_member_count(&scope, &team_id, 1, None).await?;
				}
				Ok(without(member, "membershipKey"))
			})
			.await
	}

	/// Reserves a seat on the team row, then adds the membership. `None`
	/// when the team is full.
	pub(super) async fn add_team_member_with_limit(&self, team_id: &str, user_id: &str, maximum: &Value) -> Result<Option<Record>> {
		let (team_id, user_id, maximum) = (team_id.to_string(), user_id.to_string(), maximum.clone());
		self.scope
			.transaction(move |scope| async move {
				let key = membership_key(&team_id, &user_id);
				if let Some(existing) = find_team_member_by_key_or_pair(&scope, &team_id, &user_id, &key).await? {
					return Ok(Some(without(existing, "membershipKey")));
				}
				sync_team_member_count(&scope, &team_id).await?;
				if !change_member_count(&scope, &team_id, 1, Some(Where::op("memberCount", Operator::Lt, maximum))).await? {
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
				Ok(Some(without(member, "membershipKey")))
			})
			.await
	}

	pub(super) async fn remove_team_member(&self, team_id: &str, user_id: &str) -> Result<()> {
		let deleted = self.scope.adapter().delete_many("teamMember", &[Where::eq("teamId", team_id), Where::eq("userId", user_id)]).await?;
		release_team_seats(self.scope, team_id, deleted).await
	}

	// ---- invitations -----------------------------------------------------------------

	/// The invitations sent to `email`, each with its `organizationName`.
	pub(super) async fn list_user_invitations(&self, email: &str) -> Result<Vec<Record>> {
		let q = FindMany { join: Some(join(&["organization"])), ..many("invitation", vec![Where::eq("email", email.to_lowercase())]) };
		let rows = self.scope.adapter().find_many(q).await?;
		Ok(rows
			.into_iter()
			.map(|mut inv| {
				let organization = crate::db::take(&mut inv, "organization");
				if let Some(name) = organization.as_ref().and_then(|o| o.get("name")) {
					inv.insert("organizationName".into(), name.clone());
				}
				inv
			})
			.collect())
	}

	/// `invitation`: `email`, `role`, `organizationId`, `teamIds` and any
	/// additional fields.
	pub(super) async fn create_invitation(&self, mut invitation: Record, inviter_id: &Value) -> Result<Record> {
		let mut data = Record::new();
		// Invitation ids gate unverified accepts, so they stay opaque even when
		// the adapter's own default id is sequential.
		if self.auth.options.advanced.database.generate_id.is_none()
			&& let Some(id) = self.auth.ids.generate("invitation", None).await?
		{
			data.insert("id".into(), json!(id));
		}
		data.insert("status".into(), json!("pending"));
		data.insert("expiresAt".into(), json!(self.config.invitation_expiry()));
		data.insert("createdAt".into(), json!(crate::time::now_iso()));
		data.insert("inviterId".into(), inviter_id.clone());
		let team_ids: Vec<String> = match crate::db::take(&mut invitation, "teamIds") {
			Some(Value::Array(a)) => a.iter().filter_map(|t| t.as_str().map(String::from)).collect(),
			_ => vec![],
		};
		data.extend(invitation);
		data.insert("teamId".into(), if team_ids.is_empty() { Value::Null } else { json!(team_ids.join(",")) });
		self.scope.adapter().create("invitation", data, true).await
	}

	pub(super) async fn find_invitation_by_id(&self, id: &str) -> Result<Option<Record>> {
		self.scope.adapter().find_one("invitation", &[Where::eq("id", id)], None).await
	}

	/// The unexpired pending invitations of `email` to the organization.
	pub(super) async fn find_pending_invitation(&self, email: &str, organization_id: &str) -> Result<Vec<Record>> {
		let r#where = vec![Where::eq("email", email.to_lowercase()), Where::eq("organizationId", organization_id), Where::eq("status", "pending")];
		Ok(unexpired(self.scope.adapter().find_many(many("invitation", r#where)).await?))
	}

	pub(super) async fn find_pending_invitations(&self, organization_id: &str) -> Result<Vec<Record>> {
		let r#where = vec![Where::eq("organizationId", organization_id), Where::eq("status", "pending")];
		Ok(unexpired(self.scope.adapter().find_many(many("invitation", r#where)).await?))
	}

	pub(super) async fn list_invitations(&self, organization_id: &str) -> Result<Vec<Record>> {
		self.scope.adapter().find_many(many("invitation", vec![Where::eq("organizationId", organization_id)])).await
	}

	/// Sets the status, only from `from_status` when given: the guarded
	/// update is atomic, so of two callers racing one transition one gets
	/// `None`.
	pub(super) async fn update_invitation(&self, id: &str, status: &str, from_status: Option<&str>) -> Result<Option<Record>> {
		let mut r#where = vec![Where::eq("id", id)];
		r#where.extend(from_status.map(|s| Where::eq("status", s)));
		let mut set = Record::new();
		set.insert("status".into(), json!(status));
		self.scope.adapter().increment_one("invitation", &r#where, Map::new(), set).await
	}

	pub(super) async fn set_invitation(&self, id: &str, update: Record) -> Result<()> {
		self.scope.adapter().update("invitation", &[Where::eq("id", id)], update).await?;
		Ok(())
	}
}

/// Whether ids are the built-in opaque ones: `advanced.generateId` unset,
/// and `advanced.database.generateId` unset or `"uuid"`.
pub(super) fn has_opaque_ids(auth: &AuthContext) -> bool {
	let advanced = &auth.options.advanced;
	let database = match &advanced.database.generate_id {
		None => true,
		Some(GenerateId::Named(n)) => n == "uuid",
		_ => false,
	};
	!advanced.generate_id.as_ref().is_some_and(crate::callback::is_fn) && database
}

/// A `sortBy` from a query.
pub(super) fn sort_by(field: Option<&str>, direction: Option<&str>) -> Option<SortBy> {
	let field = field.filter(|f| !f.is_empty())?;
	Some(SortBy { field: field.into(), direction: if direction == Some("desc") { Direction::Desc } else { Direction::Asc } })
}
