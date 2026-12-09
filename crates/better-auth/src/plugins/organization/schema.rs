//! The plugin's tables: `schema` in `organization.ts` upstream.

use indexmap::IndexMap;
use serde_json::{Value, json};

use super::options::{Options, TableMapping};
use crate::callback::Callback;
use crate::options::{DefaultValue, PluginTable};
use crate::runtime::boxed;

/// The fields upstream declares for each table. A table's other fields are
/// its `additionalFields`.
pub(super) const BASE_FIELDS: &[(&str, &[&str])] = &[
	("organization", &["name", "slug", "logo", "createdAt", "metadata"]),
	("member", &["organizationId", "userId", "role", "createdAt"]),
	("invitation", &["organizationId", "email", "role", "teamId", "status", "expiresAt", "createdAt", "inviterId"]),
	("team", &["name", "memberCount", "organizationId", "createdAt", "updatedAt"]),
	("teamMember", &["teamId", "userId", "membershipKey", "createdAt"]),
	("organizationRole", &["organizationId", "role", "permission", "createdAt", "updatedAt"]),
	("session", &["activeOrganizationId", "activeTeamId"]),
];

fn now() -> Callback {
	Callback::new(|_| boxed(async { Ok(Value::String(crate::time::now_iso())) }))
}

/// The plugin's tables, as upstream declares them for `options`: the team
/// tables with [`Teams::enabled`](super::Teams::enabled), the role table
/// with [`DynamicAccessControl::enabled`](super::DynamicAccessControl::enabled),
/// each named by [`Options::schema`].
pub fn schema(options: &Options) -> IndexMap<String, PluginTable> {
	let teams = options.teams.enabled;
	let user = json!({ "model": "user", "field": "id" });
	let organization = json!({ "model": "organization", "field": "id" });
	let mut tables: IndexMap<String, PluginTable> = IndexMap::new();
	let mut add = |key: &str, fields: Value, mapping: &TableMapping| {
		let mut table: PluginTable = serde_json::from_value(json!({ "fields": fields })).expect("the organization schema parses");
		table.model_name = mapping.model_name.clone();
		for (field, column) in &mapping.fields {
			if let Some(f) = table.fields.get_mut(field) {
				f.field_name = Some(column.clone());
			}
		}
		table.fields.extend(mapping.additional_fields.clone());
		tables.insert(key.to_string(), table);
	};
	add(
		"organization",
		json!({
			"name": { "type": "string", "required": true, "sortable": true },
			"slug": { "type": "string", "required": true, "unique": true, "sortable": true, "index": true },
			"logo": { "type": "string", "required": false },
			"createdAt": { "type": "date", "required": true },
			"metadata": { "type": "string", "required": false },
		}),
		&options.schema.organization,
	);
	if options.dynamic_access_control.enabled {
		add(
			"organizationRole",
			json!({
				"organizationId": { "type": "string", "required": true, "references": organization, "index": true },
				"role": { "type": "string", "required": true, "index": true },
				"permission": { "type": "string", "required": true },
				"createdAt": { "type": "date", "required": true },
				"updatedAt": { "type": "date", "required": false },
			}),
			&options.schema.organization_role,
		);
	}
	if teams {
		add(
			"team",
			json!({
				"name": { "type": "string", "required": true },
				"memberCount": { "type": "number", "required": true, "defaultValue": 0, "input": false, "returned": false },
				"organizationId": { "type": "string", "required": true, "references": organization, "index": true },
				"createdAt": { "type": "date", "required": true },
				"updatedAt": { "type": "date", "required": false },
			}),
			&options.schema.team,
		);
		// Upstream reads no `additionalFields` for team members.
		let team_member = TableMapping { additional_fields: Default::default(), ..options.schema.team_member.clone() };
		add(
			"teamMember",
			json!({
				"teamId": { "type": "string", "required": true, "references": { "model": "team", "field": "id" }, "index": true },
				"userId": { "type": "string", "required": true, "references": user, "index": true },
				"membershipKey": { "type": "string", "required": false, "unique": true, "input": false, "returned": false },
				"createdAt": { "type": "date", "required": false },
			}),
			&team_member,
		);
	}
	add(
		"member",
		json!({
			"organizationId": { "type": "string", "required": true, "references": organization, "index": true },
			"userId": { "type": "string", "required": true, "references": user, "index": true },
			"role": { "type": "string", "required": true, "sortable": true, "defaultValue": "member" },
			"createdAt": { "type": "date", "required": true },
		}),
		&options.schema.member,
	);
	let mut invitation = json!({
		"organizationId": { "type": "string", "required": true, "references": organization, "index": true },
		"email": { "type": "string", "required": true, "sortable": true, "index": true },
		"role": { "type": "string", "required": false, "sortable": true },
	});
	if teams {
		invitation["teamId"] = json!({ "type": "string", "required": false, "sortable": true });
	}
	for (key, field) in [
		("status", json!({ "type": "string", "required": true, "sortable": true, "defaultValue": "pending" })),
		("expiresAt", json!({ "type": "date", "required": true })),
		("createdAt", json!({ "type": "date", "required": true })),
		("inviterId", json!({ "type": "string", "required": true, "references": user })),
	] {
		invitation[key] = field;
	}
	add("invitation", invitation, &options.schema.invitation);
	let mut session = json!({ "activeOrganizationId": { "type": "string", "required": false, "input": false } });
	if teams {
		session["activeTeamId"] = json!({ "type": "string", "required": false, "input": false });
	}
	// Upstream reads only the session's field names.
	let session_mapping = TableMapping { model_name: None, additional_fields: Default::default(), ..options.schema.session.clone() };
	add("session", session, &session_mapping);

	// The defaults and update stamps upstream gives as functions.
	let stamp = |tables: &mut IndexMap<String, PluginTable>, table: &str, field: &str, default: bool| {
		let Some(f) = tables.get_mut(table).and_then(|t| t.fields.get_mut(field)) else { return };
		if default {
			f.default_value = Some(DefaultValue::Fn(now()));
		} else {
			f.on_update = Some(now());
		}
	};
	stamp(&mut tables, "team", "updatedAt", false);
	stamp(&mut tables, "organizationRole", "updatedAt", false);
	stamp(&mut tables, "organizationRole", "createdAt", true);
	stamp(&mut tables, "invitation", "createdAt", true);
	// `updateOrgRole` upstream marks every additional role field optional,
	// and the table is declared from the same objects.
	if let Some(roles) = tables.get_mut("organizationRole") {
		for key in options.schema.organization_role.additional_fields.keys() {
			if let Some(f) = roles.fields.get_mut(key) {
				f.required = Some(false);
			}
		}
	}
	tables
}
