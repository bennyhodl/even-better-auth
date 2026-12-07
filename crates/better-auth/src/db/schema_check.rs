//! Schema validation, `schema-diff.ts` upstream: the tables better-auth
//! writes, compared with what the store holds.

use indexmap::IndexMap;
use serde::Deserialize;
use serde_json::{Value, json};

use super::Schema;
use crate::error::Error;

/// One problem a store's schema has.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum SchemaFinding {
	MissingTable {
		table: String,
	},
	MissingColumn {
		table: String,
		column: String,
	},
	/// A `NOT NULL` column without a default that better-auth never writes,
	/// so every insert into the table fails.
	UnexpectedRequiredColumn {
		table: String,
		column: String,
	},
}

impl SchemaFinding {
	pub fn to_json(&self) -> Value {
		match self {
			SchemaFinding::MissingTable { table } => json!({ "kind": "missing-table", "table": table }),
			SchemaFinding::MissingColumn { table, column } => json!({ "kind": "missing-column", "table": table, "column": column }),
			SchemaFinding::UnexpectedRequiredColumn { table, column } => {
				json!({ "kind": "unexpected-required-column", "table": table, "column": column })
			}
		}
	}
}

/// Where the schema lives, which decides the fix each finding names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SchemaSource {
	Database,
	Drizzle,
	Prisma,
}

/// A table better-auth writes (`ExpectedSchema` entries upstream).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ExpectedTable {
	/// Column names, in order.
	#[serde(deserialize_with = "column_names")]
	pub fields: Vec<String>,
	pub id_column: Option<String>,
	/// The table is not managed by better-auth's migrations: not checked.
	pub disable_migrations: bool,
	/// The database schema (namespace) the table must be in.
	pub schema: Option<String>,
}

/// `fields` arrive as `{ column: attribute }`; only the names matter here.
fn column_names<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
	Ok(IndexMap::<String, Value>::deserialize(d)?.into_keys().collect())
}

/// A table as the store reports it.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntrospectedTable {
	pub name: String,
	#[serde(default)]
	pub schema: Option<String>,
	pub columns: Vec<IntrospectedColumn>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntrospectedColumn {
	pub name: String,
	pub nullable: bool,
	pub has_default: bool,
}

/// `getExpectedSchema`: the schema's tables by stored name, merging models
/// that share one physical table. A merged table is checked unless every
/// model in it manages its own storage.
pub fn expected_schema(schema: &Schema) -> IndexMap<String, ExpectedTable> {
	let mut out: IndexMap<String, ExpectedTable> = IndexMap::new();
	for table in schema.tables.values() {
		let entry = out.entry(table.model_name.clone()).or_insert_with(|| ExpectedTable { disable_migrations: true, ..Default::default() });
		for field in table.fields.keys() {
			let column = table.column(field);
			if !entry.fields.contains(&column) {
				entry.fields.push(column);
			}
		}
		entry.disable_migrations &= table.disable_migrations;
	}
	out
}

/// `diffSchema`: every expected table and column must exist, and every
/// other column must accept an insert that omits it.
pub fn diff_schema(expected: &IndexMap<String, ExpectedTable>, actual: &[IntrospectedTable]) -> Vec<SchemaFinding> {
	let mut findings = vec![];
	for (table, wanted) in expected {
		if wanted.disable_migrations {
			continue;
		}
		let found = actual.iter().find(|t| &t.name == table && (wanted.schema.is_none() || t.schema == wanted.schema));
		let Some(found) = found else {
			findings.push(SchemaFinding::MissingTable { table: table.clone() });
			continue;
		};
		let id = wanted.id_column.as_deref().unwrap_or("id");
		let mut written: Vec<&str> = vec![id];
		for f in &wanted.fields {
			if !written.contains(&f.as_str()) {
				written.push(f);
			}
		}
		for column in &written {
			if !found.columns.iter().any(|c| c.name == *column) {
				findings.push(SchemaFinding::MissingColumn { table: table.clone(), column: column.to_string() });
			}
		}
		for column in &found.columns {
			if written.contains(&column.name.as_str()) || column.nullable || column.has_default {
				continue;
			}
			findings.push(SchemaFinding::UnexpectedRequiredColumn { table: table.clone(), column: column.name.clone() });
		}
	}
	findings
}

fn apply_hint(source: SchemaSource) -> &'static str {
	match source {
		SchemaSource::Database => "Run `npx auth migrate` to add it.",
		SchemaSource::Drizzle => "Run `npx auth generate` to refresh the Drizzle schema, then apply it with your migration tool.",
		SchemaSource::Prisma => "Run `npx auth generate` to refresh the Prisma schema, then run `prisma migrate`.",
	}
}

fn relax_hint(source: SchemaSource) -> &'static str {
	match source {
		SchemaSource::Database => "Drop the column, make it nullable, or give it a database default.",
		SchemaSource::Drizzle => {
			"Remove it from the Drizzle schema, make it nullable, or give it a default, then apply the change with your migration tool."
		}
		SchemaSource::Prisma => "Remove it from the Prisma schema, make it optional, or give it a default, then run `prisma migrate`.",
	}
}

fn repair_hint(source: SchemaSource) -> &'static str {
	match source {
		SchemaSource::Database => "Make the listed columns nullable, give them defaults, or remove them.",
		SchemaSource::Drizzle => "Make the listed columns nullable in your Drizzle schema, give them defaults, or remove them.",
		SchemaSource::Prisma => "Make the listed fields optional in your Prisma schema, give them defaults, or remove them.",
	}
}

fn migration_hint(source: SchemaSource) -> &'static str {
	match source {
		SchemaSource::Database => "Run `npx auth migrate` to add the missing tables and columns.",
		other => apply_hint(other),
	}
}

fn source_label(source: SchemaSource) -> &'static str {
	match source {
		SchemaSource::Database => "Database",
		SchemaSource::Drizzle => "Drizzle",
		SchemaSource::Prisma => "Prisma",
	}
}

const ISSUER_NOTE: &str = "If this column came from Better Auth 1.7.0 through 1.7.2, follow the upgrade guide before removing it: https://www.better-auth.com/docs/guides/1-7-upgrade-guide";

/// `formatSchemaFinding`: one finding with the change that resolves it.
pub fn format_finding(finding: &SchemaFinding, source: SchemaSource) -> String {
	match finding {
		SchemaFinding::MissingTable { table } => format!("Table \"{table}\" is missing. {}", apply_hint(source)),
		SchemaFinding::MissingColumn { table, column } => format!("Column \"{column}\" is missing from table \"{table}\". {}", apply_hint(source)),
		SchemaFinding::UnexpectedRequiredColumn { table, column } => {
			let issuer = if column == "issuer" { format!(" {ISSUER_NOTE}") } else { String::new() };
			format!(
				"Column \"{column}\" on table \"{table}\" is required but Better Auth never writes it, so every insert into \"{table}\" fails. {}{issuer}",
				relax_hint(source)
			)
		}
	}
}

/// `formatSchemaMismatch`: all findings, grouped, with the fixes.
pub fn format_mismatch(findings: &[SchemaFinding], source: SchemaSource) -> String {
	let (mut tables, mut columns, mut required, mut affected) = (vec![], vec![], vec![], vec![]);
	let mut has_issuer = false;
	for f in findings {
		match f {
			SchemaFinding::MissingTable { table } => tables.push(table.clone()),
			SchemaFinding::MissingColumn { table, column } => columns.push(format!("{table}.{column}")),
			SchemaFinding::UnexpectedRequiredColumn { table, column } => {
				required.push(format!("{table}.{column}"));
				if !affected.contains(table) {
					affected.push(table.clone());
				}
				has_issuer |= column == "issuer";
			}
		}
	}
	let mut sections = vec![format!("{} schema mismatch", source_label(source))];
	if !tables.is_empty() {
		sections.push(format!("  Missing tables\n    {}", tables.join(", ")));
	}
	if !columns.is_empty() {
		sections.push(format!("  Missing columns\n    {}", columns.join("\n    ")));
	}
	if !required.is_empty() {
		sections.push(format!("  Required columns Better Auth never writes\n    {}", required.join("\n    ")));
		sections.push(format!("  Inserts into {} will fail.", affected.join(", ")));
	}
	let mut help = vec![];
	if !required.is_empty() {
		help.push(repair_hint(source));
	}
	if !tables.is_empty() || !columns.is_empty() || (!required.is_empty() && source != SchemaSource::Database) {
		help.push(migration_hint(source));
	}
	if !help.is_empty() {
		sections.push(format!("  help: {}", help.join("\n        ")));
	}
	if has_issuer {
		sections.push(
			"  note: If this column came from Better Auth 1.7.0 through 1.7.2,\n        follow the upgrade guide before removing it:\n        https://www.better-auth.com/docs/guides/1-7-upgrade-guide"
				.into(),
		);
	}
	sections.join("\n\n")
}

/// `SchemaMismatchError`: the findings, with the change resolving each.
pub fn mismatch_error(findings: &[SchemaFinding], source: SchemaSource) -> Error {
	Error::Internal {
		name: "SchemaMismatchError".into(),
		message: format_mismatch(findings, source),
		cause: Some(Box::new(json!({ "code": "SCHEMA_MISMATCH", "findings": findings.iter().map(SchemaFinding::to_json).collect::<Vec<_>>() }))),
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn col(name: &str, nullable: bool, has_default: bool) -> IntrospectedColumn {
		IntrospectedColumn { name: name.into(), nullable, has_default }
	}

	#[test]
	fn reports_missing_and_unwritable_columns() {
		let mut expected = IndexMap::new();
		expected.insert("user".to_string(), ExpectedTable { fields: vec!["email".into()], ..Default::default() });
		expected.insert("session".to_string(), ExpectedTable::default());
		let actual = vec![IntrospectedTable {
			name: "user".into(),
			schema: None,
			columns: vec![col("id", false, false), col("legacy", false, false), col("nickname", true, false), col("flag", false, true)],
		}];
		assert_eq!(
			diff_schema(&expected, &actual),
			vec![
				SchemaFinding::MissingColumn { table: "user".into(), column: "email".into() },
				SchemaFinding::UnexpectedRequiredColumn { table: "user".into(), column: "legacy".into() },
				SchemaFinding::MissingTable { table: "session".into() },
			]
		);
	}
}
