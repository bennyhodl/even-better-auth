//! Table-level indexes, `database-index.ts` upstream: names, validation, and
//! resolution to columns, identical across dialects and to what the
//! TypeScript migrations create.

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::options::FieldAttribute;

const MAX_INDEX_NAME_BYTES: usize = 63;
const MAX_INDEX_FIELDS: usize = 16;

/// An index a schema declares, by logical field names.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TableIndex {
	pub fields: Vec<String>,
	#[serde(default)]
	pub name: Option<String>,
	#[serde(default)]
	pub unique: Option<bool>,
}

/// An index resolved to its columns and name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedIndex {
	pub columns: Vec<String>,
	pub name: String,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub unique: Option<bool>,
}

/// `getPortableDatabaseIdentifierKey`: identifiers compared case-insensitively.
fn identifier_key(identifier: &str) -> String {
	identifier.to_lowercase()
}

/// FNV-1a over UTF-16 code units, as `charCodeAt` reads them.
fn stable_hash(value: &str) -> String {
	let mut hash: u32 = 0x811c9dc5;
	for unit in value.encode_utf16() {
		hash ^= u32::from(unit);
		hash = hash.wrapping_mul(0x01000193);
	}
	format!("{hash:08x}")
}

/// The longest prefix of `value` within `max_bytes` UTF-8 bytes.
fn truncate_utf8(value: &str, max_bytes: usize) -> &str {
	let mut end = 0;
	for (i, c) in value.char_indices() {
		if i + c.len_utf8() > max_bytes {
			break;
		}
		end = i + c.len_utf8();
	}
	&value[..end]
}

/// `getDatabaseIndexName`: an explicit name (validated), or
/// `{table}_{columns}_{idx|uidx}`, shortened with a stable hash past 63 bytes.
pub fn index_name(table: &str, columns: &[String], unique: bool, explicit: Option<&str>) -> Result<String> {
	if let Some(name) = explicit {
		if name.trim().is_empty() {
			return Err(Error::config("Database index names must contain at least one visible character."));
		}
		let valid =
			name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
		if !valid {
			return Err(Error::config(
				"Database index names must start with a letter or underscore and contain only letters, numbers, and underscores.",
			));
		}
		if name.len() > MAX_INDEX_NAME_BYTES {
			return Err(Error::config(format!("Database index names must be at most {MAX_INDEX_NAME_BYTES} UTF-8 bytes.")));
		}
		return Ok(name.to_string());
	}
	let kind = if unique { "uidx" } else { "idx" };
	let generated = format!("{table}_{}_{kind}", columns.join("_"));
	if generated.len() <= MAX_INDEX_NAME_BYTES {
		return Ok(generated);
	}
	let suffix = format!("_{}_{kind}", stable_hash(&generated));
	let base = &generated[..generated.len() - kind.len() - 1];
	Ok(format!("{}{suffix}", truncate_utf8(base, MAX_INDEX_NAME_BYTES - suffix.len())))
}

/// `getDatabaseFieldIndexName`: the name of a field-level (`index` or
/// `unique`) index.
pub fn field_index_name(table: &str, column: &str, unique: bool) -> String {
	index_name(table, &[column.to_string()], unique, None).expect("generated index names are valid")
}

/// `resolveDatabaseTableIndexes`: validates `indexes` against `fields` and
/// resolves them to columns; identical definitions collapse.
pub fn resolve_table_indexes(table: &str, fields: &IndexMap<String, FieldAttribute>, indexes: &[TableIndex]) -> Result<Vec<ResolvedIndex>> {
	let mut resolved = vec![];
	for index in indexes {
		if index.fields.is_empty() {
			return Err(Error::config(format!("Index on table \"{table}\" must include at least one field.")));
		}
		if index.fields.len() > MAX_INDEX_FIELDS {
			return Err(Error::config(format!(
				"Index on table \"{table}\" can include at most {MAX_INDEX_FIELDS} fields so it works across supported databases."
			)));
		}
		let mut seen: Vec<&str> = vec![];
		for f in &index.fields {
			if seen.contains(&f.as_str()) {
				return Err(Error::config(format!("Index on table \"{table}\" contains the same field more than once.")));
			}
			seen.push(f);
		}
		if index.unique == Some(true) && index.fields.iter().any(|f| fields.get(f).is_some_and(|a| a.required == Some(false))) {
			return Err(Error::config(format!(
				"Unique index on table \"{table}\" can only include required fields so its behavior is consistent across databases."
			)));
		}
		if let Some(f) = index.fields.iter().find(|f| fields.get(*f).is_some_and(|a| ["json", "string[]", "number[]"].iter().any(|k| a.kind.is(k)))) {
			return Err(Error::config(format!("Index on table \"{table}\" references field \"{f}\", whose type is not portably indexable.")));
		}
		let columns = index
			.fields
			.iter()
			.map(|f| {
				let attr = fields.get(f).ok_or_else(|| Error::config(format!("Index on table \"{table}\" references unknown field \"{f}\".")))?;
				Ok(attr.field_name.clone().unwrap_or_else(|| f.clone()))
			})
			.collect::<Result<Vec<String>>>()?;
		let mut keys: Vec<String> = columns.iter().map(|c| identifier_key(c)).collect();
		keys.sort();
		keys.dedup();
		if keys.len() != columns.len() {
			return Err(Error::config(format!("Index on table \"{table}\" resolves more than one field to the same database column.")));
		}
		let name = index_name(table, &columns, index.unique == Some(true), index.name.as_deref())?;
		resolved.push(ResolvedIndex { columns, name, unique: index.unique });
	}
	let mut out: Vec<ResolvedIndex> = vec![];
	for index in resolved {
		let key = identifier_key(&index.name);
		match out.iter().find(|o| identifier_key(&o.name) == key) {
			Some(existing) if existing.columns != index.columns || existing.unique.unwrap_or(false) != index.unique.unwrap_or(false) => {
				return Err(Error::config(format!("Database index name \"{}\" identifies more than one index on table \"{table}\".", index.name)));
			}
			Some(_) => {}
			None => out.push(index),
		}
	}
	Ok(out)
}

/// One table's fields and declared indexes, for [`resolve_schema_indexes`].
pub struct IndexSource<'a> {
	pub table: &'a str,
	pub fields: &'a IndexMap<String, FieldAttribute>,
	pub indexes: &'a [TableIndex],
}

/// `resolveDatabaseSchemaIndexes`: every table's indexes, with index names
/// unique across the schema and distinct from table names.
pub fn resolve_schema_indexes(sources: &[IndexSource<'_>]) -> Result<IndexMap<String, Vec<ResolvedIndex>>> {
	let mut merged: IndexMap<String, (IndexMap<String, FieldAttribute>, Vec<TableIndex>)> = IndexMap::new();
	for s in sources {
		if let Some((fields, indexes)) = merged.get_mut(s.table) {
			if !indexes.is_empty() || !s.indexes.is_empty() {
				return Err(Error::config(format!(
					"Database schema resolves more than one indexed logical table to \"{}\". Define table-level indexes through one logical schema key instead of aliasing multiple keys to the same database table.",
					s.table
				)));
			}
			fields.extend(s.fields.iter().map(|(k, v)| (k.clone(), v.clone())));
			continue;
		}
		merged.insert(s.table.to_string(), (s.fields.clone(), s.indexes.to_vec()));
	}
	let tables: Vec<String> = merged.keys().map(|t| identifier_key(t)).collect();
	let mut field_owner: IndexMap<String, String> = IndexMap::new();
	for (table, (fields, _)) in &merged {
		for (name, attr) in fields {
			if !attr.index && !attr.unique {
				continue;
			}
			let index = field_index_name(table, attr.field_name.as_deref().unwrap_or(name), attr.unique);
			let key = identifier_key(&index);
			if tables.contains(&key) {
				return Err(Error::config(format!(
					"Database index name \"{index}\" conflicts with a table name. Index and table names must be unique across the schema."
				)));
			}
			if let Some(owner) = field_owner.get(&key) {
				return Err(Error::config(format!(
					"Database field-level index name \"{index}\" is used by both table \"{owner}\" and table \"{table}\"."
				)));
			}
			field_owner.insert(key, table.clone());
		}
	}
	let mut out = IndexMap::new();
	let mut owner: IndexMap<String, String> = IndexMap::new();
	for (table, (fields, indexes)) in &merged {
		let resolved = resolve_table_indexes(table, fields, indexes)?;
		for index in &resolved {
			let key = identifier_key(&index.name);
			if tables.contains(&key) {
				return Err(Error::config(format!(
					"Database index name \"{}\" conflicts with a table name. Index and table names must be unique across the schema.",
					index.name
				)));
			}
			if let Some(field_table) = field_owner.get(&key) {
				return Err(Error::config(format!(
					"Database index name \"{}\" is already reserved by field-level index metadata on table \"{field_table}\". Remove the duplicate table-level index or give it a distinct name.",
					index.name
				)));
			}
			if let Some(o) = owner.get(&key).filter(|o| *o != table) {
				return Err(Error::config(format!(
					"Database index name \"{}\" is used by both table \"{o}\" and table \"{table}\". Index names must be unique across the schema.",
					index.name
				)));
			}
			owner.insert(key, table.clone());
		}
		out.insert(table.clone(), resolved);
	}
	Ok(out)
}

/// `getDatabaseIndexStringLength`: the `varchar` length a string column
/// in table-level indexes can have on MySQL (`mysql`) or SQL Server, so each
/// index stays within the key size limit. `None` outside any index.
pub fn index_string_length(column: &str, mysql: bool, fields: &IndexMap<String, FieldAttribute>, indexes: &[ResolvedIndex]) -> Option<usize> {
	let by_column = |c: &str| fields.iter().find(|(k, a)| a.field_name.as_deref().unwrap_or(k.as_str()) == c).map(|(_, a)| a);
	let containing: Vec<&ResolvedIndex> = indexes.iter().filter(|i| i.columns.iter().any(|c| c == column)).collect();
	if containing.is_empty() {
		return None;
	}
	let (budget, bytes_per_char, default) = if mysql { (3072usize, 4usize, 191usize) } else { (1700, 1, 255) };
	Some(containing.iter().fold(default, |length, index| {
		let strings = index
			.columns
			.iter()
			.filter(|c| by_column(c).is_some_and(|a| a.kind.is("string") || matches!(a.kind, crate::options::FieldType::Enum(_))))
			.count();
		if strings == 0 {
			return length;
		}
		let other_bytes = (index.columns.len() - strings) * 16;
		let safe = budget.saturating_sub(other_bytes).max(1) / bytes_per_char / strings;
		length.min(safe)
	}))
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn long_names_are_shortened_with_a_stable_hash() {
		let columns = vec!["a_very_long_column_name_that_keeps_going".to_string(), "another_long_column_name".to_string()];
		let name = index_name("organization_membership", &columns, true, None).unwrap();
		assert!(name.len() <= 63, "{name}");
		assert!(name.ends_with("_uidx"));
		assert_eq!(name, index_name("organization_membership", &columns, true, None).unwrap());
	}

	#[test]
	fn explicit_names_are_validated() {
		assert!(index_name("t", &[], false, Some("1bad")).is_err());
		assert_eq!(index_name("t", &[], false, Some("good_name")).unwrap(), "good_name");
	}
}
