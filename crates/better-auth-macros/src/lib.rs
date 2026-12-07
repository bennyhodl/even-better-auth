//! `#[derive(Fields)]`: a model's extra columns, read off a Rust struct.
//!
//! Each field becomes a column under its serialized name (honoring
//! `#[serde(rename)]` and `#[serde(rename_all)]`). The column type follows
//! from the Rust type, and `Option<T>` makes it optional. `#[field(...)]`
//! sets the rest:
//!
//! - `kind = "string"`: the column type, for types it can't infer (enums).
//! - `required = false`, `input = false`, `returned = false`.
//! - `unique`, `index`, `sortable`, `bigint`.
//! - `field_name = "column"`: the database column name.
//! - `default = <literal>`: the value new rows get.

use proc_macro::TokenStream;
use proc_macro2::Span;
use quote::quote;
use syn::{Data, DeriveInput, Fields as SynFields, GenericArgument, Lit, LitStr, PathArguments, Type, parse_macro_input};

#[proc_macro_derive(Fields, attributes(field))]
pub fn derive_fields(input: TokenStream) -> TokenStream {
	let input = parse_macro_input!(input as DeriveInput);
	expand(input).unwrap_or_else(|e| e.to_compile_error()).into()
}

struct Column {
	name: String,
	kind: String,
	required: bool,
	input: Option<bool>,
	returned: Option<bool>,
	unique: bool,
	index: bool,
	sortable: bool,
	bigint: bool,
	field_name: Option<String>,
	default: Option<Lit>,
}

fn expand(input: DeriveInput) -> syn::Result<proc_macro2::TokenStream> {
	let ident = &input.ident;
	let Data::Struct(data) = &input.data else {
		return Err(syn::Error::new_spanned(ident, "#[derive(Fields)] needs a struct with named fields"));
	};
	let SynFields::Named(named) = &data.fields else {
		return Err(syn::Error::new_spanned(ident, "#[derive(Fields)] needs a struct with named fields"));
	};
	let rename_all = serde_str(&input.attrs, "rename_all")?;
	let mut columns = vec![];
	for field in &named.named {
		if serde_flag(&field.attrs, "skip")? {
			continue;
		}
		if serde_flag(&field.attrs, "flatten")? {
			return Err(syn::Error::new_spanned(field, "#[derive(Fields)] does not support #[serde(flatten)]; declare each column"));
		}
		let rust_name = field.ident.as_ref().expect("named field").to_string();
		let rust_name = rust_name.strip_prefix("r#").unwrap_or(&rust_name).to_string();
		let name = match serde_str(&field.attrs, "rename")? {
			Some(n) => n,
			None => rename(&rust_name, rename_all.as_deref(), field)?,
		};
		let (inferred, optional) = column_kind(&field.ty);
		let mut col = Column {
			name,
			kind: inferred.unwrap_or_default(),
			required: !optional,
			input: None,
			returned: None,
			unique: false,
			index: false,
			sortable: false,
			bigint: false,
			field_name: None,
			default: None,
		};
		let mut explicit_kind = false;
		for attr in field.attrs.iter().filter(|a| a.path().is_ident("field")) {
			attr.parse_nested_meta(|meta| {
				let key = meta.path.get_ident().map(|i| i.to_string()).unwrap_or_default();
				match key.as_str() {
					"kind" => {
						col.kind = meta.value()?.parse::<LitStr>()?.value();
						explicit_kind = true;
					}
					"required" => col.required = meta.value()?.parse::<syn::LitBool>()?.value,
					"input" => col.input = Some(meta.value()?.parse::<syn::LitBool>()?.value),
					"returned" => col.returned = Some(meta.value()?.parse::<syn::LitBool>()?.value),
					"field_name" => col.field_name = Some(meta.value()?.parse::<LitStr>()?.value()),
					"default" => col.default = Some(meta.value()?.parse::<Lit>()?),
					"unique" => col.unique = true,
					"index" => col.index = true,
					"sortable" => col.sortable = true,
					"bigint" => col.bigint = true,
					_ => {
						return Err(meta.error(
							"unknown #[field] option; expected kind, required, input, returned, unique, index, sortable, bigint, field_name or default",
						));
					}
				}
				Ok(())
			})?;
		}
		if col.kind.is_empty() && !explicit_kind {
			return Err(syn::Error::new_spanned(
				&field.ty,
				"can't infer the column type; add #[field(kind = \"string\")] (or number, boolean, date, json, string[], number[])",
			));
		}
		columns.push(col);
	}

	let entries = columns.iter().map(|c| {
		let Column { name, kind, required, unique, index, sortable, bigint, .. } = c;
		let input = option_tokens(c.input);
		let returned = option_tokens(c.returned);
		let field_name = match &c.field_name {
			Some(f) => quote! { ::core::option::Option::Some(::std::string::String::from(#f)) },
			None => quote! { ::core::option::Option::None },
		};
		let default_value = match &c.default {
			Some(lit) => quote! {
				::core::option::Option::Some(::better_auth::options::DefaultValue::Value(::better_auth::__private::serde_json::Value::from(#lit)))
			},
			None => quote! { ::core::option::Option::None },
		};
		quote! {
			fields.insert(::std::string::String::from(#name), ::better_auth::options::FieldAttribute {
				kind: ::better_auth::options::FieldType::named(#kind),
				required: ::core::option::Option::Some(#required),
				input: #input,
				returned: #returned,
				unique: #unique,
				index: #index,
				sortable: #sortable,
				bigint: #bigint,
				field_name: #field_name,
				default_value: #default_value,
				..::core::default::Default::default()
			});
		}
	});
	let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();
	Ok(quote! {
		impl #impl_generics ::better_auth::models::Fields for #ident #ty_generics #where_clause {
			fn fields() -> ::better_auth::models::FieldMap {
				let mut fields = ::better_auth::models::FieldMap::new();
				#(#entries)*
				fields
			}
		}
	})
}

fn option_tokens(v: Option<bool>) -> proc_macro2::TokenStream {
	match v {
		Some(b) => quote! { ::core::option::Option::Some(#b) },
		None => quote! { ::core::option::Option::None },
	}
}

/// The column type a Rust type maps to, and whether it is optional.
fn column_kind(ty: &Type) -> (Option<String>, bool) {
	match last_segment(ty) {
		Some((name, Some(inner))) if name == "Option" => (column_kind(inner).0, true),
		Some((name, Some(inner))) if name == "Vec" => {
			let kind = match column_kind(inner).0.as_deref() {
				Some("string") => Some("string[]".into()),
				Some("number") => Some("number[]".into()),
				_ => None,
			};
			(kind, false)
		}
		Some((name, _)) => {
			let kind = match name.as_str() {
				"String" | "str" | "Cow" => "string",
				"bool" => "boolean",
				"i8" | "i16" | "i32" | "i64" | "i128" | "isize" | "u8" | "u16" | "u32" | "u64" | "u128" | "usize" | "f32" | "f64" => "number",
				"DateTime" | "NaiveDateTime" | "NaiveDate" | "SystemTime" => "date",
				"Value" | "Map" => "json",
				_ => return (None, false),
			};
			(Some(kind.into()), false)
		}
		None => (None, false),
	}
}

/// The last path segment's name and its first type argument.
fn last_segment(ty: &Type) -> Option<(String, Option<&Type>)> {
	let ty = match ty {
		Type::Reference(r) => &*r.elem,
		other => other,
	};
	let Type::Path(p) = ty else { return None };
	let seg = p.path.segments.last()?;
	let arg = match &seg.arguments {
		PathArguments::AngleBracketed(a) => a.args.iter().find_map(|a| match a {
			GenericArgument::Type(t) => Some(t),
			_ => None,
		}),
		_ => None,
	};
	Some((seg.ident.to_string(), arg))
}

/// `#[serde(<key> = "...")]`.
fn serde_str(attrs: &[syn::Attribute], key: &str) -> syn::Result<Option<String>> {
	let mut out = None;
	for attr in attrs.iter().filter(|a| a.path().is_ident("serde")) {
		attr.parse_nested_meta(|meta| {
			if meta.path.is_ident(key) {
				if let Ok(v) = meta.value() {
					out = Some(v.parse::<LitStr>()?.value());
				}
			} else if meta.input.peek(syn::Token![=]) {
				let _: proc_macro2::TokenStream = meta.value()?.parse()?;
			} else if meta.input.peek(syn::token::Paren) {
				let _ = meta.parse_nested_meta(|_| Ok(()));
			}
			Ok(())
		})?;
	}
	Ok(out)
}

/// `#[serde(<flag>)]`.
fn serde_flag(attrs: &[syn::Attribute], flag: &str) -> syn::Result<bool> {
	let mut found = false;
	for attr in attrs.iter().filter(|a| a.path().is_ident("serde")) {
		attr.parse_nested_meta(|meta| {
			if meta.path.is_ident(flag) && !meta.input.peek(syn::Token![=]) {
				found = true;
			} else if meta.input.peek(syn::Token![=]) {
				let _: proc_macro2::TokenStream = meta.value()?.parse()?;
			} else if meta.input.peek(syn::token::Paren) {
				let _ = meta.parse_nested_meta(|_| Ok(()));
			}
			Ok(())
		})?;
	}
	Ok(found)
}

/// serde's `rename_all` rules, applied to a snake_case field name.
fn rename(name: &str, rule: Option<&str>, span: &syn::Field) -> syn::Result<String> {
	let words: Vec<&str> = name.split('_').filter(|w| !w.is_empty()).collect();
	let capitalize = |w: &str| {
		let mut c = w.chars();
		c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
	};
	Ok(match rule {
		None | Some("snake_case") => name.to_string(),
		Some("lowercase") => name.to_lowercase(),
		Some("UPPERCASE") => name.to_uppercase(),
		Some("camelCase") => words.iter().enumerate().map(|(i, w)| if i == 0 { w.to_string() } else { capitalize(w) }).collect(),
		Some("PascalCase") => words.iter().map(|w| capitalize(w)).collect(),
		Some("SCREAMING_SNAKE_CASE") => name.to_uppercase(),
		Some("kebab-case") => name.replace('_', "-"),
		Some("SCREAMING-KEBAB-CASE") => name.replace('_', "-").to_uppercase(),
		Some(other) => {
			return Err(syn::Error::new(
				span.ident.as_ref().map(|i| i.span()).unwrap_or_else(Span::call_site),
				format!("unknown serde rename_all rule \"{other}\""),
			));
		}
	})
}
