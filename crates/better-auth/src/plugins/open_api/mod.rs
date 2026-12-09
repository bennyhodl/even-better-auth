//! The open-api plugin: the server's API as an OpenAPI 3.1 document, and a
//! [Scalar](https://scalar.com) reference page that renders it.

mod generator;
mod schema_doc;

use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::Plugin;
use crate::api::{Ctx, Endpoint, RawResponse, Reply};
use crate::endpoints::Call;
use crate::error::{ApiError, Result};
use crate::options::PluginOptions;
use crate::runtime::boxed;
use crate::{Auth, BetterAuth};

pub(crate) use generator::body_schema;
pub use generator::generate;
pub use schema_doc::SchemaDoc;

pub(crate) const ID: &str = "open-api";

/// `openAPI({ ... })`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Options {
	/// Where the reference page is served, under the base path. Default
	/// `/reference`, so `/api/auth/reference`.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub path: Option<String>,
	/// Serve no reference page: only the document.
	pub disable_default_reference: bool,
	/// The page's Scalar theme: `alternate`, `default`, `moon`, `purple`,
	/// `solarized`, `bluePlanet`, `saturn`, `kepler`, `mars`, `deepSpace`,
	/// `laserwave` or `none`. Default `default`.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub theme: Option<String>,
	/// A nonce for the page's inline scripts, for a Content Security Policy.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub nonce: Option<String>,
}

impl From<Options> for PluginOptions {
	fn from(o: Options) -> PluginOptions {
		let mut rest = indexmap::IndexMap::new();
		rest.insert("options".into(), serde_json::to_value(o).expect("options serialize"));
		PluginOptions { id: ID.into(), rest, ..Default::default() }
	}
}

pub struct OpenApi {
	options: Options,
}

impl OpenApi {
	pub fn new(p: &PluginOptions) -> Self {
		let options = p.rest.get("options").and_then(|o| serde_json::from_value(o.clone()).ok()).unwrap_or_default();
		OpenApi { options }
	}
}

const LOGO: &str = include_str!("logo.svg");
/// Upstream's page, with `{{name}}` where it interpolates.
const PAGE: &str = include_str!("reference.html");

/// `getHTML`: the page, its placeholders filled in one pass so that a value
/// is never read as part of the template.
fn reference_page(document: &Value, options: &Options) -> String {
	let nonce = options.nonce.as_deref().filter(|n| !n.is_empty()).map(|n| format!("nonce=\"{n}\"")).unwrap_or_default();
	let mut out = String::new();
	let mut rest = PAGE;
	while let Some((before, after)) = rest.split_once("{{") {
		let (name, after) = after.split_once("}}").expect("a closed placeholder");
		out.push_str(before);
		match name {
			"schema" => out.push_str(&document.to_string()),
			"nonce" => out.push_str(&nonce),
			"favicon" => out.push_str(&crate::url::encode_uri_component(LOGO)),
			"theme" => out.push_str(options.theme.as_deref().filter(|t| !t.is_empty()).unwrap_or("default")),
			other => unreachable!("unknown placeholder {other}"),
		}
		rest = after;
	}
	out.push_str(rest);
	out
}

async fn generate_schema(ctx: &mut Ctx) -> Result<Reply> {
	ctx.json(generate(&ctx.auth))
}

async fn reference(ctx: &mut Ctx) -> Result<Reply> {
	let options = super::find::<OpenApi>(&ctx.auth).map(|p| p.options.clone()).unwrap_or_default();
	if options.disable_default_reference {
		return Err(ApiError::new("NOT_FOUND", None).into());
	}
	let mut headers = http::HeaderMap::new();
	headers.insert("content-type", "text/html".parse().unwrap());
	let page = reference_page(&generate(&ctx.auth), &options);
	Ok(Reply::Response(RawResponse::new(200, headers, page.into_bytes())))
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for OpenApi {
	fn id(&self) -> &str {
		ID
	}

	fn endpoints(&self) -> Vec<Endpoint> {
		let path = self.options.path.clone().unwrap_or_else(|| "/reference".into());
		vec![
			Endpoint::new("generateOpenAPISchema", "/open-api/generate-schema", &["GET"], |ctx| boxed(generate_schema(ctx))),
			Endpoint { path: Cow::Owned(path), ..Endpoint::new("openAPIReference", "", &["GET"], |ctx| boxed(reference(ctx))) },
		]
	}
}

/// The open-api plugin's calls; see [`BetterAuth::open_api`].
pub struct Api<'a, A: Auth> {
	auth: &'a BetterAuth<A>,
}

impl<'a, A: Auth> Api<'a, A> {
	/// `GET /open-api/generate-schema`: the server's OpenAPI document.
	pub fn generate_schema(&self) -> Call<'a, A, Value> {
		Call::new(self.auth, "generateOpenAPISchema")
	}
}

impl<A: Auth> BetterAuth<A> {
	/// The open-api plugin's endpoints.
	pub fn open_api(&self) -> Api<'_, A> {
		Api { auth: self }
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// The plugin given as JavaScript has these two endpoints. Both are
	/// native, so `plugins::build` borrows none from the JavaScript side.
	#[test]
	fn no_endpoint_is_left_to_a_javascript_plugin() {
		let mut plugin = PluginOptions::from(Options::default());
		let endpoint = serde_json::json!({ "$endpoint": { "handler": { "$fn": 1 }, "path": "/x", "options": { "method": "GET" } } });
		plugin.rest.insert("endpoints".into(), serde_json::json!({ "generateOpenAPISchema": endpoint, "openAPIReference": endpoint }));
		let ported: Vec<String> = OpenApi::new(&plugin).endpoints().iter().map(|e| e.key.to_string()).collect();
		assert!(crate::plugins::external::ExternalPlugin::endpoints_only(&plugin, &ported).is_none());
	}

	#[test]
	fn the_page_carries_the_document_theme_and_nonce() {
		let document = serde_json::json!({ "openapi": "3.1.1", "note": "{{theme}}" });
		let page = reference_page(&document, &Options { theme: Some("moon".into()), nonce: Some("abc".into()), ..Default::default() });
		assert!(page.starts_with("<!doctype html>") && page.ends_with("</html>"));
		// A value that looks like a placeholder stays a value.
		assert!(page.contains(&document.to_string()));
		assert!(page.contains("theme: \"moon\""));
		assert_eq!(page.matches("nonce=\"abc\"").count(), 2);
		assert!(page.contains("favicon: \"data:image/svg+xml;utf8,%3Csvg%20width"));

		let plain = reference_page(&document, &Options::default());
		assert!(plain.contains("theme: \"default\"") && !plain.contains("nonce="));
	}
}
