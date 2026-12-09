//! Client ID Metadata Document validation, `validate-metadata-document.ts`
//! upstream: the `client_id` URL (draft-02 §3) and the document it serves
//! (§4.1).

use better_auth::host::{is_loopback_host, is_public_routable_host};
use better_auth::validation::{self as v, Schema};
use better_auth_oauth_provider::{
	is_forbidden_cimd_client_metadata_field, is_native_private_use_redirect_uri, is_reverse_domain_private_use_redirect_uri,
	oauth_client_metadata_schema, validate_public_client_jwks,
};
use serde_json::{Map, Value, json};
use url::Url;

use crate::MetadataProfile;

const SYMMETRIC_AUTH_METHODS: [&str; 3] = ["client_secret_post", "client_secret_basic", "client_secret_jwt"];
const ALLOWED_AUTH_METHODS: [&str; 2] = ["none", "private_key_jwt"];
const DEFAULT_ORIGIN_BOUND_FIELDS: [&str; 1] = ["post_logout_redirect_uris"];

/// A dot segment (`/./`, `/../`, percent-encoded or not), which the URL
/// parser would remove before any check saw it.
fn has_dot_segment(url: &str) -> bool {
	static RE: std::sync::OnceLock<regex_lite::Regex> = std::sync::OnceLock::new();
	RE.get_or_init(|| regex_lite::Regex::new(r"(?i)/(?:\.|%2e)(?:\.|%2e)?(?:/|$|#|\?)").expect("a valid pattern")).is_match(url)
}

/// `isCimdClientIdUrlCandidate`: an `https` URL. A routing predicate, not a
/// security check: [`validate_client_id_url`] runs before any fetch.
pub fn is_client_id_url_candidate(client_id: &str) -> bool {
	Url::parse(client_id).is_ok_and(|url| url.scheme() == "https")
}

/// `validateClientIdUrl`: why `url` cannot be a `client_id` (draft-02 §3),
/// or `None`. Loopback and every other non-public host are refused.
pub fn validate_client_id_url(url: &str) -> Option<String> {
	if has_dot_segment(url) {
		return Some("client_id URL MUST NOT contain dot segments".into());
	}
	if url.contains('#') {
		return Some("client_id URL MUST NOT contain a fragment".into());
	}
	let Ok(parsed) = Url::parse(url) else { return Some("client_id is not a valid URL".into()) };
	if parsed.scheme() != "https" {
		return Some("client_id URL must use HTTPS".into());
	}
	let explicit_authority = url.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://")) && !url.contains('\\');
	if !explicit_authority {
		return Some("client_id URL MUST use an explicit HTTPS authority form".into());
	}
	let rest = &url[8..];
	match rest.find(['/', '?', '#']) {
		Some(0) => return Some("client_id URL MUST use an explicit HTTPS authority form".into()),
		Some(i) if rest.as_bytes()[i] == b'/' => {}
		_ => return Some("client_id URL MUST contain an explicit path component".into()),
	}
	if !parsed.username().is_empty() || parsed.password().is_some() {
		return Some("client_id URL MUST NOT contain credentials".into());
	}
	if !is_public_routable_host(parsed.host_str().unwrap_or_default()) {
		return Some("client_id URL must not target a private or reserved address".into());
	}
	None
}

fn client_id_url_warnings(url: &str) -> Vec<String> {
	let Ok(parsed) = Url::parse(url) else { return vec![] };
	let mut warnings = vec![];
	if parsed.path() == "/" {
		warnings.push("client_id URL path / is NOT RECOMMENDED (§3)".into());
	}
	if parsed.query().is_some_and(|q| !q.is_empty()) {
		warnings.push("client_id URL SHOULD NOT contain a query string (§3)".into());
	}
	warnings
}

fn is_absolute_redirect_uri(uri: &str) -> bool {
	Url::parse(uri).is_ok_and(|url| matches!(url.scheme(), "http" | "https") || is_native_private_use_redirect_uri(&url))
}

/// What [`validate_metadata`] checks beyond draft-02.
#[derive(Debug, Clone, Default)]
pub struct ValidationOptions {
	/// Fields whose URLs must share the `client_id`'s origin. Default
	/// `post_logout_redirect_uris`.
	pub origin_bound_fields: Option<Vec<String>>,
	pub metadata_profile: Option<MetadataProfile>,
}

/// A document that passed: its metadata, and what it should not do.
#[derive(Debug, Clone)]
pub struct Validated {
	pub metadata: Map<String, Value>,
	pub warnings: Vec<String>,
}

/// `oauthClientMetadataSchema.strip()`: the shared wire schema, unknown
/// members dropped.
fn stripped_schema() -> Schema {
	match oauth_client_metadata_schema() {
		Schema::Object { fields, .. } => Schema::Object { fields, loose: false },
		other => other,
	}
}

/// `validateCimdMetadata`: the document fetched from `client_id_url`
/// (draft-02 §4.1), or why it is refused.
pub fn validate_metadata(client_id_url: &str, raw: &Value, options: &ValidationOptions) -> Result<Validated, String> {
	// JavaScript's `typeof` calls an array an object; the schema refuses it.
	if !raw.is_object() && !raw.is_array() {
		return Err("metadata document is not a JSON object".into());
	}
	// Unknown members are ignored, but credential, privilege and server
	// fields stay fatal even outside the wire schema.
	for field in raw.as_object().into_iter().flat_map(|o| o.keys()) {
		if is_forbidden_cimd_client_metadata_field(field) {
			return Err(format!("metadata document MUST NOT contain \"{field}\""));
		}
	}
	let doc = match v::validate(&stripped_schema(), Some(raw)) {
		Ok(Some(Value::Object(doc))) => doc,
		Ok(_) => return Err("metadata document: invalid client metadata".into()),
		Err(issues) => {
			let issue = &issues[0];
			let path = if issue.path.is_empty() { "metadata document".to_string() } else { issue.path.join(".") };
			return Err(format!("{path}: {}", issue.message));
		}
	};
	let text = |key: &str| doc.get(key).and_then(Value::as_str);

	if text("client_id") != Some(client_id_url) {
		let shown = doc.get("client_id").map(better_auth::js::string).unwrap_or_else(|| "undefined".into());
		return Err(format!("client_id \"{shown}\" does not match the metadata document URL"));
	}
	let mcp_profile = options.metadata_profile == Some(MetadataProfile::Mcp20260728);
	if mcp_profile && text("client_name").is_none_or(|name| better_auth::js::trim(name).is_empty()) {
		return Err("client_name must be a non-empty string".into());
	}
	for field in ["backchannel_logout_uri", "backchannel_logout_session_required"] {
		if doc.contains_key(field) {
			return Err(format!("metadata document MUST NOT contain \"{field}\""));
		}
	}
	if let Some(method) = text("token_endpoint_auth_method") {
		if SYMMETRIC_AUTH_METHODS.contains(&method) {
			return Err(format!("symmetric auth method \"{method}\" is prohibited for Client ID Metadata Document clients"));
		}
		if !ALLOWED_AUTH_METHODS.contains(&method) {
			return Err("token_endpoint_auth_method must be \"none\" or \"private_key_jwt\" for Client ID Metadata Document clients".into());
		}
		if method == "private_key_jwt" && !doc.contains_key("jwks") && text("jwks_uri").is_none_or(str::is_empty) {
			return Err("private_key_jwt requires either jwks or jwks_uri in the metadata document".into());
		}
	}
	if let Some(jwks) = doc.get("jwks")
		&& validate_public_client_jwks(jwks).is_err()
	{
		return Err("jwks must contain only structurally valid public keys".into());
	}
	if let Some(jwks_uri) = text("jwks_uri").filter(|u| !u.is_empty()) {
		let Ok(parsed) = Url::parse(jwks_uri) else { return Err("jwks_uri must be a valid URL".into()) };
		if !parsed.username().is_empty() || parsed.password().is_some() {
			return Err("jwks_uri must not contain credentials".into());
		}
		if jwks_uri.contains('#') {
			return Err("jwks_uri must not contain a fragment".into());
		}
	}
	let redirect_uris = doc.get("redirect_uris").and_then(Value::as_array);
	let redirect_error = "redirect_uris must be a non-empty array of absolute HTTP(S) or private-use URIs";
	if mcp_profile && redirect_uris.is_none() {
		return Err(redirect_error.into());
	}
	if redirect_uris.is_some_and(|uris| !uris.iter().all(|u| u.as_str().is_some_and(is_absolute_redirect_uri))) {
		return Err(redirect_error.into());
	}
	for field in ["client_uri", "logo_uri", "tos_uri", "policy_uri"] {
		let Some(value) = doc.get(field) else { continue };
		let Some(value) = value.as_str() else { return Err(format!("{field} must be a string")) };
		let Ok(parsed) = Url::parse(value) else { return Err(format!("{field} is not a valid URL")) };
		if !matches!(parsed.scheme(), "http" | "https") {
			return Err(format!("{field} must use HTTP(S)"));
		}
		if !parsed.username().is_empty() || parsed.password().is_some() {
			return Err(format!("{field} must not contain credentials"));
		}
		if !is_public_routable_host(parsed.host_str().unwrap_or_default()) {
			return Err(format!("{field} must not point to a private or reserved address"));
		}
	}

	let default_fields: Vec<String> = DEFAULT_ORIGIN_BOUND_FIELDS.iter().map(|f| f.to_string()).collect();
	let origin_bound = options.origin_bound_fields.as_ref().unwrap_or(&default_fields);
	let Ok(client_id) = Url::parse(client_id_url) else { return Err("client_id is not a valid URL".into()) };
	let client_id_origin = client_id.origin().ascii_serialization();
	for key in origin_bound {
		let Some(value) = doc.get(key) else { continue };
		let values: Vec<&str> = match value {
			Value::String(s) => vec![s.as_str()],
			Value::Array(items) => match items.iter().map(Value::as_str).collect::<Option<Vec<_>>>() {
				Some(values) => values,
				None => return Err(format!("{key} must be a string or an array of strings")),
			},
			_ => return Err(format!("{key} must be a string or an array of strings")),
		};
		for val in values {
			let Ok(uri) = Url::parse(val) else { return Err(format!("{key} contains an invalid URL: \"{val}\"")) };
			let redirect_field = key == "redirect_uris" || key == "post_logout_redirect_uris";
			let web = matches!(uri.scheme(), "http" | "https");
			let private_use = redirect_field && is_native_private_use_redirect_uri(&uri);
			if !web && !private_use {
				return Err(format!("all values for {key} must use HTTP(S) or a private-use scheme"));
			}
			// A native private-use URI has no web origin. In
			// post_logout_redirect_uris only the authority-free reverse-domain
			// form skips the binding.
			if private_use && (key == "redirect_uris" || is_reverse_domain_private_use_redirect_uri(&uri)) {
				continue;
			}
			// RFC 8252: loopback redirect URIs, for native and local flows.
			let loopback_allowed = redirect_field && web && is_loopback_host(uri.host_str().unwrap_or_default());
			if uri.origin().ascii_serialization() != client_id_origin && !loopback_allowed {
				return Err(format!("{key} value \"{val}\" must have the same origin as client_id ({client_id_origin})"));
			}
		}
	}

	let mut metadata = doc;
	if !metadata.contains_key("token_endpoint_auth_method") {
		metadata.insert("token_endpoint_auth_method".into(), json!("none"));
	}
	Ok(Validated { metadata, warnings: client_id_url_warnings(client_id_url) })
}

#[cfg(test)]
mod tests {
	use super::*;

	const URL: &str = "https://client.example.com/client.json";

	fn document(extra: Value) -> Value {
		let mut doc = json!({ "client_id": URL, "client_name": "Client", "redirect_uris": ["https://client.example.com/callback"] });
		doc.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
		doc
	}

	#[test]
	fn a_client_id_url_is_https_with_a_path_on_a_public_host() {
		assert_eq!(validate_client_id_url(URL), None);
		for (url, error) in [
			("https://client.example.com/a/../b", "client_id URL MUST NOT contain dot segments"),
			("https://client.example.com/%2E%2E/b", "client_id URL MUST NOT contain dot segments"),
			("https://client.example.com/c#f", "client_id URL MUST NOT contain a fragment"),
			("http://client.example.com/c", "client_id URL must use HTTPS"),
			("https://client.example.com", "client_id URL MUST contain an explicit path component"),
			("https://client.example.com?x=1", "client_id URL MUST contain an explicit path component"),
			("https:client.example.com/c", "client_id URL MUST use an explicit HTTPS authority form"),
			("https://u:p@client.example.com/c", "client_id URL MUST NOT contain credentials"),
			("https://127.0.0.1/c", "client_id URL must not target a private or reserved address"),
			("https://10.1.2.3/c", "client_id URL must not target a private or reserved address"),
			("https://[::1]/c", "client_id URL must not target a private or reserved address"),
			("https://169.254.169.254/c", "client_id URL must not target a private or reserved address"),
			("https://localhost/c", "client_id URL must not target a private or reserved address"),
			("https://metadata.google.internal/c", "client_id URL must not target a private or reserved address"),
		] {
			assert_eq!(validate_client_id_url(url).as_deref(), Some(error), "{url}");
		}
	}

	#[test]
	fn the_mcp_profile_requires_a_name_and_redirect_uris() {
		let mcp = ValidationOptions { metadata_profile: Some(MetadataProfile::Mcp20260728), ..Default::default() };
		assert!(validate_metadata(URL, &document(json!({})), &mcp).is_ok());
		let nameless = json!({ "client_id": URL, "redirect_uris": ["https://client.example.com/cb"] });
		assert_eq!(validate_metadata(URL, &nameless, &mcp).unwrap_err(), "client_name must be a non-empty string");
		assert!(validate_metadata(URL, &nameless, &ValidationOptions::default()).is_ok());
		let no_redirects = json!({ "client_id": URL, "client_name": "C" });
		assert_eq!(
			validate_metadata(URL, &no_redirects, &mcp).unwrap_err(),
			"redirect_uris must be a non-empty array of absolute HTTP(S) or private-use URIs"
		);
	}

	#[test]
	fn a_document_cannot_claim_secrets_another_client_or_another_origin() {
		let none = ValidationOptions::default();
		let refused = |extra: Value| validate_metadata(URL, &document(extra), &none).unwrap_err();
		assert_eq!(refused(json!({ "client_secret": "s" })), "metadata document MUST NOT contain \"client_secret\"");
		assert_eq!(
			refused(json!({ "token_endpoint_auth_method": "client_secret_basic" })),
			"symmetric auth method \"client_secret_basic\" is prohibited for Client ID Metadata Document clients"
		);
		assert_eq!(
			refused(json!({ "token_endpoint_auth_method": "private_key_jwt" })),
			"private_key_jwt requires either jwks or jwks_uri in the metadata document"
		);
		assert_eq!(
			validate_metadata(URL, &json!({ "client_id": "https://other.example.com/c.json" }), &none).unwrap_err(),
			"client_id \"https://other.example.com/c.json\" does not match the metadata document URL"
		);
		assert_eq!(
			refused(json!({ "post_logout_redirect_uris": ["https://evil.example.com/out"] })),
			"post_logout_redirect_uris value \"https://evil.example.com/out\" must have the same origin as client_id (https://client.example.com)"
		);
		assert_eq!(refused(json!({ "logo_uri": "https://10.0.0.1/logo.png" })), "logo_uri must not point to a private or reserved address");
		let validated = validate_metadata(URL, &document(json!({ "unknown": 1 })), &none).unwrap();
		assert_eq!(validated.metadata.get("unknown"), None, "unknown members are dropped");
		assert_eq!(validated.metadata["token_endpoint_auth_method"], "none");
	}
}
