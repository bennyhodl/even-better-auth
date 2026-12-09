//! Request schemas, `types/zod.ts` upstream (and the redirect URI schemas it
//! takes from `core/utils/redirect-uri`).

use better_auth::host::is_loopback_host;
use better_auth::url::DANGEROUS_URL_SCHEMES;
use better_auth::validation::{self as v, Schema};
use serde_json::Value;

/// `INSECURE_REDIRECT_URI_MESSAGE`.
pub const INSECURE_REDIRECT_URI_MESSAGE: &str = "Redirect URI must use HTTPS (HTTP allowed only for loopback hosts)";

fn has_dangerous_scheme(url: &url::Url) -> bool {
	DANGEROUS_URL_SCHEMES.contains(&format!("{}:", url.scheme()).as_str())
}

/// `RedirectUriSyntaxSchema`: an absolute URL, no script scheme, no
/// fragment.
pub fn redirect_uri_syntax() -> Schema {
	fn check(value: &Value) -> Option<&'static str> {
		let text = value.as_str()?;
		let Ok(url) = url::Url::parse(text) else { return Some("URL must be parseable") };
		if has_dangerous_scheme(&url) {
			return Some("URL cannot use javascript:, data:, or vbscript: scheme");
		}
		text.contains('#').then_some("Redirect URI must not contain a fragment component")
	}
	Schema::Refine(Box::new(v::url()), check)
}

/// `SafeUrlSchema`: [`redirect_uri_syntax`], `http:` only on loopback.
pub fn safe_url() -> Schema {
	fn check(value: &Value) -> Option<&'static str> {
		let url = url::Url::parse(value.as_str()?).ok()?;
		(url.scheme() == "http" && !is_loopback_host(&host_of(&url))).then_some(INSECURE_REDIRECT_URI_MESSAGE)
	}
	Schema::Refine(Box::new(redirect_uri_syntax()), check)
}

/// `URL.host`: the host with its port.
pub fn host_of(url: &url::Url) -> String {
	let host = url.host_str().unwrap_or_default();
	match url.port() {
		Some(port) => format!("{host}:{port}"),
		None => host.to_string(),
	}
}

/// `ResourceUriSchema`: an RFC 8707 resource indicator, an absolute URI
/// with no fragment.
pub fn resource_uri() -> Schema {
	Schema::Refine(Box::new(v::string()), resource_uri_issue)
}

/// Why `value` is not a resource indicator.
pub fn resource_uri_issue(value: &Value) -> Option<&'static str> {
	let text = value.as_str()?;
	let Ok(url) = url::Url::parse(text) else { return Some("resource must be an absolute URI") };
	if text.contains('#') {
		return Some("resource must not contain a fragment");
	}
	has_dangerous_scheme(&url).then_some("resource cannot use javascript:, data:, or vbscript: scheme")
}

/// `z.array(s).min(1)`.
pub fn nonempty_array(s: Schema) -> Schema {
	fn check(value: &Value) -> Option<&'static str> {
		value.as_array().is_some_and(Vec::is_empty).then_some("Too small: expected array to have >=1 items")
	}
	Schema::Refine(Box::new(v::array(s)), check)
}

/// `clientJwksSchema`: an RFC 7517 JWK Set.
pub fn client_jwks() -> Schema {
	v::object(vec![("keys", nonempty_array(v::record(v::any())))])
}

/// `z.string().trim().min(1)`.
pub fn trimmed_nonempty() -> Schema {
	v::trimmed(v::nonempty())
}

fn is_blank(value: &Value) -> bool {
	value.as_str().is_some_and(|s| better_auth::js::trim(s).is_empty())
}

fn client_name_not_blank(value: &Value) -> Option<&'static str> {
	is_blank(value).then_some("client_name cannot be empty")
}

fn client_id_not_blank(value: &Value) -> Option<&'static str> {
	is_blank(value).then_some("client_id cannot be empty")
}

/// The RFC 7591 §2 metadata fields every registration shape shares.
fn registration_fields() -> Vec<(&'static str, Schema)> {
	let text = || v::optional(v::string());
	vec![
		("redirect_uris", v::optional(nonempty_array(redirect_uri_syntax()))),
		("scope", text()),
		("client_name", v::optional(Schema::Refine(Box::new(v::string()), client_name_not_blank))),
		("client_uri", text()),
		("logo_uri", text()),
		("contacts", v::optional(nonempty_array(v::nonempty()))),
		("tos_uri", text()),
		("policy_uri", text()),
		("software_id", text()),
		("software_version", text()),
		("software_statement", text()),
		("post_logout_redirect_uris", v::optional(nonempty_array(redirect_uri_syntax()))),
		("backchannel_logout_uri", v::optional(safe_url())),
		("backchannel_logout_session_required", v::optional(v::boolean())),
		("token_endpoint_auth_method", v::optional(trimmed_nonempty())),
		("jwks", v::optional(client_jwks())),
		("jwks_uri", text()),
		("grant_types", v::optional(nonempty_array(trimmed_nonempty()))),
		("response_types", v::optional(v::array(Schema::Enum(&["code"])))),
		("application_type", v::optional(Schema::Enum(&["web", "native"]))),
		("subject_type", v::optional(Schema::Enum(&["public", "pairwise"]))),
		("dpop_bound_access_tokens", v::optional(v::boolean())),
		("resources", v::optional(v::array(resource_uri()))),
	]
}

/// `clientRegistrationRequestSchema`: the body of `POST /oauth2/register`.
pub fn client_registration_request() -> Schema {
	let mut fields = registration_fields();
	fields.push(("skip_consent", v::optional(Schema::Never("skip_consent cannot be set during dynamic client registration"))));
	v::object(fields)
}

/// `oauthClientMetadataSchema`: a complete client metadata document, as a
/// verified client discovery (a Client ID Metadata Document) reads one.
pub fn oauth_client_metadata() -> Schema {
	fn whole_non_negative(value: &Value) -> Option<&'static str> {
		let n = value.as_f64()?;
		if n.fract() != 0.0 {
			return Some("Invalid input: expected int, received number");
		}
		(n < 0.0).then_some("Too small: expected number to be >=0")
	}
	let count = || v::optional(Schema::Refine(Box::new(v::number()), whole_non_negative));
	let mut fields = registration_fields();
	fields.extend([
		("client_id", Schema::Refine(Box::new(v::string()), client_id_not_blank)),
		("client_secret", v::optional(v::string())),
		("client_secret_expires_at", count()),
		("client_id_issued_at", count()),
	]);
	v::loose(fields)
}
