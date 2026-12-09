//! Consent management, `oauthConsent/index.ts` upstream.

pub mod endpoints;

use better_auth::api::Endpoint;
use better_auth::api::session::session_middleware;
use better_auth::runtime::boxed;
use better_auth::validation as v;

/// The consent endpoints, in upstream's order.
pub fn endpoints() -> Vec<Endpoint> {
	vec![
		Endpoint {
			query: Some(|| v::object(vec![("id", v::string())])),
			middleware: &[session_middleware],
			openapi: Some(|| crate::openapi("getOAuthConsent")),
			..Endpoint::new("getOAuthConsent", "/oauth2/get-consent", &["GET"], |ctx| boxed(endpoints::get_consent_endpoint(ctx)))
		},
		Endpoint {
			middleware: &[session_middleware],
			openapi: Some(|| crate::openapi("getOAuthConsents")),
			..Endpoint::new("getOAuthConsents", "/oauth2/get-consents", &["GET"], |ctx| boxed(endpoints::get_consents_endpoint(ctx)))
		},
		Endpoint {
			body: Some(|| v::object(vec![("id", v::string()), ("update", v::object(vec![("scopes", v::array(v::string()))]))])),
			middleware: &[session_middleware],
			openapi: Some(|| crate::openapi("updateOAuthConsent")),
			..Endpoint::new("updateOAuthConsent", "/oauth2/update-consent", &["POST"], |ctx| boxed(endpoints::update_consent_endpoint(ctx)))
		},
		Endpoint {
			body: Some(|| v::object(vec![("id", v::string())])),
			middleware: &[session_middleware],
			openapi: Some(|| crate::openapi("deleteOAuthConsent")),
			..Endpoint::new("deleteOAuthConsent", "/oauth2/delete-consent", &["POST"], |ctx| boxed(endpoints::delete_consent_endpoint(ctx)))
		},
	]
}
