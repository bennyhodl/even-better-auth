//! The field names a client's opaque `metadata` may not carry,
//! `client-metadata.ts` upstream.

use serde_json::{Map, Value};

/// Every field of a stored client (`SchemaClient`).
const OAUTH_CLIENT_RECORD_FIELDS: [&str; 36] = [
	"clientId",
	"clientSecret",
	"clientDiscoveryId",
	"disabled",
	"scopes",
	"clientCredentialsScopes",
	"userId",
	"createdAt",
	"updatedAt",
	"expiresAt",
	"name",
	"uri",
	"icon",
	"contacts",
	"tos",
	"policy",
	"softwareId",
	"softwareVersion",
	"softwareStatement",
	"redirectUris",
	"postLogoutRedirectUris",
	"backchannelLogoutUri",
	"backchannelLogoutSessionRequired",
	"tokenEndpointAuthMethod",
	"grantTypes",
	"responseTypes",
	"applicationType",
	"jwks",
	"jwksUri",
	"requirePKCE",
	"dpopBoundAccessTokens",
	"skipConsent",
	"enableEndSession",
	"subjectType",
	"referenceId",
	"metadata",
];

/// The RFC 7591 fields `schemaToOAuth` writes itself, which must not also
/// come out of the metadata envelope.
pub const OAUTH_CLIENT_WIRE_FIELDS: [&str; 32] = [
	"client_id",
	"client_secret",
	"client_secret_expires_at",
	"scope",
	"user_id",
	"client_id_issued_at",
	"client_name",
	"client_uri",
	"logo_uri",
	"contacts",
	"tos_uri",
	"policy_uri",
	"jwks",
	"jwks_uri",
	"software_id",
	"software_version",
	"software_statement",
	"redirect_uris",
	"post_logout_redirect_uris",
	"backchannel_logout_uri",
	"backchannel_logout_session_required",
	"token_endpoint_auth_method",
	"grant_types",
	"response_types",
	"application_type",
	"disabled",
	"skip_consent",
	"enable_end_session",
	"require_pkce",
	"dpop_bound_access_tokens",
	"subject_type",
	"reference_id",
];

const OTHER_RESERVED_FIELDS: [&str; 4] = ["public", "type", "resources", "client_credentials_scopes"];

/// Server-owned fields a Client ID Metadata Document may not set.
const CIMD_FORBIDDEN_SERVER_FIELDS: [&str; 36] = [
	"disabled",
	"client_secret",
	"client_secret_expires_at",
	"client_id_issued_at",
	"skip_consent",
	"enable_end_session",
	"require_pkce",
	"reference_id",
	"user_id",
	"resources",
	"clientSecret",
	"clientDiscoveryId",
	"skipConsent",
	"enableEndSession",
	"requirePKCE",
	"referenceId",
	"userId",
	"clientId",
	"applicationType",
	"tokenEndpointAuthMethod",
	"redirectUris",
	"postLogoutRedirectUris",
	"grantTypes",
	"responseTypes",
	"scopes",
	"expiresAt",
	"createdAt",
	"updatedAt",
	"softwareId",
	"softwareVersion",
	"softwareStatement",
	"backchannelLogoutUri",
	"backchannelLogoutSessionRequired",
	"jwksUri",
	"dpopBoundAccessTokens",
	"subjectType",
];

/// `isForbiddenCimdClientMetadataField`.
pub fn is_forbidden_cimd_client_metadata_field(field: &str) -> bool {
	CIMD_FORBIDDEN_SERVER_FIELDS.contains(&field)
}

fn is_reserved(field: &str) -> bool {
	OAUTH_CLIENT_RECORD_FIELDS.contains(&field) || OAUTH_CLIENT_WIRE_FIELDS.contains(&field) || OTHER_RESERVED_FIELDS.contains(&field)
}

/// `stripReservedOAuthClientMetadataExtensions`: the metadata without the
/// fields the client record and its wire form own.
pub fn strip_reserved(metadata: Option<Map<String, Value>>) -> Option<Map<String, Value>> {
	metadata.map(|m| m.into_iter().filter(|(k, _)| !is_reserved(k)).collect())
}
