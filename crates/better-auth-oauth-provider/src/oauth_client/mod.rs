//! Client management, `oauthClient/index.ts` upstream: the endpoints and
//! their request schemas.

pub mod client_credentials;
pub mod endpoints;
pub mod privileges;

use better_auth::api::Endpoint;
use better_auth::api::session::session_middleware;
use better_auth::runtime::boxed;
use better_auth::validation::{self as v, Schema};

use crate::oauth_endpoint::FieldCode;
use crate::zod::{client_jwks, nonempty_array, redirect_uri_syntax, resource_uri, safe_url, trimmed_nonempty};

/// The metadata fields a user may set on a client they create or update.
fn user_fields(with_auth_method: bool) -> Vec<(&'static str, Schema)> {
	let text = || v::optional(v::string());
	let mut fields = vec![
		("redirect_uris", v::optional(nonempty_array(redirect_uri_syntax()))),
		("scope", text()),
		("client_name", text()),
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
	];
	// `token_endpoint_auth_method` is fixed once a client exists: changing it
	// changes how its credentials are handled.
	if with_auth_method {
		fields.push(("token_endpoint_auth_method", v::optional(trimmed_nonempty())));
	}
	fields.push(("application_type", v::optional(Schema::Enum(&["web", "native"]))));
	fields
}

fn grant_types() -> Schema {
	v::optional(nonempty_array(trimmed_nonempty()))
}

fn response_types() -> Schema {
	v::optional(v::array(Schema::Enum(&["code"])))
}

fn ceiling() -> Schema {
	v::optional(v::array(trimmed_nonempty()))
}

fn secret_expires_at() -> Schema {
	v::optional(Schema::Union(vec![v::string(), v::number()]))
}

fn admin_create_body() -> Schema {
	let mut fields = user_fields(true);
	fields.extend([
		("jwks", v::optional(client_jwks())),
		("jwks_uri", v::optional(v::string())),
		("grant_types", grant_types()),
		("client_credentials_scopes", ceiling()),
		("resources", v::optional(v::array(resource_uri()))),
		("response_types", response_types()),
		("client_secret_expires_at", secret_expires_at()),
		("skip_consent", v::optional(v::boolean())),
		("enable_end_session", v::optional(v::boolean())),
		("require_pkce", v::optional(v::boolean())),
		("dpop_bound_access_tokens", v::optional(v::boolean())),
		("subject_type", v::optional(Schema::Enum(&["public", "pairwise"]))),
		("metadata", v::optional(v::record(v::any()))),
	]);
	v::object(fields)
}

fn create_body() -> Schema {
	let mut fields = user_fields(true);
	fields.extend([
		("jwks", v::optional(client_jwks())),
		("jwks_uri", v::optional(v::string())),
		("grant_types", grant_types()),
		("response_types", response_types()),
		("dpop_bound_access_tokens", v::optional(v::boolean())),
	]);
	v::object(fields)
}

fn admin_update_body() -> Schema {
	let mut update = user_fields(false);
	update.extend([
		("grant_types", grant_types()),
		("client_credentials_scopes", ceiling()),
		("response_types", response_types()),
		("client_secret_expires_at", secret_expires_at()),
		("skip_consent", v::optional(v::boolean())),
		("enable_end_session", v::optional(v::boolean())),
		("disabled", v::optional(v::boolean())),
		("dpop_bound_access_tokens", v::optional(v::boolean())),
		("metadata", v::optional(v::record(v::any()))),
	]);
	v::object(vec![("client_id", v::string()), ("update", v::object(update))])
}

fn update_body() -> Schema {
	let mut update = user_fields(false);
	update.extend([("grant_types", grant_types()), ("response_types", response_types())]);
	v::object(vec![("client_id", v::string()), ("update", v::object(update))])
}

fn client_id_body() -> Schema {
	v::object(vec![("client_id", v::string())])
}

fn client_id_query() -> Schema {
	v::object(vec![("client_id", v::string())])
}

/// The client management endpoints, in upstream's order.
pub fn endpoints() -> Vec<Endpoint> {
	vec![
		Endpoint {
			body: Some(admin_create_body),
			no_store: true,
			server_only: true,
			openapi: Some(|| crate::openapi("adminCreateOAuthClient")),
			..Endpoint::new("adminCreateOAuthClient", "/admin/oauth2/create-client", &["POST"], |ctx| {
				boxed(crate::register::create_oauth_client_endpoint(ctx, true))
			})
		},
		Endpoint {
			body: Some(create_body),
			no_store: true,
			middleware: &[session_middleware],
			openapi: Some(|| crate::openapi("createOAuthClient")),
			..Endpoint::new("createOAuthClient", "/oauth2/create-client", &["POST"], |ctx| {
				boxed(crate::register::create_oauth_client_endpoint(ctx, false))
			})
		},
		Endpoint {
			query: Some(client_id_query),
			middleware: &[session_middleware],
			openapi: Some(|| crate::openapi("getOAuthClient")),
			..Endpoint::new("getOAuthClient", "/oauth2/get-client", &["GET"], |ctx| boxed(endpoints::get_client_endpoint(ctx)))
		},
		Endpoint {
			query: Some(client_id_query),
			middleware: &[session_middleware],
			openapi: Some(|| crate::openapi("getOAuthClientPublic")),
			..Endpoint::new("getOAuthClientPublic", "/oauth2/public-client", &["GET"], |ctx| {
				boxed(async move {
					let client_id = ctx.query_str("client_id").unwrap_or_default().to_string();
					endpoints::get_client_public_endpoint(ctx, &client_id).await
				})
			})
		},
		Endpoint {
			body: Some(|| v::object(vec![("client_id", v::string()), ("oauth_query", v::optional(v::string()))])),
			middleware: &[crate::middleware::public_session_middleware],
			openapi: Some(|| crate::openapi("getOAuthClientPublicPrelogin")),
			..Endpoint::new("getOAuthClientPublicPrelogin", "/oauth2/public-client-prelogin", &["POST"], |ctx| {
				boxed(async move {
					let client_id = ctx.body_str("client_id").unwrap_or_default().to_string();
					endpoints::get_client_public_endpoint(ctx, &client_id).await
				})
			})
		},
		Endpoint {
			middleware: &[session_middleware],
			openapi: Some(|| crate::openapi("getOAuthClients")),
			..Endpoint::new("getOAuthClients", "/oauth2/get-clients", &["GET"], |ctx| boxed(endpoints::get_clients_endpoint(ctx)))
		},
		Endpoint {
			body: Some(admin_update_body),
			server_only: true,
			openapi: Some(|| crate::openapi("adminUpdateOAuthClient")),
			..Endpoint::new("adminUpdateOAuthClient", "/admin/oauth2/update-client", &["PATCH"], |ctx| {
				boxed(endpoints::update_client_endpoint(ctx, true))
			})
		},
		Endpoint {
			body: Some(update_body),
			middleware: &[session_middleware],
			openapi: Some(|| crate::openapi("updateOAuthClient")),
			..Endpoint::new("updateOAuthClient", "/oauth2/update-client", &["POST"], |ctx| boxed(endpoints::update_client_endpoint(ctx, false)))
		},
		Endpoint {
			body: Some(client_id_body),
			no_store: true,
			middleware: &[session_middleware],
			openapi: Some(|| crate::openapi("rotateClientSecret")),
			..Endpoint::new("rotateClientSecret", "/oauth2/client/rotate-secret", &["POST"], |ctx| {
				boxed(endpoints::rotate_client_secret_endpoint(ctx))
			})
		},
		Endpoint {
			body: Some(|| v::object(vec![("client_assertion", v::string()), ("client_assertion_type", v::string()), ("jwks", client_jwks())])),
			no_store: true,
			on_validation_error: Some(|issues| {
				let by_field = [
					("client_assertion", FieldCode::Fixed("invalid_client")),
					("client_assertion_type", FieldCode::Fixed("invalid_client")),
					("jwks", FieldCode::Fixed("invalid_client_metadata")),
				];
				crate::oauth_endpoint::invalid_request(issues, &by_field, "invalid_request")
			}),
			openapi: Some(|| crate::openapi("rotateClientKeys")),
			..Endpoint::new("rotateClientKeys", "/oauth2/client/rotate-keys", &["POST"], |ctx| {
				boxed(crate::client_assertion::rotate_client_keys_endpoint(ctx))
			})
		},
		Endpoint {
			body: Some(client_id_body),
			middleware: &[session_middleware],
			openapi: Some(|| crate::openapi("deleteOAuthClient")),
			..Endpoint::new("deleteOAuthClient", "/oauth2/delete-client", &["POST"], |ctx| boxed(endpoints::delete_client_endpoint(ctx)))
		},
	]
}
