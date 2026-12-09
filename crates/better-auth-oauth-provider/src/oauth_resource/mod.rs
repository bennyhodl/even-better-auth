//! Resource administration, `oauthResource/index.ts` upstream: server-only
//! endpoints that manage `oauthResource` rows and client links.

pub mod endpoints;
pub mod privileges;

use better_auth::api::Endpoint;
use better_auth::runtime::boxed;
use better_auth::validation::{self as v, Schema};
use serde_json::Value;

use crate::resources::JWS_ALGORITHMS;

/// `z.number().int().positive()`.
fn positive_int(value: &Value) -> Option<&'static str> {
	let n = value.as_f64()?;
	if n.fract() != 0.0 {
		return Some("Invalid input: expected int, received number");
	}
	(n <= 0.0).then_some("Too small: expected number to be >0")
}

fn resource_fields(identifier: Schema) -> Vec<(&'static str, Schema)> {
	let ttl = || v::optional(v::nullable(Schema::Refine(Box::new(v::number()), positive_int)));
	vec![
		("identifier", identifier),
		("name", v::optional(v::string())),
		("accessTokenTtl", ttl()),
		("refreshTokenTtl", ttl()),
		("signingAlgorithm", v::optional(v::nullable(Schema::Enum(&JWS_ALGORITHMS)))),
		("signingKeyId", v::optional(v::nullable(v::string()))),
		("allowedScopes", v::optional(v::nullable(v::array(v::string())))),
		("customClaims", v::optional(v::nullable(v::record(v::any())))),
		("dpopBoundAccessTokensRequired", v::optional(v::boolean())),
		("disabled", v::optional(v::boolean())),
		("metadata", v::optional(v::nullable(v::record(v::any())))),
	]
}

/// The resource administration endpoints, in upstream's order.
pub fn endpoints() -> Vec<Endpoint> {
	vec![
		Endpoint {
			body: Some(|| v::object(resource_fields(v::nonempty()))),
			server_only: true,
			..Endpoint::new("adminCreateOAuthResource", "/admin/oauth2/resources", &["POST"], |ctx| boxed(endpoints::create_resource_endpoint(ctx)))
		},
		Endpoint {
			server_only: true,
			..Endpoint::new("adminListOAuthResources", "/admin/oauth2/resources", &["GET"], |ctx| boxed(endpoints::list_resources_endpoint(ctx)))
		},
		Endpoint {
			server_only: true,
			..Endpoint::new("adminGetOAuthResource", "/admin/oauth2/resources/:identifier", &["GET"], |ctx| {
				boxed(endpoints::get_resource_endpoint(ctx))
			})
		},
		Endpoint {
			body: Some(|| v::object(resource_fields(v::optional(v::nonempty())))),
			server_only: true,
			..Endpoint::new("adminUpdateOAuthResource", "/admin/oauth2/resources/:identifier", &["PATCH"], |ctx| {
				boxed(endpoints::update_resource_endpoint(ctx))
			})
		},
		Endpoint {
			server_only: true,
			..Endpoint::new("adminDeleteOAuthResource", "/admin/oauth2/resources/:identifier", &["DELETE"], |ctx| {
				boxed(endpoints::delete_resource_endpoint(ctx))
			})
		},
		Endpoint {
			server_only: true,
			..Endpoint::new("adminLinkClientResource", "/admin/oauth2/resources/:identifier/clients/:client_id", &["POST"], |ctx| {
				boxed(endpoints::link_client_resource_endpoint(ctx))
			})
		},
		Endpoint {
			server_only: true,
			..Endpoint::new("adminUnlinkClientResource", "/admin/oauth2/resources/:identifier/clients/:client_id", &["DELETE"], |ctx| {
				boxed(endpoints::unlink_client_resource_endpoint(ctx))
			})
		},
	]
}
