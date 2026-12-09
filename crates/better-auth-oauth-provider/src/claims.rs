//! Who owns which token claim: the access token claim set
//! (`claims.ts` upstream) and the ID token claims the provider keeps for
//! itself (`authentication-context.ts`).

use better_auth::Result;
use better_auth::api::Ctx;
use better_auth::db::Record;
use serde_json::{Map, Value, json};

use crate::OAuthProvider;
use crate::extensions::{ClaimInput, ClaimTarget, collect_extension_claims};

/// The access token claims only the authorization server sets (RFC 9068
/// §2.2, and `cnf`, the token's binding).
const RESERVED_ACCESS_TOKEN_CLAIMS: [&str; 12] = ["iss", "sub", "aud", "exp", "iat", "jti", "client_id", "scope", "auth_time", "acr", "amr", "cnf"];

/// The ID token claims only the provider sets: identity, lifetime, nonce,
/// session, authentication context and the token-binding hashes.
const RESERVED_ID_TOKEN_CLAIMS: [&str; 16] =
	["iss", "sub", "aud", "exp", "nbf", "iat", "jti", "auth_time", "nonce", "acr", "amr", "azp", "sid", "at_hash", "c_hash", "s_hash"];

/// `claims` without the `reserved` names, warning about each it drops: an
/// attempt to override them matters more than log noise.
fn strip_reserved(claims: Map<String, Value>, reserved: &[&str], token: &str) -> Map<String, Value> {
	let mut stripped = vec![];
	let mut safe = Map::new();
	for (key, value) in claims {
		if reserved.contains(&key.as_str()) {
			stripped.push(key);
		} else {
			safe.insert(key, value);
		}
	}
	if !stripped.is_empty() {
		better_auth::logger::Logger::default()
			.warn(&format!("oauth-provider: stripped reserved {token} claim name(s): {}. The AS owns these claim values.", stripped.join(", ")));
	}
	safe
}

/// `stripReservedIdTokenClaims`.
pub fn strip_reserved_id_token_claims(claims: Option<Map<String, Value>>) -> Map<String, Value> {
	strip_reserved(claims.unwrap_or_default(), &RESERVED_ID_TOKEN_CLAIMS, "id-token")
}

/// What [`resolve_access_token_claims`] derives from: all of it is kept
/// with the token, so issuance and introspection derive the same claims.
pub struct AccessTokenClaimsInput<'a> {
	pub user: Option<&'a Record>,
	pub client: &'a Record,
	pub scopes: &'a [String],
	pub resources: Option<&'a [String]>,
	pub reference_id: Option<&'a str>,
	pub metadata: Option<&'a Map<String, Value>>,
	/// `None` at introspection: the stored token does not keep its grant.
	pub grant_type: Option<&'a str>,
	pub session_id: Option<&'a str>,
	/// A grant handler's `accessTokenClaims`, at issuance only.
	pub per_request: Option<&'a Map<String, Value>>,
	/// The resources' `customClaims`, as stored.
	pub resource_claims: &'a Map<String, Value>,
}

/// `resolveAccessTokenClaims`: the claims an access token carries besides
/// the ones the server stamps. Later sources win: extensions, then the
/// grant's per-request claims, then `customAccessTokenClaims`, then the
/// resources'. Reserved names go, whoever set them.
pub async fn resolve_access_token_claims(ctx: &mut Ctx, provider: &OAuthProvider, input: AccessTokenClaimsInput<'_>) -> Result<Map<String, Value>> {
	let claim_input = ClaimInput {
		user: input.user,
		client: input.client,
		scopes: input.scopes,
		grant_type: input.grant_type,
		reference_id: input.reference_id,
		session_id: input.session_id,
		resources: input.resources,
		metadata: input.metadata,
	};
	let mut claims = collect_extension_claims(ctx, provider, ClaimTarget::AccessToken(&claim_input)).await?;
	claims.extend(input.per_request.cloned().unwrap_or_default());
	if let Some(custom) = &provider.options().custom_access_token_claims {
		let arg = json!({
			"user": input.user,
			"scopes": input.scopes,
			"resources": input.resources,
			"referenceId": input.reference_id,
			"metadata": input.metadata,
		});
		claims.extend(custom.call(vec![arg]).await?.as_object().cloned().unwrap_or_default());
	}
	claims.extend(input.resource_claims.clone());
	Ok(strip_reserved(claims, &RESERVED_ACCESS_TOKEN_CLAIMS, "access-token"))
}

/// `pickClaims`: the claims with a value, without the keys `base` already
/// has. Extensions only add claims; the operator's own claims callbacks,
/// called without `base`, may replace the provider's.
pub fn pick_claims(claims: &Map<String, Value>, base: Option<&Map<String, Value>>) -> Map<String, Value> {
	claims.iter().filter(|(key, _)| base.is_none_or(|b| !b.contains_key(*key))).map(|(k, v)| (k.clone(), v.clone())).collect()
}
