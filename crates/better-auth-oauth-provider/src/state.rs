//! What the provider keeps for the rest of a request: the authorization
//! query being worked on (`oAuthState` upstream), and how a resumed
//! authorization runs (`authorizeSettings`).

use better_auth::api::Ctx;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const STATE_KEY: &str = "oauth-provider";
const SETTINGS_KEY: &str = "oauth-provider.authorize";

/// `oAuthState`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuthRequestState {
	/// The authorization query, without its signature fields.
	pub query: Option<String>,
	/// When the query the request carries was signed, in ms.
	pub signed_query_issued_at: Option<i64>,
	/// The session the signed query says the post-login gate was cleared
	/// for.
	pub post_login_cleared_for_session: Option<String>,
}

impl OAuthRequestState {
	pub fn get(ctx: &Ctx) -> Option<OAuthRequestState> {
		ctx.request_state.get(STATE_KEY).and_then(|v| serde_json::from_value(v.clone()).ok())
	}

	pub fn set(self, ctx: &mut Ctx) {
		ctx.request_state.insert(STATE_KEY.into(), serde_json::to_value(self).unwrap_or(Value::Null));
	}
}

/// `AuthorizeEndpointSettings`: how `/oauth2/authorize` runs. A request to
/// the endpoint itself has `is_authorize`; a resumed authorization (after
/// login, consent, account selection) sets its own.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizeSettings {
	pub is_authorize: bool,
	/// The post-login gate was cleared for this session.
	pub post_login: bool,
	pub is_post_login_continuation: bool,
}

impl AuthorizeSettings {
	pub fn get(ctx: &Ctx) -> AuthorizeSettings {
		ctx.request_state
			.get(SETTINGS_KEY)
			.and_then(|v| serde_json::from_value(v.clone()).ok())
			.unwrap_or(AuthorizeSettings { is_authorize: true, ..Default::default() })
	}

	pub fn set(self, ctx: &mut Ctx) {
		ctx.request_state.insert(SETTINGS_KEY.into(), serde_json::to_value(self).unwrap_or(Value::Null));
	}
}
