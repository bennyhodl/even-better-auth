//! LINE, `social-providers/line.ts` upstream.
//!
//! Gap: upstream's `idToken.verify` (POST to LINE's `/verify` endpoint) has no
//! counterpart in `IdTokenConfig`, which only describes JWKS verification, so
//! `id_token()` is not implemented and ID token sign-in is unavailable.

use serde_json::{Value, json};

use super::group_a_util::{self as util, identity};
use crate::error::Result;
use crate::oauth2::{self, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, UserInfo, UserInfoInput, user_map};

const TOKEN_ENDPOINT: &str = "https://api.line.me/oauth2/v2.1/token";
const USERINFO_ENDPOINT: &str = "https://api.line.me/oauth2/v2.1/userinfo";

pub struct Line(pub Base);

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Line {
	identity!("line", "LINE");

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let scopes = self.0.scopes(&["openid", "profile", "email"], &req.scopes);
		let mut u = util::auth_url(&self.0, "https://access.line.me/oauth2/v2.1/authorize", &req, scopes);
		u.code_verifier = Some(&req.code_verifier);
		u.login_hint = req.login_hint.as_deref();
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		util::exchange(&self.0, &self.0.token_call(TOKEN_ENDPOINT), &req, true).await
	}

	fn can_refresh(&self) -> bool {
		true
	}
	async fn refresh_access_token(&self, refresh_token: &str, _ctx: &Value) -> Result<Tokens> {
		self.0.refresh(TOKEN_ENDPOINT, refresh_token).await
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		// Prefer the ID token; a token that does not decode falls back to the endpoint.
		let from_id_token = tokens.id_token.as_deref().filter(|t| !t.is_empty()).and_then(oauth2::decode_jwt).map(Value::Object);
		let profile = match from_id_token {
			Some(p) => Some(p),
			None => self.0.get_json(USERINFO_ENDPOINT, &[("authorization", util::bearer(tokens))]).await?.filter(util::truthy),
		};
		let Some(profile) = profile else { return Ok(None) };
		// LINE does not expose email verification status.
		let user = user_map(&[
			("name", json!(util::first_str(&profile, &["name"]))),
			("email", util::field(&profile, "email")),
			("image", util::field(&profile, "picture")),
			("emailVerified", json!(false)),
		]);
		self.0.user_info(user, profile).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(util::field(profile, "sub"))
	}
}
