//! Dropbox, `social-providers/dropbox.ts` upstream.

use serde_json::{Value, json};

use super::group_a_util::{self as util, identity};
use crate::error::Result;
use crate::http_client::{FetchRequest, FetchResult};
use crate::oauth2::{self, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, UserInfo, UserInfoInput, user_map};

const TOKEN_ENDPOINT: &str = "https://api.dropboxapi.com/oauth2/token";

pub struct Dropbox(pub Base);

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Dropbox {
	identity!("dropbox", "Dropbox");

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let scopes = self.0.scopes(&["account_info.read"], &req.scopes);
		let access_type: Vec<(String, String)> =
			self.0.options.str("accessType").map(|t| ("token_access_type".to_string(), t.to_string())).into_iter().collect();
		let mut u = util::auth_url(&self.0, "https://www.dropbox.com/oauth2/authorize", &req, scopes);
		u.code_verifier = Some(&req.code_verifier);
		u.additional_params = util::merge_params(access_type, &req.additional_params);
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		util::exchange(&self.0, &self.0.token_call(TOKEN_ENDPOINT), &req, true).await
	}

	fn can_refresh(&self) -> bool {
		true
	}
	async fn refresh_access_token(&self, refresh_token: &str) -> Result<Tokens> {
		self.0.refresh(TOKEN_ENDPOINT, refresh_token).await
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		let request = FetchRequest {
			method: "POST".into(),
			url: "https://api.dropboxapi.com/2/users/get_current_account".into(),
			query: vec![],
			headers: vec![],
			body: None,
			refuse_redirects: false,
			plain_fetch: false,
		}
		.header("authorization", util::bearer(tokens));
		let FetchResult::Data(profile) = self.0.http.fetch(request).await? else { return Ok(None) };
		let verified = profile.get("email_verified").is_some_and(util::truthy);
		let user = user_map(&[
			("name", profile.get("name").map(|n| util::field(n, "display_name")).unwrap_or(Value::Null)),
			("email", util::field(&profile, "email")),
			("emailVerified", json!(verified)),
			("image", util::field(&profile, "profile_photo_url")),
		]);
		self.0.user_info(user, profile).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(util::field(profile, "account_id"))
	}
}
