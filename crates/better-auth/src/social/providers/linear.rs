//! Linear, `social-providers/linear.ts` upstream.

use serde_json::{Value, json};

use super::group_a_util::{self as util, identity};
use crate::error::Result;
use crate::http_client::{Body, FetchRequest, FetchResult};
use crate::oauth2::{self, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, UserInfo, UserInfoInput, user_map};

const TOKEN_ENDPOINT: &str = "https://api.linear.app/oauth/token";

/// The query exactly as upstream's template literal spells it, tabs included.
const VIEWER_QUERY: &str = "\n\t\t\t\t\t\t\tquery {\n\t\t\t\t\t\t\t\tviewer {\n\t\t\t\t\t\t\t\t\tid\n\t\t\t\t\t\t\t\t\tname\n\t\t\t\t\t\t\t\t\temail\n\t\t\t\t\t\t\t\t\tavatarUrl\n\t\t\t\t\t\t\t\t\tactive\n\t\t\t\t\t\t\t\t\tcreatedAt\n\t\t\t\t\t\t\t\t\tupdatedAt\n\t\t\t\t\t\t\t\t}\n\t\t\t\t\t\t\t}\n\t\t\t\t\t\t";

pub struct Linear(pub Base);

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Linear {
	identity!("linear", "Linear");

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let scopes = self.0.scopes(&["read"], &req.scopes);
		let mut u = util::auth_url(&self.0, "https://linear.app/oauth/authorize", &req, scopes);
		u.login_hint = req.login_hint.as_deref();
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		util::exchange(&self.0, &self.0.token_call(TOKEN_ENDPOINT), &req, false).await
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
		let request = FetchRequest::post("https://api.linear.app/graphql", Body::Json(json!({ "query": VIEWER_QUERY })))
			.header("content-type", "application/json")
			.header("authorization", util::bearer(tokens))
			.follow_redirects();
		let FetchResult::Data(response) = self.0.http.fetch(request).await? else { return Ok(None) };
		let Some(viewer) = response.get("data").and_then(|d| d.get("viewer")).filter(|v| util::truthy(v)).cloned() else { return Ok(None) };
		// Linear does not provide an email_verified claim; default to false.
		let user = user_map(&[
			("name", util::field(&viewer, "name")),
			("email", util::field(&viewer, "email")),
			("image", util::field(&viewer, "avatarUrl")),
			("emailVerified", json!(false)),
		]);
		self.0.user_info(user, viewer).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(util::field(profile, "id"))
	}
}
