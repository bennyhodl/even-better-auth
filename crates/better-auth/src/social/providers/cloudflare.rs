//! Cloudflare, `social-providers/cloudflare.ts` upstream.

use serde_json::{Value, json};

use super::group_a_util::{self as util, identity};
use crate::error::Result;
use crate::http_client::{FetchRequest, FetchResult};
use crate::logger::Level;
use crate::oauth2::{self, TokenEndpointAuth, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, UserInfo, UserInfoInput, user_map};

const AUTHORIZATION_ENDPOINT: &str = "https://dash.cloudflare.com/oauth2/auth";
const TOKEN_ENDPOINT: &str = "https://dash.cloudflare.com/oauth2/token";
const USER_ENDPOINT: &str = "https://api.cloudflare.com/client/v4/user";

pub struct Cloudflare(pub Base);

impl Cloudflare {
	/// `getTokenEndpointAuth`.
	fn token_auth(&self) -> TokenEndpointAuth {
		let o = &self.0.options;
		if o.token_endpoint_auth.is_some() {
			return o.token_auth();
		}
		let secret = o.client_secret.as_deref().is_some_and(|s| !s.is_empty());
		match o.str("tokenEndpointAuthMethod").unwrap_or(if secret { "client_secret_basic" } else { "none" }) {
			"client_secret_post" => TokenEndpointAuth::Post,
			"none" => TokenEndpointAuth::None,
			_ => TokenEndpointAuth::Basic,
		}
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Cloudflare {
	identity!("cloudflare", "Cloudflare");

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let mut scopes: Vec<String> = vec![];
		for s in self.0.scopes(&["user-details.read"], &req.scopes) {
			if !scopes.contains(&s) {
				scopes.push(s);
			}
		}
		let mut u = util::auth_url(&self.0, AUTHORIZATION_ENDPOINT, &req, scopes);
		u.code_verifier = Some(&req.code_verifier);
		u.additional_params = vec![];
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		let mut call = self.0.token_call(TOKEN_ENDPOINT);
		call.auth = self.token_auth();
		util::exchange(&self.0, &call, &req, true).await
	}

	fn can_refresh(&self) -> bool {
		true
	}
	async fn refresh_access_token(&self, refresh_token: &str, _ctx: &Value) -> Result<Tokens> {
		util::refresh_with(&self.0, TOKEN_ENDPOINT, refresh_token, self.token_auth(), vec![]).await
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		let res = self.0.http.fetch(FetchRequest::get(USER_ENDPOINT).header("authorization", util::bearer(tokens)).follow_redirects()).await?;
		let (data, error) = match res {
			FetchResult::Data(d) => (Some(d), None),
			e => (None, e.error_json()),
		};
		let result = data.as_ref().filter(|d| d.get("success") == Some(&Value::Bool(true))).and_then(|d| d.get("result")).filter(|r| util::truthy(r));
		let Some(profile) = result.cloned() else {
			let detail = error.or_else(|| data.as_ref().and_then(|d| d.get("errors").cloned()));
			self.0.logger.log(Level::Error, "Failed to fetch user info from Cloudflare:", detail.into_iter().collect());
			return Ok(None);
		};
		let joined = ["first_name", "last_name"].iter().filter_map(|k| util::truthy_str(profile.get(k))).collect::<Vec<_>>().join(" ");
		let name = if joined.is_empty() { util::field(&profile, "email") } else { json!(joined) };
		// Cloudflare does not expose email verification status.
		let user = user_map(&[("name", name), ("email", util::field(&profile, "email")), ("emailVerified", json!(false))]);
		self.0.user_info(user, profile).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(util::field(profile, "id"))
	}
}
