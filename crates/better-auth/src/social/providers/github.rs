//! GitHub, `social-providers/github.ts` upstream.

use serde_json::{Value, json};

use super::super::{AuthorizationRequest, Base, CodeExchange, Provider, ProviderOptions, UserInfo, UserInfoInput, user_map};
use crate::error::Result;
use crate::http_client::{Body, FetchRequest, FetchResult, HttpClient};
use crate::oauth2::{self, Tokens};

const TOKEN_ENDPOINT: &str = "https://github.com/login/oauth/access_token";

pub struct Github(pub Base);

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Github {
	fn id(&self) -> &str {
		"github"
	}
	fn name(&self) -> &str {
		"GitHub"
	}
	fn options(&self) -> &ProviderOptions {
		&self.0.options
	}
	fn http(&self) -> &dyn HttpClient {
		self.0.http.as_ref()
	}

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let scopes = self.0.scopes(&["read:user", "user:email"], &req.scopes);
		oauth2::create_authorization_url(self.0.auth_url("https://github.com/login/oauth/authorize", &req, scopes))
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		let call = self.0.token_call(TOKEN_ENDPOINT);
		let request =
			oauth2::authorization_code_request(&call, &req.code, req.code_verifier.as_deref(), &req.redirect_uri, None).await?;
		let res = self
			.0
			.http
			.fetch(FetchRequest {
				method: "POST".into(),
				url: TOKEN_ENDPOINT.into(),
				query: vec![],
				headers: request.headers,
				body: Some(Body::Form(request.body)),
				refuse_redirects: true,
				plain_fetch: false,
			})
			.await?;
		match res {
			FetchResult::Data(d) if d.get("error").is_none() => Ok(Some(oauth2::get_oauth2_tokens(&d))),
			FetchResult::Data(d) => {
				self.0.logger.log(crate::logger::Level::Error, "GitHub OAuth token exchange failed:", vec![d]);
				Ok(None)
			}
			e => {
				self.0.logger.log(crate::logger::Level::Error, "GitHub OAuth token exchange failed:", vec![e.error_json().unwrap_or_default()]);
				Ok(None)
			}
		}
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
		let bearer = format!("Bearer {}", tokens.access_token.clone().unwrap_or_default());
		let headers = [("user-agent", "better-auth".to_string()), ("authorization", bearer)];
		let Some(mut profile) = self.0.get_json("https://api.github.com/user", &headers).await? else { return Ok(None) };
		let emails = self.0.get_json("https://api.github.com/user/emails", &headers).await?;
		let emails = emails.as_ref().and_then(Value::as_array);
		let has_email = profile.get("email").and_then(Value::as_str).is_some_and(|e| !e.is_empty());
		if !has_email && let Some(list) = emails {
			let pick = list.iter().find(|e| e.get("primary") == Some(&Value::Bool(true))).or_else(|| list.first());
			profile["email"] = pick.and_then(|e| e.get("email")).cloned().unwrap_or(Value::Null);
		}
		let email = profile.get("email").cloned().unwrap_or(Value::Null);
		let verified = emails
			.and_then(|l| l.iter().find(|e| e.get("email") == Some(&email)))
			.and_then(|e| e.get("verified"))
			.and_then(Value::as_bool)
			.unwrap_or(false);
		let s = |k: &str| profile.get(k).and_then(Value::as_str).filter(|s| !s.is_empty());
		let name = s("name").or_else(|| s("login")).unwrap_or("").to_string();
		let mut user = user_map(&[("name", json!(name)), ("email", email)]);
		user.insert("image".into(), profile.get("avatar_url").cloned().unwrap_or(Value::Null));
		user.retain(|k, v| k != "image" || !v.is_null());
		user.insert("emailVerified".into(), json!(verified));
		self.0.user_info(user, profile).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(profile.get("id").cloned().unwrap_or(Value::Null))
	}
}
