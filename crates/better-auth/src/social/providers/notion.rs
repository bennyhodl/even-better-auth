//! Notion, `social-providers/notion.ts` upstream.

use serde_json::{Value, json};

use super::{bearer, field, or, refresh, token_call};
use crate::error::Result;
use crate::http_client::SharedHttp;
use crate::oauth2::{self, TokenEndpointAuth, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, ProviderOptions, UserInfo, UserInfoInput, user_map};

const TOKEN_ENDPOINT: &str = "https://api.notion.com/v1/oauth/token";

pub struct Notion(pub Base);

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Notion {
	fn id(&self) -> &str {
		"notion"
	}
	fn name(&self) -> &str {
		"Notion"
	}
	fn options(&self) -> &ProviderOptions {
		&self.0.options
	}
	fn http(&self) -> &SharedHttp {
		&self.0.http
	}

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let scopes = self.0.scopes(&[], &req.scopes);
		// `{ ...additionalParams, owner: "user" }`: `owner` always wins.
		let mut params = req.additional_params.clone();
		params.push(("owner".into(), "user".into()));
		let mut u = super::auth_url(&self.0, "https://api.notion.com/v1/oauth/authorize", &req, scopes);
		u.login_hint = req.login_hint.as_deref();
		u.additional_params = params;
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		let call = token_call(&self.0, TOKEN_ENDPOINT, TokenEndpointAuth::Basic, true);
		let redirect = super::redirect(&self.0, &req.redirect_uri);
		oauth2::validate_authorization_code(self.0.http.as_ref(), &call, &req.code, None, &redirect, None).await.map(Some)
	}

	fn can_refresh(&self) -> bool {
		true
	}
	async fn refresh_access_token(&self, refresh_token: &str, _ctx: &Value) -> Result<Tokens> {
		refresh(&self.0, TOKEN_ENDPOINT, TokenEndpointAuth::Default, refresh_token).await
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		let headers = [("authorization", bearer(tokens)), ("notion-version", "2022-06-28".to_string())];
		let Some(body) = self.0.get_json("https://api.notion.com/v1/users/me", &headers).await? else { return Ok(None) };
		let Some(profile) = body.pointer("/bot/owner/user").filter(|v| !v.is_null()).cloned() else { return Ok(None) };
		let mut user = user_map(&[
			("name", or(&[field(&profile, "name"), json!("")])),
			("image", field(&profile, "avatar_url")),
			("emailVerified", json!(false)),
		]);
		user.insert("email".into(), or(&[profile.pointer("/person/email").cloned().unwrap_or(Value::Null), Value::Null]));
		self.0.user_info(user, profile).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(field(profile, "id"))
	}
}
