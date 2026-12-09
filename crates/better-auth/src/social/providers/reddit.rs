//! Reddit, `social-providers/reddit.ts` upstream.

use serde_json::{Value, json};

use super::{bearer, field, map_profile, nullish, placeholder_email, refresh, token_call, truthy};
use crate::error::Result;
use crate::http_client::SharedHttp;
use crate::oauth2::{self, TokenEndpointAuth, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, ProviderOptions, UserInfo, UserInfoInput, user_map};

const TOKEN_ENDPOINT: &str = "https://www.reddit.com/api/v1/access_token";

pub struct Reddit(pub Base);

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Reddit {
	fn id(&self) -> &str {
		"reddit"
	}
	fn name(&self) -> &str {
		"Reddit"
	}
	fn options(&self) -> &ProviderOptions {
		&self.0.options
	}
	fn http(&self) -> &SharedHttp {
		&self.0.http
	}

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let scopes = self.0.scopes(&["identity"], &req.scopes);
		let mut u = super::auth_url(&self.0, "https://www.reddit.com/api/v1/authorize", &req, scopes);
		u.duration = self.0.options.str("duration");
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		let mut call = token_call(&self.0, TOKEN_ENDPOINT, TokenEndpointAuth::Basic, false);
		call.headers = vec![("accept".into(), "text/plain".into()), ("user-agent".into(), "better-auth".into())];
		let redirect = super::redirect(&self.0, &req.redirect_uri);
		oauth2::validate_authorization_code(self.0.http.as_ref(), &call, &req.code, None, &redirect, None).await.map(Some)
	}

	fn can_refresh(&self) -> bool {
		true
	}
	async fn refresh_access_token(&self, refresh_token: &str, _ctx: &Value) -> Result<Tokens> {
		refresh(&self.0, TOKEN_ENDPOINT, TokenEndpointAuth::Basic, refresh_token).await
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		let headers = [("authorization", bearer(tokens)), ("user-agent", "better-auth".to_string())];
		let Some(profile) = self.0.get_json("https://oauth.reddit.com/api/v1/me", &headers).await? else { return Ok(None) };
		let mapped = map_profile(&self.0, &profile).await?;
		// Reddit's identity scope does not return an email. Synthesize a stable,
		// non-routable placeholder keyed to the Reddit id; `mapProfileToUser`
		// can override it.
		let email = match mapped.get("email").filter(|v| truthy(v)) {
			Some(e) => e.clone(),
			None => json!(placeholder_email(&field(&profile, "id"), "reddit")?),
		};
		let verified = nullish(&[mapped.get("emailVerified").cloned().unwrap_or(Value::Null), json!(false)]);
		let image = profile.get("icon_img").and_then(Value::as_str).map(|s| json!(s.split('?').next().unwrap_or_default()));
		let mut user = user_map(&[("name", field(&profile, "name")), ("image", image.unwrap_or(Value::Null))]);
		user.extend(mapped);
		user.insert("email".into(), email);
		user.insert("emailVerified".into(), verified);
		Ok(Some(UserInfo { user, data: profile }))
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(field(profile, "id"))
	}
}
