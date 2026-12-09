//! Facebook, `social-providers/facebook.ts` upstream.

use serde_json::{Value, json};

use super::group_a_util::{self as util, identity};
use crate::error::{Error, Result};
use crate::http_client::FetchRequest;
use crate::oauth2::{self, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, IdTokenConfig, Provider, UserInfo, UserInfoInput, user_map};

const TOKEN_ENDPOINT: &str = "https://graph.facebook.com/v24.0/oauth/access_token";
const JWKS: &str = "https://limited.facebook.com/.well-known/oauth/openid/jwks/";

pub struct Facebook(pub Base);

impl Facebook {
	/// `verifyFacebookAccessToken`: the token's `user_id` when Facebook says it
	/// is valid and was issued to one of the configured apps.
	async fn verify_access_token(&self, access_token: &str) -> Result<Option<String>> {
		let o = &self.0.options;
		let (Some(primary), Some(secret)) = (o.primary_client_id(), o.client_secret.as_deref().filter(|s| !s.is_empty())) else {
			return Ok(None);
		};
		let app_access_token = format!("{primary}|{secret}");
		let request =
			FetchRequest::get("https://graph.facebook.com/debug_token").query(&[("input_token", access_token), ("access_token", &app_access_token)]);
		let res = self.0.http.fetch(request).await?;
		let Some(data) = res.data().and_then(|d| d.get("data").cloned()).filter(util::truthy) else { return Ok(None) };
		match (data.get("is_valid"), util::truthy_str(data.get("app_id")), util::truthy_str(data.get("user_id"))) {
			(Some(Value::Bool(true)), Some(app_id), Some(user_id)) if o.client_ids().iter().any(|c| c == app_id) => Ok(Some(user_id.to_string())),
			_ => Ok(None),
		}
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Facebook {
	identity!("facebook", "Facebook");

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		util::require_credentials(&self.0, "Client ID and client secret are required for Facebook. Make sure to provide them in the options.")?;
		let scopes = self.0.scopes(&["email", "public_profile"], &req.scopes);
		let config_id: Vec<(String, String)> = self.0.options.str("configId").map(|c| ("config_id".to_string(), c.to_string())).into_iter().collect();
		let mut u = util::auth_url(&self.0, "https://www.facebook.com/v24.0/dialog/oauth", &req, scopes);
		u.login_hint = req.login_hint.as_deref();
		u.additional_params = util::merge_params(config_id, &req.additional_params);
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

	fn id_token(&self) -> Option<IdTokenConfig> {
		Some(IdTokenConfig {
			jwks_url: Some(JWKS.into()),
			jwks_cache: Some(self.0.jwks_cache.clone()),
			plain_fetch: true,
			issuer: vec!["https://www.facebook.com".into()],
			audience: self.0.options.client_ids(),
			algorithms: vec!["RS256".into()],
			// Facebook also accepts an opaque Graph access token on the client
			// sign-in path; getUserInfo resolves identity through the Graph API.
			allow_opaque_token: true,
			..Default::default()
		})
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if self.0.options.get_user_info.is_some() {
			// On the client sign-in path the access token, or an opaque `idToken`,
			// reaches here unverified, so bind it to this app first.
			let opaque_id_token = tokens.id_token.as_deref().filter(|t| !t.is_empty() && t.split('.').count() != 3);
			let client_token = tokens.access_token.as_deref().filter(|t| !t.is_empty()).or(opaque_id_token);
			if let Some(t) = client_token
				&& self.verify_access_token(t).await?.is_none()
			{
				return Ok(None);
			}
			if let Some(r) = self.0.user_info_override(tokens).await {
				return r;
			}
		}

		if let Some(id_token) = tokens.id_token.as_deref().filter(|t| t.split('.').count() == 3) {
			let profile = util::decode_jwt(id_token)?;
			// Facebook ID tokens carry no email_verified claim; default to false.
			let user = user_map(&[
				("name", util::field(&profile, "name")),
				("email", util::field(&profile, "email")),
				("image", util::field(&profile, "picture")),
				("emailVerified", json!(false)),
			]);
			return self.0.user_info(user, profile).await;
		}

		// An opaque token is not app-bound at `/me`; validate this exact token
		// against the configured app before trusting the profile it returns.
		let Some(access_token) = tokens.access_token.as_deref().filter(|t| !t.is_empty()) else { return Ok(None) };
		let Some(token_user_id) = self.verify_access_token(access_token).await? else { return Ok(None) };

		let extra = self.0.options.extra.get("fields").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str);
		let fields: Vec<&str> = ["id", "name", "email", "picture"].into_iter().chain(extra).collect();
		let url = format!("https://graph.facebook.com/me?fields={}", fields.join(","));
		let Some(profile) = self.0.get_json(&url, &[("authorization", format!("Bearer {access_token}"))]).await? else { return Ok(None) };
		// Bind the validated token to the profile it returned.
		if profile.get("id").and_then(Value::as_str) != Some(token_user_id.as_str()) {
			return Ok(None);
		}
		let Some(picture) = profile.get("picture").and_then(|p| p.get("data")) else {
			return Err(Error::internal("Cannot read properties of undefined (reading 'data')"));
		};
		let verified = profile.get("email_verified").filter(|v| !v.is_null()).cloned().unwrap_or(json!(false));
		let user = user_map(&[
			("name", util::field(&profile, "name")),
			("email", util::field(&profile, "email")),
			("image", util::field(picture, "url")),
			("emailVerified", verified),
		]);
		self.0.user_info(user, profile).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(util::field(profile, if profile.get("sub").is_some() { "sub" } else { "id" }))
	}
}
