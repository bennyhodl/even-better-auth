//! TikTok, `social-providers/tiktok.ts` upstream.

use serde_json::{Value, json};

use super::{bearer, field, or, placeholder_email, redirect, set_param, url_with_params};
use crate::error::{Error, Result};
use crate::http_client::{FetchResult, HttpClient};
use crate::oauth2::{self, TokenRequest, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, ProviderOptions, UserInfo, UserInfoInput, user_map};

const TOKEN_ENDPOINT: &str = "https://open.tiktokapis.com/v2/oauth/token/";

pub struct Tiktok(pub Base);

impl Tiktok {
	/// `options.clientKey`; a missing key prints as `undefined`, as in JS.
	fn client_key(&self) -> &str {
		self.0.options.client_key.as_deref().unwrap_or("undefined")
	}

	/// The `custom` token endpoint auth: `client_key` and `client_secret` go in
	/// the body, with no `client_id` and no Authorization header.
	fn token_request(&self, mut body: Vec<(String, String)>) -> TokenRequest {
		set_param(&mut body, "client_key", self.client_key());
		set_param(&mut body, "client_secret", self.0.options.client_secret.as_deref().unwrap_or("undefined"));
		TokenRequest {
			body,
			headers: vec![
				("content-type".into(), "application/x-www-form-urlencoded".into()),
				("accept".into(), "application/json".into()),
			],
		}
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Tiktok {
	fn id(&self) -> &str {
		"tiktok"
	}
	fn name(&self) -> &str {
		"TikTok"
	}
	fn options(&self) -> &ProviderOptions {
		&self.0.options
	}
	fn http(&self) -> &dyn HttpClient {
		self.0.http.as_ref()
	}

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let scopes = self.0.scopes(&["user.info.profile"], &req.scopes);
		// TikTok uses `client_key` instead of `client_id`, so the shared
		// authorization URL helper does not apply.
		let mut params: Vec<(String, String)> = vec![];
		set_param(&mut params, "scope", &scopes.join(","));
		set_param(&mut params, "response_type", "code");
		set_param(&mut params, "client_key", self.client_key());
		set_param(&mut params, "redirect_uri", &redirect(&self.0, &req.redirect_uri));
		set_param(&mut params, "state", &req.state);
		for (k, v) in &req.additional_params {
			if oauth2::RESERVED_AUTHORIZATION_PARAMS.contains(&k.as_str()) || k == "client_key" {
				continue;
			}
			set_param(&mut params, k, v);
		}
		url_with_params("https://www.tiktok.com/v2/auth/authorize", &params)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		let mut body = vec![];
		set_param(&mut body, "grant_type", "authorization_code");
		set_param(&mut body, "code", &req.code);
		if let Some(v) = req.code_verifier.as_deref().filter(|s| !s.is_empty()) {
			set_param(&mut body, "code_verifier", v);
		}
		set_param(&mut body, "redirect_uri", &redirect(&self.0, &req.redirect_uri));
		match oauth2::post_token(self.0.http.as_ref(), TOKEN_ENDPOINT, self.token_request(body)).await? {
			FetchResult::Data(d) => Ok(Some(oauth2::get_oauth2_tokens(&d))),
			e => Err(oauth2::fetch_error(&e)),
		}
	}

	fn can_refresh(&self) -> bool {
		true
	}
	async fn refresh_access_token(&self, refresh_token: &str) -> Result<Tokens> {
		if let Some(f) = &self.0.options.refresh_access_token {
			return Ok(Tokens::from_json(&f.call(vec![json!(refresh_token)]).await?));
		}
		let mut body = vec![];
		set_param(&mut body, "grant_type", "refresh_token");
		set_param(&mut body, "refresh_token", refresh_token);
		let data = match oauth2::post_token(self.0.http.as_ref(), TOKEN_ENDPOINT, self.token_request(body)).await? {
			FetchResult::Data(d) => d,
			e => return Err(oauth2::fetch_error(&e)),
		};
		// A response without an access token is not a successful one.
		if data.get("access_token").and_then(Value::as_str).is_none_or(str::is_empty) {
			return Err(Error::thrown(data));
		}
		Ok(Tokens { raw: None, ..oauth2::get_oauth2_tokens(&data) })
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		let url = format!("https://open.tiktokapis.com/v2/user/info/?fields={}", ["open_id", "avatar_large_url", "display_name", "username"].join(","));
		let headers = [("authorization", bearer(tokens))];
		let Some(profile) = self.0.get_json(&url, &headers).await? else { return Ok(None) };
		let Some(tt_user) = profile.pointer("/data/user") else {
			return Err(Error::internal("Cannot read properties of undefined (reading 'user')"));
		};
		let email = match field(tt_user, "email") {
			Value::String(e) if !e.is_empty() => json!(e),
			_ => json!(placeholder_email(&field(tt_user, "open_id"), "tiktok")?),
		};
		// Upstream does not apply `mapProfileToUser` for TikTok.
		let user = user_map(&[
			("email", email),
			("name", or(&[field(tt_user, "display_name"), field(tt_user, "username"), json!("")])),
			("image", field(tt_user, "avatar_large_url")),
			("emailVerified", json!(false)),
		]);
		Ok(Some(UserInfo { user, data: profile }))
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(profile.pointer("/data/user/open_id").cloned().unwrap_or(Value::Null))
	}
}
