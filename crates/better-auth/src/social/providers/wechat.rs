//! WeChat, `social-providers/wechat.ts` upstream.
//!
//! WeChat's token exchange is a GET with `appid`/`secret` query parameters and
//! its tokens carry `openid`/`unionid`, so none of the shared OAuth helpers
//! apply.

use serde_json::{Value, json};

use super::{field, or, placeholder_email, redirect, set_param, url_with_params};
use crate::error::{Error, Result};
use crate::http_client::{FetchRequest, FetchResult, SharedHttp};
use crate::oauth2::{self, Tokens};
use crate::runtime;
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, ProviderOptions, UserInfo, UserInfoInput, user_map};
use crate::time;

pub struct WeChat(pub Base);

impl WeChat {
	/// `options.clientId` as JS prints it.
	fn app_id(&self) -> String {
		super::js_str(&self.0.options.client_id)
	}

	/// The GET to a WeChat token endpoint, as the token data or the error text
	/// upstream throws.
	async fn token_data(&self, request: FetchRequest, failure: &str) -> Result<Value> {
		let result = self.0.http.fetch(request).await?;
		let (data, error_message) = match &result {
			FetchResult::Data(d) => (Some(d), None),
			FetchResult::Error { .. } | FetchResult::Redirect { .. } => {
				(None, result.error_json().and_then(|e| e.get("message").and_then(Value::as_str).map(String::from)))
			}
		};
		let errcode = data.and_then(|d| d.get("errcode")).is_some_and(super::truthy);
		match data {
			Some(d) if !errcode => Ok(d.clone()),
			_ => {
				let errmsg = data.and_then(|d| d.get("errmsg").and_then(Value::as_str)).filter(|s| !s.is_empty()).map(String::from);
				let message = errmsg.or(error_message.filter(|s| !s.is_empty())).unwrap_or_else(|| "Unknown error".into());
				Err(Error::internal(format!("{failure}: {message}")))
			}
		}
	}

	/// The tokens WeChat returns, without `openid`/`unionid`.
	fn tokens(&self, data: &Value) -> Result<Tokens> {
		let Some(scope) = data.get("scope").and_then(Value::as_str) else {
			return Err(Error::internal("Cannot read properties of undefined (reading 'split')"));
		};
		let expires_in = data.get("expires_in").and_then(Value::as_f64).unwrap_or(0.0);
		Ok(Tokens {
			token_type: Some("Bearer".into()),
			access_token: data.get("access_token").and_then(Value::as_str).map(String::from),
			refresh_token: data.get("refresh_token").and_then(Value::as_str).map(String::from),
			access_token_expires_at: Some(time::iso(runtime::from_ms(runtime::now_ms() + (expires_in * 1000.0) as i64))),
			scopes: scope.split(',').map(String::from).collect(),
			..Default::default()
		})
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for WeChat {
	fn id(&self) -> &str {
		"wechat"
	}
	fn name(&self) -> &str {
		"WeChat"
	}
	fn options(&self) -> &ProviderOptions {
		&self.0.options
	}
	fn http(&self) -> &SharedHttp {
		&self.0.http
	}

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let scopes = self.0.scopes(&["snsapi_login"], &req.scopes);
		// WeChat uses `appid` instead of `client_id` and requires a
		// `#wechat_redirect` fragment, so the URL is built by hand.
		let mut params: Vec<(String, String)> = vec![];
		set_param(&mut params, "scope", &scopes.join(","));
		set_param(&mut params, "response_type", "code");
		set_param(&mut params, "appid", &self.app_id());
		set_param(&mut params, "redirect_uri", &redirect(&self.0, &req.redirect_uri));
		set_param(&mut params, "state", &req.state);
		set_param(&mut params, "lang", self.0.options.str("lang").unwrap_or("cn"));
		for (k, v) in &req.additional_params {
			if oauth2::RESERVED_AUTHORIZATION_PARAMS.contains(&k.as_str()) || k == "appid" {
				continue;
			}
			set_param(&mut params, k, v);
		}
		let mut url = url_with_params("https://open.weixin.qq.com/connect/qrconnect", &params)?;
		url.set_fragment(Some("wechat_redirect"));
		Ok(url)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		let o = &self.0.options;
		let app_id = self.app_id();
		let mut query = vec![("appid", app_id.as_str())];
		if let Some(secret) = o.client_secret.as_deref() {
			query.push(("secret", secret));
		}
		query.extend([("code", req.code.as_str()), ("grant_type", "authorization_code")]);
		let request = FetchRequest::get("https://api.weixin.qq.com/sns/oauth2/access_token").query(&query);
		let data = self.token_data(request, "Failed to validate authorization code").await?;
		let mut tokens = self.tokens(&data)?;
		// WeChat requires `openid` for the userinfo endpoint, which is returned
		// alongside the access token.
		for key in ["openid", "unionid"] {
			if let Some(v) = data.get(key).filter(|v| !v.is_null()) {
				tokens.extra.insert(key.into(), v.clone());
			}
		}
		Ok(Some(tokens))
	}

	fn can_refresh(&self) -> bool {
		true
	}
	async fn refresh_access_token(&self, refresh_token: &str, _ctx: &Value) -> Result<Tokens> {
		if let Some(f) = &self.0.options.refresh_access_token {
			return Ok(Tokens::from_json(&f.call(vec![json!(refresh_token)]).await?));
		}
		let app_id = self.app_id();
		let request = FetchRequest::get("https://api.weixin.qq.com/sns/oauth2/refresh_token").query(&[
			("appid", app_id.as_str()),
			("grant_type", "refresh_token"),
			("refresh_token", refresh_token),
		]);
		let data = self.token_data(request, "Failed to refresh access token").await?;
		self.tokens(&data)
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		let openid = tokens.extra.get("openid").cloned().filter(super::truthy);
		let Some(openid) = openid else { return Ok(None) };
		let query = crate::url::form_urlencode(&[
			("access_token", tokens.access_token.as_deref().unwrap_or("")),
			("openid", super::js_str(&openid).as_str()),
			("lang", "zh_CN"),
		]);
		let url = format!("https://api.weixin.qq.com/sns/userinfo?{query}");
		let Some(profile) = self.0.get_json(&url, &[]).await?.filter(|p| !p.get("errcode").is_some_and(super::truthy)) else {
			return Ok(None);
		};
		let user_id = or(&[field(&profile, "unionid"), field(&profile, "openid"), openid]);
		let email = match field(&profile, "email") {
			Value::String(e) if !e.is_empty() => json!(e),
			_ => json!(placeholder_email(&user_id, "wechat")?),
		};
		let user = user_map(&[
			("name", field(&profile, "nickname")),
			("email", email),
			("image", field(&profile, "headimgurl")),
			("emailVerified", json!(false)),
		]);
		self.0.user_info(user, profile).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(or(&[field(profile, "unionid"), field(profile, "openid")]))
	}
}
