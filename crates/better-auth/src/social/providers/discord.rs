//! Discord, `social-providers/discord.ts` upstream.

use serde_json::{Value, json};

use super::group_a_util::{self as util, identity};
use crate::error::{Error, Result};
use crate::oauth2::{self, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, UserInfo, UserInfoInput, user_map};

const TOKEN_ENDPOINT: &str = "https://discord.com/api/oauth2/token";

pub struct Discord(pub Base);

/// `parseInt(s)` for the digit prefix of `s`.
fn parse_int(s: &str) -> Option<i64> {
	let s = s.trim_start();
	let (negative, rest) = match s.strip_prefix('-') {
		Some(r) => (true, r),
		None => (false, s.strip_prefix('+').unwrap_or(s)),
	};
	let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
	let n: i64 = digits.parse().ok()?;
	Some(if negative { -n } else { n })
}

/// The index of the default avatar Discord shows for a user without one.
fn default_avatar_number(profile: &Value) -> Result<String> {
	match profile.get("discriminator") {
		Some(Value::String(d)) if d == "0" => {
			let id: u64 = util::first_str(profile, &["id"]).parse().map_err(|_| Error::internal("Cannot convert the user id to a BigInt"))?;
			Ok(((id >> 22) % 6).to_string())
		}
		other => {
			let d = match other {
				Some(Value::String(s)) => s.clone(),
				Some(Value::Number(n)) => n.to_string(),
				_ => String::new(),
			};
			Ok(parse_int(&d).map(|n| (n % 5).to_string()).unwrap_or_else(|| "NaN".into()))
		}
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Discord {
	identity!("discord", "Discord");

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let o = &self.0.options;
		// Requested scopes come before the configured ones here.
		let mut scopes: Vec<String> = if o.disable_default_scope { vec![] } else { vec!["identify".into(), "email".into()] };
		scopes.extend(req.scopes.iter().cloned());
		scopes.extend(o.scope.iter().cloned());
		let mut base_params: Vec<(String, String)> = vec![];
		if scopes.iter().any(|s| s == "bot")
			&& let Some(permissions) = o.extra.get("permissions").filter(|v| !v.is_null())
		{
			let permissions = match permissions {
				Value::String(s) => s.clone(),
				other => other.to_string(),
			};
			base_params.push(("permissions".into(), permissions));
		}
		let mut u = util::auth_url(&self.0, "https://discord.com/api/oauth2/authorize", &req, scopes);
		u.prompt = Some(o.prompt.as_deref().filter(|p| !p.is_empty()).unwrap_or("none"));
		u.additional_params = util::merge_params(base_params, &req.additional_params);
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
		let Some(mut profile) = self.0.get_json("https://discord.com/api/users/@me", &[("authorization", util::bearer(tokens))]).await? else {
			return Ok(None);
		};
		let image_url = match profile.get("avatar") {
			Some(Value::Null) => format!("https://cdn.discordapp.com/embed/avatars/{}.png", default_avatar_number(&profile)?),
			Some(Value::String(avatar)) => {
				let format = if avatar.starts_with("a_") { "gif" } else { "png" };
				format!("https://cdn.discordapp.com/avatars/{}/{avatar}.{format}", util::first_str(&profile, &["id"]))
			}
			_ => return Err(Error::internal("Cannot read properties of undefined (reading 'startsWith')")),
		};
		profile["image_url"] = json!(image_url);
		let user = user_map(&[
			("name", json!(util::first_str(&profile, &["global_name", "username"]))),
			("email", util::field(&profile, "email")),
			("emailVerified", util::field(&profile, "verified")),
			("image", json!(image_url)),
		]);
		self.0.user_info(user, profile).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(util::field(profile, "id"))
	}
}
