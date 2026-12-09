//! The provider registry, `socialProviders` upstream.

mod github;
mod google;
mod group_a;
mod group_b;

use std::sync::Arc;

pub(crate) use self::group_b::placeholder_email;
use super::{Base, Provider};

/// `socialProviderList`: the registered ids, in upstream's order.
pub const IDS: &[&str] = &[
	"apple",
	"atlassian",
	"cloudflare",
	"cognito",
	"discord",
	"facebook",
	"figma",
	"github",
	"microsoft",
	"google",
	"huggingface",
	"slack",
	"spotify",
	"twitch",
	"twitter",
	"dropbox",
	"kick",
	"linear",
	"linkedin",
	"gitlab",
	"tiktok",
	"reddit",
	"roblox",
	"salesforce",
	"vk",
	"zoom",
	"notion",
	"kakao",
	"naver",
	"line",
	"paybin",
	"paypal",
	"polar",
	"railway",
	"vercel",
	"wechat",
];

/// Builds the provider registered under `id`.
pub fn create(id: &str, base: Base) -> Option<Arc<dyn Provider>> {
	Some(match id {
		"github" => Arc::new(github::Github(base)),
		"google" => Arc::new(google::Google(base)),
		other => return group_a::create(other, base.clone()).or_else(|| group_b::create(other, base)),
	})
}
