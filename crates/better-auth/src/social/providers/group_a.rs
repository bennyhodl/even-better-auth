//! Provider registry for this group. Each provider lives in its own file
//! next to this one; add `mod <name>;` here and a match arm below.
//!
//! The files sit beside this one, not under `group_a/`, hence the `path`s.

use std::sync::Arc;

use super::super::{Base, Provider};

#[path = "apple.rs"]
mod apple;
#[path = "atlassian.rs"]
mod atlassian;
#[path = "cloudflare.rs"]
mod cloudflare;
#[path = "cognito.rs"]
mod cognito;
#[path = "discord.rs"]
mod discord;
#[path = "dropbox.rs"]
mod dropbox;
#[path = "facebook.rs"]
mod facebook;
#[path = "figma.rs"]
mod figma;
#[path = "gitlab.rs"]
mod gitlab;
#[path = "group_a_util.rs"]
mod group_a_util;
#[path = "huggingface.rs"]
mod huggingface;
#[path = "kakao.rs"]
mod kakao;
#[path = "kick.rs"]
mod kick;
#[path = "line.rs"]
mod line;
#[path = "linear.rs"]
mod linear;
#[path = "linkedin.rs"]
mod linkedin;
#[path = "microsoft.rs"]
mod microsoft;
#[path = "naver.rs"]
mod naver;

pub fn create(id: &str, base: Base) -> Option<Arc<dyn Provider>> {
	Some(match id {
		"apple" => Arc::new(apple::Apple(base)),
		"atlassian" => Arc::new(atlassian::Atlassian(base)),
		"cloudflare" => Arc::new(cloudflare::Cloudflare(base)),
		"cognito" => Arc::new(cognito::Cognito(base)),
		"discord" => Arc::new(discord::Discord(base)),
		"dropbox" => Arc::new(dropbox::Dropbox(base)),
		"facebook" => Arc::new(facebook::Facebook(base)),
		"figma" => Arc::new(figma::Figma(base)),
		"gitlab" => Arc::new(gitlab::Gitlab(base)),
		"huggingface" => Arc::new(huggingface::Huggingface(base)),
		"kakao" => Arc::new(kakao::Kakao(base)),
		"kick" => Arc::new(kick::Kick(base)),
		"line" => Arc::new(line::Line(base)),
		"linear" => Arc::new(linear::Linear(base)),
		"linkedin" => Arc::new(linkedin::Linkedin(base)),
		"microsoft" => Arc::new(microsoft::Microsoft(base)),
		"naver" => Arc::new(naver::Naver(base)),
		_ => return None,
	})
}
