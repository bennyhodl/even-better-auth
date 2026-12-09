//! A user's fields from their kind 0 profile, `userInfoFromProfile` and
//! `fetchProfile` in the package.
//!
//! Everything here is best effort: a profile that cannot be read leaves the
//! user as they would be without one.

use better_auth::api::Ctx;
use better_auth::api::oauth::provider_profile_input;
use better_auth::db::schema::Action;
use better_auth::db::{Record, take};
use better_auth::logger::Level;
use better_auth::{Error, Result};
use serde_json::{Map, Value, json};
use url::Url;

#[cfg(feature = "relays")]
use crate::relay::newest_profile;
use crate::{Options, js_trim};

/// Asked when neither `relays` nor [`RELAYS_ENV`] names any.
pub const DEFAULT_RELAYS: [&str; 5] = ["wss://relay.primal.net", "wss://nos.lol", "wss://relay.damus.io", "wss://purplepag.es", "wss://offchain.pub"];

/// The environment variable listing relays, separated by commas.
pub const RELAYS_ENV: &str = "BETTER_AUTH_NOSTR_RELAYS";

const DEFAULT_RELAY_TIMEOUT_MS: u64 = 5000;

/// The kind 0 fields the package types (NIP-01 and NIP-24). One that is not
/// a string is dropped; other keys pass through.
const METADATA_STRINGS: [&str; 8] = ["name", "display_name", "about", "picture", "banner", "website", "nip05", "lud16"];

/// The relays to read profiles from: the `relays` option, else the
/// environment's list, else [`DEFAULT_RELAYS`]. An empty list, from either,
/// turns the lookup off.
pub fn resolve_relays(configured: Option<Vec<String>>, env: Option<String>) -> Vec<String> {
	configured
		.or_else(|| env.map(|list| list.split(',').map(str::trim).filter(|relay| !relay.is_empty()).map(String::from).collect()))
		.unwrap_or_else(|| DEFAULT_RELAYS.iter().map(|relay| relay.to_string()).collect())
}

/// `userInfoFromProfile`: the user fields `pubkey`'s profile gives, or
/// `None` when there is no profile to read.
pub async fn user_info(ctx: &Ctx, options: &Options, pubkey: &str, action: Action) -> Option<Record> {
	match from_profile(ctx, options, pubkey, action).await {
		Ok(info) => info,
		Err(e) => {
			ctx.auth.logger.log(Level::Warn, "Could not fill user info from Nostr profile", vec![json!(e.to_string())]);
			None
		}
	}
}

async fn from_profile(ctx: &Ctx, options: &Options, pubkey: &str, action: Action) -> Result<Option<Record>> {
	let Some(event) = fetch(ctx, options, pubkey).await? else { return Ok(None) };
	let Some(metadata) = event["content"].as_str().and_then(metadata) else { return Ok(None) };
	let mut mapped = default_mapping(&metadata);
	if let Some(map) = &options.map_profile_to_user {
		let profile = json!({ "pubkey": pubkey, "relays": [], "metadata": metadata, "event": event });
		if let Value::Object(fields) = map.call(vec![profile]).await? {
			mapped.extend(fields);
		}
	}
	// Identity and email never come from a self-claimed profile.
	for key in ["id", "email", "emailVerified"] {
		take(&mut mapped, key);
	}
	let mut info = Record::new();
	for key in ["name", "image"] {
		if let Some(value) = take(&mut mapped, key) {
			info.insert(key.into(), value);
		}
	}
	info.extend(provider_profile_input(ctx, &mapped, action).await?);
	Ok(Some(info))
}

/// `fetchProfile`: the newest kind 0 event of `pubkey` the relays hold.
async fn fetch(ctx: &Ctx, options: &Options, pubkey: &str) -> Result<Option<Value>> {
	let mut urls: Vec<Url> = vec![];
	for relay in options.relays.iter().flatten().filter(|relay| is_relay_url(relay)) {
		let url = normalize(relay).ok_or_else(|| Error::internal(format!("Invalid URL: {relay}")))?;
		if !urls.contains(&url) {
			urls.push(url);
		}
	}
	if urls.is_empty() {
		return Ok(None);
	}
	Ok(newest_profile(&urls, pubkey, options.relay_timeout_ms.unwrap_or(DEFAULT_RELAY_TIMEOUT_MS), &ctx.auth.logger).await)
}

/// Without the `relays` feature there is no WebSocket client: no relay is
/// asked.
#[cfg(not(feature = "relays"))]
async fn newest_profile(_: &[Url], _: &str, _: u64, _: &better_auth::logger::Logger) -> Option<Value> {
	None
}

/// `z.url({ protocol: /^wss?$/ })`.
fn is_relay_url(relay: &str) -> bool {
	Url::parse(js_trim(relay)).is_ok_and(|url| matches!(url.scheme(), "ws" | "wss"))
}

/// nostr-tools' `normalizeURL`, for a `ws` or `wss` URL: one relay written
/// two ways is asked once.
fn normalize(relay: &str) -> Option<Url> {
	let mut url = if relay.contains("://") { Url::parse(relay) } else { Url::parse(&format!("wss://{relay}")) }.ok()?;
	let mut path = url.path().to_string();
	while path.contains("//") {
		path = path.replace("//", "/");
	}
	url.set_path(path.strip_suffix('/').unwrap_or(&path));
	let mut query: Vec<(String, String)> = url.query_pairs().into_owned().collect();
	query.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
	if query.is_empty() {
		url.set_query(None);
	} else {
		url.query_pairs_mut().clear().extend_pairs(query);
	}
	url.set_fragment(None);
	Some(url)
}

/// `profileMetadataSchema`: the content of a kind 0 event, when it is an
/// object.
fn metadata(content: &str) -> Option<Map<String, Value>> {
	let Value::Object(mut metadata) = serde_json::from_str(content).ok()? else { return None };
	for key in METADATA_STRINGS {
		if metadata.get(key).is_some_and(|v| !v.is_string()) {
			take(&mut metadata, key);
		}
	}
	Some(metadata)
}

/// `defaultProfileMapping`: the name is `display_name`, else `name`; the
/// image is `picture` when it is an https URL.
fn default_mapping(metadata: &Map<String, Value>) -> Record {
	let mut user = Record::new();
	let name = ["display_name", "name"].iter().filter_map(|key| metadata.get(*key)?.as_str()).map(js_trim).find(|name| !name.is_empty());
	if let Some(name) = name {
		user.insert("name".into(), json!(name));
	}
	if let Some(image) = metadata.get("picture").and_then(Value::as_str).and_then(https_url) {
		user.insert("image".into(), json!(image));
	}
	user
}

/// `z.url({ protocol: /^https$/ })`: the trimmed text when it parses as an
/// https URL, without the tabs and newlines the URL parser ignores.
fn https_url(text: &str) -> Option<String> {
	let trimmed = js_trim(text);
	Url::parse(trimmed).is_ok_and(|url| url.scheme() == "https").then(|| trimmed.replace(['\t', '\n', '\r'], ""))
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn relays_come_from_the_option_then_the_environment_then_the_defaults() {
		let list = |relays: &[&str]| relays.iter().map(|r| r.to_string()).collect::<Vec<_>>();
		assert_eq!(resolve_relays(Some(list(&["wss://a"])), Some("wss://b".into())), list(&["wss://a"]));
		assert_eq!(resolve_relays(None, Some(" wss://b , wss://c,".into())), list(&["wss://b", "wss://c"]));
		assert_eq!(resolve_relays(None, None), list(&DEFAULT_RELAYS));
		// An empty list is a choice, not a missing one: the lookup is off.
		assert_eq!(resolve_relays(Some(vec![]), Some("wss://b".into())), list(&[]));
		assert_eq!(resolve_relays(None, Some(String::new())), list(&[]));
	}

	#[test]
	fn a_relay_written_two_ways_is_one_relay() {
		let normalized = |relay: &str| normalize(relay).unwrap().to_string();
		assert_eq!(normalized("wss://relay.damus.io"), "wss://relay.damus.io/");
		assert_eq!(normalized("wss://relay.damus.io:443//"), "wss://relay.damus.io/");
		assert_eq!(normalized("wss://relay.example/a//b/?z=1&a=2#top"), "wss://relay.example/a/b?a=2&z=1");
		assert!(!is_relay_url("https://relay.damus.io"));
		assert!(!is_relay_url("relay.damus.io"));
	}
}
