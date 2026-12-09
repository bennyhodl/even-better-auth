//! A new user's fields from their kind 0 profile, read over WebSockets from
//! a relay running in the test.

mod common;

use std::sync::{Arc, Mutex};

use better_auth::runtime::boxed;
use common::*;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

/// A relay holding `events`: it answers every request with all of them,
/// then the end of stored events. Returns its URL and the requests it got.
async fn relay(events: Vec<Value>) -> (String, Arc<Mutex<Vec<Value>>>) {
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let url = format!("ws://{}", listener.local_addr().unwrap());
	let requests: Arc<Mutex<Vec<Value>>> = Default::default();
	let seen = requests.clone();
	tokio::spawn(async move {
		while let Ok((stream, _)) = listener.accept().await {
			let (events, seen) = (events.clone(), seen.clone());
			tokio::spawn(async move {
				let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
				while let Some(Ok(Message::Text(text))) = socket.next().await {
					let request: Value = serde_json::from_str(&text).unwrap();
					let subscription = request[1].clone();
					seen.lock().unwrap().push(request);
					for event in &events {
						socket.send(Message::text(json!(["EVENT", subscription, event]).to_string())).await.unwrap();
					}
					socket.send(Message::text(json!(["EOSE", subscription]).to_string())).await.unwrap();
				}
			});
		}
	});
	(url, requests)
}

fn profile(key: &Key, created_at: i64, metadata: Value) -> Value {
	key.sign(0, created_at, json!([]), &metadata.to_string())
}

fn reading(relays: &[&str]) -> better_auth_nostr::Options {
	better_auth_nostr::Options { relays: Some(relays.iter().map(|r| r.to_string()).collect()), relay_timeout_ms: Some(2000), ..Default::default() }
}

/// The user a first sign-in with `key` creates.
async fn sign_up(plugin: better_auth_nostr::Options, key: &Key) -> Value {
	let (auth, _) = server(plugin).await;
	let (status, _, body) = login(&auth, key).await;
	assert_eq!(status, 200, "{body}");
	body["user"].clone()
}

#[tokio::test]
async fn a_new_user_is_named_and_pictured_from_their_profile() {
	let key = Key::number(1);
	let metadata = json!({ "display_name": "  Ada Lovelace ", "name": "ada", "picture": "https://example.com/ada.png", "about": "numbers" });
	let (url, requests) = relay(vec![profile(&key, 100, metadata)]).await;
	let user = sign_up(reading(&[&url]), &key).await;
	assert_eq!((&user["name"], &user["image"]), (&json!("Ada Lovelace"), &json!("https://example.com/ada.png")));
	assert!(user["email"].as_str().unwrap().ends_with("@nostr.local"), "the email never comes from the profile");
	assert_eq!(*requests.lock().unwrap(), vec![json!(["REQ", "profile", { "kinds": [0], "authors": [key.pubkey()], "limit": 1 }])]);
}

#[tokio::test]
async fn a_blank_display_name_and_a_picture_that_is_not_https_are_left_out() {
	let key = Key::number(1);
	let (url, _) = relay(vec![profile(&key, 100, json!({ "display_name": "   ", "name": " ada ", "picture": "http://example.com/ada.png" }))]).await;
	let user = sign_up(reading(&[&url]), &key).await;
	assert_eq!((&user["name"], &user["image"]), (&json!("ada"), &Value::Null));

	// Fields of the wrong type are dropped, not fatal: the name falls back
	// to the npub.
	let (url, _) = relay(vec![profile(&key, 100, json!({ "display_name": 7, "name": ["ada"], "picture": {} }))]).await;
	let user = sign_up(reading(&[&url]), &key).await;
	assert!(user["name"].as_str().unwrap().starts_with("npub1"), "{user}");
	assert_eq!(user["image"], Value::Null);
}

#[tokio::test]
async fn the_newest_profile_across_relays_wins() {
	let key = Key::number(1);
	let (old, _) = relay(vec![profile(&key, 100, json!({ "name": "old" }))]).await;
	let (new, _) = relay(vec![profile(&key, 200, json!({ "name": "new" }))]).await;
	let user = sign_up(reading(&[&old, &new]), &key).await;
	assert_eq!(user["name"], json!("new"));
}

#[tokio::test]
async fn a_profile_the_key_did_not_sign_is_ignored() {
	let (key, other) = (Key::number(1), Key::number(2));
	// Another key's profile, and one under this key's name with a signature
	// that is not its own.
	let mut forged = profile(&key, 300, json!({ "name": "forged" }));
	forged["sig"] = profile(&other, 300, json!({ "name": "forged" }))["sig"].clone();
	let (url, _) = relay(vec![profile(&other, 400, json!({ "name": "someone else" })), forged, profile(&key, 100, json!({ "name": "ada" }))]).await;
	let user = sign_up(reading(&[&url]), &key).await;
	assert_eq!(user["name"], json!("ada"));
}

#[tokio::test]
async fn a_sign_up_goes_through_when_no_relay_answers() {
	let key = Key::number(1);
	// Nothing listens here: the port was just released.
	let closed = {
		let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		format!("ws://{}", listener.local_addr().unwrap())
	};
	let (empty, _) = relay(vec![]).await;
	let (not_a_profile, _) = relay(vec![key.sign(0, 100, json!([]), "not json")]).await;
	for relays in [vec![closed.as_str()], vec![empty.as_str()], vec![not_a_profile.as_str()], vec!["https://not-a-relay.example"]] {
		let user = sign_up(reading(&relays), &key).await;
		assert!(user["name"].as_str().unwrap().starts_with("npub1"), "{relays:?}: {user}");
		assert_eq!(user["image"], Value::Null, "{relays:?}");
	}
}

#[tokio::test]
async fn the_application_maps_the_profile_over_the_default() {
	let key = Key::number(1);
	let (url, _) =
		relay(vec![profile(&key, 100, json!({ "name": "ada", "nip05": "ada@example.com", "picture": "https://example.com/a.png" }))]).await;
	let map = better_auth::Callback::new(|args| {
		boxed(async move {
			let profile = &args[0];
			assert_eq!(profile["event"]["kind"], json!(0));
			// The name is replaced; the image keeps the default mapping. An
			// email or an id from a self-claimed profile is never taken.
			Ok(json!({ "name": profile["metadata"]["nip05"], "email": "taken@example.com", "id": "chosen", "emailVerified": true }))
		})
	});
	let user = sign_up(better_auth_nostr::Options { map_profile_to_user: Some(map), ..reading(&[&url]) }, &key).await;
	assert_eq!((&user["name"], &user["image"]), (&json!("ada@example.com"), &json!("https://example.com/a.png")));
	assert!(user["email"].as_str().unwrap().ends_with("@nostr.local"));
	assert_ne!(user["id"], json!("chosen"));
	assert_eq!(user["emailVerified"], json!(false));
}

#[tokio::test]
async fn an_existing_user_is_refreshed_only_when_asked() {
	let key = Key::number(1);
	let (url, requests) = relay(vec![profile(&key, 100, json!({ "name": "ada" }))]).await;
	for (refresh, name) in [(false, "before"), (true, "ada")] {
		let (auth, pool) = server(better_auth_nostr::Options { override_user_info_on_sign_in: refresh, ..reading(&[&url]) }).await;
		login(&auth, &key).await;
		sqlx::query("UPDATE user SET name = 'before'").execute(&pool).await.unwrap();
		requests.lock().unwrap().clear();
		let (status, _, body) = login(&auth, &key).await;
		assert_eq!((status, &body["user"]["name"]), (200, &json!(name)));
		assert_eq!(requests.lock().unwrap().len(), usize::from(refresh), "a sign-in asks the relay only to refresh");
	}
}
