//! The default transport's refusals, without the network: the resolver
//! and the connector are doubles, and the "host" is the other end of an
//! in-memory stream.

mod support;

use std::sync::atomic::Ordering;

use better_auth_cimd::{HttpsFetch, MetadataFetch};
use better_auth_oauth_provider::{
	DNS_LOOKUP_ABORTED_CODE, DNS_LOOKUP_LIMIT_CODE, MetadataRequest, REQUEST_ABORTED_CODE, is_local_capacity_refusal, is_transient_abort,
};
use support::{Answers, Host};

const NOT_PUBLIC: &str = "metadata hostname must resolve only to public-routable addresses";

fn request(url: &str) -> MetadataRequest {
	MetadataRequest::json(url, 2_000, 5 * 1024)
}

fn json_host() -> Host {
	Host::answering("200 OK", &[("content-type", "application/json")], br#"{"client_id":"https://client.example.com/c.json"}"#)
}

#[tokio::test]
async fn a_host_that_resolves_to_any_non_public_address_is_refused_before_connecting() {
	let special_use = [
		"127.0.0.1",
		"10.1.2.3",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"255.255.255.255",
		"224.0.0.1",
		"192.0.2.1",
		"198.18.0.1",
		"240.0.0.1",
		"::",
		"::1",
		"fe80::1",
		"fd00::1",
		"fc00::1",
		"ff02::1",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"64:ff9b::a00:1",
		"2002:a00:1::1",
		"2001:db8::1",
		"2001::1",
	];
	for address in special_use {
		let answers = Answers::of("client.example.com", &[address]);
		let host = json_host();
		let fetch = HttpsFetch::with(answers.clone(), host.clone());
		let error = fetch.fetch(&request("https://client.example.com/c.json")).await.unwrap_err();
		assert!(error.to_string().contains(NOT_PUBLIC), "{address}: {error}");
		assert_eq!(answers.lookups.load(Ordering::SeqCst), 1);
		assert!(host.connects().is_empty(), "{address} was connected to");
	}
	// One private answer among public ones is enough to refuse.
	let host = json_host();
	let fetch = HttpsFetch::with(Answers::of("client.example.com", &["93.184.216.34", "10.0.0.1"]), host.clone());
	assert!(fetch.fetch(&request("https://client.example.com/c.json")).await.unwrap_err().to_string().contains(NOT_PUBLIC));
	assert!(host.connects().is_empty());
	// No answer at all.
	let fetch = HttpsFetch::with(Answers::default(), json_host());
	let error = fetch.fetch(&request("https://client.example.com/c.json")).await.unwrap_err();
	assert!(error.to_string().contains("metadata hostname returned no DNS addresses"), "{error}");
}

#[tokio::test]
async fn an_ip_literal_host_is_classified_itself_and_never_looked_up() {
	for url in [
		"https://127.0.0.1/c.json",
		"https://[::1]/c.json",
		"https://[::ffff:7f00:1]/c.json",
		"https://0x7f.1/c.json",
		"https://169.254.169.254/latest",
	] {
		let (answers, host) = (Answers::default(), json_host());
		let fetch = HttpsFetch::with(answers.clone(), host.clone());
		let error = fetch.fetch(&request(url)).await.unwrap_err();
		assert!(error.to_string().contains(NOT_PUBLIC), "{url}: {error}");
		assert_eq!(answers.lookups.load(Ordering::SeqCst), 0);
		assert!(host.connects().is_empty());
	}
	let (answers, host) = (Answers::default(), json_host());
	let response = HttpsFetch::with(answers.clone(), host.clone()).fetch(&request("https://93.184.216.34:8443/c.json")).await.unwrap();
	assert_eq!(response.status, 200);
	assert_eq!(answers.lookups.load(Ordering::SeqCst), 0);
	assert_eq!(host.connects(), vec![("93.184.216.34".to_string(), "93.184.216.34:8443".parse().unwrap())]);
	// An IPv6 literal: no SNI name but the address, and the bracketed Host.
	let (answers, host) = (Answers::default(), json_host());
	let response = HttpsFetch::with(answers.clone(), host.clone()).fetch(&request("https://[2606:2800:220:1::1]/c.json")).await.unwrap();
	assert_eq!(response.status, 200);
	assert_eq!(answers.lookups.load(Ordering::SeqCst), 0);
	assert_eq!(host.connects(), vec![("2606:2800:220:1::1".to_string(), "[2606:2800:220:1::1]:443".parse().unwrap())]);
	assert!(host.requests.lock().unwrap()[0].to_lowercase().contains("host: [2606:2800:220:1::1]\r\n"));
}

#[tokio::test]
async fn only_https_is_fetched() {
	let host = json_host();
	let fetch = HttpsFetch::with(Answers::of("client.example.com", &["93.184.216.34"]), host.clone());
	for url in ["http://client.example.com/c.json", "ftp://client.example.com/c.json", "not a url"] {
		assert!(fetch.fetch(&request(url)).await.is_err(), "{url}");
	}
	assert!(host.connects().is_empty());
}

#[tokio::test]
async fn the_connection_goes_to_the_checked_address_with_the_name_as_host() {
	let answers = Answers::of("client.example.com", &["93.184.216.34", "2606:2800:220:1::1"]);
	let host = Host { refused: vec!["93.184.216.34".parse().unwrap()], ..json_host() };
	let fetch = HttpsFetch::with(answers.clone(), host.clone());
	let response = fetch.fetch(&request("https://client.example.com/c.json?v=1")).await.unwrap();
	assert_eq!(response.status, 200);
	assert_eq!(response.header("content-type"), Some("application/json"));
	assert_eq!(String::from_utf8(response.body).unwrap(), r#"{"client_id":"https://client.example.com/c.json"}"#);
	// The first address refused; the second, also checked, took over with
	// no second lookup.
	assert_eq!(answers.lookups.load(Ordering::SeqCst), 1);
	assert_eq!(
		host.connects(),
		vec![
			("client.example.com".to_string(), "93.184.216.34:443".parse().unwrap()),
			("client.example.com".to_string(), "[2606:2800:220:1::1]:443".parse().unwrap()),
		]
	);
	let sent = host.requests.lock().unwrap()[0].to_lowercase();
	assert!(sent.starts_with("get /c.json?v=1 http/1.1\r\n"), "{sent}");
	assert!(sent.contains("host: client.example.com\r\n"), "{sent}");
	assert!(sent.contains("accept: application/json\r\n"), "{sent}");
}

#[tokio::test]
async fn a_redirect_is_returned_and_never_followed() {
	let host = Host::answering("302 Found", &[("location", "https://127.0.0.1/internal")], b"");
	let fetch = HttpsFetch::with(Answers::of("client.example.com", &["93.184.216.34"]), host.clone());
	let response = fetch.fetch(&request("https://client.example.com/c.json")).await.unwrap();
	assert_eq!((response.status, response.redirected), (302, false));
	assert_eq!(response.header("location"), Some("https://127.0.0.1/internal"));
	assert_eq!(host.connects().len(), 1, "nothing followed the redirect");
}

#[tokio::test]
async fn a_body_is_read_no_further_than_past_its_limit() {
	let big = vec![b'x'; 1 << 20];
	let host = Host::answering("200 OK", &[("content-type", "application/json")], &big);
	let fetch = HttpsFetch::with(Answers::of("client.example.com", &["93.184.216.34"]), host);
	let response = fetch.fetch(&request("https://client.example.com/c.json")).await.unwrap();
	assert!(response.body.len() > 5 * 1024, "the caller sees it is too long");
	assert!(response.body.len() < big.len(), "the rest was never read: {}", response.body.len());
}

#[tokio::test]
async fn a_protocol_upgrade_is_refused() {
	let host = Host::answering("101 Switching Protocols", &[("upgrade", "websocket"), ("connection", "upgrade")], b"");
	let fetch = HttpsFetch::with(Answers::of("client.example.com", &["93.184.216.34"]), host);
	let error = fetch.fetch(&request("https://client.example.com/c.json")).await.unwrap_err();
	assert!(error.to_string().contains("protocol upgrade"), "{error}");
}

#[tokio::test]
async fn a_timeout_after_the_lookup_is_the_hosts_and_one_during_it_is_not() {
	let host = Host { silent: true, ..json_host() };
	let fetch = HttpsFetch::with(Answers::of("client.example.com", &["93.184.216.34"]), host);
	let error = fetch.fetch(&MetadataRequest::json("https://client.example.com/c.json", 100, 1024)).await.unwrap_err();
	assert!(is_transient_abort(&error), "{error:?}");
	assert!(format!("{error:?}").contains(REQUEST_ABORTED_CODE));

	let stuck = Answers { hang: true, ..Answers::of("client.example.com", &["93.184.216.34"]) };
	let fetch = HttpsFetch::with(stuck, json_host());
	let error = fetch.fetch(&MetadataRequest::json("https://client.example.com/c.json", 100, 1024)).await.unwrap_err();
	assert!(!is_transient_abort(&error), "{error:?}");
	assert!(format!("{error:?}").contains(DNS_LOOKUP_ABORTED_CODE));
}

#[tokio::test]
async fn abandoned_lookups_keep_their_slots_until_the_limit_refuses_more() {
	let stuck = Answers { hang: true, ..Answers::of("client.example.com", &["93.184.216.34"]) };
	let fetch = HttpsFetch::with(stuck.clone(), json_host());
	let short = MetadataRequest::json("https://client.example.com/c.json", 20, 1024);
	for _ in 0..16 {
		let error = fetch.fetch(&short).await.unwrap_err();
		assert!(format!("{error:?}").contains(DNS_LOOKUP_ABORTED_CODE));
	}
	let error = fetch.fetch(&short).await.unwrap_err();
	assert!(is_local_capacity_refusal(&error), "{error:?}");
	assert!(format!("{error:?}").contains(DNS_LOOKUP_LIMIT_CODE));
	assert_eq!(stuck.lookups.load(Ordering::SeqCst), 16, "the refused fetch started no lookup");
	// An IP literal needs no lookup, so the limit does not apply.
	assert_eq!(fetch.fetch(&request("https://93.184.216.34/c.json")).await.unwrap().status, 200);
}
