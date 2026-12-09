//! A client known only by its metadata document URL, end to end over HTTP
//! and SQLite: the provider fetches the document through the default
//! transport (its network replaced by doubles), registers the client, and
//! runs the authorization code flow and a refresh for it.

mod support;

use better_auth::api::RawResponse;
use better_auth::db::Where;
use better_auth::endpoints::SignUpEmail;
use better_auth::options::{BaseUrl, EmailAndPasswordOptions};
use better_auth::{Auth, BetterAuth, HttpRequest, Options};
use better_auth_cimd::{HttpsFetch, MetadataProfile};
use better_auth_oauth_provider as oauth;
use http::HeaderMap;
use serde_json::{Value, json};
use support::{Answers, Host};

const BASE: &str = "http://localhost:3000";
const AUTH: &str = "http://localhost:3000/api/auth";
const CLIENT_ID: &str = "https://client.example.com/oauth/client.json";
const CALLBACK: &str = "http://127.0.0.1:19451/callback";
const JSON: (&str, &str) = ("content-type", "application/json");

struct App;

impl Auth for App {
	type User = ();
	type Session = ();
}

fn document(client_id: &str) -> Vec<u8> {
	json!({
		"client_id": client_id,
		"client_name": "Example MCP client",
		"redirect_uris": [CALLBACK],
		"token_endpoint_auth_method": "none",
		"grant_types": ["authorization_code", "refresh_token"],
		"response_types": ["code"],
	})
	.to_string()
	.into_bytes()
}

/// The internet as the server sees it: `client.example.com` serves the
/// client's document and some wrong answers; `internal.example.com`
/// resolves to a private address.
fn network() -> (Answers, Host) {
	let mut answers = Answers::of("client.example.com", &["93.184.216.34"]);
	answers.by_host.insert("internal.example.com".into(), vec!["10.0.0.5".parse().unwrap()]);
	let host = Host::answering("404 Not Found", &[JSON], b"{}")
		.route("/oauth/client.json", "200 OK", &[JSON, ("cache-control", "max-age=300")], &document(CLIENT_ID))
		.route("/html.json", "200 OK", &[("content-type", "text/html")], &document("https://client.example.com/html.json"))
		.route("/redirect.json", "302 Found", &[("location", "https://client.example.com/oauth/client.json")], b"")
		.route("/big.json", "200 OK", &[JSON], &vec![b' '; 6 * 1024])
		.route("/unavailable.json", "503 Service Unavailable", &[JSON], b"{}")
		.route("/other.json", "200 OK", &[JSON], &document(CLIENT_ID));
	(answers, host)
}

async fn server(answers: Answers, host: Host) -> BetterAuth<App> {
	let options = Options {
		base_url: Some(BaseUrl::Static(BASE.into())),
		secret: Some("a-test-secret-that-is-long-enough-for-better-auth".into()),
		email_and_password: EmailAndPasswordOptions { enabled: true, ..Default::default() },
		..Default::default()
	};
	let provider = oauth::Options {
		login_page: "/login".into(),
		consent_page: "/consent".into(),
		scopes: Some(["openid", "profile", "offline_access"].map(String::from).to_vec()),
		..Default::default()
	};
	let cimd = better_auth_cimd::Options {
		metadata_profile: Some(MetadataProfile::Mcp20260728),
		..better_auth_cimd::Options::new(HttpsFetch::with(answers, host))
	};
	let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
	let auth = BetterAuth::builder(options, App)
		.database(pool)
		.plugin(better_auth::plugins::jwt::Options::default())
		.plugin(cimd)
		.plugin(provider)
		.build()
		.await
		.unwrap();
	auth.migrate().await.unwrap();
	auth
}

struct Response {
	status: u16,
	headers: HeaderMap,
	body: Value,
}

impl Response {
	fn location(&self) -> String {
		self.headers.get("location").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string()
	}
}

async fn request(auth: &BetterAuth<App>, method: &str, url: &str, headers: &[(&str, &str)], body: Option<(&str, String)>) -> Response {
	let mut map = HeaderMap::new();
	map.insert("origin", BASE.parse().unwrap());
	for (name, value) in headers {
		map.append(http::HeaderName::from_bytes(name.as_bytes()).unwrap(), value.parse().unwrap());
	}
	let mut bytes = vec![];
	if let Some((content_type, body)) = body {
		map.insert("content-type", content_type.parse().unwrap());
		bytes = body.into_bytes();
	}
	let url = if url.starts_with("http") { url.to_string() } else { format!("{AUTH}{url}") };
	let res: RawResponse = auth.handle(HttpRequest { method: method.into(), url, headers: map, body: bytes }).await.unwrap();
	Response { status: res.status, headers: res.headers, body: serde_json::from_slice(&res.body).unwrap_or(Value::Null) }
}

fn form(pairs: &[(&str, &str)]) -> Option<(&'static str, String)> {
	let mut out = url::form_urlencoded::Serializer::new(String::new());
	for (k, v) in pairs {
		out.append_pair(k, v);
	}
	Some(("application/x-www-form-urlencoded", out.finish()))
}

fn query_param(url: &str, name: &str) -> Option<String> {
	url::Url::parse(url).ok()?.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned())
}

async fn sign_up(auth: &BetterAuth<App>) -> String {
	let res = auth.api().sign_up_email(SignUpEmail::new("Ada Lovelace", "ada@example.com", "password1234")).with_response().await.unwrap();
	res.headers.get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()?.split(';').next().map(String::from)).collect::<Vec<_>>().join("; ")
}

async fn authorize(auth: &BetterAuth<App>, client_id: &str, cookie: &str, verifier: &str) -> Response {
	let mut url = url::Url::parse(&format!("{AUTH}/oauth2/authorize")).unwrap();
	url.query_pairs_mut()
		.append_pair("response_type", "code")
		.append_pair("client_id", client_id)
		.append_pair("redirect_uri", CALLBACK)
		.append_pair("scope", "openid offline_access")
		.append_pair("state", "s")
		.append_pair("code_challenge", &better_auth::oauth2::code_challenge(verifier))
		.append_pair("code_challenge_method", "S256");
	request(auth, "GET", url.as_str(), &[("cookie", cookie), ("accept", "text/html")], None).await
}

/// Why the provider refused a client: the error it sent the browser to.
fn refusal(res: &Response) -> String {
	let location = res.location();
	query_param(&format!("{BASE}{location}"), "error_description")
		.or_else(|| query_param(&location, "error_description"))
		.or_else(|| res.body["error_description"].as_str().map(String::from))
		.unwrap_or_else(|| format!("{} {location} {}", res.status, res.body))
}

#[tokio::test]
async fn a_client_named_by_its_document_url_signs_a_user_in_and_refreshes() {
	let (answers, host) = network();
	let auth = server(answers.clone(), host.clone()).await;

	let discovery = request(&auth, "GET", &format!("{BASE}/.well-known/oauth-authorization-server/api/auth"), &[], None).await;
	assert_eq!(discovery.status, 200, "{}", discovery.body);
	assert_eq!(discovery.body["client_id_metadata_document_supported"], true);

	let cookie = sign_up(&auth).await;
	let verifier = "a-pkce-code-verifier-that-is-long-enough-for-s256-0123456789";
	let authorized = authorize(&auth, CLIENT_ID, &cookie, verifier).await;
	assert_eq!(authorized.status, 302, "{}", authorized.body);
	let consent_page = authorized.location();
	assert!(consent_page.starts_with("/consent?"), "{consent_page}");

	// The document was fetched once, from the checked address, and the
	// client it describes is stored as the discovery's.
	assert_eq!(host.connects(), vec![("client.example.com".to_string(), "93.184.216.34:443".parse().unwrap())]);
	let stored = auth
		.context()
		.adapter
		.find_one("oauthClient", &[Where::eq("clientId", CLIENT_ID)], None)
		.await
		.unwrap()
		.expect("the client was registered from its document");
	assert_eq!(stored["clientDiscoveryId"], "cimd");
	assert_eq!(stored["name"], "Example MCP client");
	assert!(stored.get("clientSecret").is_none_or(Value::is_null), "a document client has no secret");

	let oauth_query = consent_page.split_once('?').unwrap().1;
	let consent = request(
		&auth,
		"POST",
		"/oauth2/consent",
		&[("cookie", &cookie)],
		Some(("application/json", json!({ "accept": true, "oauth_query": oauth_query }).to_string())),
	)
	.await;
	assert_eq!(consent.status, 200, "{}", consent.body);
	let code = query_param(consent.body["url"].as_str().unwrap(), "code").unwrap();
	let token = |pairs: Vec<(&'static str, String)>| {
		let auth = auth.clone();
		async move {
			let pairs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
			request(&auth, "POST", "/oauth2/token", &[], form(&pairs)).await
		}
	};
	let issued = token(vec![
		("grant_type", "authorization_code".into()),
		("code", code),
		("client_id", CLIENT_ID.into()),
		("redirect_uri", CALLBACK.into()),
		("code_verifier", verifier.into()),
	])
	.await;
	assert_eq!(issued.status, 200, "{}", issued.body);
	let refresh_token = issued.body["refresh_token"].as_str().expect("offline_access gives a refresh token").to_string();
	let refreshed =
		token(vec![("grant_type", "refresh_token".into()), ("refresh_token", refresh_token.clone()), ("client_id", CLIENT_ID.into())]).await;
	assert_eq!(refreshed.status, 200, "{}", refreshed.body);
	assert_ne!(refreshed.body["refresh_token"].as_str(), Some(refresh_token.as_str()));

	// Within the document's max-age nothing is fetched again.
	assert_eq!(host.requests.lock().unwrap().len(), 1);
	assert_eq!(answers.lookups.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_document_that_is_not_a_valid_client_registers_nothing() {
	let (answers, host) = network();
	let auth = server(answers, host.clone()).await;
	let cookie = sign_up(&auth).await;
	let verifier = "a-pkce-code-verifier-that-is-long-enough-for-s256-0123456789";
	for (client_id, reason) in [
		("https://client.example.com/html.json", "Metadata document must be JSON (got Content-Type \"text/html\")"),
		("https://client.example.com/redirect.json", "Metadata document fetch returned HTTP 302"),
		("https://client.example.com/big.json", "Metadata document exceeds 5KB size limit"),
		("https://client.example.com/unavailable.json", "Metadata document fetch returned HTTP 503"),
		("https://client.example.com/missing.json", "Metadata document fetch returned HTTP 404"),
		(
			"https://client.example.com/other.json",
			"client_id \"https://client.example.com/oauth/client.json\" does not match the metadata document URL",
		),
		("https://internal.example.com/client.json", "Failed to fetch metadata document (network error or redirect blocked)"),
		("https://10.0.0.5/client.json", "client_id URL must not target a private or reserved address"),
		("https://client.example.com/a/../client.json", "client_id URL MUST NOT contain dot segments"),
	] {
		let refused = authorize(&auth, client_id, &cookie, verifier).await;
		assert_eq!(refusal(&refused), reason, "{client_id}");
		let stored = auth.context().adapter.find_one("oauthClient", &[Where::eq("clientId", client_id)], None).await.unwrap();
		assert!(stored.is_none(), "{client_id} was registered");
	}
	// Neither the private host nor the private literal was connected to.
	assert!(host.connects().iter().all(|(_, address)| address.ip().to_string() == "93.184.216.34"));
}
