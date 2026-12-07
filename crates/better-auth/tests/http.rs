//! The reqwest client against a local server: data, error objects, and
//! refused redirects, as better-fetch reports them.

use better_auth::http_client::{FetchRequest, FetchResult, HttpClient, ReqwestClient};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Serves one canned response per path.
async fn server() -> String {
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	tokio::spawn(async move {
		loop {
			let (mut socket, _) = listener.accept().await.unwrap();
			tokio::spawn(async move {
				let mut buf = vec![0; 4096];
				let n = socket.read(&mut buf).await.unwrap();
				let request = String::from_utf8_lossy(&buf[..n]).to_string();
				let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
				let (status, headers, body) = match path.as_str() {
					p if p.starts_with("/json") => ("200 OK", "content-type: application/json\r\n", format!("{{\"path\":{:?}}}", p)),
					"/error" => ("400 Bad Request", "content-type: application/json\r\n", r#"{"error":"invalid_grant"}"#.to_string()),
					"/redirect" => ("302 Found", "location: /json\r\n", String::new()),
					_ => ("404 Not Found", "", String::new()),
				};
				let response = format!("HTTP/1.1 {status}\r\n{headers}content-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
				socket.write_all(response.as_bytes()).await.unwrap();
			});
		}
	});
	format!("http://{addr}")
}

#[tokio::test]
async fn behaves_like_better_fetch() {
	let base = server().await;
	let client = ReqwestClient::new();

	let ok = client.fetch(FetchRequest::get(format!("{base}/json")).query(&[("a", "b c")])).await.unwrap();
	assert_eq!(ok, FetchResult::Data(json!({ "path": "/json?a=b%20c" })));

	let err = client.fetch(FetchRequest::get(format!("{base}/error"))).await.unwrap();
	assert_eq!(err.error_json(), Some(json!({ "status": 400, "statusText": "Bad Request", "error": "invalid_grant" })));

	let refused = client.fetch(FetchRequest::get(format!("{base}/redirect"))).await;
	assert!(refused.is_err(), "redirects are refused by default");

	let followed = client.fetch(FetchRequest::get(format!("{base}/redirect")).follow_redirects()).await.unwrap();
	assert_eq!(followed, FetchResult::Data(json!({ "path": "/json" })));
}
