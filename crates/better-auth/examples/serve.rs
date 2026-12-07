//! A better-auth server on hyper, for the official clients to talk to.
//!
//! ```sh
//! DATABASE_URL=sqlite::memory: PORT=3000 cargo run --example serve --features sqlx-sqlite,tower,reqwest
//! ```

use std::net::SocketAddr;

use better_auth::hooks::{Email, EmailKind, Emails, HookRequest};
use better_auth::models::Fields;
use better_auth::options::{BaseUrl, EmailAndPasswordOptions};
use better_auth::{Auth, BetterAuth, Options, Result};
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Fields)]
struct UserExt {
	#[field(default = "member", input = false)]
	role: String,
}

struct App;
impl Auth for App {
	type User = UserExt;
	type Session = ();
}

/// Prints the emails instead of sending them.
struct ConsoleMailer;
impl Emails<UserExt> for ConsoleMailer {
	fn sends(&self, kind: EmailKind) -> bool {
		kind == EmailKind::ResetPassword
	}
	async fn send(&self, email: Email<UserExt>, _: Option<HookRequest>) -> Result<()> {
		if let Email::ResetPassword(link) = email {
			println!("reset link for {}: {}", link.user.email, link.url);
		}
		Ok(())
	}
}

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
	let port: u16 = std::env::var("PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(3000);
	let database = std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite::memory:".into());
	let origin = format!("http://localhost:{port}");

	let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect(&database).await?;
	let options = Options {
		base_url: Some(BaseUrl::Static(origin.clone())),
		secret: Some(std::env::var("BETTER_AUTH_SECRET").unwrap_or_else(|_| "a-development-secret-that-is-long-enough".into())),
		email_and_password: EmailAndPasswordOptions { enabled: true, ..Default::default() },
		..Default::default()
	};
	let auth = BetterAuth::builder(options, App).database(pool).emails(ConsoleMailer).build()
		.await?;
	auth.migrate().await?;

	let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).await?;
	println!("listening on {origin}");
	loop {
		let (stream, _) = listener.accept().await?;
		let service = TowerToHyperService::new(auth.service());
		tokio::spawn(async move {
			if let Err(e) = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), service).await {
				eprintln!("connection error: {e}");
			}
		});
	}
}
