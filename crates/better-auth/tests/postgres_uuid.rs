//! Postgres with the ids the database assigns (`uuid default
//! gen_random_uuid()`, `generateId: false`) and snake_case tables, the way
//! an existing application's schema looks. A hook creates an organization
//! for each new user inside the sign-up transaction and makes it the
//! session's active organization.
//!
//! ```sh
//! POSTGRES_URL=postgres://user:password@127.0.0.1:5432/better_auth cargo test --test postgres_uuid --features sqlx-postgres,tower -- --ignored
//! ```

use better_auth::endpoints::{SignInEmail, SignUpEmail};
use better_auth::hooks::{Before, HookContext, NewSession};
use better_auth::models::Fields;
use better_auth::options::{BaseUrl, EmailAndPasswordOptions, GenerateId, TableOptions};
use better_auth::plugins::organization::{self, CreateOrganization, SchemaOptions, TableMapping};
use better_auth::{Auth, BetterAuth, Options, Result};
use http::HeaderMap;
use serde::{Deserialize, Serialize};

const BASE: &str = "http://localhost:3000";

const SCHEMA: &[&str] = &[
	"drop table if exists invitations, members, organizations, verifications, accounts, sessions, users cascade",
	"create table users (id uuid primary key default gen_random_uuid(), name text not null, email text not null unique, email_verified boolean not null default false, image text, created_at timestamptz not null default now(), updated_at timestamptz not null default now())",
	"create table sessions (id uuid primary key default gen_random_uuid(), expires_at timestamptz not null, token text not null unique, created_at timestamptz not null default now(), updated_at timestamptz not null default now(), ip_address text, user_agent text, user_id uuid not null references users(id) on delete cascade, active_organization_id uuid)",
	"create table accounts (id uuid primary key default gen_random_uuid(), account_id text not null, provider_id text not null, user_id uuid not null references users(id) on delete cascade, access_token text, refresh_token text, id_token text, access_token_expires_at timestamptz, refresh_token_expires_at timestamptz, scope text, password text, created_at timestamptz not null default now(), updated_at timestamptz not null default now())",
	"create table verifications (id uuid primary key default gen_random_uuid(), identifier text not null, value text not null, expires_at timestamptz not null, created_at timestamptz default now(), updated_at timestamptz default now())",
	"create table organizations (id uuid primary key default gen_random_uuid(), name text not null, slug text not null unique, logo text, created_at timestamptz not null, metadata json)",
	"create table members (id uuid primary key default gen_random_uuid(), organization_id uuid not null references organizations(id), user_id uuid not null references users(id), role text not null, created_at timestamptz not null)",
	"create table invitations (id uuid primary key default gen_random_uuid(), organization_id uuid not null references organizations(id), email text not null, role text, status text not null, expires_at timestamptz not null, created_at timestamptz not null, inviter_id uuid not null references users(id))",
];

#[derive(Debug, Clone, Serialize, Deserialize, Fields)]
#[serde(rename_all = "camelCase")]
struct SessionExt {
	active_organization_id: Option<String>,
}

struct App;

impl Auth for App {
	type User = ();
	type Session = SessionExt;

	/// Every new user gets an organization, active on their first session.
	async fn before_session_create(&self, mut session: NewSession<SessionExt>, ctx: Option<&HookContext>) -> Result<Before<NewSession<SessionExt>>> {
		let Some(ctx) = ctx.filter(|c| c.path.starts_with("/sign-up")) else { return Ok(Before::Continue) };
		let org = ctx
			.auth::<Self>()
			.organization()
			.create(CreateOrganization {
				name: "Personal".into(),
				slug: format!("personal-{}", session.user_id),
				user_id: Some(session.user_id.clone()),
				keep_current_active_organization: Some(true),
				metadata: Some(serde_json::json!({ "plan": "free" }).as_object().unwrap().clone()),
				..Default::default()
			})
			.in_transaction(ctx.transaction())
			.await?;
		// The `json` column takes the metadata and gives it back as an object.
		assert_eq!(org.organization.metadata, Some(serde_json::json!({ "plan": "free" })));
		session.extra.active_organization_id = Some(org.organization.id);
		Ok(Before::Change(session))
	}
}

fn table(model: &str, fields: &[&str]) -> TableOptions {
	TableOptions { model_name: Some(model.into()), fields: fields.iter().map(|f| (f.to_string(), snake(f))).collect(), ..Default::default() }
}

fn snake(s: &str) -> String {
	s.chars().flat_map(|c| if c.is_ascii_uppercase() { vec!['_', c.to_ascii_lowercase()] } else { vec![c] }).collect()
}

fn mapping(model: Option<&str>, fields: &[&str]) -> TableMapping {
	TableMapping { model_name: model.map(String::from), fields: fields.iter().map(|f| (f.to_string(), snake(f))).collect(), ..Default::default() }
}

async fn server(url: &str) -> BetterAuth<App> {
	let pool = sqlx::PgPool::connect(url).await.unwrap();
	for &statement in SCHEMA {
		sqlx::query(statement).execute(&pool).await.unwrap();
	}
	let mut options = Options {
		base_url: Some(BaseUrl::Static(BASE.into())),
		secret: Some("a-test-secret-that-is-long-enough-for-better-auth".into()),
		email_and_password: EmailAndPasswordOptions { enabled: true, ..Default::default() },
		..Default::default()
	};
	options.advanced.database.generate_id = Some(GenerateId::Disabled(false));
	options.user.table = table("users", &["emailVerified", "createdAt", "updatedAt"]);
	options.session.table = table("sessions", &["userId", "expiresAt", "ipAddress", "userAgent", "createdAt", "updatedAt"]);
	options.account.table = table(
		"accounts",
		&[
			"userId",
			"accountId",
			"providerId",
			"accessToken",
			"refreshToken",
			"idToken",
			"accessTokenExpiresAt",
			"refreshTokenExpiresAt",
			"createdAt",
			"updatedAt",
		],
	);
	options.verification.table = table("verifications", &["expiresAt", "createdAt", "updatedAt"]);
	let org = organization::Options {
		schema: SchemaOptions {
			organization: mapping(Some("organizations"), &["createdAt"]),
			member: mapping(Some("members"), &["userId", "organizationId", "createdAt"]),
			invitation: mapping(Some("invitations"), &["inviterId", "organizationId", "expiresAt", "createdAt"]),
			session: mapping(None, &["activeOrganizationId"]),
			..Default::default()
		},
		..Default::default()
	};
	BetterAuth::builder(options, App).database(pool).plugin(org).build().await.unwrap()
}

fn cookie_headers(set_cookie: &HeaderMap) -> HeaderMap {
	let cookie = set_cookie
		.get_all("set-cookie")
		.iter()
		.filter_map(|v| v.to_str().ok())
		.map(|c| c.split(';').next().unwrap().to_string())
		.collect::<Vec<_>>()
		.join("; ");
	let mut h = HeaderMap::new();
	h.insert("cookie", cookie.parse().unwrap());
	h.insert("origin", BASE.parse().unwrap());
	h
}

#[tokio::test]
#[ignore = "needs a Postgres database in POSTGRES_URL"]
async fn uuid_ids_and_an_organization_made_inside_sign_up() {
	let url = std::env::var("POSTGRES_URL").expect("POSTGRES_URL");
	let auth = server(&url).await;
	let api = auth.api();

	let signed_up = api.sign_up_email(SignUpEmail::new("Ada", "ada@example.com", "correct horse battery staple")).with_response().await.unwrap();
	let user_id = signed_up.value.user.id.clone();
	assert!(uuid::Uuid::parse_str(&user_id).is_ok(), "the database's uuid, as a string: {user_id}");

	// The session was written with the organization the hook made in the
	// same transaction, so the cookie cache carries it from the start.
	let headers = cookie_headers(&signed_up.headers);
	let session = api.get_session(&headers).await.unwrap().expect("signed in");
	let org_id = session.session.extra.active_organization_id.clone().expect("an active organization");
	assert!(uuid::Uuid::parse_str(&org_id).is_ok(), "{org_id}");

	let pool = sqlx::PgPool::connect(&url).await.unwrap();
	let (role,): (String,) = sqlx::query_as("select role from members where user_id = $1::uuid and organization_id = $2::uuid")
		.bind(&user_id)
		.bind(&org_id)
		.fetch_one(&pool)
		.await
		.unwrap();
	assert_eq!(role, "owner");

	// The organization is active without the cookie cache too.
	let fresh = api
		.get_session_with(&headers, better_auth::endpoints::GetSession { disable_cookie_cache: true, ..Default::default() })
		.await
		.unwrap()
		.unwrap();
	assert_eq!(fresh.session.extra.active_organization_id.as_deref(), Some(org_id.as_str()));

	let signed_in = api.sign_in_email(SignInEmail::new("ada@example.com", "correct horse battery staple")).with_response().await.unwrap();
	assert_eq!(signed_in.value.user.id, user_id);
	let headers = cookie_headers(&signed_in.headers);
	assert_eq!(api.list_sessions(&headers).await.unwrap().len(), 2);
	api.sign_out(&headers).await.unwrap();
	assert!(api.get_session(&headers).await.unwrap().is_none());
}
