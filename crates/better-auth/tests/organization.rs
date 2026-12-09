//! The organization plugin natively over SQLite: the invitation flow over
//! HTTP, and teams and an organization's own roles through the typed API.

use better_auth::endpoints::SignUpEmail;
use better_auth::options::{BaseUrl, EmailAndPasswordOptions};
use better_auth::plugins::access::{AccessControl, Role, Statements};
use better_auth::plugins::organization::{
	self, CreateOrganization, CreateTeam, DynamicAccessControl, InviteMember, ListMembers, RemoveMember, Setting, TeamMembership, Teams,
	UpdateMemberRole, UpdateOrganization, WhichOrganization, codes,
};
use better_auth::{Auth, BetterAuth, Options};
use bytes::Bytes;
use http::HeaderMap;
use http_body_util::{BodyExt, Full};
use serde_json::{Value, json};
use tower_service::Service;

const BASE: &str = "http://localhost:3000";

struct App;

impl Auth for App {
	type User = ();
	type Session = ();
}

async fn server(plugin: organization::Options) -> BetterAuth<App> {
	let options = Options {
		base_url: Some(BaseUrl::Static(BASE.into())),
		secret: Some("a-test-secret-that-is-long-enough-for-better-auth".into()),
		email_and_password: EmailAndPasswordOptions { enabled: true, ..Default::default() },
		..Default::default()
	};
	let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
	let auth = BetterAuth::builder(options, App).database(pool).plugin(plugin).build().await.unwrap();
	auth.migrate().await.unwrap();
	auth
}

/// One request through the tower service: status and JSON body.
async fn call(auth: &BetterAuth<App>, method: &str, path: &str, cookie: &str, body: Option<Value>) -> (u16, Value) {
	let req = http::Request::builder()
		.method(method)
		.uri(format!("/api/auth{path}"))
		.header("origin", BASE)
		.header("host", "localhost:3000")
		.header("content-type", "application/json")
		.header("cookie", cookie);
	let body = body.map(|b| b.to_string()).unwrap_or_default();
	let res = auth.service().call(req.body(Full::new(Bytes::from(body))).unwrap()).await.unwrap();
	let (parts, body) = res.into_parts();
	let bytes = body.collect().await.unwrap().to_bytes();
	(parts.status.as_u16(), serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// A new user: their session cookie and id.
async fn sign_up(auth: &BetterAuth<App>, name: &str) -> (String, String) {
	let email = format!("{}@example.com", name.to_lowercase());
	let res = auth.api().sign_up_email(SignUpEmail::new(name, email, "password1234")).with_response().await.unwrap();
	let cookie = res.headers.get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()?.split(';').next().map(String::from)).collect::<Vec<_>>();
	(cookie.join("; "), res.value.user.id)
}

fn headers(cookie: &str) -> HeaderMap {
	let mut h = HeaderMap::new();
	h.insert("cookie", cookie.parse().unwrap());
	h.insert("origin", BASE.parse().unwrap());
	h
}

fn statements(resource: &str, actions: &[&str]) -> Statements {
	Statements::from([(resource.to_string(), actions.iter().map(|a| a.to_string()).collect())])
}

#[tokio::test]
async fn a_user_is_invited_joins_and_is_removed() {
	let auth = server(organization::Options::default()).await;
	let (ada, ada_id) = sign_up(&auth, "Ada").await;
	let (grace, grace_id) = sign_up(&auth, "Grace").await;

	let (status, org) =
		call(&auth, "POST", "/organization/create", &ada, Some(json!({ "name": "Acme", "slug": "acme", "metadata": { "plan": "free" } }))).await;
	assert_eq!(status, 200, "{org}");
	let org_id = org["id"].as_str().unwrap();
	assert_eq!(org["metadata"], json!({ "plan": "free" }));
	assert_eq!((org["members"][0]["userId"].as_str(), org["members"][0]["role"].as_str()), (Some(ada_id.as_str()), Some("owner")));
	let (status, taken) = call(&auth, "POST", "/organization/check-slug", &ada, Some(json!({ "slug": "acme" }))).await;
	assert_eq!((status, taken["code"].as_str()), (400, Some("ORGANIZATION_SLUG_ALREADY_TAKEN")));

	// Creating it made it Ada's active organization, so she need not name it.
	let invite = json!({ "email": "Grace@Example.com", "role": "member" });
	let (status, invitation) = call(&auth, "POST", "/organization/invite-member", &ada, Some(invite.clone())).await;
	assert_eq!(status, 200, "{invitation}");
	assert_eq!((invitation["status"].as_str(), invitation["email"].as_str()), (Some("pending"), Some("grace@example.com")));
	assert_eq!(invitation["organizationId"], json!(org_id));
	let invitation_id = invitation["id"].as_str().unwrap();
	let (status, again) = call(&auth, "POST", "/organization/invite-member", &ada, Some(invite)).await;
	assert_eq!((status, again["code"].as_str()), (400, Some("USER_IS_ALREADY_INVITED_TO_THIS_ORGANIZATION")));
	let (status, unknown) =
		call(&auth, "POST", "/organization/invite-member", &ada, Some(json!({ "email": "linus@example.com", "role": "janitor" }))).await;
	assert_eq!((status, unknown["message"].as_str()), (400, Some("ROLE_NOT_FOUND: janitor")));

	// Only the invited user can read and accept it.
	let (status, shown) = call(&auth, "GET", &format!("/organization/get-invitation?id={invitation_id}"), &grace, None).await;
	assert_eq!(status, 200, "{shown}");
	assert_eq!((shown["organizationName"].as_str(), shown["inviterEmail"].as_str()), (Some("Acme"), Some("ada@example.com")));
	let (status, not_hers) = call(&auth, "POST", "/organization/accept-invitation", &ada, Some(json!({ "invitationId": invitation_id }))).await;
	assert_eq!((status, not_hers["code"].as_str()), (403, Some("YOU_ARE_NOT_THE_RECIPIENT_OF_THE_INVITATION")));
	let (status, accepted) = call(&auth, "POST", "/organization/accept-invitation", &grace, Some(json!({ "invitationId": invitation_id }))).await;
	assert_eq!(status, 200, "{accepted}");
	assert_eq!(accepted["invitation"]["status"], json!("accepted"));
	assert_eq!((accepted["member"]["userId"].as_str(), accepted["member"]["role"].as_str()), (Some(grace_id.as_str()), Some("member")));
	let (status, twice) = call(&auth, "POST", "/organization/accept-invitation", &grace, Some(json!({ "invitationId": invitation_id }))).await;
	assert_eq!((status, twice["code"].as_str()), (400, Some("INVITATION_NOT_FOUND")));

	// Accepting made the organization Grace's active one.
	let (status, members) = call(&auth, "GET", "/organization/list-members", &grace, None).await;
	assert_eq!(status, 200, "{members}");
	assert_eq!(members["total"], json!(2));
	let mut emails: Vec<&str> = members["members"].as_array().unwrap().iter().map(|m| m["user"]["email"].as_str().unwrap()).collect();
	emails.sort();
	assert_eq!(emails, ["ada@example.com", "grace@example.com"]);

	// A member may read roles but not invite; the owner may.
	let may = |permissions: Value| json!({ "permissions": permissions, "organizationId": org_id });
	let (status, check) = call(&auth, "POST", "/organization/has-permission", &grace, Some(may(json!({ "invitation": ["create"] })))).await;
	assert_eq!((status, &check), (200, &json!({ "error": null, "success": false })));
	let (_, check) = call(&auth, "POST", "/organization/has-permission", &grace, Some(may(json!({ "ac": ["read"] })))).await;
	assert_eq!(check["success"], json!(true));
	let (_, check) =
		call(&auth, "POST", "/organization/has-permission", &ada, Some(may(json!({ "invitation": ["create"], "member": ["delete"] })))).await;
	assert_eq!(check["success"], json!(true));
	let (status, both) = call(
		&auth,
		"POST",
		"/organization/has-permission",
		&ada,
		Some(json!({ "permission": { "ac": ["read"] }, "permissions": { "ac": ["read"] } })),
	)
	.await;
	assert_eq!(status, 400, "{both}");
	assert_eq!(both["message"], json!("[body] Invalid input: more than one option matched"));

	// So Grace cannot see the invitations or remove anyone, and the owner
	// cannot be removed by her.
	let (status, hidden) = call(&auth, "GET", "/organization/list-invitations", &grace, None).await;
	assert_eq!((status, hidden["code"].as_str()), (403, Some("YOU_ARE_NOT_ALLOWED_TO_LIST_INVITATIONS")));
	let (status, denied) = call(&auth, "POST", "/organization/remove-member", &grace, Some(json!({ "memberIdOrEmail": "ada@example.com" }))).await;
	assert_eq!((status, denied["code"].as_str()), (400, Some("YOU_CANNOT_LEAVE_THE_ORGANIZATION_AS_THE_ONLY_OWNER")));

	let (status, removed) =
		call(&auth, "POST", "/organization/remove-member", &ada, Some(json!({ "memberIdOrEmail": "grace@example.com", "organizationId": org_id })))
			.await;
	assert_eq!(status, 200, "{removed}");
	assert_eq!(removed["member"]["userId"], json!(grace_id));
	let (_, full) = call(&auth, "GET", "/organization/get-full-organization", &ada, None).await;
	assert_eq!(full["members"].as_array().unwrap().len(), 1);
	assert_eq!(full["invitations"][0]["status"], json!("accepted"));
	let (status, gone) = call(&auth, "GET", &format!("/organization/get-full-organization?organizationId={org_id}"), &grace, None).await;
	assert_eq!((status, gone["code"].as_str()), (403, Some("USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION")));

	// The sole owner cannot leave; she can delete the organization.
	let (status, stuck) = call(&auth, "POST", "/organization/leave", &ada, Some(json!({ "organizationId": org_id }))).await;
	assert_eq!((status, stuck["code"].as_str()), (400, Some("YOU_CANNOT_LEAVE_THE_ORGANIZATION_AS_THE_ONLY_OWNER")));
	let (status, deleted) = call(&auth, "POST", "/organization/delete", &ada, Some(json!({ "organizationId": org_id }))).await;
	assert_eq!((status, deleted["id"].as_str()), (200, Some(org_id)));
	let (_, list) = call(&auth, "GET", "/organization/list", &ada, None).await;
	assert_eq!(list, json!([]));
}

#[tokio::test]
async fn teams_fill_up_and_an_organization_defines_its_own_roles() {
	let ac = AccessControl::new([
		("project", vec!["create", "read"]),
		("organization", vec!["update", "delete"]),
		("member", vec!["create", "update", "delete"]),
		("invitation", vec!["create", "cancel"]),
		("team", vec!["create", "update", "delete"]),
		("ac", vec!["create", "read", "update", "delete"]),
	]);
	let mut owner = organization::owner_role();
	owner.statements.insert("project".into(), vec!["create".into(), "read".into()]);
	let roles = [("owner".to_string(), owner), ("member".to_string(), organization::member_role())];
	let auth = server(organization::Options {
		teams: Teams { enabled: true, maximum_members_per_team: Some(Setting::Value(2)), ..Default::default() },
		dynamic_access_control: DynamicAccessControl { enabled: true, ..Default::default() },
		ac: Some(ac),
		roles: Some(roles.into()),
		..Default::default()
	})
	.await;
	let api = auth.organization();
	let (ada, ada_id) = sign_up(&auth, "Ada").await;
	let (grace, grace_id) = sign_up(&auth, "Grace").await;
	let (linus, linus_id) = sign_up(&auth, "Linus").await;
	let (ada, grace, linus) = (headers(&ada), headers(&grace), headers(&linus));

	let org = api.create(CreateOrganization { name: "Acme".into(), slug: "acme".into(), ..Default::default() }).headers(&ada).await.unwrap();
	let org_id = org.organization.id.clone();
	assert_eq!(org.members[0].role, "owner");
	let renamed = api.update(&ada, UpdateOrganization { name: Some("Acme Corp".into()), ..Default::default() }).await.unwrap().unwrap();
	assert_eq!((renamed.name.as_str(), renamed.slug.as_str()), ("Acme Corp", "acme"));

	// A new organization has a default team, named after it, with its creator in it.
	let teams = api.list_teams(&ada, None).await.unwrap();
	assert_eq!(teams.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), ["Acme"]);
	let default_team = teams[0].id.clone();
	assert_eq!(api.list_team_members(&ada, None).await.unwrap().iter().map(|m| m.user_id.as_str()).collect::<Vec<_>>(), [ada_id.as_str()]);

	// Grace is invited straight into a second team.
	let support = api.create_team(&ada, CreateTeam { name: "Support".into(), ..Default::default() }).await.unwrap();
	let invited = api
		.invite_member(
			&ada,
			InviteMember { email: "grace@example.com".into(), role: "member".into(), team_ids: vec![support.id.clone()], ..Default::default() },
		)
		.await
		.unwrap();
	assert_eq!(invited.team_id.as_deref(), Some(support.id.as_str()));
	let accepted = api.accept_invitation(&grace, &invited.id).await.unwrap();
	assert_eq!((accepted.member.user_id.as_str(), accepted.member.role.as_str()), (grace_id.as_str(), "member"));
	assert_eq!(api.list_user_teams(&grace).await.unwrap().iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), ["Support"]);

	// Linus is added by the server, and the two-seat team fills up.
	let added = api
		.add_member(organization::AddMember {
			user_id: linus_id.clone(),
			role: "member".into(),
			organization_id: Some(org_id.clone()),
			team_id: None,
		})
		.await
		.unwrap();
	assert_eq!(added.role, "member");
	let seat = |user: &str| TeamMembership { team_id: support.id.clone(), user_id: user.to_string(), organization_id: None };
	assert_eq!(api.add_team_member(&ada, seat(&linus_id)).await.unwrap().user_id, linus_id);
	let full = api.add_team_member(&ada, seat(&ada_id)).await.unwrap_err();
	assert!(full.as_api().unwrap().is(codes::TEAM_MEMBER_LIMIT_REACHED), "{full}");
	let not_allowed = api.add_team_member(&grace, seat(&ada_id)).await.unwrap_err();
	assert!(not_allowed.as_api().unwrap().is(codes::YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_TEAM_MEMBER), "{not_allowed}");
	assert_eq!(api.remove_team_member(&ada, seat(&linus_id)).await.unwrap().message, "Team member removed successfully.");
	assert_eq!(api.add_team_member(&ada, seat(&ada_id)).await.unwrap().user_id, ada_id, "the seat is free again");

	// The last team stays; any other can go.
	assert_eq!(api.remove_team(&ada, &support.id, None).await.unwrap().message, "Team removed successfully.");
	let last = api.remove_team(&ada, &default_team, Some(&org_id)).await.unwrap_err();
	assert!(last.as_api().unwrap().is(codes::YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_TEAM), "her active team: {last}");

	// The organization defines a role of its own, and a member is given it.
	let cookie = |h: &HeaderMap| h.get("cookie").unwrap().to_str().unwrap().to_string();
	let role = json!({ "role": "Editor", "permission": { "project": ["read"], "invitation": ["create"] } });
	let (status, denied) = call(&auth, "POST", "/organization/create-role", &cookie(&grace), Some(role.clone())).await;
	assert_eq!((status, denied["code"].as_str()), (403, Some("YOU_ARE_NOT_ALLOWED_TO_CREATE_A_ROLE")));
	let (status, created) = call(&auth, "POST", "/organization/create-role", &cookie(&ada), Some(role)).await;
	assert_eq!(status, 200, "{created}");
	assert_eq!((created["roleData"]["role"].as_str(), &created["statements"]["project"]), (Some("editor"), &json!(["read"])));
	let (status, invalid) =
		call(&auth, "POST", "/organization/create-role", &cookie(&ada), Some(json!({ "role": "billing", "permission": { "invoice": ["read"] } })))
			.await;
	assert_eq!((status, invalid["code"].as_str()), (400, Some("INVALID_RESOURCE")));

	let may_invite = statements("invitation", &["create"]);
	assert!(!api.has_permission(&grace, &may_invite, None).await.unwrap().success);
	let members = api.list_members(&ada, ListMembers::default()).await.unwrap();
	assert_eq!(members.total, 3);
	let grace_member = members.members.iter().find(|m| m.user.email == "grace@example.com").unwrap().member.id.clone();
	let promoted = api
		.update_member_role(&ada, UpdateMemberRole { member_id: grace_member.clone(), role: "member,editor".into(), organization_id: None })
		.await
		.unwrap();
	assert_eq!(promoted.role, "member,editor");
	assert!(api.has_permission(&grace, &may_invite, None).await.unwrap().success);
	assert!(api.has_permission(&grace, &statements("project", &["read"]), None).await.unwrap().success);
	assert!(!api.has_permission(&grace, &statements("project", &["create"]), None).await.unwrap().success);
	let (status, in_use) = call(&auth, "POST", "/organization/delete-role", &cookie(&ada), Some(json!({ "roleName": "editor" }))).await;
	assert_eq!((status, in_use["code"].as_str()), (400, Some("ROLE_IS_ASSIGNED_TO_MEMBERS")));

	// Now Grace can invite, and the invitations she sees leave out none.
	let (hopper, _) = sign_up(&auth, "Hopper").await;
	let hers =
		api.invite_member(&grace, InviteMember { email: "hopper@example.com".into(), role: "member".into(), ..Default::default() }).await.unwrap();
	assert_eq!(api.list_invitations(&grace, None).await.unwrap().len(), 2);
	assert!(api.reject_invitation(&headers(&hopper), &hers.id).await.unwrap().invitation.is_some_and(|i| i.status == "rejected"));

	let gone = api.remove_member(&ada, RemoveMember { member_id_or_email: grace_member, organization_id: None }).await.unwrap();
	assert_eq!(gone.member.user_id, grace_id);
	assert_eq!(api.leave(&linus, &org_id).await.unwrap().user.email, "linus@example.com");
	let full = api.get_full(&ada, WhichOrganization { organization_slug: Some("acme".into()), ..Default::default() }).await.unwrap().unwrap();
	assert_eq!(full.members.len(), 1);
	assert_eq!(full.teams.map(|t| t.len()), Some(1));
	assert!(api.set_active(&ada, None).await.unwrap().is_none());
	assert_eq!(api.list(&ada).await.unwrap().len(), 1);
	// What a role allows is decided in Rust, from its statements alone.
	assert!(Role::new([("project", vec!["read"])]).allows(&json!({ "project": ["read"] })));
}
