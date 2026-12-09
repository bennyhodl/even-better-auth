//! `oauthClient/privileges.ts` upstream: the one authorization check of
//! every client action.

use better_auth::api::Ctx;
use better_auth::db::SessionWithUser;
use better_auth::{ApiError, Result};
use serde_json::{Value, json};

use crate::OAuthProvider;
use crate::utils::headers_arg;

/// What `clientPrivileges` is asked to allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAction {
	Create,
	Read,
	Update,
	Delete,
	List,
	Rotate,
	ConfigureClientCredentialsScopes,
}

impl ClientAction {
	pub fn as_str(self) -> &'static str {
		match self {
			ClientAction::Create => "create",
			ClientAction::Read => "read",
			ClientAction::Update => "update",
			ClientAction::Delete => "delete",
			ClientAction::List => "list",
			ClientAction::Rotate => "rotate",
			ClientAction::ConfigureClientCredentialsScopes => "configure-client-credentials-scopes",
		}
	}
}

/// `assertClientPrivileges`: a session is required, and `clientPrivileges`
/// (when set) must allow the action. Setting a client credentials scope
/// ceiling needs `clientPrivileges` to exist.
pub async fn assert_client_privileges(
	ctx: &Ctx,
	provider: &OAuthProvider,
	session: Option<&SessionWithUser>,
	action: ClientAction,
	client_id: Option<&str>,
) -> Result<()> {
	let Some(session) = session else { return Err(ApiError::new("UNAUTHORIZED", None).into()) };
	let Some(headers) = &ctx.headers else { return Err(ApiError::new("BAD_REQUEST", None).into()) };
	let privileges = &provider.options().client_privileges;
	if action == ClientAction::ConfigureClientCredentialsScopes && privileges.is_none() {
		return Err(ApiError::new("UNAUTHORIZED", None).into());
	}
	let Some(privileges) = privileges else { return Ok(()) };
	let mut input = json!({ "headers": headers_arg(headers), "action": action.as_str(), "session": session.session, "user": session.user });
	if let Some(client_id) = client_id {
		input["clientId"] = Value::from(client_id);
	}
	if !better_auth::db::schema::truthy(&privileges.call(vec![input]).await?) {
		return Err(ApiError::new("UNAUTHORIZED", None).into());
	}
	Ok(())
}
