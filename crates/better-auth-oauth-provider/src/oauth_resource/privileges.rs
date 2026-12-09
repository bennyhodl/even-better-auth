//! `oauthResource/privileges.ts` upstream.

use better_auth::api::Ctx;
use better_auth::db::SessionWithUser;
use better_auth::{ApiError, Result};
use serde_json::{Value, json};

use crate::OAuthProvider;
use crate::utils::headers_arg;

/// What `resourcePrivileges` is asked to allow, the vocabulary of
/// `clientPrivileges`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceAction {
	Create,
	Read,
	Update,
	Delete,
	List,
	Link,
	Unlink,
}

impl ResourceAction {
	pub fn as_str(self) -> &'static str {
		match self {
			ResourceAction::Create => "create",
			ResourceAction::Read => "read",
			ResourceAction::Update => "update",
			ResourceAction::Delete => "delete",
			ResourceAction::List => "list",
			ResourceAction::Link => "link",
			ResourceAction::Unlink => "unlink",
		}
	}
}

/// `assertResourcePrivileges`: a session is required, and
/// `resourcePrivileges` (when set) must allow the action. Without it any
/// signed-in user manages resources.
pub async fn assert_resource_privileges(
	ctx: &Ctx,
	provider: &OAuthProvider,
	session: Option<&SessionWithUser>,
	action: ResourceAction,
	resource_id: Option<&str>,
) -> Result<()> {
	let Some(session) = session else { return Err(ApiError::new("UNAUTHORIZED", None).into()) };
	let Some(headers) = &ctx.headers else { return Err(ApiError::new("BAD_REQUEST", None).into()) };
	let Some(privileges) = &provider.options().resource_privileges else { return Ok(()) };
	let mut input = json!({ "headers": headers_arg(headers), "action": action.as_str(), "session": session.session, "user": session.user });
	if let Some(resource_id) = resource_id {
		input["resourceId"] = Value::from(resource_id);
	}
	if !better_auth::db::schema::truthy(&privileges.call(vec![input]).await?) {
		return Err(ApiError::new("UNAUTHORIZED", None).into());
	}
	Ok(())
}
