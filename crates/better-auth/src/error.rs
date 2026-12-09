//! Errors, shaped the way better-auth puts them on the wire.
//!
//! An [`ApiError`] becomes an HTTP response: its status, and its body
//! (`{"message", "code"}` for every error better-auth raises). Anything else
//! is an [`Error::Internal`], which the router turns into an empty 500.

use http::HeaderMap;
use serde_json::{Map, Value, json};

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
	#[error("{0}")]
	Api(Box<ApiError>),
	/// A failure that is not part of the API contract: a database error, a
	/// misconfiguration found at request time. `name` mirrors the JS error
	/// class name (`BetterAuthError`, `Error`, ...).
	#[error("{name}: {message}")]
	Internal {
		name: String,
		message: String,
		/// The original thrown value, when it came from user code (JSON).
		cause: Option<Box<Value>>,
	},
}

impl Error {
	pub fn internal(message: impl Into<String>) -> Self {
		Error::Internal { name: "Error".into(), message: message.into(), cause: None }
	}
	/// A non-`Error` value thrown, as upstream throws response bodies
	/// (`throw data`). Hosts rethrow `value` itself.
	pub fn thrown(value: Value) -> Self {
		let message = value.get("message").and_then(Value::as_str).map(String::from).unwrap_or_else(|| value.to_string());
		Error::Internal { name: "Object".into(), message, cause: Some(Box::new(value)) }
	}
	/// The value [`thrown`](Error::thrown) carries.
	pub fn thrown_value(&self) -> Option<&Value> {
		match self {
			Error::Internal { name, cause: Some(c), .. } if name == "Object" => Some(c),
			_ => None,
		}
	}
	/// A configuration error, `BetterAuthError` upstream.
	pub fn config(message: impl Into<String>) -> Self {
		Error::Internal { name: "BetterAuthError".into(), message: message.into(), cause: None }
	}
	/// The core error code of an API error; see [`ApiError::error_code`].
	pub fn error_code(&self) -> Option<ErrorCode> {
		self.as_api()?.error_code()
	}
	pub fn as_api(&self) -> Option<&ApiError> {
		match self {
			Error::Api(e) => Some(e),
			Error::Internal { .. } => None,
		}
	}
}

impl From<ApiError> for Error {
	fn from(e: ApiError) -> Self {
		Error::Api(Box::new(e))
	}
}

impl From<serde_json::Error> for Error {
	fn from(e: serde_json::Error) -> Self {
		Error::internal(e.to_string())
	}
}

/// An error with an HTTP status, `APIError` upstream.
#[derive(Debug, Clone)]
pub struct ApiError {
	/// The status as better-call names it (`"BAD_REQUEST"`), or the bare code
	/// for statuses raised by number.
	pub status: Status,
	pub body: Option<Value>,
	/// Headers to send with the error response, such as `location` on a
	/// redirect.
	pub headers: HeaderMap,
	/// The underlying failure, kept off the wire (`error.cause` upstream).
	pub cause: Option<Value>,
	/// Built by `oauth2::verify::insufficient_scope_error`, which validates
	/// what a resource server copies into its challenge. Upstream keeps
	/// these errors in a `WeakSet`, so an error built by hand with the same
	/// body is not one of them.
	pub(crate) insufficient_scope: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
	Named(&'static str),
	Code(u16),
}

impl Status {
	pub fn code(self) -> u16 {
		match self {
			Status::Code(c) => c,
			Status::Named(name) => status_code(name).unwrap_or(500),
		}
	}
	/// The value JS sees as `error.status`.
	pub fn to_json(self) -> Value {
		match self {
			Status::Named(name) => Value::String(name.into()),
			Status::Code(c) => json!(c),
		}
	}
}

impl std::fmt::Display for ApiError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "{}", self.message())
	}
}

impl std::error::Error for ApiError {}

impl ApiError {
	pub fn new(status: &'static str, body: Option<Value>) -> Self {
		ApiError { status: Status::Named(status), body, headers: HeaderMap::new(), cause: None, insufficient_scope: false }
	}
	pub fn with_code(status: u16, body: Option<Value>) -> Self {
		ApiError { status: Status::Code(status), body, headers: HeaderMap::new(), cause: None, insufficient_scope: false }
	}
	/// `APIError.from(status, { code, message })`.
	pub fn from_code(status: &'static str, code: ErrorCode) -> Self {
		Self::new(status, Some(json!({ "message": code.message, "code": code.code })))
	}
	/// `new APIError(status, { message })`.
	pub fn msg(status: &'static str, message: impl Into<String>) -> Self {
		Self::new(status, Some(json!({ "message": message.into() })))
	}
	/// `new APIError(status, { message, code })`.
	pub fn coded(status: &'static str, code: &str, message: impl Into<String>) -> Self {
		Self::new(status, Some(json!({ "message": message.into(), "code": code })))
	}
	/// A redirect, `ctx.redirect(url)` upstream: a 302 with a `location`.
	pub fn redirect(location: &str, mut headers: HeaderMap) -> Self {
		if let Ok(v) = location.parse() {
			headers.insert(http::header::LOCATION, v);
		}
		ApiError { status: Status::Named("FOUND"), body: None, headers, cause: None, insufficient_scope: false }
	}
	/// Attaches the failure that caused this error.
	pub fn with_cause(mut self, cause: &Error) -> Self {
		self.cause = Some(match cause {
			Error::Internal { cause: Some(c), .. } => (**c).clone(),
			Error::Internal { name, message, .. } => json!({ "name": name, "message": message }),
			Error::Api(a) => json!({ "name": "APIError", "message": a.message(), "body": a.body }),
		});
		self
	}

	pub fn status_code(&self) -> u16 {
		self.status.code()
	}
	pub fn message(&self) -> String {
		self.body.as_ref().and_then(|b| b.get("message")).and_then(Value::as_str).unwrap_or_default().to_string()
	}
	pub fn code(&self) -> Option<&str> {
		self.body.as_ref()?.get("code")?.as_str()
	}
	/// Whether this error carries `code`, from any table, a plugin crate's
	/// included.
	pub fn is(&self, code: ErrorCode) -> bool {
		self.code() == Some(code.code)
	}
	/// The core error code, to match on:
	/// `Some(codes::INVALID_EMAIL_OR_PASSWORD) => ...`, or a plugin's code
	/// (`organization::codes::...`). `None` for codes outside every table
	/// (your hooks').
	pub fn error_code(&self) -> Option<ErrorCode> {
		let code = self.code()?;
		TABLES.iter().flat_map(|t| t.iter()).copied().find(|c| c.code == code)
	}
	/// Adds fields to the body, keeping `message` and `code` first.
	pub fn extend_body(mut self, extra: Map<String, Value>) -> Self {
		let mut body = match self.body.take() {
			Some(Value::Object(m)) => m,
			_ => Map::new(),
		};
		body.extend(extra);
		self.body = Some(Value::Object(body));
		self
	}
	pub fn is_redirect(&self) -> bool {
		self.status == Status::Named("FOUND")
	}
}

/// A `{ code, message }` pair, one entry of an error-code table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorCode {
	pub code: &'static str,
	pub message: &'static str,
}

/// An error-code table: a `codes` module of `ErrorCode` constants and `ALL`.
/// Plugin crates declare theirs with it too.
#[macro_export]
macro_rules! error_codes {
	($(#[$doc:meta])* $($name:ident = $msg:literal,)*) => {
		$(#[$doc])*
		#[allow(non_snake_case)]
		pub mod codes {
			use $crate::error::ErrorCode;
			$(pub const $name: ErrorCode = ErrorCode { code: stringify!($name), message: $msg };)*
			pub const ALL: &[ErrorCode] = &[$($name),*];
		}
	};
}
pub use crate::error_codes;

/// Every table [`ApiError::error_code`] knows: the core's, then the
/// plugins'.
const TABLES: &[&[ErrorCode]] = &[
	codes::ALL,
	crate::plugins::multi_session::codes::ALL,
	crate::plugins::email_otp::codes::ALL,
	crate::plugins::organization::codes::ALL,
	crate::plugins::api_key::codes::ALL,
	crate::plugins::generic_oauth::codes::ALL,
	crate::plugins::device_authorization::codes::ALL,
];

error_codes! {
	/// `BASE_ERROR_CODES` upstream.
	USER_NOT_FOUND = "User not found",
	FAILED_TO_CREATE_USER = "Failed to create user",
	FAILED_TO_CREATE_SESSION = "Failed to create session",
	FAILED_TO_UPDATE_USER = "Failed to update user",
	FAILED_TO_GET_SESSION = "Failed to get session",
	INVALID_PASSWORD = "Invalid password",
	INVALID_EMAIL = "Invalid email",
	INVALID_EMAIL_OR_PASSWORD = "Invalid email or password",
	INVALID_USER = "Invalid user",
	SOCIAL_ACCOUNT_ALREADY_LINKED = "Social account already linked",
	PROVIDER_NOT_FOUND = "Provider not found",
	INVALID_TOKEN = "Invalid token",
	TOKEN_EXPIRED = "Token expired",
	ID_TOKEN_NOT_SUPPORTED = "id_token not supported",
	FAILED_TO_GET_USER_INFO = "Failed to get user info",
	USER_EMAIL_NOT_FOUND = "User email not found",
	EMAIL_NOT_VERIFIED = "Email not verified",
	PASSWORD_TOO_SHORT = "Password too short",
	PASSWORD_TOO_LONG = "Password too long",
	USER_ALREADY_EXISTS = "User already exists.",
	USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL = "User already exists. Use another email.",
	EMAIL_CAN_NOT_BE_UPDATED = "Email can not be updated",
	CHANGE_EMAIL_DISABLED = "Change email is disabled",
	CREDENTIAL_ACCOUNT_NOT_FOUND = "Credential account not found",
	SESSION_EXPIRED = "Session expired. Re-authenticate to perform this action.",
	FAILED_TO_UNLINK_LAST_ACCOUNT = "You can't unlink your last account",
	ACCOUNT_NOT_FOUND = "Account not found",
	USER_ALREADY_HAS_PASSWORD = "User already has a password. Provide that to delete the account.",
	CROSS_SITE_NAVIGATION_LOGIN_BLOCKED = "Cross-site navigation login blocked. This request appears to be a CSRF attack.",
	VERIFICATION_EMAIL_NOT_ENABLED = "Verification email isn't enabled",
	EMAIL_ALREADY_VERIFIED = "Email is already verified",
	EMAIL_MISMATCH = "Email mismatch",
	SESSION_NOT_FRESH = "Session is not fresh",
	LINKED_ACCOUNT_ALREADY_EXISTS = "Linked account already exists",
	INVALID_ORIGIN = "Invalid origin",
	INVALID_CALLBACK_URL = "Invalid callbackURL",
	INVALID_REDIRECT_URL = "Invalid redirectURL",
	INVALID_ERROR_CALLBACK_URL = "Invalid errorCallbackURL",
	INVALID_NEW_USER_CALLBACK_URL = "Invalid newUserCallbackURL",
	MISSING_OR_NULL_ORIGIN = "Missing or null Origin",
	CALLBACK_URL_REQUIRED = "callbackURL is required",
	FAILED_TO_CREATE_VERIFICATION = "Unable to create verification",
	FIELD_NOT_ALLOWED = "Field not allowed to be set",
	ASYNC_VALIDATION_NOT_SUPPORTED = "Async validation is not supported",
	VALIDATION_ERROR = "Validation Error",
	MISSING_FIELD = "Field is required",
	METHOD_NOT_ALLOWED_DEFER_SESSION_REQUIRED = "POST method requires deferSessionRefresh to be enabled in session config",
	BODY_MUST_BE_AN_OBJECT = "Body must be an object",
	PASSWORD_ALREADY_SET = "User already has a password set",
	// Raised by endpoints with these codes but not in `BASE_ERROR_CODES`.
	ACCESS_TOKEN_NOT_FOUND = "Access token not found",
	EMAIL_PASSWORD_DISABLED = "Email and password is not enabled",
	EMAIL_PASSWORD_SIGN_UP_DISABLED = "Email and password sign up is not enabled",
	FAILED_TO_GET_ACCESS_TOKEN = "Failed to get a valid access token",
	FAILED_TO_REFRESH_ACCESS_TOKEN = "Failed to refresh access token",
	REFRESH_TOKEN_NOT_FOUND = "Refresh token not found",
	RESET_PASSWORD_DISABLED = "Reset password isn't enabled",
	USER_ID_OR_SESSION_REQUIRED = "Either userId or session is required",
	LINKING_FAILED = "Account not linked - unable to create account",
	INTERNAL_SERVER_ERROR = "Internal Server Error",
	NOT_FOUND = "Not found",
	LINKING_DIFFERENT_EMAILS_NOT_ALLOWED = "Account not linked - different emails not allowed",
	LINKING_NOT_ALLOWED = "Account not linked - linking not allowed",
	UNAUTHORIZED = "Unauthorized",
	PROVIDER_NOT_SUPPORTED = "Provider is not supported",
	OAUTH_LINK_ERROR = "OAuth link error",
}

/// better-call's status name table.
pub fn status_code(name: &str) -> Option<u16> {
	Some(match name {
		"OK" => 200,
		"CREATED" => 201,
		"ACCEPTED" => 202,
		"NO_CONTENT" => 204,
		"MULTIPLE_CHOICES" => 300,
		"MOVED_PERMANENTLY" => 301,
		"FOUND" => 302,
		"SEE_OTHER" => 303,
		"NOT_MODIFIED" => 304,
		"TEMPORARY_REDIRECT" => 307,
		"BAD_REQUEST" => 400,
		"UNAUTHORIZED" => 401,
		"PAYMENT_REQUIRED" => 402,
		"FORBIDDEN" => 403,
		"NOT_FOUND" => 404,
		"METHOD_NOT_ALLOWED" => 405,
		"NOT_ACCEPTABLE" => 406,
		"PROXY_AUTHENTICATION_REQUIRED" => 407,
		"REQUEST_TIMEOUT" => 408,
		"CONFLICT" => 409,
		"GONE" => 410,
		"LENGTH_REQUIRED" => 411,
		"PRECONDITION_FAILED" => 412,
		"PAYLOAD_TOO_LARGE" => 413,
		"URI_TOO_LONG" => 414,
		"UNSUPPORTED_MEDIA_TYPE" => 415,
		"RANGE_NOT_SATISFIABLE" => 416,
		"EXPECTATION_FAILED" => 417,
		"I'M_A_TEAPOT" => 418,
		"MISDIRECTED_REQUEST" => 421,
		"UNPROCESSABLE_ENTITY" => 422,
		"LOCKED" => 423,
		"FAILED_DEPENDENCY" => 424,
		"TOO_EARLY" => 425,
		"UPGRADE_REQUIRED" => 426,
		"PRECONDITION_REQUIRED" => 428,
		"TOO_MANY_REQUESTS" => 429,
		"REQUEST_HEADER_FIELDS_TOO_LARGE" => 431,
		"UNAVAILABLE_FOR_LEGAL_REASONS" => 451,
		"INTERNAL_SERVER_ERROR" => 500,
		"NOT_IMPLEMENTED" => 501,
		"BAD_GATEWAY" => 502,
		"SERVICE_UNAVAILABLE" => 503,
		"GATEWAY_TIMEOUT" => 504,
		"HTTP_VERSION_NOT_SUPPORTED" => 505,
		"VARIANT_ALSO_NEGOTIATES" => 506,
		"INSUFFICIENT_STORAGE" => 507,
		"LOOP_DETECTED" => 508,
		"NOT_EXTENDED" => 510,
		"NETWORK_AUTHENTICATION_REQUIRED" => 511,
		_ => return None,
	})
}
