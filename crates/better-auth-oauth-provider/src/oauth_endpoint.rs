//! `createOAuthEndpoint` upstream: a body or query that fails its schema is
//! answered with RFC 6749's `{ error, error_description }`, not better-auth's
//! `VALIDATION_ERROR`. An endpoint names the error code of each field in its
//! [`Endpoint::on_validation_error`](better_auth::api::Endpoint), through
//! [`invalid_request`].

use better_auth::validation::{Issue, IssueCode};
use better_auth::{ApiError, Error};
use serde_json::{Value, json};

/// A field's error code (`OAuthFieldErrorCode`): one for any failure, or
/// one for a missing value and one for an unsupported value, the rest
/// falling to the endpoint's default.
#[derive(Debug, Clone, Copy)]
pub enum FieldCode {
	Fixed(&'static str),
	Map { missing: Option<&'static str>, invalid: Option<&'static str> },
}

/// The 400 for `issues`: the first issue's field picks the code from
/// `by_field` (`errorCodesByField`), else `default`.
pub fn invalid_request(issues: &[Issue], by_field: &[(&str, FieldCode)], default: &'static str) -> Error {
	let (error, error_description) = map_issues(issues, by_field, default);
	ApiError::new("BAD_REQUEST", Some(json!({ "error": error, "error_description": error_description }))).into()
}

/// `isMissingValueIssue`.
fn is_missing(issue: &Issue) -> bool {
	matches!(issue.code, IssueCode::InvalidType { .. }) && issue.message.ends_with("received undefined")
}

/// `mapIssuesToOAuthError`.
pub fn map_issues(issues: &[Issue], by_field: &[(&str, FieldCode)], default: &'static str) -> (&'static str, String) {
	let Some(issue) = issues.first() else { return (default, "Invalid request.".into()) };
	let mapping = issue.path.first().and_then(|first| by_field.iter().find(|(f, _)| f == first)).map(|(_, code)| *code);
	let code = match mapping {
		Some(FieldCode::Fixed(code)) => code,
		Some(FieldCode::Map { missing, .. }) if is_missing(issue) => missing.unwrap_or(default),
		Some(FieldCode::Map { invalid, .. }) if matches!(issue.code, IssueCode::InvalidValue { .. }) => invalid.unwrap_or(default),
		_ => default,
	};
	(code, describe(issue, &issue.path.join(".")))
}

/// `describeIssue`.
fn describe(issue: &Issue, field: &str) -> String {
	if field.is_empty() {
		return issue.message.clone();
	}
	match &issue.code {
		IssueCode::InvalidType { expected } => {
			if issue.message.ends_with("received undefined") {
				format!("{field} is required")
			} else if issue.message.ends_with("received array") {
				format!("{field} must not appear more than once")
			} else {
				format!("{field} must be a {expected}")
			}
		}
		IssueCode::InvalidValue { values } if !values.is_empty() => {
			let values: Vec<String> = values.iter().map(|v| v.as_str().map(String::from).unwrap_or_else(|| Value::to_string(v))).collect();
			format!("{field} must be one of: {}", values.join(", "))
		}
		_ => format!("{field}: {}", issue.message),
	}
}
