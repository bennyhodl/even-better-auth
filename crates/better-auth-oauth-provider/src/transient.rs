//! Which failed fetches of a client's metadata resources are transient,
//! `utils/transient-fetch-failure.ts` upstream: a stored client or key set
//! may stand in while the host recovers from one of these, never from a
//! wrong answer.
//!
//! A transport reports a failure as an error whose cause chain carries a
//! `code`, the way Node's network errors do.

use better_auth::Error;
use serde_json::{Value, json};

/// Node's codes for a connection that may work on a retry. `ENOTFOUND` is
/// not one: a name that does not resolve is not transient.
const TRANSIENT_NETWORK_ERROR_CODES: [&str; 11] = [
	"EAI_AGAIN",
	"ECONNRESET",
	"ECONNREFUSED",
	"ETIMEDOUT",
	"EHOSTUNREACH",
	"ENETUNREACH",
	"EPIPE",
	"UND_ERR_CONNECT_TIMEOUT",
	"UND_ERR_HEADERS_TIMEOUT",
	"UND_ERR_BODY_TIMEOUT",
	"UND_ERR_SOCKET",
];

/// A local capacity limit refused the fetch, which says nothing about the
/// host.
pub const DNS_LOOKUP_LIMIT_CODE: &str = "ERR_CIMD_DNS_LOOKUP_LIMIT";
/// A timeout ended a request already sent to the host, so it counts as an
/// outage of that host.
pub const REQUEST_ABORTED_CODE: &str = "ERR_CIMD_REQUEST_ABORTED";
/// A timeout ended a DNS lookup, which may have waited behind other hosts'
/// lookups: it says nothing about this host.
pub const DNS_LOOKUP_ABORTED_CODE: &str = "ERR_CIMD_DNS_LOOKUP_ABORTED";

/// A transport failed after its deadline aborted it, whatever it failed
/// with.
pub const DEADLINE_EXCEEDED_CODE: &str = "ERR_CIMD_DEADLINE_EXCEEDED";

/// RFC 5861 §4: the statuses `stale-if-error` covers.
const TRANSIENT_HTTP_STATUSES: [u16; 4] = [500, 502, 503, 504];

/// A failed fetch carrying `code`, as a transport reports one.
pub fn fetch_error(message: impl Into<String>, code: &str) -> Error {
	let message = message.into();
	Error::Internal { name: "TypeError".into(), cause: Some(Box::new(json!({ "code": code, "message": message }))), message }
}

fn some_code_in_cause_chain(error: &Error, codes: &[&str]) -> bool {
	let Error::Internal { cause: Some(cause), .. } = error else { return false };
	let mut current: Option<&Value> = Some(cause);
	// A thrown value's chain is finite; the bound guards one that is not.
	for _ in 0..32 {
		let Some(candidate) = current else { return false };
		if candidate.get("code").and_then(Value::as_str).is_some_and(|code| codes.contains(&code)) {
			return true;
		}
		current = candidate.get("cause");
	}
	false
}

/// `isTransientNetworkError`.
pub fn is_transient_network_error(error: &Error) -> bool {
	some_code_in_cause_chain(error, &TRANSIENT_NETWORK_ERROR_CODES)
}

/// `isLocalCapacityRefusal`.
pub fn is_local_capacity_refusal(error: &Error) -> bool {
	some_code_in_cause_chain(error, &[DNS_LOOKUP_LIMIT_CODE])
}

/// `isTransientAbort`: a timeout ended a request the transport had already
/// sent to the host. A timeout without the mark may have ended a DNS lookup
/// queued behind other hosts', which any caller can cause, so it does not
/// count.
pub fn is_transient_abort(error: &Error) -> bool {
	some_code_in_cause_chain(error, &[REQUEST_ABORTED_CODE])
}

/// Whether a transport's deadline ended the fetch, before or after it
/// reached the host.
pub fn is_timeout(error: &Error) -> bool {
	some_code_in_cause_chain(error, &[REQUEST_ABORTED_CODE, DNS_LOOKUP_ABORTED_CODE, DEADLINE_EXCEEDED_CODE])
}

/// `isTransientHttpStatus`.
pub fn is_transient_http_status(status: u16) -> bool {
	TRANSIENT_HTTP_STATUSES.contains(&status)
}
