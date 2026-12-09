//! Fetching a metadata document and saving the client it describes,
//! `client-store.ts` upstream.

use better_auth::api::Ctx;
use better_auth::db::Record;
use better_auth::logger::Logger;
use better_auth::{ApiError, Error, Result};
use better_auth_oauth_provider::{
	ClientMetadataDocument, MetadataRequest, OAuthProvider, is_local_capacity_refusal, is_timeout, is_transient_abort, is_transient_http_status,
	is_transient_network_error, register_client_metadata_document,
};
use futures::future::{Either, select};
use serde_json::{Map, Value, json};

use crate::Settings;
use crate::validate::{ValidationOptions, validate_client_id_url, validate_metadata};

pub const FETCH_TIMEOUT_MS: i64 = 5_000;
/// How long past its own deadline a transport may take to report a
/// timeout, whose classification is better than ours, before ours wins.
const BACKSTOP_GRACE_MS: i64 = 1_000;
const MAX_RESPONSE_BYTES: usize = 5 * 1024;
const FETCH_FAILURE_DESCRIPTION: &str = "Failed to fetch metadata document (network error or redirect blocked)";
pub const CIMD_CLIENT_DISCOVERY_ID: &str = "cimd";

/// A failed fetch or save, with what upstream keeps beside the error.
#[derive(Debug, Clone)]
pub struct Failure {
	pub error: Error,
	/// The host may answer soon: a stored client may stand in.
	pub transient: bool,
	/// The transport threw, so no document was retrieved; neither transient
	/// nor terminal on its own.
	pub transport: bool,
	/// A local DNS capacity limit refused the fetch.
	pub capacity: bool,
	/// The fetch budget refused it.
	pub refusal: bool,
}

impl Failure {
	pub fn of(error: Error) -> Failure {
		Failure { error, transient: false, transport: false, capacity: false, refusal: false }
	}

	/// Why the fetch failed, as a stored client's warning says it.
	pub fn describe(&self) -> String {
		match self.error.as_api() {
			Some(api) => {
				api.body.as_ref().and_then(|b| b.get("error_description")).and_then(Value::as_str).map(String::from).unwrap_or_else(|| api.message())
			}
			None => self.error.to_string(),
		}
	}
}

impl From<Error> for Failure {
	fn from(error: Error) -> Failure {
		Failure::of(error)
	}
}

pub fn invalid_client(description: impl Into<String>) -> Error {
	ApiError::new("BAD_REQUEST", Some(json!({ "error": "invalid_client", "error_description": description.into() }))).into()
}

pub fn temporarily_unavailable(description: &str) -> Error {
	ApiError::new("TOO_MANY_REQUESTS", Some(json!({ "error": "temporarily_unavailable", "error_description": description }))).into()
}

fn transport_error(description: &str, transient: bool) -> Failure {
	Failure { transient, transport: true, ..Failure::of(invalid_client(description)) }
}

fn too_large() -> Failure {
	Failure::of(invalid_client(format!("Metadata document exceeds {}KB size limit", MAX_RESPONSE_BYTES / 1024)))
}

/// `MetadataDocumentResponseCacheHeaders`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CacheHeaders {
	pub cache_control: Option<String>,
	pub vary: Option<String>,
	pub expires: Option<String>,
	pub date: Option<String>,
	pub age: Option<String>,
	pub etag: Option<String>,
	pub last_modified: Option<String>,
}

/// What a fetch found.
pub enum Fetched {
	Modified {
		metadata: Map<String, Value>,
		headers: CacheHeaders,
	},
	/// A 304 for the cached document's validators.
	NotModified {
		headers: CacheHeaders,
	},
}

/// The conditional validators of a validated cached document.
#[derive(Debug, Clone, Default)]
pub struct Validators {
	pub etag: Option<String>,
	pub last_modified: Option<String>,
}

/// `JSON_CONTENT_TYPE_RE`: `application/json` or `application/*+json`.
fn is_json_content_type(content_type: &str) -> bool {
	static RE: std::sync::OnceLock<regex_lite::Regex> = std::sync::OnceLock::new();
	RE.get_or_init(|| regex_lite::Regex::new(r"(?i)^application/(?:[-\w.]+\+)?json\s*(?:;|$)").expect("a valid pattern")).is_match(content_type)
}

/// `fetchClientMetadataDocument`: fetches and validates one document. A 304
/// carries no metadata; the caller joins it with the cached document whose
/// validators it sent.
pub async fn fetch_document(
	settings: &Settings,
	ctx_view: Value,
	logger: &Logger,
	client_id_url: &str,
	validators: Option<&Validators>,
) -> std::result::Result<Fetched, Failure> {
	if let Some(error) = validate_client_id_url(client_id_url) {
		return Err(invalid_client(error).into());
	}
	if let Some(allowed) = &settings.is_metadata_document_url_allowed
		&& !better_auth::db::schema::truthy(&allowed.call(vec![json!(client_id_url), ctx_view]).await?)
	{
		return Err(invalid_client("client_id URL is not permitted by the server's fetch policy").into());
	}
	let mut request = MetadataRequest {
		url: client_id_url.to_string(),
		headers: vec![("accept".into(), "application/json".into())],
		timeout_ms: FETCH_TIMEOUT_MS as u64,
		max_body_bytes: MAX_RESPONSE_BYTES,
	};
	let validators = validators.filter(|v| v.etag.is_some() || v.last_modified.is_some());
	if let Some(etag) = validators.and_then(|v| v.etag.clone()) {
		request.headers.push(("if-none-match".into(), etag));
	}
	if let Some(last_modified) = validators.and_then(|v| v.last_modified.clone()) {
		request.headers.push(("if-modified-since".into(), last_modified));
	}
	// The transport enforces the deadline; this settles one that does not.
	let fetch = settings.fetch.fetch(&request);
	let backstop = better_auth::runtime::sleep(FETCH_TIMEOUT_MS + BACKSTOP_GRACE_MS);
	let timed_out_description = format!("Metadata document fetch timed out after {FETCH_TIMEOUT_MS}ms");
	let response = match select(Box::pin(fetch), Box::pin(backstop)).await {
		Either::Left((Ok(response), _)) => response,
		Either::Left((Err(error), _)) => {
			if is_local_capacity_refusal(&error) {
				return Err(Failure { capacity: true, ..Failure::of(temporarily_unavailable("metadata DNS lookup capacity exceeded")) });
			}
			let timed_out = is_timeout(&error);
			let description = if timed_out { timed_out_description.as_str() } else { FETCH_FAILURE_DESCRIPTION };
			// A refusal that arrives after the timeout fired is still a refusal.
			let transient = (timed_out && is_transient_abort(&error)) || is_transient_network_error(&error);
			return Err(transport_error(description, transient));
		}
		Either::Right(_) => return Err(transport_error(&timed_out_description, false)),
	};
	if response.redirected {
		return Err(invalid_client("Metadata document fetch must not follow redirects").into());
	}
	let header = |name: &str| response.header(name).map(String::from);
	let headers = CacheHeaders {
		cache_control: header("cache-control"),
		vary: header("vary"),
		expires: header("expires"),
		date: header("date"),
		age: header("age"),
		etag: header("etag"),
		last_modified: header("last-modified"),
	};
	if response.status == 304 {
		if validators.is_none() {
			return Err(invalid_client("Metadata document returned 304 without a conditional validator").into());
		}
		return Ok(Fetched::NotModified { headers });
	}
	if response.status != 200 {
		let description = format!("Metadata document fetch returned HTTP {}", response.status);
		return Err(Failure { transient: is_transient_http_status(response.status), ..Failure::of(invalid_client(description)) });
	}
	let content_type = response.header("content-type").unwrap_or_default();
	if !is_json_content_type(content_type) {
		let shown = if content_type.is_empty() { "(none)" } else { content_type };
		return Err(invalid_client(format!("Metadata document must be JSON (got Content-Type \"{shown}\")")).into());
	}
	let declared = response.header("content-length").and_then(better_auth::js::parse_int);
	if declared.is_some_and(|bytes| bytes > MAX_RESPONSE_BYTES as i64) || response.body.len() > MAX_RESPONSE_BYTES {
		return Err(too_large());
	}
	let body = String::from_utf8_lossy(&response.body);
	let Ok(raw) = serde_json::from_str::<Value>(&body) else {
		return Err(invalid_client("Metadata document is not valid JSON").into());
	};
	let options = ValidationOptions { origin_bound_fields: settings.origin_bound_fields.clone(), metadata_profile: settings.metadata_profile };
	let validated = validate_metadata(client_id_url, &raw, &options).map_err(invalid_client)?;
	for warning in validated.warnings {
		logger.warn(&format!("cimd metadata document warning: {warning}"));
	}
	Ok(Fetched::Modified { metadata: validated.metadata, headers })
}

/// `persistMetadataDocumentClient`: creates or refreshes the client the
/// document describes, then tells the application. A failed notification
/// is logged; the client stays saved.
pub async fn persist(
	ctx: &mut Ctx,
	provider: &OAuthProvider,
	settings: &Settings,
	client_id_url: &str,
	metadata: &Map<String, Value>,
	existing: Option<Record>,
) -> Result<Record> {
	let mut document = metadata.clone();
	document.insert("client_id".into(), metadata.get("client_id").cloned().unwrap_or(Value::Null));
	if !document.get("redirect_uris").is_some_and(Value::is_array) {
		document.insert("redirect_uris".into(), json!([]));
	}
	let registration = ClientMetadataDocument {
		metadata: document,
		client_id: client_id_url.to_string(),
		client_discovery_id: CIMD_CLIENT_DISCOVERY_ID.into(),
		existing_client: existing.clone(),
	};
	let result = register_client_metadata_document(ctx, provider, registration).await?;
	let (callback, event, label) = match &existing {
		_ if result.created => {
			let event = json!({ "client": result.client, "clientMetadataDocument": metadata, "context": ctx.view() });
			(&settings.on_client_created, event, "onClientCreated")
		}
		Some(previous) => {
			let event = json!({ "client": result.client, "previousClient": previous, "clientMetadataDocument": metadata, "context": ctx.view() });
			(&settings.on_client_refreshed, event, "onClientRefreshed")
		}
		None => return Ok(result.client),
	};
	if let Some(callback) = callback
		&& let Err(error) = callback.call(vec![event]).await
	{
		ctx.auth.logger.error(&format!("cimd {label} notification failed: {error}"));
	}
	Ok(result.client)
}
