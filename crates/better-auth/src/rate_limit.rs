//! Rate limiting, `api/rate-limiter` upstream.

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::{Map, Value, json};

use crate::api::RawResponse;
use crate::api::router::HttpRequest;
use crate::context::AuthContext;
use crate::db::{FindMany, Operator, Record, Where};
use crate::error::{Error, Result};
use crate::ip::{get_ip, rate_limit_key};
use crate::options::CustomRateLimitRule;
use crate::runtime::now_ms;
use crate::url::{normalize_pathname, wildcard_match};

#[derive(Clone, Copy)]
struct Rule {
	window: i64,
	max: i64,
}

struct Decision {
	allowed: bool,
	retry_after: Option<i64>,
}

#[derive(Clone)]
struct Entry {
	count: i64,
	last_request: i64,
	expires_at: i64,
}

static MEMORY: Mutex<Option<HashMap<String, Entry>>> = Mutex::new(None);
static IP_WARNING_LOGGED: Mutex<bool> = Mutex::new(false);
const MEMORY_STORE_MAX_ENTRIES: usize = 100_000;

fn retry_after(last_request: i64, window: i64) -> i64 {
	((last_request + window * 1000 - now_ms()) as f64 / 1000.0).ceil() as i64
}

fn memory_consume(key: &str, rule: Rule) -> Decision {
	let mut guard = MEMORY.lock().unwrap();
	let memory = guard.get_or_insert_with(HashMap::new);
	let now = now_ms();
	memory.retain(|_, e| now < e.expires_at);
	if memory.len() > MEMORY_STORE_MAX_ENTRIES {
		let overflow = memory.len() - MEMORY_STORE_MAX_ENTRIES;
		let keys: Vec<String> = memory.keys().take(overflow).cloned().collect();
		for k in keys {
			memory.remove(&k);
		}
	}
	let current = memory.get(key).filter(|e| now < e.expires_at).cloned();
	let window_ms = rule.window * 1000;
	let (next, allowed, retry) = match current {
		None => (Entry { count: 1, last_request: now, expires_at: 0 }, true, None),
		Some(d) if now - d.last_request >= window_ms => (Entry { count: 1, last_request: now, expires_at: 0 }, true, None),
		Some(d) if d.count >= rule.max => {
			let r = retry_after(d.last_request, rule.window);
			(d, false, Some(r))
		}
		Some(d) => (Entry { count: d.count + 1, last_request: now, expires_at: 0 }, true, None),
	};
	if allowed {
		memory.insert(key.to_string(), Entry { expires_at: now + rule.window * 1000, ..next });
	}
	Decision { allowed, retry_after: retry }
}

fn special_rule(path: &str) -> Option<Rule> {
	if ["/sign-in", "/sign-up", "/change-password", "/change-email"].iter().any(|p| path.starts_with(p)) {
		return Some(Rule { window: 10, max: 3 });
	}
	if path == "/request-password-reset"
		|| path == "/send-verification-email"
		|| path.starts_with("/forget-password")
		|| path == "/email-otp/send-verification-otp"
		|| path == "/email-otp/request-password-reset"
	{
		return Some(Rule { window: 60, max: 3 });
	}
	None
}

fn configured_windows(auth: &AuthContext) -> Vec<i64> {
	let mut w = vec![auth.rate_limit.window, 10, 60];
	w.extend(auth.plugins.iter().flat_map(|p| p.rate_limit_windows()));
	for r in auth.options.rate_limit.custom_rules.values() {
		if let CustomRateLimitRule::Rule { window, .. } = r {
			w.push(*window as i64);
		}
	}
	let valid: Vec<i64> = w.into_iter().filter(|x| *x > 0).collect();
	if valid.is_empty() { vec![auth.rate_limit.window] } else { valid }
}

async fn read_row(auth: &AuthContext, key: &str) -> Result<Option<Record>> {
	let mut rows = auth
		.adapter
		.find_many(FindMany { model: "rateLimit".into(), r#where: vec![Where::eq("key", key)], ..Default::default() })
		.await?;
	Ok((!rows.is_empty()).then(|| rows.remove(0)))
}

fn last_request(r: &Record) -> i64 {
	match r.get("lastRequest") {
		Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0) as i64,
		Some(Value::String(s)) => s.parse::<f64>().unwrap_or(0.0) as i64,
		_ => 0,
	}
}

async fn database_consume(auth: &AuthContext, key: &str, rule: Rule) -> Result<Decision> {
	let db = &auth.adapter;
	let window_ms = rule.window * 1000;
	for _ in 0..8 {
		let now = now_ms();
		let Some(data) = read_row(auth, key).await? else {
			let mut row = Record::new();
			row.insert("key".into(), json!(key));
			row.insert("count".into(), json!(1));
			row.insert("lastRequest".into(), json!(now));
			match db.create("rateLimit", row, false).await {
				Ok(_) => return Ok(Decision { allowed: true, retry_after: None }),
				Err(e) => {
					if read_row(auth, key).await?.is_none() {
						return Err(e);
					}
					continue;
				}
			}
		};
		let last = last_request(&data);
		if now - last >= window_ms {
			let mut set = Record::new();
			set.insert("count".into(), json!(1));
			set.insert("lastRequest".into(), json!(now));
			let reset = db
				.increment_one(
					"rateLimit",
					&[Where::eq("key", key), Where::op("lastRequest", Operator::Lte, json!(last))],
					Map::new(),
					set,
				)
				.await?;
			if reset.is_some() {
				let longest = configured_windows(auth).into_iter().max().unwrap_or(10).max(rule.window);
				let cutoff = now - longest * 1000;
				if let Err(e) = db.delete_many("rateLimit", &[Where::op("lastRequest", Operator::Lt, json!(cutoff))]).await {
					auth.logger.error_with("Error pruning rate limit rows", e);
				}
				return Ok(Decision { allowed: true, retry_after: None });
			}
			continue;
		}
		let mut inc = Map::new();
		inc.insert("count".into(), json!(1));
		let mut set = Record::new();
		set.insert("lastRequest".into(), json!(now));
		let incremented = db
			.increment_one(
				"rateLimit",
				&[
					Where::eq("key", key),
					Where::op("lastRequest", Operator::Gt, json!(now - window_ms)),
					Where::op("count", Operator::Lt, json!(rule.max)),
				],
				inc,
				set,
			)
			.await?;
		if incremented.is_some() {
			return Ok(Decision { allowed: true, retry_after: None });
		}
		let Some(fresh) = read_row(auth, key).await? else { continue };
		if now - last_request(&fresh) >= window_ms {
			continue;
		}
		return Ok(Decision { allowed: false, retry_after: Some(retry_after(last_request(&fresh), rule.window)) });
	}
	Ok(Decision { allowed: true, retry_after: None })
}

async fn consume(auth: &AuthContext, key: &str, rule: Rule) -> Result<Decision> {
	if let Some(storage) = &auth.options.rate_limit.custom_storage {
		let v = storage.consume.call(vec![json!(key), json!({ "window": rule.window, "max": rule.max })]).await?;
		return Ok(Decision {
			allowed: v.get("allowed").and_then(Value::as_bool).unwrap_or(true),
			retry_after: v.get("retryAfter").and_then(Value::as_f64).map(|f| f as i64),
		});
	}
	match auth.rate_limit.storage.as_str() {
		"secondary-storage" => {
			let Some(store) = &auth.secondary else {
				return Err(Error::config("Secondary-storage rate limiting requires SecondaryStorage.increment."));
			};
			let Some(count) = store.increment(key, rule.window).await? else {
				return Err(Error::config("Secondary-storage rate limiting requires SecondaryStorage.increment."));
			};
			Ok(if count <= rule.max {
				Decision { allowed: true, retry_after: None }
			} else {
				Decision { allowed: false, retry_after: Some(rule.window) }
			})
		}
		"memory" => Ok(memory_consume(key, rule)),
		_ => database_consume(auth, key, rule).await,
	}
}

fn too_many(retry_after: i64) -> RawResponse {
	let mut headers = http::HeaderMap::new();
	headers.insert("content-type", "application/json".parse().unwrap());
	headers.insert("x-retry-after", retry_after.to_string().parse().unwrap());
	RawResponse {
		status: 429,
		status_text: Some("Too Many Requests".into()),
		headers,
		body: json!({ "message": "Too many requests. Please try again later." }).to_string().into_bytes(),
	}
}

/// Returns a 429 response when the request is over its limit.
pub async fn on_request(auth: &AuthContext, req: &HttpRequest) -> Result<Option<RawResponse>> {
	if !auth.rate_limit.enabled {
		return Ok(None);
	}
	let base_path = ::url::Url::parse(&auth.base_url).map(|u| u.path().to_string()).unwrap_or_default();
	let path = normalize_pathname(&req.url, &base_path);
	let mut rule = Rule { window: auth.rate_limit.window, max: auth.rate_limit.max };
	let ip = get_ip(&req.headers, &auth.options);
	if ip.is_none() && auth.options.advanced.ip_address.disable_ip_tracking {
		return Ok(None);
	}
	if ip.is_none() {
		let mut logged = IP_WARNING_LOGGED.lock().unwrap();
		if !*logged {
			auth.logger.warn("Rate limiting could not determine a client IP and is falling back to a single shared per-path bucket. Ensure your runtime forwards a trusted client IP header, then set `advanced.ipAddress.ipAddressHeaders` or `advanced.ipAddress.trustedProxies` so the address can be resolved.");
			*logged = true;
		}
	}
	let key = rate_limit_key(ip.as_deref().unwrap_or("no-trusted-ip"), &path);
	if let Some(r) = special_rule(&path) {
		rule = r;
	}
	for p in &auth.plugins {
		if let Some(r) = p.rate_limit(&path).await? {
			rule = Rule { window: r.window, max: r.max };
			break;
		}
	}
	let custom = &auth.options.rate_limit.custom_rules;
	if let Some((_, custom_rule)) = custom.iter().find(|(p, _)| if p.contains('*') { wildcard_match(p, &path) } else { *p == &path }) {
		let resolved = match custom_rule {
			CustomRateLimitRule::Fn(f) => {
				let request = crate::api::router::request_json(req);
				let v = f.call(vec![request, json!({ "window": rule.window, "max": rule.max })]).await?;
				match v {
					Value::Bool(false) => None,
					Value::Object(o) => Some(Rule {
						window: o.get("window").and_then(Value::as_f64).unwrap_or(rule.window as f64) as i64,
						max: o.get("max").and_then(Value::as_f64).unwrap_or(rule.max as f64) as i64,
					}),
					_ => Some(rule),
				}
			}
			CustomRateLimitRule::Disabled(false) => None,
			CustomRateLimitRule::Disabled(true) => Some(rule),
			CustomRateLimitRule::Rule { window, max } => Some(Rule { window: *window as i64, max: *max as i64 }),
		};
		match resolved {
			None => return Ok(None),
			Some(r) => rule = r,
		}
	}
	let d = consume(auth, &key, rule).await?;
	if !d.allowed {
		return Ok(Some(too_many(d.retry_after.unwrap_or(rule.window))));
	}
	Ok(None)
}
