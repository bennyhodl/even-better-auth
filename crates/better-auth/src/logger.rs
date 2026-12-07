//! Logging, `createLogger` upstream: levels, `disabled`, and an optional
//! user `log(level, message, ...args)` function. Without one, lines go to the
//! host's default sink (stderr natively, `console` in WASM).

use std::sync::OnceLock;

use serde_json::{Value, json};

use crate::callback::Callback;
use crate::options::LoggerOptions;
use crate::time;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
	Debug,
	Info,
	Success,
	Warn,
	Error,
}

impl Level {
	pub fn as_str(self) -> &'static str {
		match self {
			Level::Debug => "debug",
			Level::Info => "info",
			Level::Success => "success",
			Level::Warn => "warn",
			Level::Error => "error",
		}
	}
	fn parse(s: &str) -> Option<Level> {
		Some(match s {
			"debug" => Level::Debug,
			"info" => Level::Info,
			"success" => Level::Success,
			"warn" => Level::Warn,
			"error" => Level::Error,
			_ => return None,
		})
	}
}

/// `shouldPublishLog`: whether a `level` message shows at `current` level.
/// An unknown level sorts before all others, as `indexOf` gives `-1`.
pub fn should_publish(current: &str, level: &str) -> bool {
	let rank = |s: &str| Level::parse(s).map(|l| l as i32).unwrap_or(-1);
	rank(level) >= rank(current)
}

/// Where formatted lines go when no `log` function is configured.
pub type Sink = fn(Level, &str, &[Value]);

static DEFAULT_SINK: OnceLock<Sink> = OnceLock::new();

/// `deprecate` upstream: warns `[Deprecation] {message}` the first time a
/// deprecated path runs, straight to the default sink like `console.warn`.
pub fn deprecation(warned: &std::sync::atomic::AtomicBool, message: &str) {
	if !warned.swap(true, std::sync::atomic::Ordering::Relaxed) {
		let sink = DEFAULT_SINK.get().copied().unwrap_or(stderr_sink);
		sink(Level::Warn, &format!("[Deprecation] {message}"), &[]);
	}
}

/// Sets the process-wide default sink. The first call wins.
pub fn set_default_sink(sink: Sink) {
	let _ = DEFAULT_SINK.set(sink);
}

/// With the `tracing` feature, log lines are `tracing` events (target
/// `better_auth`) unless a sink or `log` function is configured.
#[cfg(feature = "tracing")]
fn tracing_event(level: Level, message: &str, args: &[Value]) {
	let args = (!args.is_empty()).then(|| json!(args).to_string());
	let args = args.as_deref().unwrap_or_default();
	match level {
		Level::Debug => tracing::debug!(target: "better_auth", args, "{message}"),
		Level::Info | Level::Success => tracing::info!(target: "better_auth", args, "{message}"),
		Level::Warn => tracing::warn!(target: "better_auth", args, "{message}"),
		Level::Error => tracing::error!(target: "better_auth", args, "{message}"),
	}
}

fn stderr_sink(_: Level, line: &str, args: &[Value]) {
	if args.is_empty() {
		eprintln!("{line}");
	} else {
		eprintln!("{line} {}", json!(args));
	}
}

#[derive(Debug, Clone)]
pub struct Logger {
	enabled: bool,
	level: Level,
	log: Option<Callback>,
}

impl Default for Logger {
	fn default() -> Self {
		Logger { enabled: true, level: Level::Warn, log: None }
	}
}

impl Logger {
	pub fn new(options: &LoggerOptions) -> Self {
		Logger {
			enabled: !options.disabled,
			level: options.level.as_deref().and_then(Level::parse).unwrap_or(Level::Warn),
			log: options.log.clone(),
		}
	}

	pub fn level(&self) -> Level {
		self.level
	}

	pub fn publishes(&self, level: Level) -> bool {
		self.enabled && level >= self.level
	}

	pub fn log(&self, level: Level, message: &str, args: Vec<Value>) {
		if !self.publishes(level) {
			return;
		}
		match &self.log {
			Some(f) => {
				let level = if level == Level::Success { Level::Info } else { level };
				let mut call = vec![json!(level.as_str()), json!(message)];
				call.extend(args);
				// User log functions are synchronous upstream. A JS-backed
				// callback runs when called, so WASM just drops the future;
				// a native closure is driven to completion here.
				let pending = f.call(call);
				#[cfg(not(target_arch = "wasm32"))]
				futures::executor::block_on(async {
					let _ = pending.await;
				});
				#[cfg(target_arch = "wasm32")]
				drop(pending);
			}
			None => {
				#[cfg(feature = "tracing")]
				if DEFAULT_SINK.get().is_none() {
					return tracing_event(level, message, &args);
				}
				let line = format!("{} {} [Better Auth]: {message}", time::now_iso(), level.as_str().to_uppercase());
				(DEFAULT_SINK.get().copied().unwrap_or(stderr_sink))(level, &line, &args);
			}
		}
	}

	pub fn debug(&self, message: &str) {
		self.log(Level::Debug, message, vec![]);
	}
	pub fn info(&self, message: &str) {
		self.log(Level::Info, message, vec![]);
	}
	pub fn warn(&self, message: &str) {
		self.log(Level::Warn, message, vec![]);
	}
	pub fn error(&self, message: &str) {
		self.log(Level::Error, message, vec![]);
	}
	pub fn error_with(&self, message: &str, detail: impl std::fmt::Display) {
		self.log(Level::Error, message, vec![Value::String(detail.to_string())]);
	}
}
