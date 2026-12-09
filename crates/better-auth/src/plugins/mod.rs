//! Plugins: extra endpoints and hooks around every endpoint.
//!
//! A plugin is enabled by an entry in `options.plugins` with its `id`. Hooks
//! run in order: the user's `hooks.before`/`hooks.after` first, then each
//! plugin's.

pub mod access;
pub mod api_key;
mod bearer;
pub mod device_authorization;
pub mod email_otp;
pub mod external;
pub mod generic_oauth;
pub mod jwt;
pub mod multi_session;
pub mod open_api;
pub mod organization;
pub mod user_hooks;

use std::sync::Arc;

use crate::api::{Ctx, Endpoint, Reply};
use crate::context::AuthContext;
use crate::error::{ApiError, Result};
use crate::runtime::{BoxFuture, MaybeSend, MaybeSync};

/// What a hook decided: `None` to continue, or a reply (or error) that
/// replaces the endpoint's.
pub type HookResult = Result<Option<std::result::Result<Reply, ApiError>>>;

type HookFn = crate::dyn_send_sync!(for<'a> Fn(&'a mut Ctx) -> BoxFuture<'a, HookResult>);

/// Which calls a hook runs for.
#[derive(Clone)]
pub enum Matcher {
	Always,
	Native(fn(&Ctx) -> bool),
	/// A host function of the endpoint context returning a boolean.
	External(crate::callback::Callback),
}

impl Matcher {
	pub async fn matches(&self, ctx: &Ctx) -> Result<bool> {
		Ok(match self {
			Matcher::Always => true,
			Matcher::Native(f) => f(ctx),
			Matcher::External(f) => crate::db::schema::truthy(&f.call(vec![ctx.external_view()]).await?),
		})
	}
}

#[derive(Clone)]
pub struct Hook {
	pub matcher: Matcher,
	pub handler: Arc<HookFn>,
}

/// What a plugin's `onRequest` decided.
pub enum OnRequest {
	/// Answer with this response instead of routing.
	Respond(crate::api::RawResponse),
	/// Continue with this (rewritten) request.
	Replace(crate::api::router::HttpRequest),
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait Plugin: std::any::Any + MaybeSend + MaybeSync {
	fn id(&self) -> &str;
	/// `init`: runs once, after every plugin is built, in plugin order. It
	/// may check the configuration, change the context (the JWT plugin's
	/// cookie-cache signer), or extend another plugin.
	async fn init(&self, _ctx: &mut AuthContext) -> Result<()> {
		Ok(())
	}
	/// Runs before routing; may answer or rewrite the request.
	async fn on_request(&self, _auth: &AuthContext, _req: &crate::api::router::HttpRequest) -> Result<Option<OnRequest>> {
		Ok(None)
	}
	/// Runs on the final response; may replace it.
	async fn on_response(&self, _res: &crate::api::RawResponse) -> Result<Option<crate::api::RawResponse>> {
		Ok(None)
	}
	fn endpoints(&self) -> Vec<Endpoint> {
		vec![]
	}
	/// Database hooks, run before the application's.
	fn hooks(&self) -> Option<std::sync::Arc<dyn crate::hooks::RawHooks>> {
		None
	}
	fn before(&self) -> Vec<Hook> {
		vec![]
	}
	fn after(&self) -> Vec<Hook> {
		vec![]
	}
	/// The plugin's `rateLimit` rule for `path`, when one matches.
	async fn rate_limit(&self, _path: &str) -> Result<Option<RateLimitRule>> {
		Ok(None)
	}
	/// The windows of its `rateLimit` rules, for clearing stale entries.
	fn rate_limit_windows(&self) -> Vec<i64> {
		vec![]
	}
	/// The plugin this one is built on, as upstream spreads a plugin object
	/// into another (`{ ...oauthProvider(options), onRequest }`): [`find`]
	/// reaches it through this one, so code that reads the inner plugin's
	/// state still finds it.
	fn extends(&self) -> Option<&dyn Plugin> {
		None
	}
}

/// A plugin built outside this crate, carried in
/// [`PluginOptions::native`](crate::options::PluginOptions::native).
#[derive(Clone)]
pub struct NativePlugin(pub Arc<dyn Plugin>);

impl std::fmt::Debug for NativePlugin {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_tuple("NativePlugin").field(&self.0.id()).finish()
	}
}

/// A rate-limit rule: at most `max` requests per `window` seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitRule {
	pub window: i64,
	pub max: i64,
}

/// The plugins `options.plugins` enables: the ones built outside this crate
/// as they are, built-in ones by `id`, the rest from their exported
/// endpoints and hooks.
///
/// A plugin given as JavaScript that is also built in runs natively; the
/// endpoints of its JavaScript side the port doesn't have stay reachable
/// through that side. A plugin crate is a complete port: nothing of its
/// JavaScript side runs, so an endpoint it lacks is missing, not borrowed.
pub fn build(options: &crate::options::Options) -> Vec<Arc<dyn Plugin>> {
	let mut out: Vec<Arc<dyn Plugin>> = vec![];
	for p in &options.plugins {
		let native: Arc<dyn Plugin> = match (&p.native, p.id.as_str()) {
			(Some(n), _) => {
				out.push(n.0.clone());
				continue;
			}
			(None, "bearer") => Arc::new(bearer::Bearer::new(p)),
			(None, "multi-session") => Arc::new(multi_session::MultiSession::new(p)),
			(None, "jwt") => Arc::new(jwt::Jwt::new(p)),
			(None, "email-otp") => Arc::new(email_otp::EmailOtp::new(p)),
			(None, "organization") => Arc::new(organization::Organization::new(p)),
			(None, "open-api") => Arc::new(open_api::OpenApi::new(p)),
			(None, "generic-oauth") => Arc::new(generic_oauth::GenericOAuth::new(p)),
			(None, "device-authorization") => Arc::new(device_authorization::DeviceAuthorization::new(p)),
			// Only when the host handed over the configuration: a plugin whose
			// options the port cannot see keeps running on the host.
			(None, "api-key") if p.rest.contains_key("options") => Arc::new(api_key::ApiKeyPlugin::new(p)),
			_ => {
				out.extend(external::ExternalPlugin::from_options(p).map(|x| Arc::new(x) as Arc<dyn Plugin>));
				continue;
			}
		};
		let ported: Vec<String> = native.endpoints().iter().map(|e| e.key.to_string()).collect();
		if let Some(rest) = external::ExternalPlugin::endpoints_only(p, &ported) {
			out.push(Arc::new(rest));
		}
		out.push(native);
	}
	out
}

/// The ids of the plugins this crate runs whole: built natively, with
/// nothing borrowed from a JavaScript side. A host that also holds such a
/// plugin as JavaScript must not run that side's `init`: the native one did
/// the work.
pub fn complete(plugins: &[Arc<dyn Plugin>]) -> Vec<&str> {
	let is_external = |p: &Arc<dyn Plugin>| (p.as_ref() as &dyn std::any::Any).is::<external::ExternalPlugin>();
	let borrowed: Vec<&str> = plugins.iter().filter(|p| is_external(p)).map(|p| p.id()).collect();
	plugins.iter().map(|p| p.id()).filter(|id| !borrowed.contains(id)).collect()
}

/// The built-in plugin of type `P` the server runs, for its endpoints to
/// read their options.
pub fn find<P: Plugin>(auth: &AuthContext) -> Option<&P> {
	auth.plugins.iter().find_map(|p| {
		let mut plugin: Option<&dyn Plugin> = Some(p.as_ref());
		while let Some(current) = plugin {
			if let Some(found) = (current as &dyn std::any::Any).downcast_ref::<P>() {
				return Some(found);
			}
			plugin = current.extends();
		}
		None
	})
}

/// Before and after hooks, user hooks first.
pub fn hooks(auth: &AuthContext) -> (Vec<Hook>, Vec<Hook>) {
	let (mut before, mut after) = user_hooks::hooks(auth);
	for p in &auth.plugins {
		before.extend(p.before());
		after.extend(p.after());
	}
	(before, after)
}

/// A plugin endpoint's route, for [`endpoint_conflicts`].
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Route {
	pub plugin_id: String,
	pub path: String,
	/// Empty for "any method".
	pub methods: Vec<String>,
}

/// The routes of the plugins' endpoints that have a path.
pub fn routes(plugins: &[Arc<dyn Plugin>]) -> Vec<Route> {
	plugins
		.iter()
		.flat_map(|p| {
			p.endpoints().into_iter().filter(|e| !e.path.is_empty()).map(|e| Route {
				plugin_id: p.id().to_string(),
				path: e.path.to_string(),
				methods: e.methods.iter().map(|m| m.to_string()).collect(),
			})
		})
		.collect()
}

/// `checkEndpointConflicts`: the error to log when plugins claim one path
/// with overlapping methods (`*` overlaps every method).
pub fn endpoint_conflicts(routes: &[Route]) -> Option<String> {
	let mut by_path: indexmap::IndexMap<&str, Vec<&Route>> = indexmap::IndexMap::new();
	for r in routes {
		by_path.entry(r.path.as_str()).or_default().push(r);
	}
	let mut lines = vec![];
	for (path, entries) in by_path {
		if entries.len() < 2 {
			continue;
		}
		let mut by_method: indexmap::IndexMap<&str, Vec<&str>> = indexmap::IndexMap::new();
		for e in &entries {
			let methods: Vec<&str> = if e.methods.is_empty() { vec!["*"] } else { e.methods.iter().map(String::as_str).collect() };
			for m in methods {
				by_method.entry(m).or_default().push(&e.plugin_id);
			}
		}
		let conflicting: Vec<&str> = by_method
			.iter()
			.filter(|(m, plugins)| plugins.len() > 1 || **m == "*" || (**m != "*" && by_method.contains_key("*")))
			.map(|(m, _)| *m)
			.collect();
		if conflicting.is_empty() {
			continue;
		}
		let mut plugins: Vec<&str> = vec![];
		for e in &entries {
			if !plugins.contains(&e.plugin_id.as_str()) {
				plugins.push(&e.plugin_id);
			}
		}
		lines.push(format!("  - \"{path}\" [{}] used by plugins: {}", conflicting.join(", "), plugins.join(", ")));
	}
	if lines.is_empty() {
		return None;
	}
	Some(format!(
		"Endpoint path conflicts detected! Multiple plugins are trying to use the same endpoint paths with conflicting HTTP methods:\n{}\n\nTo resolve this, you can:\n\t1. Use only one of the conflicting plugins\n\t2. Configure the plugins to use different paths (if supported)\n\t3. Ensure plugins use different HTTP methods for the same path\n",
		lines.join("\n")
	))
}
