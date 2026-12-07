//! The user's `hooks.before` / `hooks.after`, middleware for every call.

use super::{Hook, Matcher};
use crate::context::AuthContext;

pub fn hooks(auth: &AuthContext) -> (Vec<Hook>, Vec<Hook>) {
	let h = &auth.options.hooks;
	let as_hook = |f: &Option<crate::callback::Callback>| f.clone().map(|c| super::external::hook(Matcher::Always, c));
	(as_hook(&h.before).into_iter().collect(), as_hook(&h.after).into_iter().collect())
}
