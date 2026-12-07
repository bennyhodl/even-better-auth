//! The provider registry, `socialProviders` upstream.

mod github;
mod google;
mod group_a;
mod group_b;

use std::sync::Arc;

use super::{Base, Provider};


/// Builds the provider registered under `id`.
pub fn create(id: &str, base: Base) -> Option<Arc<dyn Provider>> {
	Some(match id {
		"github" => Arc::new(github::Github(base)),
		"google" => Arc::new(google::Google(base)),
		other => return group_a::create(other, base.clone()).or_else(|| group_b::create(other, base)),
	})
}
