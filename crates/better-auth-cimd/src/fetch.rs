//! The transport metadata documents and the resources they name
//! (`jwks_uri`) are fetched with: `fetchClientMetadataResource` upstream.

use better_auth::Callback;
use better_auth::Result;
use better_auth::runtime::{MaybeSend, MaybeSync};
use better_auth_oauth_provider::{MetadataRequest, MetadataResource, host_metadata_fetch};

/// Fetches a resource a client's metadata names, from a URL the client
/// controls. That makes it a server-side request forgery surface, so a
/// transport must:
///
/// - fetch only `https` URLs;
/// - resolve the host name once, and refuse it unless every address is
///   public (RFC 6890 special-use addresses, loopback, private, link-local,
///   unique-local, multicast, NAT64 and 6to4 forms of those, and the rest);
/// - connect only to an address it checked, never resolving again;
/// - return a redirect as it is, never following it;
/// - give up after `request.timeout_ms`, reporting a timeout after it
///   reached the host with the code `ERR_CIMD_REQUEST_ABORTED`;
/// - stop reading a body once it passes `request.max_body_bytes`.
///
/// None of this can be done by wrapping a general HTTP client after DNS
/// resolution. [`HttpsFetch`](crate::HttpsFetch) does all of it.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait MetadataFetch: MaybeSend + MaybeSync {
	async fn fetch(&self, request: &MetadataRequest) -> Result<MetadataResource>;
}

/// A host's `fetchClientMetadataResource` function, which resolves a
/// `Response`.
pub struct HostFetch(pub Callback);

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl MetadataFetch for HostFetch {
	async fn fetch(&self, request: &MetadataRequest) -> Result<MetadataResource> {
		host_metadata_fetch(&self.0, request).await
	}
}
