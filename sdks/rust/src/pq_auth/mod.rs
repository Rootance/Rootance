//! PQ-Auth vault, site keys and relying-party verification.
use super::*;
use cbor2::Cbor;
pub use rta_core::records::{pq_auth_vectors, SiteContext, SiteKeys, SiteMaterial};
use serde_bytes::{ByteArray, ByteBuf};
use zeroize::Zeroizing;
mod delegation;
mod onboarding_pool;
mod sync;
mod vault;
pub use delegation::*;
pub use onboarding_pool::*;
pub use sync::*;
pub use vault::*;

fn encode(v: &impl serde::Serialize) -> Result<Vec<u8>, String> {
    cbor2::to_canonical_vec(v).map_err(|e| e.to_string())
}
