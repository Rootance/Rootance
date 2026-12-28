//! `PQ-CTAP-Sync` near-field device-to-device root secret & Level-2 site sync (`RFC-005` §6.1).
//!
//! Offloads 90%–95% of routine phone/browser upgrades from L2 `PQ-TKD` threshold lattice
//! extraction to a 1-RTT physical-proximity authenticated `ML-KEM-768` + `ChaCha20-Poly1305`
//! client-to-client transfer, optionally followed by a 1-Gas `RotateOrAddPasskey` enrollment.

use rta_core::chain_kernel::{PasskeyCredential, SystemPrimitivePayload};
pub use rta_core::records::{
    derive_pq_ctap_sync_key_and_nonce, encapsulate_pq_ctap_sync_response, open_pq_ctap_sync_aead,
    pq_ctap_sync_aad, pq_ctap_sync_vectors, seal_pq_ctap_sync_aead, PqCtapSyncBundle,
    PqCtapSyncInitiatorSession, PqCtapSyncLevel2Entry, PqCtapSyncQrPayload,
    MAX_PQ_CTAP_SYNC_L2_SITES, PQ_CTAP_SYNC_BUNDLE_VERSION, PQ_CTAP_SYNC_MLKEM768_CT_BYTES,
    PQ_CTAP_SYNC_MLKEM768_DK_BYTES, PQ_CTAP_SYNC_MLKEM768_EK_BYTES, PQ_CTAP_SYNC_QR_BYTES,
    PQ_CTAP_SYNC_QR_VERSION, PQ_CTAP_SYNC_URI_PREFIX,
};

/// Constructs the optional `1-Gas` [`SystemPrimitivePayload::RotateOrAddPasskey`] payload signed
/// by the existing logged-in device when the user opts to enroll the newly synced hardware device
/// as an on-chain account recovery / management credential (`RFC-005` §6.1 Step 5).
pub fn build_synced_device_enrollment_payload(
    new_device_cred: PasskeyCredential,
    enable_pq_lock: bool,
) -> SystemPrimitivePayload {
    SystemPrimitivePayload::RotateOrAddPasskey {
        new_cred: new_device_cred,
        enable_pq_lock,
    }
}
