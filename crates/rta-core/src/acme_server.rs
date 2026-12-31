//! Rootance `v0.5.0` Unified Dual-Plane ACME v2 Gateway, Chain RPC & CBOR Persistence.
//!
//! ## Core Unified Devnet Loop Capabilities (`v0.5.0`)
//! 1. **Single Source of Truth (`pub chain: Chain`)**: ACME issuance, revocation,
//!    `PQ-ICCSA` lifecycle, and `PQ-TKD` derivations directly settle pure-BME capacity-anchored
//!    **`Gas`** (minted solely via 100% permanent `RTA` burns) or **Web2 EAB Sponsor on-demand
//!    `RTA -> Gas` burns** on the live PoS-BFT chain ledger — producing real `43-of-64` PQ-finalized blocks!
//! 2. **Dynamic Real UTC Clock (`time_util`)**: Eliminates all hardcoded certificate, CRL, and ARI
//!    timestamps; computes dynamic **RFC 9773 ARI** renewal windows (with immediate renewal upon
//!    revocation and `Retry-After: 21600`).
//! 3. **Automatic Pre-Signature Pool Replenishment**: Calls `chain.ensure_presig_bundles(2, 4)`
//!    over authenticated CBOR/`COSE_Sign1` TCP RPC so issuance never stalls after 15 certificates.
//! 4. **Live Rolling MTC Tree Head + CBOR Support**: Re-signs `SignedMtcTreeHead` (`11-of-16` Root
//!    quorum + 2 independent mirror cosignatures) after every SMT-CT mutation; exposes
//!    `GET /pki/mtc/tree-head[?format=cbor]` and `GET /pki/mtc/bundle/{serial_hex}[?format=cbor]`.
//! 5. **Standard ACME Interoperability (RFC 8555)**:
//!    - Accepts BOTH **`ML-DSA-65` (`kty: AKP`, RFC 9964)** AND standard **`ES256` (`kty: EC, P-256`)**
//!      account JWS keys (for Certbot / Caddy / Lego onboarding).
//!    - **`POST /acme/key-change`** (RFC 8555 §7.3.5 nested JWS) allowing `ES256 -> ML-DSA-65`
//!      upgrade with optional irreversible `pqLock: true` quantum ratchet.
//!    - **`POST /acme/acct/{id}`** (update contacts / deactivate) & **`POST /acme/acct/{id}/orders`**.
//!    - **RFC 8555 §7.3.4 External Account Binding (`EAB`, `HS256`)** for Web2 zero-token Sponsor billing.
//!    - **`http-01`** (loopback devnet OR real DNS + private-IP SSRF guard) **AND `dns-01`**
//!      (pure-Rust RFC 1035 UDP TXT queries supporting **wildcard `*.example.com`** identifiers!).
//!    - **Certificate profiles** (`tls-server` 90d pure `serverAuth`, `shortlived` 7d CQRP pure
//!      `serverAuth`, `tls-client` 90d pure `clientAuth`, `mtls` 90d Track B dual EKU + URI SANs).
//!    - Leaf X.509v3 **CDP** (`/pki/crl.pem`) and **AIA `caIssuers`** (`/pki/ica.pem`).
//! 6. **Atomic Canonical CBOR Disk Persistence (`--data-dir`)**: Wires per-replica `fsync`ed WAL
//!    tombstones (`wal/replica-{id}.wal`), `devnet_keys.cbor` (`0o600`), and `state.cbor` (`cbor2`).
//! 7. **Chain Ledger RPC & Observability**: `/chain/status`, `/chain/reserve-votes`, `/chain/account/{id}`,
//!    `/chain/blocks`, `/chain/block/{h}`, `/chain/receipt/{id}`, `/chain/audit/smt`, `POST /chain/tx` (CBOR & JSON),
//!    `POST /chain/faucet` (devnet-only), `/pki/iccsa/revoke`, `/pki/iccsa/rotate`, `/metrics`.

use crate::account_id::{canonicalize_public_key_bytes, parse_u128_nonce_str};
use crate::clock::{unix_now_ms, ChainClock, SLOT_MS};
use crate::chain_kernel::{
    acct_state_key, block_base_emission_urta, derive_account_id,
    validate_tkd_identity_suffix, validate_tkd_request, AccountId,
    ChainLedgerSnapshot, CosePasskeyAlg, FaucetAccountOpening, GatewayFeeReceipt,
    GatewayOperation, PasskeyCredential, PresigCoordinator, Chain, SignedPasskeyTx,
    SystemPrimitivePayload, ARCHIVE_POOL_CAP_BPS,
    EMISSION_DECAY_STEP_BLOCKS, GAS_COST_LIGHT_STATE, GAS_COST_MTC_ENTRY,
    GAS_COST_MTC_SHORTLIVED, GAS_COST_PQ_TKD, GAS_COST_REVOCATION, GAS_COST_THRESHOLD_X509,
    GAS_COST_THRESHOLD_X509_SHORTLIVED, GAS_PRICE_STEP_BLOCKS, GAS_PRICE_VOTE_QUORUM_BPS,
    GAS_RATE_WINDOW_BLOCKS, INITIAL_BLOCK_REWARD_URTA,
    INSURANCE_POOL_CAP_BPS, MAX_BLOCK_GAS, MAX_BLOCK_SUMMARIES, RETENTION_PRUNE_BATCH, MAX_GAS_MINT_RATE_URTA, MICRO_RTA,
    MIN_GAS_MINT_RATE_URTA, POOL_SHARE_ARCHIVE_BPS,
    POOL_SHARE_SIGNER_BPS, POOL_SHARE_VALIDATOR_BPS,
    TAIL_BLOCK_REWARD_URTA, TREASURY_POOL_CAP_BPS, TREASURY_POOL_MAX_BPS,
};
use crate::committee::{
    compute_mldsa_share_commitment, mldsa_share_from_u64, mldsa_share_to_u64,
    tkd_share_from_vault_bytes, tkd_share_to_vault_bytes, ThresholdKeySlot,
};
use crate::csr::{
    parse_and_verify_mldsa_csr, verify_and_extract_x509_cert_serial_and_pk, CsrSubjectPublicKey,
    VerifiedMldsaCsr,
};
use crate::dkg::{run_distributed_keygen, PqKeyTranscript, ReplicaState};
use crate::system_ops::{GatewayFeeRecord, SystemOp};
use crate::fast_plane::{
    ConsensusBlockSignature, ConsensusPurpose, ConsensusSession, FastConsensusPlane,
    PqIccsaCredential,
};
use crate::identity::{
    authorize_identity_claim, authorize_tkd_verified_domain_extraction_at_time,
};
use crate::block::FinalizedPublicBlock;
use crate::mtc_plants::tiled_log::{
    format_c2sp_entry_bundle_path, MtcCheckpoint, MtcDualTrackTiledStore, MtcSingleLogFrontier,
    MIRROR_MAX_CLOCK_SKEW_SECS, MTC_TILE_WIDTH,
};
use crate::mtc_plants::{
    assemble_landmark_relative_mtc_x509_der, assemble_standalone_mtc_x509_der,
    build_unsigned_mtc_ca_certificate_der_with_log_prefix, cert_smt_key,
    compute_rolling_mtc_ca_serial_bounds, decode_mtc_serial,
    encode_mtc_revocation_status_signing_payload, encode_mtc_serial,
    extract_mtc_x509_serial_and_mldsa44_pk, extract_mtc_x509_serial_and_mldsa65_pk,
    extract_mtc_x509_serial_and_spki,
    extract_x509_aki_and_der_serial_content, find_covering_subtrees,
    format_mtc_pem_with_properties, is_valid_subtree_in_tree, leaf_or_mtc_cert_smt_key,
    mtc_issuer_ski_20, sign_cosigned_subtree_mldsa44, verify_mtc_certificate,
    verify_subtree_consistency_proof, CertLifecycleStatus, CertRegistryLedger, CosignedSubtree,
    CtCertRecord, Hash256, MtcCaCertificateParams, MtcCaTrack, MtcCosignerPolicy,
    MtcCosignerSigAlg, MtcCosignature, MtcLogEntry, MtcLogEntryPayload, MtcVerifierContext,
    RevokedSerialRange, TbsCertLogEntryParams, TbsCertificateLogEntry, TrustAnchorId,
    TrustedCosignerKey, CHROME_CQRP_SHORTLIVED_BLOCKS, DEFAULT_LEAF_VALIDITY_BLOCKS,
    ML_DSA_44_PK_BYTES, ML_DSA_44_SIG_BYTES, ML_DSA_44_SK_BYTES,
    MTC_MAX_LOOKAHEAD_GENERATIONS, MTC_MIN_SERIAL, MTC_REVOCATION_STATUS_TTL_SECS, RTA_DEFAULT_PEN,
};
use crate::p2p_node::{
    check_caa_issuance, is_safe_acme_dns_identifier, load_wal_tombstones, system_dns_resolver,
    try_spawn_replica_tcp_daemon_with_identity_on, NetworkedP2pCluster, ReplicaTransportIdentity,
    SignedNodeAcmeAttestation, CAA_ISSUER_DOMAIN, GATEWAY_TKD_SESSION_NAMESPACE,
    TKD_BASE_SESSION_LIMIT,
};
use crate::pki_chain::{
    GenesisCertificates, PkiBlockHeader, PkiBlockchain, DEFAULT_PUBLIC_ROOT_CRL_URL,
};
use crate::pq_tkd::{
    run_pq_tkd_dkg_with_ids, PqTransportPublicKey, PqTkdCiphertext, TkdIbeMasterPublicKeyV3,
    TkdIdentityScope, DEFAULT_PERTURBATION_POOL_SLOTS,
};
use crate::ring::{
    compute_tr, ct_eq_bytes, derive_subseed, expand_a, hedged_rng, os_seeded_rng, pk_encode,
    power2round_vec, subseed_rng, Poly, K, PK_BYTES, Q, SIG_BYTES,
};
use crate::shamir::{setup_pairwise_prf_network, NodeId, PairwisePrfBook};
use crate::stash::PreSignatureBundlePublic;
use crate::state_delta::{cert_state_key, StateTree, V8StateProof};
use crate::storage::{
    committee_transcripts_path, devnet_keystore_path, load_cbor_if_exists,
    load_compact_cbor_if_exists, load_or_create_devnet_keystore, persist_genesis_certificates,
    replica_vault_path, replica_wal_path, root_replica_wal_path, save_cbor_atomic,
    save_compact_cbor_atomic, state_snapshot_path, DevnetKeystoreFile, STORAGE_SCHEMA_VERSION,
};
use crate::time_util::{
    compute_ari_window_rfc3339, format_rfc3339_from_unix, format_x509_time_from_unix,
    leaf_validity_window, parse_x509_time, unix_now_secs, x509_now_utc, x509_offset_days_utc,
    DEFAULT_LEAF_VALIDITY_DAYS, SHORTLIVED_LEAF_VALIDITY_DAYS,
};
use crate::x509::{
    assemble_x509_certificate_der, assemble_x509_crl_der, build_tbs_certificate_der,
    build_tbs_crl_der, compute_ski_20, encode_spki_ml_dsa_44, encode_spki_ml_dsa_65,
    generate_random_serial_16, to_pem, validate_subscriber_revocation_reason, CertProfile,
    DistinguishedName, RevokedEntry, TbsCertParams,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use fips204::{ml_dsa_44, ml_dsa_65};
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner, Verifier as FipsVerifier};
use p256::ecdsa::signature::Verifier as P256Verifier;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use p256::Sec1Point;
use rand::RngExt;
use rand_chacha::ChaCha20Rng;
use cbor2::Cbor;
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_HTTP_HEADERS: usize = 64;
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_ACTIVE_NONCES: usize = 10_000;
const MAX_CONCURRENT_HTTP_CONNS: usize = 128;
const GATEWAY_HTTP_POOL_WORKERS: usize = 32;
const HTTP_KEEP_ALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HTTP_KEEP_ALIVE_REQS: usize = 256;

const MAX_MIRROR_RPC_BODY_BYTES: usize = 16 * 1024;
const MAX_MIRROR_UPSTREAM_BODY_BYTES: usize = 1024 * 1024;
const MIRROR_HTTP_DEADLINE: Duration = Duration::from_secs(10);
const MAX_MIRROR_CONCURRENT_CONNS: usize = 16;
const MIRROR_NONCE_REPLAY_CACHE_CAP: usize = 256;
const GATEWAY_WAL_COMPACT_INTERVAL: u32 = 512;
const GATEWAY_WAL_FRAME_MAGIC: [u8; 4] = *b"GWL1";
const GATEWAY_WAL_DELTA_FRAME_MAGIC: [u8; 4] = *b"GWL2";

pub const DEFAULT_DEVNET_SPONSOR_KID: &str = "devnet-sponsor-1";
pub const DEFAULT_DEVNET_SPONSOR_SECRET: &str = "rta-devnet-sponsor-hmac-secret-v4";
pub const DEFAULT_DEVNET_OPERATOR_TOKEN: &str = "rta-devnet-operator-token-v3";
pub const GATEWAY_PROPOSER_ACCOUNT: AccountId = AccountId::GATEWAY_PROPOSER;

/// Configuration for launching a Rootance `v0.5.0` Unified ACME v2 & Chain RPC Node.
///
/// [`GatewayConfig::default`] is **secure by default**: public-DNS HTTP-01 with the private-IP
/// SSRF guard, no faucet, no ACME welcome grant and no EAB sponsor keys. Local development
/// conveniences must be enabled explicitly ([`GatewayConfig::devnet_local`] / `--dev`).
#[derive(Clone, Debug)]
pub struct GatewayConfig {
    pub bind_addr: String,
    /// Optional external base URL when deployed behind an HTTPS reverse proxy (e.g. Caddy/Nginx).
    pub public_base_url: Option<String>,
    /// Loopback HTTP-01 challenge port (only used when `allow_loopback_http01 == true`).
    pub default_http01_port: u16,
    /// `true` ONLY for local loopback testing (`127.0.0.1:<port>`, whoever controls that local
    /// port can pass HTTP-01 for ANY domain); `false` (default) resolves real public DNS port 80
    /// and blocks private/loopback IP ranges (SSRF protection).
    pub allow_loopback_http01: bool,
    /// Optional DNS resolver `ip:port` for RFC 8555 §8.4 `dns-01` TXT challenges and RFC 8659
    /// CAA checks (e.g. `1.1.1.1:53` or a local mock UDP resolver `127.0.0.1:18853`).
    pub dns_resolver: Option<String>,
    /// Optional directory for persistent `state.cbor`, `devnet_keys.cbor`, and `wal/replica-*.wal`.
    pub data_dir: Option<PathBuf>,
    /// Enables the UNAUTHENTICATED `POST /chain/faucet` (local devnets only; default `false`).
    pub devnet_faucet_enabled: bool,
    /// When `true`, newly created non-EAB ACME accounts receive a welcome onboarding grant
    /// (`50 RTA` liquid + `1,000 Gas` minted by burning `RTA` at the active rate) so Certbot/E2E
    /// exercise real pure-BME `Gas` consumption & `RTA` burns. Default `false`.
    pub auto_fund_devnet_acme: bool,
    /// Registered Web2 Sponsor EAB HMAC-SHA256 keys (`kid -> raw secret bytes`). Default: none.
    pub sponsor_eab_keys: BTreeMap<String, Vec<u8>>,
    /// Optional explicit mapping of sponsor `kid -> AccountId` (standard registered on-chain account).
    /// When omitted on devnet genesis, a real `ML-DSA-65` keypair is generated and its `AccountId`
    /// is derived deterministically via `derive_account_id(ML-DSA-65, pk, 0)`.
    pub sponsor_account_overrides: BTreeMap<String, AccountId>,
    /// Required bearer token for operator-only control routes (`POST /pki/mtc/{track}/advance-landmark`, `M06`).
    /// When `None` (default), manual operator landmark advancement fails closed with `403`.
    pub operator_bearer_token: Option<String>,
    /// Periodic automatic Landmark progression interval in seconds (`0` disables background thread, `M06`).
    pub mtc_landmark_interval_secs: u64,
    /// Optional automatic log-generation rotation threshold (`0` disables entry-count auto-rotation; `C2`).
    pub mtc_max_entries_per_generation: u64,
    /// Rotate an MTC log this many seconds after its first landmark (`0` = never by age).
    pub mtc_max_generation_age_secs: u64,
    /// Optional external independent Mirror Cosigner endpoints (`M02`). When empty, local devnet
    /// startup spawns 2 isolated `MtcMirrorCosignerDaemon` services with independent OS-CSPRNG keys
    /// persisted in `<data_dir>/mirrors/mirror-*.cbor` (zero gateway access to mirror private keys).
    pub external_mtc_mirrors: Vec<ExternalMirrorCosignerEndpoint>,
    /// Explicit acknowledgement (`--dev` or [`GatewayConfig::devnet_local`]) that this single-host
    /// `rta-core` simulator derives Root/ICA `ML-DSA-65` and `PQ-TKD` trapdoor keys from a local
    /// `genesis_seed` (`X-02`). Defaults to `false` (fails closed in [`start_gateway_with_config`]).
    pub dev_simulation_acknowledged: bool,
    /// Number of 16-slot ICA pre-signature bundles to warm at startup (default `2`).
    pub initial_presig_bundles: usize,
    /// Number of Module-MP12 `PQ-TKD` perturbation pool slots generated on fresh genesis DKG
    /// (default [`DEFAULT_PERTURBATION_POOL_SLOTS`] = `64`).
    pub tkd_pool_slots: usize,
    /// Optional read-only directory containing pre-generated genesis files (`devnet_keys.cbor`,
    /// `committee_transcripts.cbor`, and `replicas/*.cbor`) so ephemeral test clusters reload
    /// verified `11-of-16` Root & `9-of-13` ICA/TKD replicas without repeating DKG or genesis signing.
    pub genesis_template_dir: Option<PathBuf>,
    /// Whether to sign initial ICA & Root CRLs eagerly during startup (default `true`).
    pub eager_initial_crls: bool,
    /// Optional initial 1-hour window `Gas` target (`target_gas_per_window`) applied on fresh genesis.
    pub target_gas_per_window: Option<u64>,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:18880".to_string(),
            public_base_url: None,
            default_http01_port: 18881,
            allow_loopback_http01: false,
            dns_resolver: None,
            data_dir: None,
            devnet_faucet_enabled: false,
            auto_fund_devnet_acme: false,
            sponsor_eab_keys: BTreeMap::new(),
            sponsor_account_overrides: BTreeMap::new(),
            operator_bearer_token: None,
            mtc_landmark_interval_secs: DEFAULT_MTC_LANDMARK_INTERVAL_SECS,
            mtc_max_entries_per_generation: 0,
            mtc_max_generation_age_secs: DEFAULT_MTC_MAX_GENERATION_AGE_SECS,
            external_mtc_mirrors: Vec::new(),
            dev_simulation_acknowledged: false,
            initial_presig_bundles: 2,
            tkd_pool_slots: DEFAULT_PERTURBATION_POOL_SLOTS,
            genesis_template_dir: None,
            eager_initial_crls: true,
            target_gas_per_window: None,
        }
    }
}

impl GatewayConfig {
    /// Single-host developer profile (`rta-core --serve --dev-single-host-direct-sign --dev`): loopback HTTP-01, devnet faucet,
    /// ACME welcome grant and the well-known devnet EAB sponsor key. NEVER expose such a node.
    pub fn devnet_local() -> Self {
        let mut cfg = Self::default();
        cfg.enable_devnet_conveniences();
        cfg
    }

    /// Turns on every insecure local-development convenience (see [`Self::devnet_local`]).
    pub fn enable_devnet_conveniences(&mut self) {
        self.dev_simulation_acknowledged = true;
        self.allow_loopback_http01 = true;
        self.devnet_faucet_enabled = true;
        self.auto_fund_devnet_acme = true;
        self.enable_devnet_sponsor();
        if self.operator_bearer_token.is_none() {
            self.operator_bearer_token = Some(DEFAULT_DEVNET_OPERATOR_TOKEN.to_string());
        }
    }

    /// Registers the publicly known devnet EAB sponsor (`devnet-sponsor-1`).
    pub fn enable_devnet_sponsor(&mut self) {
        self.sponsor_eab_keys.insert(
            DEFAULT_DEVNET_SPONSOR_KID.to_string(),
            DEFAULT_DEVNET_SPONSOR_SECRET.as_bytes().to_vec(),
        );
    }

    /// Lists the enabled features that are unsafe on a network-reachable node.
    pub fn insecure_dev_features(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.allow_loopback_http01 {
            out.push("loopback HTTP-01 (any local process can validate any domain)");
        }
        if self.devnet_faucet_enabled {
            out.push("unauthenticated POST /chain/faucet");
        }
        if self.auto_fund_devnet_acme {
            out.push("ACME welcome grant (free RTA + Gas per new account)");
        }
        if self
            .sponsor_eab_keys
            .get(DEFAULT_DEVNET_SPONSOR_KID)
            .is_some_and(|k| k.as_slice() == DEFAULT_DEVNET_SPONSOR_SECRET.as_bytes())
        {
            out.push("publicly known devnet EAB sponsor secret");
        }
        if self.operator_bearer_token.as_deref() == Some(DEFAULT_DEVNET_OPERATOR_TOKEN) {
            out.push("publicly known devnet operator bearer token");
        }
        out
    }

    /// `true` when the HTTP listener or the advertised base URL is reachable beyond loopback.
    pub fn is_network_exposed(&self) -> bool {
        let bind_loopback = self
            .bind_addr
            .parse::<SocketAddr>()
            .map(|a| a.ip().is_loopback())
            .unwrap_or(false);
        !bind_loopback || self.public_base_url.is_some()
    }
}

/// Handle returned by [`start_gateway_with_config`] supporting clean shutdown (for restarts & tests).
#[derive(Clone)]
pub struct GatewayShutdownHandle {
    stop_flag: Arc<AtomicBool>,
    listen_addr: SocketAddr,
    mirror_source_addr: Option<SocketAddr>,
    mirror_daemons: Vec<MtcMirrorCosignerDaemonHandle>,
}

fn poke_gateway_listener(addr: SocketAddr) {
    let target = match addr {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v4.port())
        }
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), v6.port())
        }
        other => other,
    };
    let _ = TcpStream::connect_timeout(&target, Duration::from_millis(100));
}

impl GatewayShutdownHandle {
    pub fn stop(&self) {
        if self.stop_flag.swap(true, Ordering::SeqCst) {
            return;
        }
        poke_gateway_listener(self.listen_addr);
        if let Some(addr) = self.mirror_source_addr {
            poke_gateway_listener(addr);
        }
        for m in &self.mirror_daemons {
            m.stop();
        }
    }

    /// Returns handles to any locally spawned independent Mirror Cosigner daemons (so integration
    /// & chaos tests can take an independent mirror offline to verify fail-closed Track A quorum).
    pub fn local_mirror_handles(&self) -> &[MtcMirrorCosignerDaemonHandle] {
        &self.mirror_daemons
    }
}

/// Dual-algorithm ACME JWK supporting BOTH **RFC 9964 `ML-DSA-65` (`kty = "AKP"`)** AND
/// standard **RFC 7518 `ES256` (`kty = "EC", crv = "P-256"`)** for Certbot / Caddy / Lego!
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AcmeJwk {
    #[cbor(key = 1)]
    pub kty: String,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[cbor(key = 3)]
    #[serde(rename = "pub", default, skip_serializing_if = "Option::is_none")]
    pub pub_b64: Option<String>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
}

/// Backwards-compatible alias for `v0.3.0` imports.
pub type PqJwk = AcmeJwk;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodedAcmeKey {
    MlDsa65([u8; PK_BYTES]),
    Es256Sec1(Vec<u8>),
}

impl DecodedAcmeKey {
    pub fn from_credential(cred: &PasskeyCredential) -> Result<Self, String> {
        cred.check_rp(None)?;
        match cred.alg {
            CosePasskeyAlg::HybridBiometricPq => {
                Err("RTA private credential is unavailable to ACME".into())
            }
            CosePasskeyAlg::MlDsa65PostQuantum => {
                let arr: [u8; PK_BYTES] = cred
                    .public_key_bytes
                    .as_ref()
                    .try_into()
                    .map_err(|_| format!("expected {}B ML-DSA-65 public key", PK_BYTES))?;
                Ok(Self::MlDsa65(arr))
            }
            CosePasskeyAlg::Es256Classical => {
                let canonical = canonicalize_public_key_bytes(cred.alg, &cred.public_key_bytes)
                    .map_err(|e| e.to_string())?;
                Ok(Self::Es256Sec1(canonical))
            }
        }
    }

    pub fn cose_alg(&self) -> CosePasskeyAlg {
        match self {
            Self::MlDsa65(_) => CosePasskeyAlg::MlDsa65PostQuantum,
            Self::Es256Sec1(_) => CosePasskeyAlg::Es256Classical,
        }
    }

    pub fn jws_alg_name(&self) -> &'static str {
        match self {
            Self::MlDsa65(_) => "ML-DSA-65",
            Self::Es256Sec1(_) => "ES256",
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::MlDsa65(a) => a.as_slice(),
            Self::Es256Sec1(v) => v.as_slice(),
        }
    }

    pub fn verify_jws_signature(&self, signing_input: &[u8], sig_bytes: &[u8]) -> Result<(), String> {
        match self {
            Self::MlDsa65(pk_arr) => {
                let sig_arr: [u8; SIG_BYTES] = sig_bytes
                    .try_into()
                    .map_err(|_| "invalid ML-DSA-65 JWS signature length (expected 3309 B)")?;
                let pk = crate::fast_mldsa::cached_ml_dsa_65_pk(pk_arr)
                    .map_err(|_| "malformed ML-DSA-65 public key")?;
                if pk.verify(signing_input, &sig_arr, b"") {
                    Ok(())
                } else {
                    Err("ML-DSA-65 JWS signature verification failed".into())
                }
            }
            Self::Es256Sec1(sec1) => {
                let sig = P256Signature::from_slice(sig_bytes)
                    .map_err(|_| "invalid ES256 JWS signature length (expected 64 B raw r||s)")?;
                let vk = P256VerifyingKey::from_sec1_bytes(sec1)
                    .map_err(|_| "malformed NIST P-256 public key")?;
                vk.verify(signing_input, &sig)
                    .map_err(|_| "ES256 (NIST P-256) JWS signature verification failed".into())
            }
        }
    }

    /// Verifies a one-shot JWS signature without inserting `ML-DSA-65` keys into the process-wide
    /// prepared-key cache (used for unauthenticated inline `jwk` requests).
    pub fn verify_jws_signature_uncached(
        &self,
        signing_input: &[u8],
        sig_bytes: &[u8],
    ) -> Result<(), String> {
        match self {
            Self::MlDsa65(pk_arr) => {
                let sig_arr: [u8; SIG_BYTES] = sig_bytes
                    .try_into()
                    .map_err(|_| "invalid ML-DSA-65 JWS signature length (expected 3309 B)")?;
                let pk = crate::fast_mldsa::PreparedMlDsa65PublicKey::try_from_bytes(*pk_arr)
                    .map_err(|_| "malformed ML-DSA-65 public key")?;
                if pk.verify(signing_input, &sig_arr, b"") {
                    Ok(())
                } else {
                    Err("ML-DSA-65 JWS signature verification failed".into())
                }
            }
            Self::Es256Sec1(_) => self.verify_jws_signature(signing_input, sig_bytes),
        }
    }
}

pub(super) enum UncachedJwkVerifier {
    MlDsa65(Box<crate::fast_mldsa::PreparedMlDsa65PublicKey>),
    Es256(P256VerifyingKey),
    CertMlDsa44(Box<crate::fast_mldsa::PreparedMlDsa44PublicKey>),
}

impl UncachedJwkVerifier {
    pub(super) fn verify(&self, signing_input: &[u8], sig_bytes: &[u8]) -> Result<(), String> {
        match self {
            Self::MlDsa65(pk) => {
                let sig_arr: [u8; SIG_BYTES] = sig_bytes
                    .try_into()
                    .map_err(|_| "invalid ML-DSA-65 JWS signature length (expected 3309 B)")?;
                if pk.verify(signing_input, &sig_arr, b"") {
                    Ok(())
                } else {
                    Err("ML-DSA-65 JWS signature verification failed".into())
                }
            }
            Self::Es256(vk) => {
                let sig = P256Signature::from_slice(sig_bytes)
                    .map_err(|_| "invalid ES256 JWS signature length (expected 64 B raw r||s)")?;
                vk.verify(signing_input, &sig)
                    .map_err(|_| "ES256 (NIST P-256) JWS signature verification failed".into())
            }
            Self::CertMlDsa44(pk) => {
                let sig_arr: [u8; ML_DSA_44_SIG_BYTES] = sig_bytes
                    .try_into()
                    .map_err(|_| "invalid ML-DSA-44 JWS signature length (expected 2420 B)")?;
                if pk.verify(signing_input, &sig_arr, b"") {
                    Ok(())
                } else {
                    Err("ML-DSA-44 JWS signature verification failed".into())
                }
            }
        }
    }
}

impl AcmeJwk {
    pub fn from_mldsa65_pk(pk: &[u8; PK_BYTES]) -> Self {
        Self {
            kty: "AKP".into(),
            alg: Some("ML-DSA-65".into()),
            pub_b64: Some(URL_SAFE_NO_PAD.encode(pk)),
            crv: None,
            x: None,
            y: None,
        }
    }

    pub fn from_p256_sec1(sec1: &[u8]) -> Result<Self, String> {
        let vk = P256VerifyingKey::from_sec1_bytes(sec1)
            .map_err(|_| "invalid NIST P-256 SEC1 public key")?;
        let pt = vk.to_sec1_point(false);
        let x = pt.x().ok_or("missing P-256 x")?;
        let y = pt.y().ok_or("missing P-256 y")?;
        Ok(Self {
            kty: "EC".into(),
            alg: None,
            pub_b64: None,
            crv: Some("P-256".into()),
            x: Some(URL_SAFE_NO_PAD.encode(x)),
            y: Some(URL_SAFE_NO_PAD.encode(y)),
        })
    }

    pub(super) fn decode_mldsa44_cert_key_uncached(
        &self,
    ) -> Result<([u8; ML_DSA_44_PK_BYTES], UncachedJwkVerifier), String> {
        if self.kty != "AKP" || self.alg.as_deref() != Some("ML-DSA-44") {
            return Err("AKP JWK requires alg='ML-DSA-44' for MTC certificate self-revocation".into());
        }
        let pub_b64 = self
            .pub_b64
            .as_deref()
            .ok_or("AKP JWK missing 'pub' parameter")?;
        let raw = URL_SAFE_NO_PAD
            .decode(pub_b64)
            .map_err(|_| "invalid base64url in AKP JWK 'pub'")?;
        let arr: [u8; ML_DSA_44_PK_BYTES] = raw.as_slice().try_into().map_err(|_| {
            format!(
                "expected {}B ML-DSA-44 public key in JWK",
                ML_DSA_44_PK_BYTES
            )
        })?;
        let prepared = crate::fast_mldsa::PreparedMlDsa44PublicKey::try_from_bytes(arr)
            .map_err(|_| "malformed ML-DSA-44 public key")?;
        Ok((arr, UncachedJwkVerifier::CertMlDsa44(Box::new(prepared))))
    }

    pub fn decode_mldsa44_cert_key(&self) -> Result<[u8; ML_DSA_44_PK_BYTES], String> {
        self.decode_mldsa44_cert_key_uncached().map(|(arr, _)| arr)
    }

    pub(super) fn decode_key_uncached(&self) -> Result<(DecodedAcmeKey, UncachedJwkVerifier), String> {
        match self.kty.as_str() {
            "AKP" => {
                if self.alg.as_deref() != Some("ML-DSA-65") {
                    return Err("AKP JWK requires alg='ML-DSA-65' (RFC 9964)".into());
                }
                let pub_b64 = self
                    .pub_b64
                    .as_deref()
                    .ok_or("AKP JWK missing 'pub' parameter")?;
                let raw = URL_SAFE_NO_PAD
                    .decode(pub_b64)
                    .map_err(|_| "invalid base64url in AKP JWK 'pub'")?;
                let arr: [u8; PK_BYTES] = raw
                    .as_slice()
                    .try_into()
                    .map_err(|_| format!("expected {}B ML-DSA-65 public key in JWK", PK_BYTES))?;
                let prepared = crate::fast_mldsa::PreparedMlDsa65PublicKey::try_from_bytes(arr)
                    .map_err(|_| "malformed ML-DSA-65 public key")?;
                Ok((
                    DecodedAcmeKey::MlDsa65(arr),
                    UncachedJwkVerifier::MlDsa65(Box::new(prepared)),
                ))
            }
            "EC" => {
                if self.crv.as_deref() != Some("P-256") {
                    return Err("EC JWK requires crv='P-256' (ES256)".into());
                }
                if let Some(ref a) = self.alg {
                    if a != "ES256" {
                        return Err("EC P-256 JWK alg must be 'ES256' if present".into());
                    }
                }
                let xb = URL_SAFE_NO_PAD
                    .decode(self.x.as_deref().ok_or("EC JWK missing 'x'")?)
                    .map_err(|_| "invalid base64url in EC JWK 'x'")?;
                let yb = URL_SAFE_NO_PAD
                    .decode(self.y.as_deref().ok_or("EC JWK missing 'y'")?)
                    .map_err(|_| "invalid base64url in EC JWK 'y'")?;
                let xa: [u8; 32] = xb.try_into().map_err(|_| "P-256 x must be 32 bytes")?;
                let ya: [u8; 32] = yb.try_into().map_err(|_| "P-256 y must be 32 bytes")?;
                let pt = Sec1Point::from_affine_coordinates(&xa.into(), &ya.into(), false);
                let vk = P256VerifyingKey::from_sec1_point(&pt)
                    .map_err(|_| "invalid P-256 curve point in JWK")?;
                Ok((
                    DecodedAcmeKey::Es256Sec1(vk.to_sec1_point(true).as_bytes().to_vec()),
                    UncachedJwkVerifier::Es256(vk),
                ))
            }
            other => Err(format!(
                "unsupported JWK kty '{}' (expected 'AKP' for ML-DSA-65 or 'EC' for P-256 ES256)",
                other
            )),
        }
    }

    pub fn decode_key(&self) -> Result<DecodedAcmeKey, String> {
        self.decode_key_uncached().map(|(dk, _)| dk)
    }

    /// Computes exact **RFC 7638** canonical JSON JWK Thumbprint (strict lexicographic key order).
    pub fn rfc7638_thumbprint(&self) -> String {
        let canonical = if self.kty == "EC" {
            format!(
                r#"{{"crv":"{}","kty":"EC","x":"{}","y":"{}"}}"#,
                self.crv.as_deref().unwrap_or(""),
                self.x.as_deref().unwrap_or(""),
                self.y.as_deref().unwrap_or("")
            )
        } else {
            format!(
                r#"{{"alg":"{}","kty":"{}","pub":"{}"}}"#,
                self.alg.as_deref().unwrap_or(""),
                self.kty,
                self.pub_b64.as_deref().unwrap_or("")
            )
        };
        URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
    }
}

/// Pure-Rust RFC 2104 HMAC-SHA256 for RFC 8555 §7.3.4 External Account Binding (`HS256`).
fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let h = Sha256::digest(key);
        k_block[..32].copy_from_slice(&h);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut i_key_pad = [0x36u8; 64];
    let mut o_key_pad = [0x5cu8; 64];
    for i in 0..64 {
        i_key_pad[i] ^= k_block[i];
        o_key_pad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(i_key_pad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(o_key_pad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn verify_eab_hs256(
    eab_val: &Value,
    expected_url: &str,
    outer_jwk: &AcmeJwk,
    sponsor_keys: &BTreeMap<String, Vec<u8>>,
) -> Result<String, String> {
    let prot_b64 = eab_val["protected"]
        .as_str()
        .ok_or("EAB missing protected")?;
    let pay_b64 = eab_val["payload"].as_str().ok_or("EAB missing payload")?;
    let sig_b64 = eab_val["signature"]
        .as_str()
        .ok_or("EAB missing signature")?;

    let prot_bytes = URL_SAFE_NO_PAD
        .decode(prot_b64)
        .map_err(|_| "EAB bad protected base64url")?;
    let prot_json: Value =
        serde_json::from_slice(&prot_bytes).map_err(|_| "EAB bad protected JSON")?;
    if prot_json["alg"].as_str() != Some("HS256") {
        return Err("EAB requires alg='HS256' (RFC 8555 §7.3.4)".into());
    }
    if prot_json["url"].as_str() != Some(expected_url) {
        return Err("EAB protected url mismatch".into());
    }
    let kid = prot_json["kid"]
        .as_str()
        .ok_or("EAB protected header missing 'kid'")?;
    let secret = sponsor_keys
        .get(kid)
        .ok_or_else(|| format!("unknown EAB sponsor kid '{}'", kid))?;

    let pay_bytes = URL_SAFE_NO_PAD
        .decode(pay_b64)
        .map_err(|_| "EAB bad payload base64url")?;
    let bound_jwk: AcmeJwk =
        serde_json::from_slice(&pay_bytes).map_err(|_| "EAB payload must be account JWK")?;
    if bound_jwk.rfc7638_thumbprint() != outer_jwk.rfc7638_thumbprint() {
        return Err("EAB payload JWK does not match outer account JWK".into());
    }

    let sig = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| "EAB bad signature base64url")?;
    let signing_input = format!("{}.{}", prot_b64, pay_b64);
    let expected = hmac_sha256(secret, signing_input.as_bytes());
    if !ct_eq_bytes(&sig, &expected) {
        return Err("EAB HMAC-SHA256 signature verification failed".into());
    }
    Ok(kid.to_string())
}

fn compute_rfc9773_cert_id_from_der(cert_der: &[u8]) -> Result<String, String> {
    let (aki_bytes, der_serial_content) = extract_x509_aki_and_der_serial_content(cert_der)?;
    Ok(format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(&aki_bytes),
        URL_SAFE_NO_PAD.encode(&der_serial_content)
    ))
}

/// Fast-plane SMT-root certificates kept in memory (each is a large lattice signature).
const MAX_CONSENSUS_SIGS_IN_MEMORY: usize = 256;

/// Maximum age of a CAA check at issuance time (CA/B Forum BR §3.2.2.8: 8 hours).
const CAA_MAX_AGE_SECS: u64 = crate::pki_chain::CAA_MAX_AGE_SECS;

/// `nextUpdate - thisUpdate` of both CRLs (days).
pub const CRL_VALIDITY_DAYS: u64 = 7;
/// CRLs are re-signed on revocation, and when fetched while older than this (half of the
/// `nextUpdate` horizon).
pub const CRL_REFRESH_SECS: u64 = CRL_VALIDITY_DAYS * 86_400 / 2;

/// DNS proof for a Track B URI SAN: the URI host must be one of the order's DNS identifiers
/// (which are validated by the same order before finalization).
fn order_validates_host(order_domains: &[String], host: &str) -> Result<(), String> {
    if order_domains.iter().any(|d| d == host) {
        Ok(())
    } else {
        Err("the URI host must also be a dns identifier of this order".into())
    }
}

fn is_safe_uri_san(uri: &str) -> bool {
    !uri.is_empty()
        && uri.len() <= 256
        && uri.contains("://")
        && uri.bytes().all(|b| b.is_ascii_graphic())
        && !uri.to_lowercase().starts_with("dns:")
}

#[derive(Clone, Debug, Deserialize)]
struct JwsFlattened {
    protected: String,
    payload: String,
    signature: String,
}

#[derive(Clone, Debug, Deserialize)]
struct JwsProtectedHeader {
    alg: String,
    #[serde(default)]
    nonce: Option<String>,
    url: String,
    #[serde(default)]
    jwk: Option<AcmeJwk>,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AcmeAccountStatus {
    Valid,
    Deactivated,
}

impl AcmeAccountStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Deactivated => "deactivated",
        }
    }
}

/// Lightweight RFC 8555 ACME protocol metadata keyed directly by the unified 16-byte `AccountId`.
///
/// Authoritative public key credentials (`credentials`) and the quantum ratchet (`pq_lock`) live
/// exclusively on-chain in `Chain.accounts[&account_id]` (single source of truth,
/// zero split-brain!). PII (`contacts`) stays off-chain and `deactivated` only halts ACME access
/// without freezing on-chain `RTA` balances or stake.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AcmeAccountMeta {
    #[cbor(key = 1)]
    pub account_id: AccountId,
    #[cbor(key = 2)]
    pub active_cred_id: String,
    #[cbor(key = 3)]
    pub thumbprint: String,
    #[cbor(key = 4)]
    pub contacts: Vec<String>,
    #[cbor(key = 5)]
    pub status: AcmeAccountStatus,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sponsor_id: Option<String>,
}

/// Compatibility alias for [`AcmeAccountMeta`].
pub type AcmeAccount = AcmeAccountMeta;

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AcmeAuthz {
    #[cbor(key = 1)]
    pub authz_id: String,
    #[cbor(key = 2)]
    pub order_id: String,
    #[cbor(key = 3)]
    pub account_id: AccountId,
    #[cbor(key = 4)]
    pub domain: String,
    #[cbor(key = 5)]
    pub wildcard: bool,
    #[cbor(key = 6)]
    pub status: String,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_chall_id: Option<String>,
    #[cbor(key = 8)]
    pub dns_chall_id: String,
    #[cbor(key = 9)]
    pub token: String,
    #[cbor(key = 10)]
    pub http_chall_status: String,
    #[cbor(key = 11)]
    pub dns_chall_status: String,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attestations: Vec<SignedNodeAcmeAttestation>,
    /// UNIX time of the last successful RFC 8659 CAA check (0 = not checked / CAA disabled).
    #[cbor(key = 13)]
    #[serde(default)]
    pub caa_checked_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AcmeOrder {
    #[cbor(key = 1)]
    pub order_id: String,
    #[cbor(key = 2)]
    pub account_id: AccountId,
    #[cbor(key = 3)]
    pub domains: Vec<String>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uri_sans: Vec<String>,
    #[cbor(key = 5)]
    pub profile_name: String, // "tls-server" | "shortlived" | "tls-client" | "mtls"
    #[cbor(key = 6)]
    pub status: String,
    #[cbor(key = 7)]
    pub expires_rfc3339: String,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authz_ids: Vec<String>,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_id: Option<String>,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_serial_hex: Option<String>,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ari_cert_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CertAriMeta {
    #[cbor(key = 1)]
    pub serial_be: ByteBuf,
    #[cbor(key = 2)]
    pub cert_id: String,
    #[cbor(key = 3)]
    pub ari_cert_id: String,
    #[cbor(key = 4)]
    pub profile_name: String,
    #[cbor(key = 5)]
    pub not_before_unix: u64,
    #[cbor(key = 6)]
    pub not_after_unix: u64,
    #[cbor(key = 7)]
    pub revoked: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct IccsaRegisterRequest {
    pub identity_uri: String,
    pub spki_sha256_hex: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct IccsaRevokeRequest {
    pub identity_uri: String,
    #[serde(default)]
    pub reason_code: u8,
}

/// Explicit K0 input. No fallback from an unknown ID to an implicit MPK.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyedTkdDeriveHttpRequest {
    /// Lowercase hexadecimal, exactly 32 bytes.
    pub master_key_id: String,
    pub scope: TkdIdentityScope,
    pub identity_suffix: String,
    pub transport: crate::pq_tkd::TransportKeyRef,
}

impl KeyedTkdDeriveHttpRequest {
    pub fn resolve(self, chain: &str, key: &[u8; 32]) -> Result<TkdDeriveHttpRequest, String> {
        self.resolve_with(chain, key, |_| None)
    }

    pub fn resolve_with<F>(
        self,
        chain: &str,
        key: &[u8; 32],
        lookup_registered: F,
    ) -> Result<TkdDeriveHttpRequest, String>
    where
        F: FnOnce(&[u8; 32]) -> Option<PqTransportPublicKey>,
    {
        if self.master_key_id != hex::encode(key) {
            return Err("UNKNOWN_MASTER".into());
        }
        let tpk = self
            .transport
            .resolve_with(chain, &self.scope, &self.identity_suffix, lookup_registered)?;
        Ok(TkdDeriveHttpRequest {
            identity_suffix: self.identity_suffix,
            scope: Some(self.scope),
            ciphertext: None,
            transport_public_key: tpk,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TkdDeriveHttpRequest {
    /// Identity suffix (`sub_identity`). When `scope` is omitted, gateway scopes to
    /// `"sys:tkd::acme-gateway"` + `"{account_id}:{identity_suffix}"`.
    pub identity_suffix: String,
    /// Optional explicit V3 [`TkdIdentityScope`] (`AccountPrivate`, `VerifiedDomain`, `TimeLock`).
    #[serde(default)]
    pub scope: Option<TkdIdentityScope>,
    /// Optional ciphertext (`None` for pure offline V3 identity-key extraction!).
    #[serde(default)]
    pub ciphertext: Option<PqTkdCiphertext>,
    pub transport_public_key: PqTransportPublicKey,
}

/// Canonical CBOR record for an issued IETF PLANTS MTC order (`zero` `*_hex` fields; Red Line #3;
/// `P2`: `subject_pk` is empty `0 B` when `offloaded == true`, shrinking per-cert RAM from `~2 KB` to `~96 B`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct IssuedMtcCertMeta {
    #[cbor(key = 1)]
    pub cert_id: String,
    #[cbor(key = 2)]
    pub track: MtcCaTrack,
    #[cbor(key = 3)]
    pub log_number: u16,
    #[cbor(key = 4)]
    pub index: u64,
    #[cbor(key = 5)]
    pub serial_u64: u64,
    #[cbor(key = 6)]
    pub tbs_entry_der: ByteBuf,
    #[cbor(key = 7)]
    pub spki_der: ByteBuf,
    #[cbor(key = 8)]
    pub standalone_cert_der: ByteBuf,
    #[cbor(key = 9)]
    pub issued_unix: u64,
    #[cbor(key = 10)]
    pub not_after_unix: u64,
    #[cbor(key = 11)]
    pub subject_pk: ByteBuf,
}

/// Durable post-settlement MTC finalize progress record (`M13`): binds an ACME `order_id` to its
/// committed `(track, log_number, index, serial_u64)` leaf and `fee_receipt_json` immediately
/// after `settle_gateway_operation` succeeds so any subsequent checkpoint/cosigner/DER/IO failure
/// or cold restart resumes idempotently without double-charging Gas or appending a second leaf!
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SettledMtcOrderProgress {
    #[cbor(key = 1)]
    pub order_id: String,
    #[cbor(key = 2)]
    pub cert_id: String,
    #[cbor(key = 3)]
    pub track: MtcCaTrack,
    #[cbor(key = 4)]
    pub log_number: u16,
    #[cbor(key = 5)]
    pub index: u64,
    #[cbor(key = 6)]
    pub serial_u64: u64,
    #[cbor(key = 7)]
    pub tbs_entry_der: ByteBuf,
    #[cbor(key = 8)]
    pub spki_der: ByteBuf,
    #[cbor(key = 9)]
    pub subject_pk: ByteBuf,
    #[cbor(key = 10)]
    pub not_before_unix: u64,
    #[cbor(key = 11)]
    pub not_after_unix: u64,
    #[cbor(key = 12)]
    pub fee_receipt_json: String,
}

/// Independent mirror cosigner summary inside [`MtcDualTrackTreeHead`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MtcMirrorCosignerInfo {
    #[cbor(key = 1)]
    pub cosigner_id_rel_oid: ByteBuf,
    #[cbor(key = 2)]
    pub operator_org: String,
    #[cbor(key = 3)]
    pub alg: String,
    #[cbor(key = 4)]
    pub public_key: ByteBuf,
}

/// Per-track transparency tree-head state inside [`MtcDualTrackTreeHead`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MtcTrackHeadInfo {
    #[cbor(key = 1)]
    pub ca_id_rel_oid: ByteBuf,
    #[cbor(key = 2)]
    pub log_number: u16,
    #[cbor(key = 3)]
    pub tree_size: u64,
    #[cbor(key = 4)]
    pub root_hash: ByteArray<32>,
    #[cbor(key = 5)]
    pub latest_landmark: u64,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<MtcCheckpoint>,
}

/// Isomorphic dual-track response returned by `GET /pki/mtc/tree-head` in JSON and CBOR.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MtcDualTrackTreeHead {
    #[cbor(key = 1)]
    pub mtc_window_id: u64,
    #[cbor(key = 2)]
    pub ct_mmb_root: ByteArray<32>,
    #[cbor(key = 3)]
    pub mirror_cosigners: Vec<MtcMirrorCosignerInfo>,
    #[cbor(key = 4)]
    pub track_a: MtcTrackHeadInfo,
    #[cbor(key = 5)]
    pub track_b: MtcTrackHeadInfo,
}

pub type MtcDualTrackTreeHeadCbor = MtcDualTrackTreeHead;

/// Isomorphic devnet faucet request (`POST /chain/faucet`) in `application/json` or `application/cbor`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct FaucetHttpRequest {
    #[cbor(key = 1)]
    pub account_id: String,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derivation_nonce: Option<String>,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cred_id: Option<String>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>, // "ML-DSA-65" | "ES256"
    #[cbor(key = 5)]
    #[serde(default, alias = "public_key_hex", skip_serializing_if = "Option::is_none")]
    pub public_key: Option<ByteBuf>,
    #[cbor(key = 6)]
    #[serde(default)]
    pub pq_lock: bool,
    /// `COSE_Sign1` Proof-of-Possession (mandatory when the account does not exist yet).
    #[cbor(key = 7)]
    #[serde(default, alias = "pop_hex", skip_serializing_if = "Option::is_none")]
    pub pop: Option<ByteBuf>,
    #[cbor(key = 8)]
    #[serde(default)]
    pub add_bond_urta: u64,
    #[cbor(key = 9)]
    #[serde(default)]
    pub add_liquid_urta: u64,
    #[cbor(key = 10)]
    #[serde(default)]
    pub add_gas: u64,
}

/// Complete CBOR-serializable gateway + chain snapshot stored atomically at `<data_dir>/state.cbor`.
#[derive(Clone, Debug, Cbor)]
pub(crate) struct GatewayPersistentSnapshot {
    #[cbor(key = 1)]
    pub(crate) schema_version: u32,
    #[cbor(key = 2)]
    pub(crate) root_cert_der: ByteBuf,
    #[cbor(key = 3)]
    pub(crate) ica_cert_der: ByteBuf,
    #[cbor(key = 4)]
    pub(crate) latest_crl_der: ByteBuf,
    #[cbor(key = 6)]
    pub(crate) mtc_window_id: u64,
    #[cbor(key = 7)]
    pub(crate) next_tkd_session: u64,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) sponsor_accounts: Vec<(String, AccountId)>,
    // Keys 9/10 (gateway-local ICCSA index/owners) retired in schema 7: identities now live in
    // the on-chain `Chain::identity_registry` (`chain_snapshot`, ledger key 23).
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) blocks: Vec<PkiBlockHeader>,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) accounts: Vec<AcmeAccountMeta>,
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) orders: Vec<AcmeOrder>,
    #[cbor(key = 14)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) authzs: Vec<AcmeAuthz>,
    #[cbor(key = 15)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) chall_to_authz: Vec<(String, (String, String))>, // chall_id -> (authz_id, "http-01"|"dns-01")
    #[cbor(key = 16)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) issued_certs_pem_chain: Vec<(String, String)>,
    #[cbor(key = 17)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) cert_id_to_account: Vec<(String, AccountId)>,
    #[cbor(key = 18)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) cert_ari_meta: Vec<CertAriMeta>,
    #[cbor(key = 19)]
    pub(crate) chain_snapshot: ChainLedgerSnapshot,
    /// Last issued CRL number (persisted so RFC 5280 §5.2.3 monotonicity survives restarts).
    #[cbor(key = 20)]
    #[serde(default)]
    pub(crate) last_crl_number: u64,
    /// `thisUpdate` (UNIX s) of `latest_crl_der`.
    #[cbor(key = 21)]
    #[serde(default)]
    pub(crate) crl_this_update_unix: u64,
    /// Persisted IETF PLANTS MTC order records (Standalone + Landmark-Relative assembly).
    #[cbor(key = 22)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) issued_mtc_certs: Vec<IssuedMtcCertMeta>,
    /// Persisted per-track last Landmark promotion timestamp (`M05`, `M06`).
    #[cbor(key = 23)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) mtc_last_landmark_unix: Vec<(MtcCaTrack, u64)>,
    /// Persisted settled MTC orders awaiting idempotent post-settlement completion (`M13`).
    #[cbor(key = 24)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) pending_settled_mtc_orders: Vec<SettledMtcOrderProgress>,
}

/// Default Landmark progression interval (`1 hour = 3,600 s`, `draft-09` §6.4.2).
pub const DEFAULT_MTC_LANDMARK_INTERVAL_SECS: u64 = 3_600;

/// Default age at which an MTC issuance log is replaced by the next one (30 days). A log can only
/// be deleted as a whole, so a log that is never replaced grows forever.
pub const DEFAULT_MTC_MAX_GENERATION_AGE_SECS: u64 = 30 * 86_400;

/// Shortest time between two scans for expired ACME orders. Removing any forces a full snapshot.
const EPHEMERAL_PRUNE_INTERVAL_SECS: u64 = 300;

mod bootstrap;
mod checkpoint;
mod http;
mod jws;
mod mirror;
mod persistence;
mod routes;

pub use bootstrap::*;
use checkpoint::{complete_settled_mtc_order_parallel, ensure_checkpoint, CheckpointFor};
use checkpoint::CheckpointFlight;
use http::*;
use jws::{verify_acme_jws, verify_acme_jws_with_cert_keys, VerifiedJwsCaller};
pub use mirror::*;
use persistence::{persist_unlocked, replay_gateway_wal_if_exists, GatewayWalTracker};
use routes::*;

/// Cap on unsealed zero-Gas gateway operations (`new-account`, `key-change`) buffered within a
/// single wall-clock slot burst; keeps headroom below `MAX_PENDING_SYSTEM_OPS` (revocations are
/// always exempt).
const MAX_PENDING_FREE_SYSTEM_OPS: usize = 256;

fn tkd_archive_ops(
    public_utc: Option<u64>,
    archive: Result<Option<Vec<u8>>, String>,
    next_height: impl FnOnce() -> Result<u64, String>,
    timestamp_unix_ms: u64,
) -> Result<(Vec<SystemOp>, Option<u64>), String> {
    match (public_utc, archive?) {
        (None, None) => Ok((Vec::new(), None)),
        (Some(unlock_unix_secs), Some(bytes)) if !bytes.is_empty() => {
            let height = next_height()?;
            Ok((
                vec![SystemOp::ArchivePublicTimelockKey {
                    unlock_unix_secs,
                    height,
                    timestamp_unix_ms,
                    packed_sk_cbor: ByteBuf::from(bytes),
                    master_key_id: None,
                }],
                Some(height),
            ))
        }
        _ => Err("incomplete public TKD archive".into()),
    }
}

#[test]
fn tkd_archive_failure_never_produces_an_empty_paid_operation() {
    for error in ["recovery", "encoding"] {
        assert!(tkd_archive_ops(Some(1), Err(error.into()), || Ok(7), 1000).is_err());
    }
    assert!(tkd_archive_ops(Some(1), Ok(None), || Ok(7), 1000).is_err());
    assert!(tkd_archive_ops(Some(1), Ok(Some(vec![1])), || Err("height".into()), 1000).is_err());
    let (ops, h) = tkd_archive_ops(Some(1), Ok(Some(vec![1])), || Ok(7), 1000).unwrap();
    assert_eq!(h, Some(7));
    assert!(matches!(
        ops.as_slice(),
        [SystemOp::ArchivePublicTimelockKey { height: 7, .. }]
    ));
    assert!(tkd_archive_ops(None, Ok(None), || panic!(), 0)
        .unwrap()
        .0
        .is_empty());
}

/// Releases an in-flight `/pki/tkd/derive` Gas reservation if the thread unwinds while the
/// gateway mutex is released across network RPCs.
struct InflightTkdGuard {
    state: Arc<Mutex<AcmeGatewayState>>,
    billed_account: AccountId,
    reserved_gas: u64,
    public_timelock_secs: Option<u64>,
    released: bool,
}

impl InflightTkdGuard {
    fn release_locked(&mut self, st: &mut AcmeGatewayState) {
        if !self.released {
            if let Some(v) = st.inflight_tkd_gas.get_mut(&self.billed_account) {
                *v = v.saturating_sub(self.reserved_gas);
                if *v == 0 {
                    st.inflight_tkd_gas.remove(&self.billed_account);
                }
            }
            if let Some(secs) = self.public_timelock_secs {
                st.inflight_public_timelocks.remove(&secs);
            }
            self.released = true;
        }
    }
}

/// Cached read-only `V8` proof snapshot for the latest finalized block (`B17`).
/// Built at most once per `(height, header_hash)` and shared via `Arc` so proofs & wire responses
/// encode completely outside the global gateway mutex.
#[derive(Debug)]
struct CachedV8ProofIndex {
    height: u64,
    header_hash: Hash256,
    state_root: Hash256,
    tree: StateTree,
    finality: crate::light_client::StandaloneFinalityAnchor,
}

impl Drop for InflightTkdGuard {
    fn drop(&mut self) {
        if !self.released {
            let state = Arc::clone(&self.state);
            if let Ok(mut st) = state.lock() {
                self.release_locked(&mut st);
            };
        }
    }
}

pub(crate) type TkdHttpWaiter = Arc<(
    Mutex<
        Option<
            Result<
                Arc<crate::pq_tkd::AggregatedEncryptedTkdShare>,
                (u16, &'static str, String),
            >,
        >,
    >,
    std::sync::Condvar,
)>;

pub(crate) enum TkdHttpJobStatus {
    InFlight {
        waiter: TkdHttpWaiter,
    },
    Completed {
        output: Arc<crate::pq_tkd::AggregatedEncryptedTkdShare>,
    },
    Failed {
        code: u16,
        kind: &'static str,
        detail: String,
    },
}

pub(crate) struct TkdHttpJobEntry {
    pub(crate) account_id: AccountId,
    pub(crate) fingerprint: [u8; 32],
    pub(crate) status: TkdHttpJobStatus,
}

#[derive(Default)]
pub(crate) struct TkdHttpJobTable {
    pub(crate) entries: BTreeMap<String, TkdHttpJobEntry>,
    pub(crate) completed_order: VecDeque<String>,
    pub(crate) async_inflight: usize,
}

pub(crate) struct StagedMtcFinalizeItem {
    pub(crate) order_id: String,
    pub(crate) account_id: AccountId,
    pub(crate) sponsor: Option<(AccountId, String)>,
    pub(crate) finalize_gas: u64,
    pub(crate) profile_name: String,
    pub(crate) ord_domains: Vec<String>,
    pub(crate) csr_domains: Vec<String>,
    pub(crate) final_uri_sans: Vec<String>,
    pub(crate) subject_dn: String,
    pub(crate) mtc_track: MtcCaTrack,
    pub(crate) validity_blocks: u64,
    pub(crate) nb_unix: u64,
    pub(crate) na_unix: u64,
    pub(crate) finalize_utc: String,
    pub(crate) tbs_entry_der: Vec<u8>,
    pub(crate) entry_tls: Vec<u8>,
    pub(crate) spki_der: Vec<u8>,
    pub(crate) spki_sha256: Hash256,
    pub(crate) subject_pk: Vec<u8>,
    pub(crate) outcome: Arc<(Mutex<Option<Result<(), String>>>, std::sync::Condvar)>,
}

#[derive(Default)]
pub(crate) struct MtcFinalizeBatchQueue {
    pub(crate) leader_active: bool,
    pub(crate) items: Vec<StagedMtcFinalizeItem>,
}

/// Group-commit micro-batch settlement coordinator for concurrent `POST /acme/finalize/{id}`
/// requests (`P1`: 0 ms latency when `active_workers == 1`; coalesces `B >= 2` concurrent orders
/// into 1 block for all payers, 1 deferred `append.wal` fsync, and 1 `GWL2` `gateway.wal` delta fsync).
#[derive(Default)]
pub(crate) struct MtcFinalizeBatchCoordinator {
    pub(crate) active_workers: AtomicUsize,
    pub(crate) queue: Mutex<MtcFinalizeBatchQueue>,
    pub(crate) queue_cv: std::sync::Condvar,
}

/// Cached CA-signed `/pki/mtc/{track}/cosigners.json` payload (`M12`). The signature does not
/// cover `treeSize` and `rootHashHex`, so those are filled in for every response.
#[derive(Clone, Debug)]
struct CachedMtcCosignersStatus {
    revision: u64,
    log_number: u16,
    active_gen_count: usize,
    retired_len: usize,
    landmarks_valid_until: u64,
    issued_unix: u64,
    expires_unix: u64,
    status: Value,
}

pub struct AcmeGatewayState {
    pub base_url: String,
    pub local_http_addr: SocketAddr,
    pub config: GatewayConfig,
    /// **Single source of truth** for the PoS-BFT ledger, accounts, pure-BME `Gas`, SMT-CT tree,
    /// `43-of-64` consensus plane, `13`-node P2P TCP cluster, `PQ-TKD` MPK, and pre-sig stash!
    pub chain: Chain,
    /// Lock-free published view of `chain.cert_registry.mtc_logs` so `/mtc/*` tile/checkpoint/consistency
    /// reads from external HTTP Mirror Cosigners never contend or deadlock on the gateway `Mutex` (`M02`, `M03`).
    pub mtc_http_view: Arc<RwLock<MtcDualTrackTiledStore>>,
    /// Isolated `11-of-16` Root CA P2P TCP cluster (`0` in-process secret shares on the gateway, `T01`).
    pub root_p2p_cluster: Arc<NetworkedP2pCluster>,
    pub root_transcript: PqKeyTranscript,
    pub root_dn: DistinguishedName,
    pub root_ski: [u8; 20],
    root_bundle_queue: VecDeque<PreSignatureBundlePublic>,
    root_presig_holders: BTreeMap<u64, BTreeSet<NodeId>>,
    root_next_bundle_id: u64,
    root_presig_generated: u64,
    pub root_pk_bytes: [u8; PK_BYTES],
    /// Track A (`<PEN>.1`) and Track B (`<PEN>.2`) RFC 9925 unsigned MTC CA Trust Anchor DERs (`ML-DSA-44`; `MT-08`).
    pub mtc_track_a_ca_der: Vec<u8>,
    pub mtc_track_b_ca_der: Vec<u8>,
    pub mtc_track_a_ca_pk: [u8; ML_DSA_44_PK_BYTES],
    pub mtc_track_b_ca_pk: [u8; ML_DSA_44_PK_BYTES],
    mtc_track_a_ca_sk: Arc<ml_dsa_44::PrivateKey>,
    mtc_track_b_ca_sk: Arc<ml_dsa_44::PrivateKey>,
    /// Independent external Mirror Cosigner TCP/HTTP endpoints (`0` mirror secret keys in gateway memory, `M02`).
    pub mtc_mirrors: Vec<ExternalMirrorCosignerEndpoint>,
    mtc_checkpoint_trust: BTreeMap<MtcCaTrack, Arc<MtcVerifierContext>>,
    pub mtc_last_landmark_unix: BTreeMap<MtcCaTrack, u64>,
    pub issued_mtc_certs: BTreeMap<String, IssuedMtcCertMeta>,
    /// Settled MTC orders bound to their committed leaf & fee receipt awaiting idempotent post-settlement completion (`M13`).
    pub pending_settled_mtc_orders: BTreeMap<String, SettledMtcOrderProgress>,
    /// Test-only fault injection hook for post-settlement MTC finalize steps (`"checkpoint"` | `"assemble"`, `M13`).
    pub fail_next_mtc_post_settle_step: Option<&'static str>,
    pub mtc_window_id: u64,
    /// Incremental per-track revoked MTC serial sets updated on revocation/restore (`M12`: avoids
    /// `O(N_total_certs)` full registry scans on every `GET /pki/mtc/{track}/cosigners.json`).
    pub mtc_revoked_serials: BTreeMap<MtcCaTrack, BTreeSet<u64>>,
    /// Monotonic revision bumped on MTC revocations, retirements, or restores to invalidate cached
    /// signed `cosigners.json` responses immediately (`M12`).
    pub mtc_status_revision: u64,
    cleaned_retired_generations: usize,
    last_ephemeral_prune_unix: u64,
    mirror_in_flight: Arc<Mutex<BTreeSet<(MtcCaTrack, SocketAddr)>>>,
    mtc_checkpoint_singleflight: Arc<(Mutex<[CheckpointFlight; 2]>, std::sync::Condvar)>,
    pub(crate) mtc_microbatch: Arc<MtcFinalizeBatchCoordinator>,
    mtc_cosigners_cache: Mutex<BTreeMap<MtcCaTrack, CachedMtcCosignersStatus>>,
    /// Revoked certificate serials whose in-memory revocation succeeded but disk persistence failed,
    /// allowing idempotent HTTP retry to flush durability without returning `alreadyRevoked` (`M13`).
    pub unpersisted_revocations: BTreeSet<Vec<u8>>,
    pub latest_crl_der: Vec<u8>,
    /// Root-signed CRL of revoked CA certificates (CDP of the ICA certificate).
    pub latest_root_crl_der: Vec<u8>,
    /// `thisUpdate` (UNIX s) of the current ICA / Root CRLs; re-signed when older than
    /// [`CRL_REFRESH_SECS`] so relying parties never see an expired `nextUpdate`.
    pub(crate) crl_this_update_unix: u64,
    pub(crate) root_crl_this_update_unix: u64,
    /// Last CRL number issued (monotonic across both CRL scopes).
    pub(crate) last_crl_number: u64,
    pub block_consensus_sigs: BTreeMap<u64, ConsensusBlockSignature>,
    pub next_tkd_session: u64,
    /// In-memory `Gas` reservations for concurrent `/pki/tkd/derive` RPCs running without the lock.
    pub(crate) inflight_tkd_gas: BTreeMap<AccountId, u64>,
    /// In-flight public UTC timelock derivations deduplicated across concurrent `/pki/tkd/derive` calls (`R2-TB-05`).
    pub(crate) inflight_public_timelocks: BTreeSet<u64>,
    /// Idempotent & `202 -> 200` job table for `/pki/tkd/derive` (`0` duplicate Gas on HTTP retry).
    pub(crate) tkd_http_jobs: TkdHttpJobTable,
    /// Per-finalized-block cached `V8` proof index shared via `Arc` (`B17`).
    cached_v8_proof_index: Mutex<Option<Arc<CachedV8ProofIndex>>>,
    /// Maps EAB sponsor `kid` -> standard registered on-chain `AccountId`.
    pub sponsor_accounts: BTreeMap<String, AccountId>,
    pub blocks: Vec<PkiBlockHeader>,
    pub active_nonces: BTreeSet<String>,
    pub nonce_order: VecDeque<String>,
    pub accounts: BTreeMap<AccountId, AcmeAccountMeta>,
    pub orders: BTreeMap<String, AcmeOrder>,
    pub authzs: BTreeMap<String, AcmeAuthz>,
    /// `chall_id -> (authz_id, "http-01" | "dns-01")`
    pub chall_to_authz: BTreeMap<String, (String, String)>,
    pub issued_certs_pem_chain: BTreeMap<String, String>,
    pub cert_id_to_account: BTreeMap<String, AccountId>,
    pub cert_ari_by_id: BTreeMap<String, CertAriMeta>,
    pub cert_ari_by_serial: BTreeMap<Vec<u8>, String>,
    pub metrics_http_requests: u64,
    pub metrics_certs_issued: u64,
    pub metrics_certs_revoked: u64,
    pub metrics_tkd_derived: u64,
    pub rng: ChaCha20Rng,
    wal_tracker: Mutex<GatewayWalTracker>,
    shutdown_handle: Option<GatewayShutdownHandle>,
}

impl Drop for AcmeGatewayState {
    fn drop(&mut self) {
        if let Some(h) = self.shutdown_handle.take() {
            h.stop();
        }
    }
}

impl AcmeGatewayState {
    pub fn issue_nonce(&mut self) -> String {
        while self.nonce_order.len() >= MAX_ACTIVE_NONCES {
            if let Some(oldest) = self.nonce_order.pop_front() {
                self.active_nonces.remove(&oldest);
            }
        }
        let mut raw = [0u8; 16];
        self.rng.fill(&mut raw);
        let n = URL_SAFE_NO_PAD.encode(raw);
        self.active_nonces.insert(n.clone());
        self.nonce_order.push_back(n.clone());
        n
    }

    fn random_id(&mut self, prefix: &str) -> String {
        let mut raw = [0u8; 12];
        self.rng.fill(&mut raw);
        format!("{}-{}", prefix, hex::encode(raw))
    }

    pub fn p2p_threshold_sign_tbs(
        &mut self,
        signer_set: &[NodeId],
        tbs_der: &[u8],
    ) -> Result<([u8; SIG_BYTES], usize), String> {
        self.chain.p2p_threshold_sign(signer_set, tbs_der)
    }

    /// Monotonic CRL number (`max(last + 1, unix_now)`, RFC 5280 §5.2.3), persisted across
    /// restarts in `state.cbor` (key 20) so same-second revocations or clock rollbacks never emit
    /// duplicate or decreasing CRL numbers.
    fn next_crl_number(&mut self) -> u64 {
        self.last_crl_number = self.last_crl_number.saturating_add(1).max(unix_now_secs());
        self.last_crl_number
    }

    fn refresh_ica_crl_if_stale_at(&mut self, now: u64) -> bool {
        if now >= self.crl_this_update_unix.saturating_add(CRL_REFRESH_SECS) {
            match self.rebuild_and_sign_crl(&x509_now_utc()) {
                Ok(()) => return true,
                Err(e) => eprintln!("[rta-core] WARNING: ICA CRL refresh failed: {}", e),
            }
        }
        false
    }

    fn refresh_root_crl_if_stale_at(&mut self, now: u64) -> bool {
        if now >= self.root_crl_this_update_unix.saturating_add(CRL_REFRESH_SECS) {
            match self.rebuild_and_sign_root_crl() {
                Ok(()) => return true,
                Err(e) => eprintln!("[rta-core] WARNING: Root CRL refresh failed: {}", e),
            }
        }
        false
    }

    fn refresh_ica_crl_if_stale(&mut self) {
        if self.refresh_ica_crl_if_stale_at(unix_now_secs()) {
            self.persist_snapshot();
        }
    }

    fn refresh_root_crl_if_stale(&mut self) {
        if self.refresh_root_crl_if_stale_at(unix_now_secs()) {
            self.persist_snapshot();
        }
    }

    /// Re-signs the ICA and Root CRLs when they are older than [`CRL_REFRESH_SECS`] (half of
    /// the `nextUpdate` horizon), so a quiet CA never publishes an expired CRL.
    #[cfg(test)]
    pub(crate) fn refresh_crls_if_stale_at(&mut self, now: u64) {
        let ica = self.refresh_ica_crl_if_stale_at(now);
        let root = self.refresh_root_crl_if_stale_at(now);
        if ica || root {
            self.persist_snapshot();
        }
    }

    /// Signs the Root CA's CRL: every revoked SMT-CT record issued by the Root (i.e. CA
    /// certificates, keyed `cert_smt_key(root_ski, serial)`), executed across the isolated
    /// `11-of-16` `root_p2p_cluster` TCP replica daemons (`0` secret shares on the gateway, `T01`).
    fn rebuild_and_sign_root_crl(&mut self) -> Result<(), String> {
        let this_unix = unix_now_secs();
        let this_update_utc = format_x509_time_from_unix(this_unix);
        let root_ski = self.root_ski;
        let revoked_entries: Vec<RevokedEntry> = self
            .chain
            .cert_registry
            .records
            .iter()
            .filter(|(key, rec)| **key == cert_smt_key(&root_ski, &rec.serial_bytes))
            .filter_map(|(key, rec)| match rec.status {
                CertLifecycleStatus::Revoked { reason_code } => Some(RevokedEntry {
                    serial_be: rec.serial_bytes.to_vec(),
                    revocation_utc: self
                        .chain
                        .cert_registry
                        .revocation_dates
                        .get(key)
                        .cloned()
                        .unwrap_or_else(|| this_update_utc.clone()),
                    reason_code,
                }),
                _ => None,
            })
            .collect();
        let crl_number = self.next_crl_number();
        let tbs_crl = build_tbs_crl_der(
            &self.root_dn,
            &root_ski,
            &this_update_utc,
            &format_x509_time_from_unix(this_unix + CRL_VALIDITY_DAYS * 86_400),
            crl_number,
            &revoked_entries,
        );
        let root_quorum: Vec<NodeId> = (1..=self.root_transcript.threshold as u32).collect();
        let mut root_coord = PresigCoordinator {
            p2p_cluster: &self.root_p2p_cluster,
            ica_transcript: &self.root_transcript,
            public_bundle_queue: &mut self.root_bundle_queue,
            presig_holders: &mut self.root_presig_holders,
            next_bundle_id: &mut self.root_next_bundle_id,
            presig_bundles_generated: &mut self.root_presig_generated,
        };
        let (sig, _) = root_coord.threshold_sign(&root_quorum, &tbs_crl)?;
        self.latest_root_crl_der = assemble_x509_crl_der(&tbs_crl, &sig);
        self.root_crl_this_update_unix = this_unix;
        Ok(())
    }

    fn rebuild_and_sign_crl(&mut self, this_update_utc: &str) -> Result<(), String> {
        let mut revoked_entries = Vec::new();
        let ica_ski = self.chain.ica_ski;
        for (key, rec) in &self.chain.cert_registry.records {
            // Only include certificates issued by this ICA (never leak Root-issued CA revocations).
            if *key != cert_smt_key(&ica_ski, &rec.serial_bytes) {
                continue;
            }
            if let CertLifecycleStatus::Revoked { reason_code } = rec.status {
                let orig_date = self
                    .chain
                    .cert_registry
                    .revocation_dates
                    .get(key)
                    .cloned()
                    .unwrap_or_else(|| this_update_utc.to_string());
                revoked_entries.push(RevokedEntry {
                    serial_be: rec.serial_bytes.to_vec(),
                    revocation_utc: orig_date,
                    reason_code,
                });
            }
        }
        let this_unix = parse_x509_time(this_update_utc).unwrap_or_else(unix_now_secs);
        let next_update_utc = format_x509_time_from_unix(this_unix + CRL_VALIDITY_DAYS * 86_400);
        let crl_number = self.next_crl_number();
        let tbs_crl = build_tbs_crl_der(
            &self.chain.ica_dn,
            &self.chain.ica_ski,
            this_update_utc,
            &next_update_utc,
            crl_number,
            &revoked_entries,
        );
        // Preferred quorum; unreachable members are swapped for live replicas.
        let signer_set: Vec<NodeId> = (1..=self.chain.ica_transcript.threshold as u32).collect();
        let (crl_sig, _) = self.p2p_threshold_sign_tbs(&signer_set, &tbs_crl)?;
        self.latest_crl_der = assemble_x509_crl_der(&tbs_crl, &crl_sig);
        self.crl_this_update_unix = this_unix;
        Ok(())
    }

    fn certify_smt_root(&mut self, height: u64, smt_root: Hash256) -> ConsensusBlockSignature {
        let q: Vec<u32> = (1..=self.chain.fast_consensus.pk.threshold as u32).collect();
        // Distinct purpose from the block-finality signature at the same height: separate
        // challenge domain and pairwise-mask stream.
        let r1 = self.chain.fast_consensus.preprocess_round1(
            &q,
            ConsensusSession {
                purpose: ConsensusPurpose::SmtRootCertification,
                height,
                view_round: 0,
                state_root: smt_root,
            },
            &mut self.rng,
        );
        let sig = self.chain.fast_consensus.certify(r1);
        self.block_consensus_sigs.insert(height, sig.clone());
        while self.block_consensus_sigs.len() > MAX_CONSENSUS_SIGS_IN_MEMORY {
            self.block_consensus_sigs.pop_first();
        }
        sig
    }

    fn offloaded_cert_der_path(dir: &Path, cert_id: &str) -> Result<PathBuf, String> {
        if cert_id.is_empty()
            || !cert_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("INVALID_CERT_ID_CHARS".into());
        }
        Ok(dir.join("certs").join(format!("{cert_id}.der")))
    }

    pub(crate) fn persist_offloaded_cert_der_to_dir(
        dir_opt: Option<&Path>,
        cert_id: &str,
        der: &[u8],
    ) -> Result<bool, String> {
        static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let Some(dir) = dir_opt else {
            return Ok(false);
        };
        let cert_path = Self::offloaded_cert_der_path(dir, cert_id)?;
        if let Some(parent) = cert_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create certs dir {}: {e}", parent.display()))?;
        }
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = cert_path.with_extension(format!("{seq}.der.tmp"));
        let res = (|| -> std::io::Result<()> {
            let mut f = File::create(&tmp_path)?;
            f.write_all(der)?;
            f.sync_data()?;
            drop(f);
            fs::rename(&tmp_path, &cert_path)
        })();
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("persist {}: {e}", cert_path.display()));
        }
        Ok(true)
    }

    /// Writes `der` once to `<data_dir>/certs/{cert_id}.der` when `--data-dir` is configured (`MT-02`).
    fn persist_offloaded_cert_der(&self, cert_id: &str, der: &[u8]) -> Result<bool, String> {
        Self::persist_offloaded_cert_der_to_dir(self.config.data_dir.as_deref(), cert_id, der)
    }

    /// Loads an issued certificate's PEM chain on demand from in-memory map, `IssuedMtcCertMeta`,
    /// or `<data_dir>/certs/{cert_id}.der` (`MT-02`).
    pub fn load_issued_cert_pem_chain(&self, cert_id: &str) -> Option<String> {
        if let Some(pem) = self.issued_certs_pem_chain.get(cert_id) {
            return Some(pem.clone());
        }
        if let Some(meta) = self.issued_mtc_certs.get(cert_id) {
            if !meta.standalone_cert_der.is_empty() {
                return Some(to_pem("CERTIFICATE", &meta.standalone_cert_der));
            }
            if let Some(ref dir) = self.config.data_dir {
                if let Ok(path) = Self::offloaded_cert_der_path(dir, cert_id) {
                    if let Ok(der) = fs::read(&path) {
                        return Some(to_pem("CERTIFICATE", &der));
                    }
                }
            }
            return None;
        }
        if self.cert_id_to_account.contains_key(cert_id) {
            if let Some(ref dir) = self.config.data_dir {
                if let Ok(path) = Self::offloaded_cert_der_path(dir, cert_id) {
                    if let Ok(leaf_der) = fs::read(&path) {
                        return Some(format!(
                            "{}{}{}",
                            to_pem("CERTIFICATE", &leaf_der),
                            to_pem("CERTIFICATE", &self.chain.ica_cert_der),
                            to_pem("CERTIFICATE", &self.chain.root_cert_der),
                        ));
                    }
                }
            }
        }
        None
    }

    /// Resolves full DER `SubjectPublicKeyInfo` for an issued MTC order across in-memory,
    /// offloaded `<data_dir>/certs/{cert_id}.der`, and algorithm-agnostic on-chain paths (`C4`).
    pub(crate) fn resolve_issued_mtc_spki_der(
        &self,
        meta: &IssuedMtcCertMeta,
    ) -> Result<Vec<u8>, String> {
        if !meta.spki_der.is_empty() {
            return Ok(meta.spki_der.to_vec());
        }
        if !meta.standalone_cert_der.is_empty() {
            let (_, spki) = extract_mtc_x509_serial_and_spki(&meta.standalone_cert_der)?;
            return Ok(spki);
        }
        if let Some(ref dir) = self.config.data_dir {
            if let Ok(path) = Self::offloaded_cert_der_path(dir, &meta.cert_id) {
                if let Ok(der) = fs::read(&path) {
                    let (_, spki) = extract_mtc_x509_serial_and_spki(&der)?;
                    return Ok(spki);
                }
            }
        }
        if meta.subject_pk.len() == ML_DSA_44_PK_BYTES {
            let pk_arr: [u8; ML_DSA_44_PK_BYTES] = meta.subject_pk.as_slice().try_into().unwrap();
            return Ok(encode_spki_ml_dsa_44(&pk_arr));
        }
        if meta.subject_pk.len() == PK_BYTES {
            let pk_arr: [u8; PK_BYTES] = meta.subject_pk.as_slice().try_into().unwrap();
            return Ok(encode_spki_ml_dsa_65(&pk_arr));
        }
        Err("MTC_SPKI_NOT_AVAILABLE".into())
    }

    /// Recomputes both Track A and Track B unsigned MTC CA certificates with rolling
    /// `[minSerial, maxSerial]` generation bounds (`draft-09` §7.5 & §12.2.2; `S3`) and refreshes
    /// `mtc_checkpoint_trust` after log rotation or expired-generation pruning.
    pub(crate) fn refresh_mtc_ca_certificates(&mut self) -> Result<(), String> {
        let ca_nb_unix = 1_700_000_000u64;
        let ca_na_unix = 2_050_000_000u64;
        let track_a_prefix = format!("{}/mtc/track-a", self.base_url);
        let track_b_prefix = format!("{}/mtc/track-b", self.base_url);
        let (a_min, a_max) = compute_rolling_mtc_ca_serial_bounds(
            MtcCaTrack::TrackAPublicWebPki,
            self.chain
                .cert_registry
                .mtc_logs
                .min_active_log_number(MtcCaTrack::TrackAPublicWebPki),
            self.chain
                .cert_registry
                .mtc_logs
                .current_log_number(MtcCaTrack::TrackAPublicWebPki),
        );
        let (b_min, b_max) = compute_rolling_mtc_ca_serial_bounds(
            MtcCaTrack::TrackBSovereignAgent,
            self.chain
                .cert_registry
                .mtc_logs
                .min_active_log_number(MtcCaTrack::TrackBSovereignAgent),
            self.chain
                .cert_registry
                .mtc_logs
                .current_log_number(MtcCaTrack::TrackBSovereignAgent),
        );
        let a_der = build_unsigned_mtc_ca_certificate_der_with_log_prefix(
            &MtcCaCertificateParams {
                ca_id: MtcCaTrack::TrackAPublicWebPki.ca_id(RTA_DEFAULT_PEN),
                cosigner_alg: MtcCosignerSigAlg::MlDsa44,
                cosigner_public_key: self.mtc_track_a_ca_pk.to_vec(),
                serial_number: 1,
                not_before_unix: ca_nb_unix,
                not_after_unix: ca_na_unix,
                min_serial: a_min,
                max_serial: a_max,
            },
            Some(&track_a_prefix),
        )?;
        let b_der = build_unsigned_mtc_ca_certificate_der_with_log_prefix(
            &MtcCaCertificateParams {
                ca_id: MtcCaTrack::TrackBSovereignAgent.ca_id(RTA_DEFAULT_PEN),
                cosigner_alg: MtcCosignerSigAlg::MlDsa44,
                cosigner_public_key: self.mtc_track_b_ca_pk.to_vec(),
                serial_number: 2,
                not_before_unix: ca_nb_unix,
                not_after_unix: ca_na_unix,
                min_serial: b_min,
                max_serial: b_max,
            },
            Some(&track_b_prefix),
        )?;
        for (track, der, policy) in [
            (
                MtcCaTrack::TrackAPublicWebPki,
                &a_der,
                MtcCosignerPolicy::track_a_cqrp(),
            ),
            (
                MtcCaTrack::TrackBSovereignAgent,
                &b_der,
                MtcCosignerPolicy::track_b_default(),
            ),
        ] {
            let keys = self
                .mtc_mirrors
                .iter()
                .map(|m| TrustedCosignerKey {
                    cosigner_id: m.cosigner_id.clone(),
                    operator_org_id: m.operator_org.clone(),
                    is_ca_cosigner: false,
                    sig_alg: MtcCosignerSigAlg::MlDsa44,
                    public_key_bytes: m.pk_bytes.to_vec(),
                })
                .collect();
            self.mtc_checkpoint_trust.insert(
                track,
                Arc::new(MtcVerifierContext::from_ca_certificate_der(
                    der,
                    track,
                    policy,
                    track.default_max_lifetime_secs(),
                    keys,
                    vec![],
                    vec![],
                )?),
            );
        }
        self.mtc_track_a_ca_der = a_der;
        self.mtc_track_b_ca_der = b_der;
        self.mtc_cosigners_cache.lock().unwrap().clear();
        Ok(())
    }

    /// Rotates `track` to `current_log_number + 1` via a deterministic sealed `SystemOp::RotateMtcLog`
    /// block so `replay_block` reproduces the exact `ct_mmb_root` (`C2`).
    pub fn rotate_mtc_log_via_block(&mut self, track: MtcCaTrack) -> Result<u16, String> {
        let cur = self.chain.cert_registry.mtc_logs.current_log_number(track);
        let expected_new = cur
            .checked_add(1)
            .ok_or_else(|| "MTC_LOG_NUMBER_OVERFLOW".to_string())?;
        let target_height = self.chain.next_block_height()?;
        self.chain.settle_system_ops_block(
            GATEWAY_PROPOSER_ACCOUNT,
            vec![SystemOp::RotateMtcLog {
                track,
                expected_new_log_number: expected_new,
                height: target_height,
            }],
            Some(target_height),
        )?;
        self.chain
            .cert_registry
            .mtc_logs
            .sync_index_and_commit_marker_if_disk_backed()?;
        self.refresh_mtc_ca_certificates()?;
        self.mtc_status_revision = self.mtc_status_revision.wrapping_add(1);
        let cur_h = self.chain.height;
        let v8_root = self.chain.v8_state_root();
        self.sync_block_header_snapshot();
        self.certify_smt_root(cur_h, v8_root);
        self.sync_mtc_http_view();
        self.mark_wal_force_compact();
        self.try_persist_snapshot()?;
        Ok(expected_new)
    }

    /// Retires and prunes expired historical generations on `track` (`cutoff_unix_secs > max_not_after_unix`)
    /// via a deterministic sealed `SystemOp::PruneExpiredMtcLogs` block, unlinking retired tile
    /// directories only AFTER compacted `state.cbor` durability succeeds (`C2`).
    pub fn prune_expired_mtc_logs_via_block(
        &mut self,
        track: MtcCaTrack,
        cutoff_unix_secs: u64,
    ) -> Result<Vec<u16>, String> {
        let eligible = self
            .chain
            .cert_registry
            .mtc_logs
            .eligible_expired_logs(track, cutoff_unix_secs);
        if eligible.is_empty() {
            return Ok(Vec::new());
        }
        let target_height = self.chain.next_block_height()?;
        self.chain.settle_system_ops_block(
            GATEWAY_PROPOSER_ACCOUNT,
            vec![SystemOp::PruneExpiredMtcLogs {
                track,
                cutoff_unix_secs,
                expected_pruned_logs: eligible.clone(),
                height: target_height,
            }],
            Some(target_height),
        )?;
        self.chain
            .cert_registry
            .mtc_logs
            .sync_index_and_commit_marker_if_disk_backed()?;
        self.prune_expired_ephemeral_acme_state(cutoff_unix_secs);
        self.refresh_mtc_ca_certificates()?;
        self.mtc_status_revision = self.mtc_status_revision.wrapping_add(1);
        let cur_h = self.chain.height;
        let v8_root = self.chain.v8_state_root();
        self.sync_block_header_snapshot();
        self.certify_smt_root(cur_h, v8_root);
        self.sync_mtc_http_view();
        self.mark_wal_force_compact();
        self.try_persist_snapshot()?;
        self.chain
            .cert_registry
            .mtc_logs
            .sweep_retired_directories();
        Ok(eligible)
    }

    /// [`Self::prune_expired_ephemeral_acme_state`], at most every
    /// [`EPHEMERAL_PRUNE_INTERVAL_SECS`].
    pub(crate) fn prune_ephemeral_acme_state_if_due(&mut self, now_unix: u64) {
        if now_unix.abs_diff(self.last_ephemeral_prune_unix) >= EPHEMERAL_PRUNE_INTERVAL_SECS {
            self.last_ephemeral_prune_unix = now_unix;
            self.prune_expired_ephemeral_acme_state(now_unix);
        }
    }

    /// Prunes expired ACME `orders` (> 24 h past `expires_rfc3339`), orphaned `authzs` /
    /// `chall_to_authz`, and caps `self.blocks` to prevent unbounded in-RAM growth (`MT-02`).
    pub fn prune_expired_ephemeral_acme_state(&mut self, now_unix: u64) {
        let prev_mtc_len = self.issued_mtc_certs.len();
        let prev_orders_len = self.orders.len();
        let prev_authzs_len = self.authzs.len();
        let prev_challs_len = self.chall_to_authz.len();
        // Retirement happens only after every leaf in a generation has expired.
        // Avoid scanning the full certificate history on every issuance.
        let logs = &self.chain.cert_registry.mtc_logs;
        let retired_count = logs.track_a_retired_ranges.len() + logs.track_b_retired_ranges.len();
        if retired_count != self.cleaned_retired_generations {
            let mut retry = false;
            self.issued_mtc_certs.retain(|id, meta| {
                if meta.not_after_unix >= now_unix
                    || logs.log(meta.track, meta.log_number).is_some()
                {
                    return true;
                }
                let ranges = match meta.track {
                    MtcCaTrack::TrackAPublicWebPki => &logs.track_a_retired_ranges,
                    MtcCaTrack::TrackBSovereignAgent => &logs.track_b_retired_ranges,
                };
                if !ranges.iter().any(|r| {
                    r.start_inclusive <= meta.serial_u64 && meta.serial_u64 <= r.end_inclusive
                }) {
                    return true;
                }
                if let Some(dir) = &self.config.data_dir {
                    if let Ok(path) = Self::offloaded_cert_der_path(dir, id) {
                        if fs::remove_file(path)
                            .is_err_and(|e| e.kind() != std::io::ErrorKind::NotFound)
                        {
                            retry = true;
                            return true;
                        }
                    }
                }
                self.cert_id_to_account.remove(id);
                if let Some(ari) = self
                    .cert_ari_by_serial
                    .remove(meta.serial_u64.to_be_bytes().as_slice())
                {
                    self.cert_ari_by_id.remove(&ari);
                }
                false
            });
            if !retry {
                self.cleaned_retired_generations = retired_count;
            }
        }
        let cutoff_rfc3339 = format_rfc3339_from_unix(now_unix.saturating_sub(86_400));
        let pending = &self.pending_settled_mtc_orders;
        self.orders.retain(|oid, ord| {
            ord.expires_rfc3339.as_str() >= cutoff_rfc3339.as_str() || pending.contains_key(oid)
        });
        let live_orders = &self.orders;
        self.authzs
            .retain(|_, az| live_orders.contains_key(&az.order_id));
        let live_authzs = &self.authzs;
        self.chall_to_authz
            .retain(|_, (aid, _)| live_authzs.contains_key(aid));
        if self.blocks.len() > MAX_BLOCK_SUMMARIES + RETENTION_PRUNE_BATCH {
            let excess = self.blocks.len() - MAX_BLOCK_SUMMARIES;
            self.blocks.drain(..excess);
        }
        if self.issued_mtc_certs.len() < prev_mtc_len
            || self.orders.len() < prev_orders_len
            || self.authzs.len() < prev_authzs_len
            || self.chall_to_authz.len() < prev_challs_len
        {
            self.mark_wal_force_compact();
        }
    }

    /// DNS proof for gateway identity bindings: `Ok` if `account` holds a `valid` ACME
    /// authorization for `host` (exact name, or a wildcard authorization for its parent) whose
    /// order has not expired yet.
    pub fn account_dns_authorization(
        &self,
        account: AccountId,
        host: &str,
        now_rfc3339: &str,
    ) -> Result<(), String> {
        let covered = |az: &AcmeAuthz| match az.domain.strip_prefix("*.") {
            Some(base) if az.wildcard => host.split_once('.').is_some_and(|(_, parent)| parent == base),
            _ => !az.wildcard && az.domain == host,
        };
        let ok = self.authzs.values().any(|az| {
            az.account_id == account
                && az.status == "valid"
                && covered(az)
                && self
                    .orders
                    .get(&az.order_id)
                    .is_some_and(|o| o.expires_rfc3339.as_str() > now_rfc3339)
        });
        if ok {
            Ok(())
        } else {
            Err(format!(
                "no current valid ACME authorization for '{}' held by this account",
                host
            ))
        }
    }

    /// Resolver for RFC 8659 CAA checks: `--dns-resolver` when configured; otherwise in public
    /// mode the first `/etc/resolv.conf` nameserver (none configured => empty address => every
    /// lookup fails => issuance is denied, i.e. fail closed). `None` (CAA skipped) ONLY in local
    /// loopback development mode without a resolver.
    fn caa_resolver(&self) -> Option<String> {
        match (&self.config.dns_resolver, self.config.allow_loopback_http01) {
            (Some(r), _) => Some(r.clone()),
            (None, false) => Some(system_dns_resolver().unwrap_or_default()),
            (None, true) => None,
        }
    }

    fn resolve_sponsor(&self, acct: &AcmeAccountMeta) -> Option<(AccountId, String)> {
        acct.sponsor_id.as_ref().and_then(|sid| {
            self.sponsor_accounts
                .get(sid)
                .copied()
                .map(|aid| (aid, sid.clone()))
        })
    }

    fn sync_block_header_snapshot(&mut self) {
        let active_cnt = self.chain.cert_registry.active_count() as usize;
        let rev_cnt = self.chain.cert_registry.revoked_count() as usize;
        self.blocks.push(PkiBlockHeader {
            height: self.chain.height,
            smt_ct_state_root: ByteArray::new(self.chain.cert_registry.root()),
            active_certs: active_cnt,
            revoked_certs: rev_cnt,
        });
        if self.blocks.len() > MAX_BLOCK_SUMMARIES + RETENTION_PRUNE_BATCH {
            let excess = self.blocks.len() - MAX_BLOCK_SUMMARIES;
            self.blocks.drain(..excess);
        }
    }

    fn build_iccsa_credential(
        &mut self,
        identity_uri: String,
        smt_key: &Hash256,
        rec: &CtCertRecord,
    ) -> Result<PqIccsaCredential, String> {
        let tree = self.chain.v8_state_tree()?;
        let v8_root = tree.root();
        let V8StateProof::Inclusion(v8_cert_proof) = tree.prove(&cert_state_key(smt_key)) else {
            return Err("ICCSA_MISSING_V8_CERT_STATE_PROOF".into());
        };
        let cur_h = self.chain.height;
        let blk_sig = match self.block_consensus_sigs.get(&cur_h).cloned() {
            Some(sig) if *sig.state_root == v8_root => sig,
            _ => self.certify_smt_root(cur_h, v8_root),
        };
        Ok(PqIccsaCredential {
            identity_uri,
            record_serial: rec.serial_bytes.clone(),
            spki_sha256: rec.spki_sha256,
            logged_at_height: rec.logged_at_height,
            updated_at_height: rec.updated_at_height,
            expires_at_height: rec.expires_at_height,
            is_active: rec.status == CertLifecycleStatus::Active,
            v8_cert_proof,
            block_consensus_sig: blk_sig,
        })
    }

    /// Extracts an owned `Chain` (used by local Rust simulation/unit tests).
    pub fn detach_chain_for_test(&mut self) -> Chain {
        let cluster = Arc::clone(&self.chain.p2p_cluster);
        let fast = FastConsensusPlane::bootstrap(43, 64, &mut self.rng);
        let smt = std::mem::take(&mut self.chain.cert_registry);
        let bundles = std::mem::take(&mut self.chain.public_bundle_queue);
        let holders = std::mem::take(&mut self.chain.presig_holders);
        let next_bid = self.chain.next_bundle_id;
        let mut c = Chain::new(
            smt,
            fast,
            cluster,
            self.chain.ica_transcript.clone(),
            self.chain.ica_dn.clone(),
            self.chain.ica_ski,
            self.chain.root_cert_der.clone(),
            self.chain.ica_cert_der.clone(),
            self.chain.tkd_mpk.clone(),
            bundles,
        );
        c.presig_holders = holders;
        c.next_bundle_id = next_bid;
        c
    }
}

fn send_acme_problem(
    stream: &mut ResponseBuf,
    state: &mut AcmeGatewayState,
    status: u16,
    err_type: &str,
    detail: &str,
) {
    let fresh_nonce = state.issue_nonce();
    let body = serde_json::to_vec_pretty(&json!({
        "type": err_type,
        "detail": detail,
        "status": status,
    }))
    .unwrap();
    write_http_response(
        stream,
        status,
        "Error",
        "application/problem+json",
        &[("Replay-Nonce", fresh_nonce)],
        &body,
    );
}

pub(crate) fn is_mtc_profile_name(profile: &str) -> bool {
    matches!(
        profile,
        "mtc"
            | "mtc-track-a"
            | "mtcShortlived"
            | "mtc-shortlived"
            | "mtcServer"
            | "mtc-server"
            | "mtc-track-b"
            | "mtcClient"
            | "mtc-client"
            | "mtcMtls"
            | "mtc-mtls"
    )
}

fn format_order_json(base_url: &str, order: &AcmeOrder) -> Value {
    let mut idents: Vec<Value> = order
        .domains
        .iter()
        .map(|d| json!({ "type": "dns", "value": d }))
        .collect();
    for u in &order.uri_sans {
        idents.push(json!({ "type": "uri", "value": u }));
    }
    let authzs: Vec<String> = order
        .authz_ids
        .iter()
        .map(|id| format!("{}/acme/authz/{}", base_url, id))
        .collect();
    let mut obj = json!({
        "status": order.status,
        "expires": order.expires_rfc3339,
        "profile": order.profile_name,
        "identifiers": idents,
        "authorizations": authzs,
        "finalize": format!("{}/acme/finalize/{}", base_url, order.order_id),
    });
    if let Some(ref cid) = order.cert_id {
        obj["certificate"] = json!(format!("{}/acme/cert/{}", base_url, cid));
        if is_mtc_profile_name(&order.profile_name) {
            obj["rtaMtcLandmarkCertificate"] =
                json!(format!("{}/acme/cert/{}/landmark", base_url, cid));
        }
    }
    if let Some(ref serial) = order.cert_serial_hex {
        obj["rtaSerialHex"] = json!(serial);
    }
    if let Some(ref ari) = order.ari_cert_id {
        obj["rtaAriCertId"] = json!(ari);
    }
    obj
}

fn format_account_json(base_url: &str, acct: &AcmeAccountMeta, chain: &Chain) -> Value {
    let ledger = chain.accounts.get(&acct.account_id);
    let active_alg = ledger
        .and_then(|a| a.credentials.get(&acct.active_cred_id))
        .map(|c| match c.alg {
            CosePasskeyAlg::MlDsa65PostQuantum => "ML-DSA-65",
            CosePasskeyAlg::HybridBiometricPq => "RTA-HYBRID",
            CosePasskeyAlg::Es256Classical => "ES256",
        })
        .unwrap_or("revoked");
    json!({
        "accountId": acct.account_id,
        "status": acct.status.as_str(),
        "contact": acct.contacts,
        "orders": format!("{}/acme/acct/{}/orders", base_url, acct.account_id),
        "activeCredId": acct.active_cred_id,
        "jwkThumbprint": acct.thumbprint,
        "jwkAlg": active_alg,
        "pqLock": ledger.map(|a| a.pq_lock).unwrap_or(false),
        "sponsorId": acct.sponsor_id,
        "chainLiquidUrta": ledger.map(|a| a.liquid_urta).unwrap_or(0),
        "chainL1SelfBondUrta": ledger.map(|a| a.validator_bond()).unwrap_or(0),
        "chainL2SignerBondUrta": ledger.map(|a| a.signer_bond()).unwrap_or(0),
        "chainMintedGas": ledger.map(|a| a.minted_gas).unwrap_or(0),
        "chainReceivedGas": ledger.map(|a| a.received_gas).unwrap_or(0),
        "chainTotalGas": ledger.map(|a| a.total_gas()).unwrap_or(0),
    })
}

/// Maps a gateway-operation error to an ACME problem `(status, type)`.
fn gateway_op_problem(e: &str) -> (u16, &'static str) {
    if e.starts_with("PERSISTENCE_FAILED:") {
        (503, "urn:ietf:params:acme:error:serverInternal")
    } else if e.contains("BLOCK_RATE_LIMITED") || e.contains("SYSTEM_OP_BACKLOG") {
        (429, "urn:ietf:params:acme:error:rateLimited")
    } else {
        (403, "urn:ietf:params:acme:error:unauthorized")
    }
}

/// Isomorphic account-proof response for `GET /chain/account/{id}/proof`.
pub(crate) fn account_proof_response(
    chain: &Chain,
    id: &AccountId,
) -> Result<crate::light_client::AccountProofResponse, (u16, String)> {
    let blk = chain
        .finalized_chain
        .last()
        .ok_or((409, "no finalized block yet".to_string()))?;
    if chain.v8_state_root() != blk.state_root {
        return Err((
            409,
            "account state changed after the latest block; retry after the next block".to_string(),
        ));
    }
    let finality = crate::light_client::StandaloneFinalityAnchor::from_chain_block(
        blk,
        &chain.fast_consensus.pk,
    );
    let key = acct_state_key(id);
    if let Some(acct) = chain.accounts.get(id) {
        let (state_hash, proof) = chain
            .account_proof(id)
            .ok_or((404, "account not found".to_string()))?;
        Ok(crate::light_client::AccountProofResponse {
            account_id: *id,
            exists: true,
            account: Some(acct.clone()),
            account_state_hash: Some(ByteArray::new(state_hash)),
            proof: crate::light_client::StateProofEnvelope::Standalone(
                crate::light_client::StandaloneStateProof {
                    state_key: ByteArray::new(key),
                    proof,
                    finality,
                },
            ),
        })
    } else {
        let proof = chain.v8_state_proof(&key).map_err(|e| (500, e))?;
        Ok(crate::light_client::AccountProofResponse {
            account_id: *id,
            exists: false,
            account: None,
            account_state_hash: None,
            proof: crate::light_client::StateProofEnvelope::Standalone(
                crate::light_client::StandaloneStateProof {
                    state_key: ByteArray::new(key),
                    proof,
                    finality,
                },
            ),
        })
    }
}

/// JSON account-proof bundle for `GET /chain/account/{id}/proof` (verified by
/// [`crate::light_client::verify_account_proof_json`]).
#[cfg(test)]
pub(crate) fn account_proof_json(
    chain: &Chain,
    id: &AccountId,
) -> Result<Value, (u16, String)> {
    if !chain.accounts.contains_key(id) {
        return Err((404, "account not found".to_string()));
    }
    let resp = account_proof_response(chain, id)?;
    crate::wire_codec::to_json_value(&resp).map_err(|e| (500, e))
}

impl AcmeGatewayState {
    /// Returns a cached read-only `V8` proof snapshot for the latest finalized block (`B17`),
    /// building the sorted state map AT MOST ONCE per finalized `(height, header_hash)` and
    /// verifying `v8_state_root == blk.state_root` in the same pass.
    fn get_or_build_v8_proof_index(&self) -> Result<Arc<CachedV8ProofIndex>, (u16, String)> {
        let blk = self
            .chain
            .finalized_chain
            .last()
            .ok_or((409, "no finalized block yet".to_string()))?;
        if !self.chain.pending_system_ops.is_empty() {
            return Err((
                409,
                "chain state has unsealed pending system ops; retry after the next block"
                    .to_string(),
            ));
        }
        let header_hash = blk.header_hash();
        {
            let guard = self.cached_v8_proof_index.lock().unwrap();
            if let Some(ref idx) = *guard {
                if idx.height == blk.height
                    && idx.header_hash == header_hash
                    && idx.state_root == blk.state_root
                {
                    return Ok(Arc::clone(idx));
                }
            }
        }
        let tree = self.chain.v8_state_tree().map_err(|e| (500, e))?;
        let root = tree.root();
        if root != blk.state_root {
            return Err((
                409,
                "chain state changed after the latest block; retry after the next block"
                    .to_string(),
            ));
        }
        let finality = crate::light_client::StandaloneFinalityAnchor::from_chain_block(
            blk,
            &self.chain.fast_consensus.pk,
        );
        let idx = Arc::new(CachedV8ProofIndex {
            height: blk.height,
            header_hash,
            state_root: root,
            tree,
            finality,
        });
        *self.cached_v8_proof_index.lock().unwrap() = Some(Arc::clone(&idx));
        Ok(idx)
    }
}

fn standalone_state_proof_from_index(
    idx: &CachedV8ProofIndex,
    state_key: &Hash256,
) -> crate::light_client::StandaloneStateProof {
    crate::light_client::StandaloneStateProof {
        state_key: ByteArray::new(*state_key),
        proof: idx.tree.prove(state_key),
        finality: idx.finality.clone(),
    }
}

fn state_proof_envelope_from_index(
    idx: &CachedV8ProofIndex,
    state_key: &Hash256,
) -> crate::light_client::StateProofEnvelope {
    crate::light_client::StateProofEnvelope::Standalone(standalone_state_proof_from_index(
        idx, state_key,
    ))
}

fn sub_state_proof_from_index(
    idx: &CachedV8ProofIndex,
    state_key: &Hash256,
) -> crate::light_client::SubStateProof {
    crate::light_client::SubStateProof::Standalone {
        state_key: ByteArray::new(*state_key),
        proof: idx.tree.prove(state_key),
    }
}

fn build_chain_account_view(
    chain: &Chain,
    acct_id: &AccountId,
) -> Option<crate::wire_codec::ChainAccountView> {
    let a = chain.accounts.get(acct_id)?;
    let rewards = chain.staking_reward_balance(acct_id).ok()?;
    let creds: Vec<PasskeyCredential> = a.credentials.values().cloned().collect();
    let dels = chain.delegations_for(*acct_id).ok()?;
    Some(crate::wire_codec::ChainAccountView {
        account_id: a.account_id,
        is_system_reserved: a.account_id.is_system_reserved(),
        system_id: a.account_id.as_system_u32(),
        pq_lock: a.pq_lock,
        l2_reward_active: a.l2_reward_active(),
        key_epoch: a.key_epoch,
        tx_nonce: a.tx_nonce,
        liquid_urta: a.liquid_urta,
        spendable_liquid_urta: a.spendable_liquid_urta(chain.last_block_timestamp_ms).ok(),
        l1_self_bond_urta: a.validator_bond(),
        l2_signer_bond_urta: a.signer_bond(),
        stake: a.stake.clone(),
        outbound_delegated_urta: a.outbound_delegated(),
        inbound_delegated_urta: a.inbound_delegated(),
        unbonding_total_urta: a.unbonding_total(),
        vesting: a.vesting.clone(),
        minted_gas: a.minted_gas,
        received_gas: a.received_gas,
        locked_governance_gas: a.locked_governance_gas,
        locked_storage_gas: a.locked_storage_gas,
        total_gas: a.total_gas(),
        guardian_account: a.guardian_account(),
        guardian_policy_ref: a.guardian_policy_ref(),
        pending_recovery: a.pending_recovery().map(|p| Box::new(p.clone())),
        recovery_frozen_until_unix_ms: a.recovery_frozen_until_unix_ms(),
        reserve_rate_vote_urta: chain.reserve_rate_votes.get(acct_id).copied(),
        pending_validator_rewards_urta: Some(rewards.validator_urta),
        pending_signer_rewards_urta: Some(rewards.signer_urta),
        credential_count: creds.len(),
        credentials: creds,
        delegations: dels,
    })
}

fn parse_account_id_str(s: &str) -> Result<AccountId, String> {
    AccountId::from_base64url(s).map_err(|e| e.to_string())
}

fn parse_mtc_track_slug(slug: &str) -> Result<MtcCaTrack, String> {
    match slug {
        "track-a" => Ok(MtcCaTrack::TrackAPublicWebPki),
        "track-b" => Ok(MtcCaTrack::TrackBSovereignAgent),
        other => Err(format!("unknown MTC track '{}' (expected 'track-a' or 'track-b')", other)),
    }
}

const MTC_SERVER_VALIDITY_DAYS: i64 = 45;
const MTC_SERVER_VALIDITY_BLOCKS: u64 = DEFAULT_LEAF_VALIDITY_BLOCKS / 2;

fn profile_spec(name: &str) -> Result<(CertProfile, i64, u64, bool, Option<MtcCaTrack>), String> {
    let _ = MTC_MAX_LOOKAHEAD_GENERATIONS;
    match name {
        "tls-server" | "" => Ok((
            CertProfile::EndEntityTlsServer,
            DEFAULT_LEAF_VALIDITY_DAYS,
            DEFAULT_LEAF_VALIDITY_BLOCKS,
            false,
            None,
        )),
        "shortlived" => Ok((
            CertProfile::EndEntityTlsServer,
            SHORTLIVED_LEAF_VALIDITY_DAYS,
            CHROME_CQRP_SHORTLIVED_BLOCKS,
            false,
            None,
        )),
        "tls-client" => Ok((
            CertProfile::EndEntityTlsClient,
            DEFAULT_LEAF_VALIDITY_DAYS,
            DEFAULT_LEAF_VALIDITY_BLOCKS,
            true,
            None,
        )),
        "mtls" => Ok((
            CertProfile::EndEntityMtlsDual,
            DEFAULT_LEAF_VALIDITY_DAYS,
            DEFAULT_LEAF_VALIDITY_BLOCKS,
            true,
            None,
        )),
        "mtc" | "mtc-track-a" | "mtcShortlived" | "mtc-shortlived" => Ok((
            CertProfile::EndEntityTlsServer,
            SHORTLIVED_LEAF_VALIDITY_DAYS,
            CHROME_CQRP_SHORTLIVED_BLOCKS,
            false,
            Some(MtcCaTrack::TrackAPublicWebPki),
        )),
        "mtcServer" | "mtc-server" => Ok((
            CertProfile::EndEntityTlsServer,
            MTC_SERVER_VALIDITY_DAYS,
            MTC_SERVER_VALIDITY_BLOCKS,
            false,
            Some(MtcCaTrack::TrackAPublicWebPki),
        )),
        "mtcClient" | "mtc-client" => Ok((
            CertProfile::EndEntityTlsClient,
            DEFAULT_LEAF_VALIDITY_DAYS,
            DEFAULT_LEAF_VALIDITY_BLOCKS,
            true,
            Some(MtcCaTrack::TrackBSovereignAgent),
        )),
        "mtc-track-b" | "mtcMtls" | "mtc-mtls" => Ok((
            CertProfile::EndEntityMtlsDual,
            DEFAULT_LEAF_VALIDITY_DAYS,
            DEFAULT_LEAF_VALIDITY_BLOCKS,
            true,
            Some(MtcCaTrack::TrackBSovereignAgent),
        )),
        other => Err(format!(
            "unknown ACME profile '{}' (supported: tls-server, shortlived, tls-client, mtls, mtc, mtc-track-a, mtcShortlived, mtcServer, mtcClient, mtc-track-b)",
            other
        )),
    }
}

fn extract_operator_bearer_token(req: &HttpRequest) -> Option<&str> {
    if let Some(tok) = req.headers.get("x-rta-operator-token") {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    if let Some(auth) = req.headers.get("authorization") {
        if let Some(rest) = auth.trim().strip_prefix("Bearer ") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn directory(
    stream: &mut ResponseBuf,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let st = shared_state.lock().unwrap();
    let base_url = &st.base_url;
    let profiles_json = json!({
        "tls-server": "Public/sovereign TLS server cert (pure serverAuth EKU, 90 days)",
        "shortlived": "Chrome CQRP short-lived TLS server cert (pure serverAuth EKU, 7 days)",
        "tls-client": "Track B workload/Agent client auth cert (pure clientAuth EKU, 90 days, URI SANs)",
        "mtls": "Track B sovereign mutual TLS cert (serverAuth + clientAuth EKU, 90 days, URI SANs)",
        "mtc": "IETF PLANTS Track A Public WebPKI Short-Lived Merkle Tree Certificate (id-alg-mtcProof, 7 days)",
        "mtcShortlived": "IETF PLANTS Track A Public WebPKI Short-Lived Merkle Tree Certificate (pure serverAuth, 7 days)",
        "mtcServer": "IETF PLANTS Track A Public WebPKI Standard Server Merkle Tree Certificate (pure serverAuth, 45 days)",
        "mtc-track-a": "IETF PLANTS Track A Public WebPKI Merkle Tree Certificate (<PEN>.1, 7 days)",
        "mtcClient": "IETF PLANTS Track B Workload/Agent Client Merkle Tree Certificate (pure clientAuth, 90 days, URI SANs)",
        "mtc-track-b": "IETF PLANTS Track B Sovereign Agent Mutual-TLS Merkle Tree Certificate (<PEN>.2, 90 days, URI SANs)"
    });
    let dir = serde_json::to_vec_pretty(&json!({
        "newNonce": format!("{}/acme/new-nonce", base_url),
        "newAccount": format!("{}/acme/new-account", base_url),
        "newOrder": format!("{}/acme/new-order", base_url),
        "revokeCert": format!("{}/acme/revoke-cert", base_url),
        "keyChange": format!("{}/acme/key-change", base_url),
        "renewalInfo": format!("{}/acme/renewal-info", base_url),
        "meta": {
            "version": "0.5.0-devnet-prototype",
            "chainId": st.chain.chain_id,
            "caaIdentities": ["rootance.org"],
            "externalAccountRequired": !st.config.auto_fund_devnet_acme,
            "supportedAccountJwsAlgs": ["ML-DSA-65", "ES256"],
            "supportedChallenges": if st.config.dns_resolver.is_some() {
                json!(["http-01", "dns-01"])
            } else {
                json!(["http-01"])
            },
            "profiles": profiles_json,
            "pqSignatureSuite": "FIPS-204 ML-DSA-65 (RFC 9881 OID 2.16.840.1.101.3.4.3.18; JOSE/COSE RFC 9964)",
            "mtcLeafSignatureSuite": "FIPS-204 ML-DSA-44 (RFC 9881 OID 2.16.840.1.101.3.4.3.17)",
            "mtcCosignerSignatureSuite": "FIPS-204 ML-DSA-44 (C2SP 0x06 signed-note)",
            "fastConsensusPlane": "43-of-64 Lattice BFT (Q_C=2^52-4095, N=2560, >=128-bit PQ)",
            "tkdPlane": "Module-MP12 Offline FO-IBE + KoalaBear STARK Threshold Extraction (Q_MP12=1073479681, N=256)",
            "cqrpMtcTreeHead": format!("{}/pki/mtc/tree-head", base_url),
            "mtcTrackACa": format!("{}/pki/mtc/track-a/ca.pem", base_url),
            "mtcTrackBCa": format!("{}/pki/mtc/track-b/ca.pem", base_url),
            "chainStatus": format!("{}/chain/status", base_url),
            "reserveVotes": format!("{}/chain/reserve-votes", base_url),
            "randomnessLatest": format!("{}/chain/randomness/latest", base_url),
            "timelockUtcPrefix": format!("{}/chain/timelock/utc/", base_url),
            "timestampAuthority": format!("{}/pki/tsa/timestamp", base_url),
        }
    }))
    .unwrap();
    write_http_response(stream, 200, "OK", "application/json", &[], &dir);
}

/// Which routes a listener serves.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HttpScope {
    Public,
    /// `GET /mtc/*` only, for the local mirror daemons.
    MirrorSource,
}

fn handle_http_connection(
    stream: TcpStream,
    shared_state: std::sync::Weak<Mutex<AcmeGatewayState>>,
    mtc_http_view: Arc<RwLock<MtcDualTrackTiledStore>>,
    stop_flag: Arc<AtomicBool>,
    scope: HttpScope,
) {
    let mut reader = BufReader::new(stream);
    let mut reqs_served = 0usize;
    loop {
        if stop_flag.load(Ordering::Relaxed) {
            break;
        }
        let timeout = if reqs_served == 0 {
            Duration::from_secs(10)
        } else {
            HTTP_KEEP_ALIVE_IDLE_TIMEOUT
        };
        set_http_keep_alive_for_current_request(false);
        let req = match read_http_request_from_persistent_reader(
            &mut reader,
            Instant::now() + timeout,
            MAX_HTTP_BODY_BYTES,
        ) {
            Ok(r) => r,
            Err(HttpReadError::PayloadTooLarge) => {
                write_http_response(
                    reader.get_mut(),
                    413,
                    "Payload Too Large",
                    "application/problem+json",
                    &[],
                    br#"{"type":"urn:ietf:params:acme:error:malformed","detail":"HTTP request body exceeds 2 MiB limit","status":413}"#,
                );
                break;
            }
            Err(HttpReadError::Malformed) => break,
        };
        if scope == HttpScope::MirrorSource && !(req.method == "GET" && req.path.starts_with("/mtc/"))
        {
            break;
        }
        let Some(st_arc) = shared_state.upgrade() else {
            break;
        };
        // Only `new-nonce` answers HEAD without a body; other HEAD replies would desync the stream.
        let allow_ka = req.client_allows_keep_alive()
            && (req.method != "HEAD" || req.path == "/acme/new-nonce")
            && reqs_served + 1 < MAX_HTTP_KEEP_ALIVE_REQS
            && !stop_flag.load(Ordering::Relaxed);
        set_http_keep_alive_for_current_request(allow_ka);
        reqs_served += 1;

        let mut response = ResponseBuf::default();
        dispatch_single_http_request(&mut response, &req, &st_arc, &mtc_http_view);
        drop(st_arc);
        if response.send(reader.get_mut()).is_err() || !take_http_keep_alive_after_response() {
            break;
        }
    }
}

fn is_public_read_cors_path(path: &str) -> bool {
    path.starts_with("/mtc/")
        || path.starts_with("/pki/mtc/")
        || path == "/acme/directory"
        || path.starts_with("/acme/renewal-info/")
        || (path.starts_with("/acme/cert/") && path.ends_with("/landmark"))
}

fn dispatch_single_http_request(
    mut stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
    mtc_http_view: &Arc<RwLock<MtcDualTrackTiledStore>>,
) {
    let read_cors = is_public_read_cors_path(&req.path)
        && matches!(req.method.as_str(), "GET" | "OPTIONS");
    http::set_http_read_cors_for_current_request(read_cors);
    if req.method == "OPTIONS" && read_cors {
        write_http_response(
            &mut stream,
            204,
            "No Content",
            "text/plain",
            &[
                ("Access-Control-Allow-Methods", "GET, OPTIONS".into()),
                ("Access-Control-Allow-Headers", "Accept, Content-Type".into()),
                ("Access-Control-Max-Age", "86400".into()),
            ],
            b"",
        );
        return;
    }

    // Lock-free `C2SP mtc-tlog@v0.2.0` / `tlog-tiles@v1.0.0` static & cacheable endpoints
    // (`/mtc/{track}/{log_no}/{checkpoint,landmarks,consistency,tile/*}`, `M02`, `M03`, `M07`):
    // Served directly from `mtc_http_view` so external HTTP Mirror Cosigners can pull tiles and
    // checkpoints concurrently while `/acme/finalize/{id}` holds `shared_state`.
    if req.method == "GET" && req.path.starts_with("/mtc/") {
        return mtc::tiles(&mut stream, req, shared_state, mtc_http_view);
    }

    shared_state.lock().unwrap().metrics_http_requests += 1;

    // -------------------------------------------------------------------------
    // 1. Public ACME Discovery, Nonce, & Dynamic RFC 9773 ARI
    // -------------------------------------------------------------------------
    if req.method == "GET" && req.path == "/acme/directory" {
        return directory(&mut stream, shared_state);
    }

    if req.path == "/acme/new-nonce" && (req.method == "HEAD" || req.method == "GET") {
        return account::new_nonce(&mut stream, &req, &shared_state);
    }

    // Dynamic RFC 9773 ACME Renewal Information (ARI) endpoint
    if req.method == "GET" && req.path.starts_with("/acme/renewal-info/") {
        return certificate::renewal_info(&mut stream, &req, &shared_state);
    }

    // -------------------------------------------------------------------------
    // 2. Public PKI, IETF PLANTS Dual-Track MTC Trust Anchors, C2SP Tiles, & Metrics
    // -------------------------------------------------------------------------
    if req.method == "GET" && req.path == "/pki/mtc/tree-head" {
        return mtc::tree_head(&mut stream, &req, &shared_state);
    }

    if let Some(rest) = req.path.strip_prefix("/pki/mtc/") {
        return mtc::by_track(&mut stream, &req, &shared_state, rest);
    }

    if req.method == "GET" && req.path == "/pki/root.pem" {
        return pki::root(&mut stream, &shared_state);
    }

    if req.method == "GET" && req.path == "/pki/ica.pem" {
        return pki::ica(&mut stream, &shared_state);
    }

    if req.method == "GET" && (req.path == "/pki/crl.pem" || req.path == "/pki/root-crl.pem") {
        return pki::crl(&mut stream, &req, &shared_state);
    }

    if req.method == "GET" && req.path == "/pki/consensus-pk" {
        return pki::consensus_key(&mut stream, &req, &shared_state);
    }

    // Project legacy K0 from GLOBAL and any registered bounded multi-master directory
    // records from NS_TKD_KEY (`id = [0]` directory summary, `id = [2, K]` master record).
    if req.method == "GET"
        && (req.path == "/pki/tkd/keys" || req.path.starts_with("/pki/tkd/keys/"))
    {
        return tkd::keys(&mut stream, &req, &shared_state);
    }

    if req.method == "GET" && req.path == "/pki/tkd/mpk" {
        return tkd::mpk(&mut stream, &req, &shared_state);
    }

    if req.method == "GET" && req.path.starts_with("/pki/iccsa/credential/") {
        return iccsa::credential(&mut stream, &req, &shared_state);
    }

    if req.method == "GET" && req.path == "/pki/status" {
        return pki::status(&mut stream, &req, &shared_state);
    }

    if req.method == "GET" && req.path == "/metrics" {
        return metrics::render(&mut stream, &shared_state);
    }

    // -------------------------------------------------------------------------
    // 3. Sovereign PoS-BFT Chain Ledger RPC (`/chain/*`)
    // -------------------------------------------------------------------------
    if req.method == "GET" && req.path == "/chain/status" {
        return chain::status(&mut stream, &req, &shared_state);
    }

    if req.method == "GET" && req.path == "/chain/reserve-votes" {
        return chain::reserve_votes(&mut stream, &req, &shared_state);
    }

    if req.method == "GET" && req.path.starts_with("/chain/app/") {
        return chain::app(&mut stream, &req, &shared_state);
    }

    // Light-client proof: unified V8 inclusion/exclusion proof for any 32-byte hashed state key.
    if req.method == "GET" && req.path.starts_with("/chain/state/proof/") {
        return chain::state_proof(&mut stream, &req, &shared_state);
    }

    // Public PQ-drand randomness beacon endpoints (`RTA-BFT-CLOCK-BEACON-V1` §4.1; `B02`, `B03`, `B17`, `R2-TB-03`).
    if req.method == "GET" && req.path == "/chain/randomness/latest" {
        return randomness::latest(&mut stream, &req, &shared_state);
    }

    if req.method == "GET" && req.path.starts_with("/chain/randomness/round/") {
        return randomness::round(&mut stream, &req, &shared_state);
    }

    if req.method == "GET" && req.path.starts_with("/chain/randomness/") {
        return randomness::by_height(&mut stream, &req, &shared_state);
    }

    // Public PQ UTC Timelock release endpoint (`RTA-BFT-CLOCK-BEACON-V1` §4.2; `B08`, `B17`, `B18`).
    if req.method == "GET"
        && (req.path.starts_with("/chain/timelock/utc/") || req.path.starts_with("/chain/timelock/"))
    {
        return randomness::timelock(&mut stream, &req, &shared_state);
    }

    // Light-client proof: account -> V8 unified state root -> block state root -> finality sig.
    if req.method == "GET"
        && req.path.starts_with("/chain/account/")
        && req.path.ends_with("/proof")
    {
        return chain::account_proof(&mut stream, &req, &shared_state);
    }

    if req.method == "GET" && req.path.starts_with("/chain/account/") {
        return chain::account(&mut stream, &req, &shared_state);
    }

    if req.method == "GET" && req.path == "/chain/blocks" {
        return chain::blocks(&mut stream, &req, &shared_state);
    }

    if req.method == "GET" && req.path.starts_with("/chain/block/") {
        return chain::block(&mut stream, &req, &shared_state);
    }

    if req.method == "GET" && req.path.starts_with("/chain/receipt/") {
        return chain::receipt(&mut stream, &req, &shared_state);
    }

    if req.method == "GET" && req.path == "/chain/audit/smt" {
        return chain::audit_smt(&mut stream, &req, &shared_state);
    }

    if req.method == "POST" && req.path == "/chain/faucet" {
        return chain::faucet(&mut stream, &req, &shared_state);
    }

    // Submit a `COSE_Sign1`-signed Passkey transaction (`application/cbor` via `cbor2` OR JSON!)
    if req.method == "POST" && req.path == "/chain/tx" {
        return chain::submit(&mut stream, &req, &shared_state);
    }

    // -------------------------------------------------------------------------
    // 4. JWS-Authenticated Track B `PQ-ICCSA` (register / rotate / revoke) & `PQ-TKD`
    // -------------------------------------------------------------------------
    if req.path == "/pki/iccsa/register" || req.path == "/pki/iccsa/rotate" {
        return iccsa::register(&mut stream, &req, &shared_state);
    }

    if req.path == "/pki/iccsa/revoke" {
        return iccsa::revoke(&mut stream, &req, &shared_state);
    }

    if req.method == "GET" && req.path.starts_with("/pki/tkd/derive/") {
        return tkd::derive_status(&mut stream, &req, &shared_state);
    }

    if req.path == "/pki/tkd/derive" {
        return tkd::derive(&mut stream, &req, &shared_state);
    }

    // Post-Quantum Trusted Timestamp Authority lookup (`B21`: retrieve previously anchored token).
    if req.method == "GET" && req.path.starts_with("/pki/tsa/timestamp/") {
        return tsa::lookup(&mut stream, &req, &shared_state);
    }

    // Post-Quantum Trusted Timestamp Authority (`RTA-BFT-CLOCK-BEACON-V1` §4.3; `B09`, `B21`, `R2-TB-06`).
    if req.method == "POST" && req.path == "/pki/tsa/timestamp" {
        return tsa::timestamp(&mut stream, &req, &shared_state);
    }

    // -------------------------------------------------------------------------
    // 5. Standard RFC 8555 ACME v2 Routes (ML-DSA-65 + ES256 + EAB + keyChange)
    // -------------------------------------------------------------------------
    if req.path == "/acme/new-account" {
        return account::new_account(&mut stream, &req, &shared_state);
    }

    // RFC 8555 §7.3.5 `POST /acme/key-change` (supports ES256 -> ML-DSA-65 upgrade + pqLock!)
    if req.path == "/acme/key-change" {
        return account::key_change(&mut stream, &req, &shared_state);
    }

    // RFC 8555 §7.1.2.1 `POST /acme/acct/{id}/orders` & §7.3.2/§7.3.6 `POST /acme/acct/{id}`
    if let Some(rest) = req.path.strip_prefix("/acme/acct/") {
        return account::update(&mut stream, &req, &shared_state, rest);
    }

    if req.path == "/acme/new-order" {
        return order::create(&mut stream, &req, &shared_state);
    }

    if let Some(authz_id) = req.path.strip_prefix("/acme/authz/") {
        return order::authorization(&mut stream, &req, &shared_state, authz_id);
    }

    if let Some(chall_id) = req.path.strip_prefix("/acme/chall/") {
        return order::challenge(&mut stream, &req, &shared_state, chall_id);
    }

    if let Some(order_id) = req.path.strip_prefix("/acme/finalize/") {
        return issuance::finalize(&mut stream, &req, &shared_state, order_id);
    }

    if let Some(order_id) = req.path.strip_prefix("/acme/order/") {
        return order::lookup(&mut stream, &req, &shared_state, order_id);
    }

    if let Some(cert_rest) = req.path.strip_prefix("/acme/cert/") {
        return certificate::fetch(&mut stream, &req, &shared_state, cert_rest);
    }

    if req.path == "/acme/revoke-cert" {
        return certificate::revoke(&mut stream, &req, &shared_state);
    }

    unknown_endpoint(&mut stream, &shared_state);
}

fn unknown_endpoint(stream: &mut ResponseBuf, shared_state: &Mutex<AcmeGatewayState>) {
    let mut st = shared_state.lock().unwrap();
    send_acme_problem(
        stream,
        &mut st,
        404,
        "urn:ietf:params:acme:error:malformed",
        "unknown endpoint",
    );
}
