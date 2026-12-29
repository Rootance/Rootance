//! Unified Dual-Track Wire Codec (`application/json` & `application/cbor`).
//!
//! Enforces Rootance's isomorphic single-format wire contract:
//! - Every native protocol struct uses `#[derive(Cbor)]` (`cbor2`) with positive integer keys
//!   and `serde_bytes::ByteBuf` / `ByteArray<N>` for binary fields.
//! - Under `WireFormat::Cbor` (`application/cbor`), values serialize as deterministic RFC 8949
//!   canonical CBOR with integer map keys and raw `bstr` (Major Type 2).
//! - Under `WireFormat::Json` (`application/json`), the exact same Rust types serialize as
//!   idiomatic RFC 8259 JSON with human-readable field names, Base64URL `AccountId`s, decimal
//!   `u128` strings, lowercase hexadecimal strings for all `ByteBuf` / `ByteArray<N>` byte fields,
//!   and stringified `"a:b"` / hex object keys for tuple- or digest-keyed `BTreeMap`s.
//! - Within any HTTP exchange or CLI workflow, request and response (including `4xx`/`5xx`
//!   [`ApiError`] payloads) strictly use **one** negotiated format without mixing JSON and CBOR.

use cbor2::Cbor;
use serde::de::{
    self, Deserialize, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess,
    IntoDeserializer, MapAccess, SeqAccess, VariantAccess, Visitor,
};
use serde::ser::{
    self, Impossible, Serialize, SerializeMap, SerializeSeq, SerializeStruct,
    SerializeStructVariant, SerializeTuple, SerializeTupleStruct, SerializeTupleVariant,
    Serializer,
};
use std::fmt;

/// Wire / artifact representation selected for an HTTP request-response pair or CLI invocation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WireFormat {
    #[default]
    Json,
    Cbor,
}

impl WireFormat {
    #[inline]
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::Json => "application/json",
            Self::Cbor => "application/cbor",
        }
    }

    #[inline]
    pub const fn file_extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Cbor => "cbor",
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Cbor => "cbor",
        }
    }

    pub fn from_name(name: &str) -> Result<Self, String> {
        match name.trim().to_ascii_lowercase().as_str() {
            "json" | "application/json" => Ok(Self::Json),
            "cbor" | "application/cbor" => Ok(Self::Cbor),
            other => Err(format!(
                "unsupported format '{other}' (expected 'json' or 'cbor')"
            )),
        }
    }

    /// Parses an HTTP `Content-Type` header strictly into `Json` or `Cbor` (`415` on mismatch).
    pub fn from_content_type(content_type: &str) -> Result<Self, String> {
        let essence = content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        match essence.as_str() {
            "application/json" => Ok(Self::Json),
            "application/cbor" => Ok(Self::Cbor),
            "" => Err("missing Content-Type header (expected application/json or application/cbor)".into()),
            other => Err(format!(
                "unsupported Content-Type '{other}' (expected application/json or application/cbor)"
            )),
        }
    }

    /// Infers a file's [`WireFormat`] from its path extension when unambiguous (`.cbor` vs `.json`).
    pub fn from_path_extension(path: &str) -> Option<Self> {
        let lower = path.trim().to_ascii_lowercase();
        if lower.ends_with(".cbor") {
            Some(Self::Cbor)
        } else if lower.ends_with(".json") {
            Some(Self::Json)
        } else {
            None
        }
    }

    /// Negotiates the single response [`WireFormat`] for an HTTP exchange:
    /// 1. Explicit `?format=json|cbor` query override (`Err` -> `406` when `Accept` does not allow that format).
    /// 2. Explicit `Accept: application/cbor` or `Accept: application/json` (honoring `;q=` weights; `*/*` and `application/*` are wildcards).
    /// 3. For non-JWS `POST` / `PUT` / `PATCH` (when `Content-Type` is `application/json` or `application/cbor`),
    ///    mirrors `Content-Type` whenever `Accept` allows it, and rejects cross-format mixing (`Err` -> `406`).
    /// 4. Defaults to [`WireFormat::Json`] for human-friendly `GET` / `HEAD` inspection.
    pub fn negotiate_http(
        method: &str,
        query_format: Option<&str>,
        accept_header: Option<&str>,
        content_type_header: Option<&str>,
    ) -> Result<Self, String> {
        Self::negotiate_http_with_default(
            method,
            query_format,
            accept_header,
            content_type_header,
            Self::Json,
        )
    }

    /// Variant of [`Self::negotiate_http`] with a configurable fallback [`WireFormat`] when no
    /// `?format=`, explicit `Accept`, or `POST`/`PUT`/`PATCH` `Content-Type` selects a format.
    pub fn negotiate_http_with_default(
        method: &str,
        query_format: Option<&str>,
        accept_header: Option<&str>,
        content_type_header: Option<&str>,
        default_format: Self,
    ) -> Result<Self, String> {
        let query_pref = match query_format.map(str::trim).filter(|s| !s.is_empty()) {
            None => None,
            Some(q) if q.eq_ignore_ascii_case("json") => Some(Self::Json),
            Some(q) if q.eq_ignore_ascii_case("cbor") => Some(Self::Cbor),
            Some(other) => {
                return Err(format!(
                    "unsupported ?format={other} (expected 'json' or 'cbor')"
                ))
            }
        };

        let (accept_pref, accepts_both) = parse_accept_preference(accept_header)?;
        if let (Some(qf), Some(af)) = (query_pref, accept_pref) {
            if qf != af && !accepts_both {
                return Err(format!(
                    "conflicting format selection: ?format={} vs Accept: {}",
                    qf.as_str(),
                    af.content_type()
                ));
            }
        }
        let body_wire_fmt = if matches!(
            method.trim().to_ascii_uppercase().as_str(),
            "POST" | "PUT" | "PATCH"
        ) {
            content_type_header.and_then(|ct| Self::from_content_type(ct).ok())
        } else {
            None
        };
        if let Some(req_fmt) = body_wire_fmt {
            if let Some(qf) = query_pref {
                if qf != req_fmt {
                    return Err(format!(
                        "format mixing rejected: Content-Type is {} while ?format={}",
                        req_fmt.content_type(),
                        qf.as_str()
                    ));
                }
            }
            if let Some(af) = accept_pref {
                if af != req_fmt && !accepts_both {
                    return Err(format!(
                        "format mixing rejected: Content-Type is {} while Accept requests {}",
                        req_fmt.content_type(),
                        af.content_type()
                    ));
                }
            }
            return Ok(req_fmt);
        }
        if let Some(qf) = query_pref {
            return Ok(qf);
        }
        if let Some(af) = accept_pref {
            return Ok(af);
        }
        Ok(default_format)
    }

    /// Encodes `value` into compact wire bytes (`application/json` with hex binary fields, or canonical RFC 8949 `application/cbor`).
    pub fn encode<T: Serialize>(self, value: &T) -> Result<Vec<u8>, String> {
        match self {
            Self::Json => to_json_vec(value),
            Self::Cbor => cbor2::to_canonical_vec(value).map_err(|e| format!("CBOR encode error: {e}")),
        }
    }

    /// Encodes `value` with human-indented JSON when `self == Json`, or canonical RFC 8949 CBOR when `self == Cbor`.
    pub fn encode_pretty<T: Serialize>(self, value: &T) -> Result<Vec<u8>, String> {
        match self {
            Self::Json => to_json_vec_pretty(value),
            Self::Cbor => cbor2::to_canonical_vec(value).map_err(|e| format!("CBOR encode error: {e}")),
        }
    }

    /// Decodes `bytes` strictly in `self` format without cross-format fallback.
    pub fn decode<T: DeserializeOwned>(self, bytes: &[u8]) -> Result<T, String> {
        match self {
            Self::Json => from_json_slice(bytes),
            Self::Cbor => from_cbor_slice_exact(bytes),
        }
    }
}

/// Encodes `value` into `format` (`WireFormat::Json` with hex byte fields or canonical `WireFormat::Cbor`).
#[inline]
pub fn encode<T: Serialize>(format: WireFormat, value: &T) -> Result<Vec<u8>, String> {
    format.encode(value)
}

/// Encodes `value` into `format` using pretty-printed JSON or canonical CBOR.
#[inline]
pub fn encode_pretty<T: Serialize>(format: WireFormat, value: &T) -> Result<Vec<u8>, String> {
    format.encode_pretty(value)
}

/// Decodes `bytes` strictly according to `format` without cross-format fallback.
#[inline]
pub fn decode<T: DeserializeOwned>(format: WireFormat, bytes: &[u8]) -> Result<T, String> {
    format.decode(bytes)
}

/// Returns the preferred format and whether the header also accepts the other one, either by
/// name or through a wildcard. An explicit `?format=` or request body format then decides.
fn parse_accept_preference(
    accept_header: Option<&str>,
) -> Result<(Option<WireFormat>, bool), String> {
    let Some(raw) = accept_header.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((None, true));
    };
    let mut best_json: Option<u16> = None;
    let mut best_cbor: Option<u16> = None;
    let mut application: Option<u16> = None;
    let mut wildcard: Option<u16> = None;

    for item in raw.split(',') {
        let mut parts = item.split(';');
        let essence = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        if essence.is_empty() {
            continue;
        }
        let mut q_milli: u16 = 1_000;
        for param in parts {
            let p = param.trim();
            if let Some(q_str) = p.strip_prefix("q=").or_else(|| p.strip_prefix("Q=")) {
                q_milli = parse_q_weight(q_str.trim()).unwrap_or(0);
            }
        }
        let weight = match essence.as_str() {
            "application/json" => &mut best_json,
            "application/cbor" => &mut best_cbor,
            "application/*" => &mut application,
            "*/*" => &mut wildcard,
            _ => continue,
        };
        *weight = Some(weight.unwrap_or(0).max(q_milli));
    }

    // A more specific range sets the quality even when it explicitly excludes a format.
    let fallback = application.or(wildcard).unwrap_or(0);
    let json = best_json.unwrap_or(fallback);
    let cbor = best_cbor.unwrap_or(fallback);
    if json == 0 && cbor == 0 {
        return Err(format!(
            "Not Acceptable: '{raw}' (supported: application/json, application/cbor)"
        ));
    }
    let preferred = if best_json.is_none() && best_cbor.is_none() {
        None
    } else if (cbor, best_cbor.is_some()) > (json, best_json.is_some()) {
        Some(WireFormat::Cbor)
    } else {
        Some(WireFormat::Json)
    };
    Ok((preferred, json > 0 && cbor > 0))
}

fn parse_q_weight(s: &str) -> Option<u16> {
    if s == "1" || s == "1.0" || s == "1.00" || s == "1.000" {
        return Some(1_000);
    }
    if s == "0" || s == "0.0" || s == "0.00" || s == "0.000" {
        return Some(0);
    }
    let frac = s.strip_prefix("0.")?;
    if frac.is_empty() || frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut padded = [b'0'; 3];
    padded[..frac.len()].copy_from_slice(frac.as_bytes());
    std::str::from_utf8(&padded).ok()?.parse::<u16>().ok()
}

/// Decodes exact CBOR with zero trailing bytes allowed.
pub fn from_cbor_slice_exact<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    let mut de = cbor2::de::Deserializer::from_slice(bytes);
    let val = T::deserialize(&mut de).map_err(|e| format!("CBOR decode error: {e}"))?;
    if de.offset() != bytes.len() {
        return Err(format!(
            "CBOR trailing bytes: consumed {} of {} bytes",
            de.offset(),
            bytes.len()
        ));
    }
    Ok(val)
}

/// Decodes canonical RFC 8949 CBOR, rejecting non-canonical encodings.
pub fn from_canonical_cbor_slice<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, String> {
    let val: T = from_cbor_slice_exact(bytes)?;
    let canon = cbor2::to_canonical_vec(&val).map_err(|e| format!("CBOR encode error: {e}"))?;
    if canon != bytes {
        return Err("non-canonical CBOR encoding rejected".into());
    }
    Ok(val)
}

/// Unified API error payload served identically in `application/json` or `application/cbor`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct ApiError {
    #[cbor(key = 1)]
    pub error: String,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlock_unix_secs: Option<u64>,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bft_timestamp_unix_ms: Option<u64>,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finalized_height: Option<u64>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_height: Option<u64>,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_strong_beacon_round: Option<u64>,
}

impl ApiError {
    pub fn new(error: impl Into<String>) -> Self {
        Self {
            error: error.into(),
            ..Default::default()
        }
    }

    pub fn with_status(error: impl Into<String>, status: impl Into<String>) -> Self {
        Self {
            error: error.into(),
            status: Some(status.into()),
            ..Default::default()
        }
    }
}

/// Isomorphic admission acknowledgement (`202 Accepted`) for `POST /chain/tx` (`/rpc/tx`),
/// `POST /chain/threshold/order`, `POST /chain/threshold`, and `POST /chain/beacon/op`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct AdmissionResponse {
    #[cbor(key = 1)]
    pub accepted: bool,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deduplicated: Option<bool>,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_id: Option<serde_bytes::ByteArray<32>>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<crate::account_id::AccountId>,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<u64>,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mempool_len: Option<usize>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block: Option<crate::chain_kernel::FinalizedBlockSummary>,
}

/// Per-item outcome inside [`TxBatchResponse`] (`POST /chain/tx/batch` & `/rpc/tx/batch`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct TxBatchItemResult {
    #[cbor(key = 1)]
    pub index: usize,
    #[cbor(key = 2)]
    pub accepted: bool,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deduplicated: Option<bool>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_id: Option<serde_bytes::ByteArray<32>>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<crate::account_id::AccountId>,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<u64>,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Isomorphic batch response for `POST /chain/tx/batch` & `POST /rpc/tx/batch`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct TxBatchResponse {
    #[cbor(key = 1)]
    pub accepted: usize,
    #[cbor(key = 2)]
    pub rejected: usize,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mempool_len: Option<usize>,
    #[cbor(key = 4)]
    pub results: Vec<TxBatchItemResult>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StorageCommitSummaryView {
    #[cbor(key = 1)]
    pub height: u64,
    #[cbor(key = 2)]
    pub state_root: serde_bytes::ByteArray<32>,
    #[cbor(key = 3)]
    pub block_mmb_root: serde_bytes::ByteArray<32>,
    #[cbor(key = 4)]
    pub block_mmb_leaves: u64,
    #[cbor(key = 5)]
    pub ct_mmb_root: serde_bytes::ByteArray<32>,
    #[cbor(key = 6)]
    pub ct_mmb_leaves: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ValidatorStatusResponse {
    #[cbor(key = 1)]
    pub version: String,
    #[cbor(key = 2)]
    pub role: String,
    #[cbor(key = 3)]
    pub protocol_version: u32,
    #[cbor(key = 4)]
    pub storage_schema_version: u32,
    #[cbor(key = 5)]
    pub chain_id: String,
    #[cbor(key = 6)]
    pub height: u64,
    #[cbor(key = 7)]
    pub finalized_count: usize,
    #[cbor(key = 8)]
    pub genesis_unix_ms: u64,
    #[cbor(key = 9)]
    pub last_block_timestamp_ms: u64,
    #[cbor(key = 10)]
    pub validator_pk: serde_bytes::ByteBuf,
    #[cbor(key = 11)]
    pub last_block_header_hash: serde_bytes::ByteArray<32>,
    #[cbor(key = 12)]
    pub fast_beacon: serde_bytes::ByteArray<32>,
    #[cbor(key = 13)]
    pub latest_strong_beacon: serde_bytes::ByteArray<32>,
    #[cbor(key = 14)]
    pub latest_strong_beacon_round: u64,
    #[cbor(key = 15)]
    pub beacon_window_blocks: u64,
    #[cbor(key = 16)]
    pub beacon_window_slots: u64,
    #[cbor(key = 17)]
    pub beacon_buffer_count: usize,
    #[cbor(key = 18)]
    pub clock_jump_events_total: u64,
    #[cbor(key = 19)]
    pub last_clock_drift_ms: u64,
    #[cbor(key = 20)]
    pub proposal_lag_warnings_total: u64,
    #[cbor(key = 21)]
    pub total_supply_urta: u64,
    #[cbor(key = 22)]
    pub total_gas_supply: u64,
    #[cbor(key = 23)]
    pub observed_equivocations: usize,
    #[cbor(key = 24)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_storage_commit: Option<StorageCommitSummaryView>,
    #[cbor(key = 25)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gas_quote: Option<GasQuoteView>,
}

/// What the next block charges, so clients can sign tight `max_gas` / `max_burn_urta` limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct GasQuoteView {
    #[cbor(key = 1)]
    pub next_block_gas_price_urta: u64,
    /// `90`-day threshold X.509 certificate, congestion multiplier included.
    #[cbor(key = 2)]
    pub next_block_threshold_x509: u64,
    /// `7`- and `45`-day threshold X.509 certificates, congestion multiplier included.
    #[cbor(key = 3)]
    pub next_block_threshold_x509_shortlived: u64,
}

impl GasQuoteView {
    pub fn threshold_x509(&self, shortlived: bool) -> u64 {
        if shortlived {
            self.next_block_threshold_x509_shortlived
        } else {
            self.next_block_threshold_x509
        }
    }
}

/// Isomorphic validator roster payload (`GET /chain/validators` & `GET /rpc/validators`,
/// and trusted local `--validator-keys` / `--trusted-pk` pin files in JSON or CBOR).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ValidatorsRosterResponse {
    #[cbor(key = 1)]
    pub chain_id: String,
    #[cbor(key = 2)]
    pub validator_count: usize,
    #[cbor(key = 3)]
    pub quorum: usize,
    #[cbor(key = 4)]
    pub consensus_pk_digest: serde_bytes::ByteArray<32>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wots_validator_set_root: Option<serde_bytes::ByteArray<32>>,
    #[cbor(key = 6)]
    pub validator_public_keys: Vec<serde_bytes::ByteBuf>,
}

/// Isomorphic `GET /chain/tlog/checkpoint` (`/rpc/tlog/checkpoint`) response.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct L1HeaderTlogCheckpoint {
    #[cbor(key = 1)]
    pub tree_size: u64,
    #[cbor(key = 2)]
    pub root_hash: serde_bytes::ByteArray<32>,
    #[cbor(key = 3)]
    pub latest_landmark_id: u64,
    #[cbor(key = 4)]
    pub hot_pruned_below_height: u64,
}

/// Isomorphic `GET /chain/tlog/landmarks` (`/rpc/tlog/landmarks`) paginated response.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct L1LandmarksPage {
    #[cbor(key = 1)]
    pub count: usize,
    #[cbor(key = 2)]
    pub landmarks: Vec<crate::block::L1LandmarkRecord>,
}

/// Isomorphic `GET /chain/account/{id}` (`/rpc/account/{id}` & `POST /chain/faucet`) account view.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ChainAccountView {
    #[cbor(key = 1)]
    pub account_id: crate::account_id::AccountId,
    #[cbor(key = 2)]
    pub is_system_reserved: bool,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_id: Option<u32>,
    #[cbor(key = 4)]
    pub pq_lock: bool,
    #[cbor(key = 5)]
    pub l2_reward_active: bool,
    #[cbor(key = 6)]
    pub key_epoch: u64,
    #[cbor(key = 7)]
    pub tx_nonce: u64,
    #[cbor(key = 8)]
    pub liquid_urta: u64,
    #[cbor(key = 9)]
    pub l1_self_bond_urta: u64,
    #[cbor(key = 10)]
    pub l2_signer_bond_urta: u64,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stake: Option<Box<crate::stake::AccountStakeState>>,
    #[cbor(key = 12)]
    pub outbound_delegated_urta: u64,
    #[cbor(key = 13)]
    pub inbound_delegated_urta: u64,
    #[cbor(key = 14)]
    pub unbonding_total_urta: u64,
    #[cbor(key = 15)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vesting: Option<Box<crate::stake::VestingSchedule>>,
    #[cbor(key = 16)]
    pub minted_gas: u64,
    #[cbor(key = 17)]
    pub received_gas: u64,
    #[cbor(key = 18)]
    pub locked_governance_gas: u64,
    #[cbor(key = 19)]
    pub locked_storage_gas: u64,
    #[cbor(key = 20)]
    pub total_gas: u64,
    #[cbor(key = 21)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guardian_account: Option<crate::account_id::AccountId>,
    #[cbor(key = 22)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guardian_policy_ref: Option<crate::records::GuardianPolicyRef>,
    #[cbor(key = 23)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_recovery: Option<Box<crate::records::PendingAccountRecovery>>,
    #[cbor(key = 24)]
    pub recovery_frozen_until_unix_ms: u64,
    #[cbor(key = 25)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserve_rate_vote_urta: Option<u64>,
    #[cbor(key = 26)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_validator_rewards_urta: Option<u64>,
    #[cbor(key = 27)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_signer_rewards_urta: Option<u64>,
    #[cbor(key = 28)]
    pub credential_count: usize,
    #[cbor(key = 29)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credentials: Vec<crate::chain_kernel::PasskeyCredential>,
    #[cbor(key = 30)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delegations: Vec<(crate::account_id::AccountId, u64)>,
    /// Liquid amount available for outbound debits at the finalized block timestamp.
    #[cbor(key = 31)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spendable_liquid_urta: Option<u64>,
}

/// Isomorphic `202 Accepted` async job response for `POST /pki/tkd/derive` & `GET /pki/tkd/derive/{id}`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct TkdAsyncPendingResponse {
    #[cbor(key = 1)]
    pub status: String,
    #[cbor(key = 2)]
    pub request_id: String,
    #[cbor(key = 3)]
    pub poll_url: String,
}

/// Isomorphic response for `POST /pki/iccsa/revoke`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct IccsaRevokeResponse {
    #[cbor(key = 1)]
    pub status: String,
    #[cbor(key = 2)]
    pub identity_uri: String,
    #[cbor(key = 3)]
    pub revoked_at_utc: String,
    #[cbor(key = 4)]
    pub block_height: u64,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_receipt: Option<crate::chain_kernel::GatewayFeeReceipt>,
}

/// Isomorphic `GET /chain/blocks` paginated block summary listing.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ChainBlocksPage {
    #[cbor(key = 1)]
    pub chain_id: String,
    #[cbor(key = 2)]
    pub current_height: u64,
    #[cbor(key = 3)]
    pub count: usize,
    #[cbor(key = 4)]
    pub blocks: Vec<crate::chain_kernel::FinalizedBlockSummary>,
}

/// Optional full block audit body inside [`StandaloneBlockResponse`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StandaloneBlockBody {
    #[cbor(key = 1)]
    pub block_entropy: serde_bytes::ByteArray<32>,
    #[cbor(key = 2)]
    pub system_ops: Vec<crate::system_ops::SystemOp>,
    #[cbor(key = 3)]
    pub gateway_fees: Vec<crate::system_ops::GatewayFeeRecord>,
    #[cbor(key = 4)]
    pub txs: Vec<crate::chain_kernel::SignedPasskeyTx>,
}

/// Isomorphic `GET /chain/block/{height}` response on standalone `rta-core --serve`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StandaloneBlockResponse {
    #[cbor(key = 1)]
    pub summary: crate::chain_kernel::FinalizedBlockSummary,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<StandaloneBlockBody>,
}

// =============================================================================
// Dual-Track JSON Serializer / Deserializer (`ByteBuf` & `ByteArray<N>` <-> hex)
// =============================================================================

/// Serializes `value` into compact UTF-8 JSON with all `ByteBuf` / `ByteArray<N>` byte fields
/// encoded as lowercase hexadecimal strings.
pub fn to_json_vec<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut ser = serde_json::Serializer::new(&mut out);
    value
        .serialize(HexHumanSerializer { inner: &mut ser })
        .map_err(|e| format!("JSON encode error: {e}"))?;
    Ok(out)
}

/// Serializes `value` into pretty-printed UTF-8 JSON with all `ByteBuf` / `ByteArray<N>` byte
/// fields encoded as lowercase hexadecimal strings.
pub fn to_json_vec_pretty<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut ser = serde_json::Serializer::pretty(&mut out);
    value
        .serialize(HexHumanSerializer { inner: &mut ser })
        .map_err(|e| format!("JSON encode error: {e}"))?;
    Ok(out)
}

/// Serializes `value` into a pretty-printed JSON `String` with hex binary fields.
pub fn to_json_string_pretty<T: Serialize + ?Sized>(value: &T) -> Result<String, String> {
    let bytes = to_json_vec_pretty(value)?;
    String::from_utf8(bytes).map_err(|e| e.to_string())
}

/// Serializes `value` into a [`serde_json::Value`] with hex binary fields.
pub fn to_json_value<T: Serialize + ?Sized>(value: &T) -> Result<serde_json::Value, String> {
    value
        .serialize(HexHumanSerializer {
            inner: serde_json::value::Serializer,
        })
        .map_err(|e| format!("JSON value encode error: {e}"))
}

/// Deserializes `T` from UTF-8 JSON bytes, decoding hexadecimal strings into `ByteBuf` / `ByteArray<N>`.
pub fn from_json_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let val = T::deserialize(HexHumanDeserializer { inner: &mut de })
        .map_err(|e| format!("JSON decode error: {e}"))?;
    de.end().map_err(|e| format!("JSON trailing tokens: {e}"))?;
    Ok(val)
}

/// Deserializes `T` from a [`serde_json::Value`], decoding hexadecimal strings into `ByteBuf` / `ByteArray<N>`.
pub fn from_json_value<T: DeserializeOwned>(value: serde_json::Value) -> Result<T, String> {
    T::deserialize(HexHumanDeserializer { inner: value })
        .map_err(|e| format!("JSON decode error: {e}"))
}

struct HexWrap<'a, T: ?Sized>(&'a T);

impl<T: Serialize + ?Sized> Serialize for HexWrap<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(HexHumanSerializer { inner: serializer })
    }
}

struct HexMapKeyWrap<'a, T: ?Sized>(&'a T);

impl<T: Serialize + ?Sized> Serialize for HexMapKeyWrap<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let key_str = self
            .0
            .serialize(MapKeyStringSerializer)
            .map_err(ser::Error::custom)?;
        serializer.serialize_str(&key_str)
    }
}

#[derive(Debug)]
struct KeySerError(String);

impl fmt::Display for KeySerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for KeySerError {}

impl ser::Error for KeySerError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

struct MapKeyStringSerializer;

struct TupleKeyJoiner {
    parts: Vec<String>,
}

impl SerializeTuple for TupleKeyJoiner {
    type Ok = String;
    type Error = KeySerError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.parts.push(value.serialize(MapKeyStringSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<String, Self::Error> {
        Ok(self.parts.join(":"))
    }
}

impl Serializer for MapKeyStringSerializer {
    type Ok = String;
    type Error = KeySerError;
    type SerializeSeq = Impossible<String, KeySerError>;
    type SerializeTuple = TupleKeyJoiner;
    type SerializeTupleStruct = Impossible<String, KeySerError>;
    type SerializeTupleVariant = Impossible<String, KeySerError>;
    type SerializeMap = Impossible<String, KeySerError>;
    type SerializeStruct = Impossible<String, KeySerError>;
    type SerializeStructVariant = Impossible<String, KeySerError>;

    fn is_human_readable(&self) -> bool {
        true
    }
    fn serialize_bool(self, v: bool) -> Result<String, KeySerError> {
        Ok(v.to_string())
    }
    fn serialize_i8(self, v: i8) -> Result<String, KeySerError> {
        Ok(v.to_string())
    }
    fn serialize_i16(self, v: i16) -> Result<String, KeySerError> {
        Ok(v.to_string())
    }
    fn serialize_i32(self, v: i32) -> Result<String, KeySerError> {
        Ok(v.to_string())
    }
    fn serialize_i64(self, v: i64) -> Result<String, KeySerError> {
        Ok(v.to_string())
    }
    fn serialize_i128(self, v: i128) -> Result<String, KeySerError> {
        Ok(v.to_string())
    }
    fn serialize_u8(self, v: u8) -> Result<String, KeySerError> {
        Ok(v.to_string())
    }
    fn serialize_u16(self, v: u16) -> Result<String, KeySerError> {
        Ok(v.to_string())
    }
    fn serialize_u32(self, v: u32) -> Result<String, KeySerError> {
        Ok(v.to_string())
    }
    fn serialize_u64(self, v: u64) -> Result<String, KeySerError> {
        Ok(v.to_string())
    }
    fn serialize_u128(self, v: u128) -> Result<String, KeySerError> {
        Ok(v.to_string())
    }
    fn serialize_f32(self, _v: f32) -> Result<String, KeySerError> {
        Err(KeySerError("float cannot be a JSON map key".into()))
    }
    fn serialize_f64(self, _v: f64) -> Result<String, KeySerError> {
        Err(KeySerError("float cannot be a JSON map key".into()))
    }
    fn serialize_char(self, v: char) -> Result<String, KeySerError> {
        Ok(v.to_string())
    }
    fn serialize_str(self, v: &str) -> Result<String, KeySerError> {
        Ok(v.to_owned())
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<String, KeySerError> {
        Ok(hex::encode(v))
    }
    fn serialize_none(self) -> Result<String, KeySerError> {
        Ok("none".into())
    }
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<String, KeySerError> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<String, KeySerError> {
        Err(KeySerError("unit cannot be a JSON map key".into()))
    }
    fn serialize_unit_struct(self, name: &'static str) -> Result<String, KeySerError> {
        Ok(name.to_owned())
    }
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<String, KeySerError> {
        Ok(variant.to_owned())
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<String, KeySerError> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _value: &T,
    ) -> Result<String, KeySerError> {
        Err(KeySerError("enum variant cannot be a JSON map key".into()))
    }
    fn serialize_seq(self, _len: Option<usize>) -> Result<Self::SerializeSeq, KeySerError> {
        Err(KeySerError("sequence cannot be a JSON map key".into()))
    }
    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, KeySerError> {
        Ok(TupleKeyJoiner {
            parts: Vec::with_capacity(len),
        })
    }
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, KeySerError> {
        Err(KeySerError("tuple struct cannot be a JSON map key".into()))
    }
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, KeySerError> {
        Err(KeySerError("tuple variant cannot be a JSON map key".into()))
    }
    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, KeySerError> {
        Err(KeySerError("map cannot be a JSON map key".into()))
    }
    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, KeySerError> {
        Err(KeySerError("struct cannot be a JSON map key".into()))
    }
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, KeySerError> {
        Err(KeySerError("struct variant cannot be a JSON map key".into()))
    }
}

struct HexHumanSerializer<S> {
    inner: S,
}

struct HexCompound<C>(C);

impl<C: SerializeSeq> SerializeSeq for HexCompound<C> {
    type Ok = C::Ok;
    type Error = C::Error;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.0.serialize_element(&HexWrap(value))
    }
    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.0.end()
    }
}

impl<C: SerializeTuple> SerializeTuple for HexCompound<C> {
    type Ok = C::Ok;
    type Error = C::Error;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.0.serialize_element(&HexWrap(value))
    }
    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.0.end()
    }
}

impl<C: SerializeTupleStruct> SerializeTupleStruct for HexCompound<C> {
    type Ok = C::Ok;
    type Error = C::Error;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.0.serialize_field(&HexWrap(value))
    }
    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.0.end()
    }
}

impl<C: SerializeTupleVariant> SerializeTupleVariant for HexCompound<C> {
    type Ok = C::Ok;
    type Error = C::Error;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.0.serialize_field(&HexWrap(value))
    }
    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.0.end()
    }
}

impl<C: SerializeMap> SerializeMap for HexCompound<C> {
    type Ok = C::Ok;
    type Error = C::Error;
    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), Self::Error> {
        self.0.serialize_key(&HexMapKeyWrap(key))
    }
    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.0.serialize_value(&HexWrap(value))
    }
    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.0.end()
    }
}

impl<C: SerializeStruct> SerializeStruct for HexCompound<C> {
    type Ok = C::Ok;
    type Error = C::Error;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        self.0.serialize_field(key, &HexWrap(value))
    }
    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.0.end()
    }
}

impl<C: SerializeStructVariant> SerializeStructVariant for HexCompound<C> {
    type Ok = C::Ok;
    type Error = C::Error;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        self.0.serialize_field(key, &HexWrap(value))
    }
    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.0.end()
    }
}

impl<S: Serializer> Serializer for HexHumanSerializer<S> {
    type Ok = S::Ok;
    type Error = S::Error;
    type SerializeSeq = HexCompound<S::SerializeSeq>;
    type SerializeTuple = HexCompound<S::SerializeTuple>;
    type SerializeTupleStruct = HexCompound<S::SerializeTupleStruct>;
    type SerializeTupleVariant = HexCompound<S::SerializeTupleVariant>;
    type SerializeMap = HexCompound<S::SerializeMap>;
    type SerializeStruct = HexCompound<S::SerializeStruct>;
    type SerializeStructVariant = HexCompound<S::SerializeStructVariant>;

    fn is_human_readable(&self) -> bool {
        true
    }
    fn serialize_bool(self, v: bool) -> Result<Self::Ok, Self::Error> {
        self.inner.serialize_bool(v)
    }
    fn serialize_i8(self, v: i8) -> Result<Self::Ok, Self::Error> {
        self.inner.serialize_i8(v)
    }
    fn serialize_i16(self, v: i16) -> Result<Self::Ok, Self::Error> {
        self.inner.serialize_i16(v)
    }
    fn serialize_i32(self, v: i32) -> Result<Self::Ok, Self::Error> {
        self.inner.serialize_i32(v)
    }
    fn serialize_i64(self, v: i64) -> Result<Self::Ok, Self::Error> {
        self.inner.serialize_i64(v)
    }
    fn serialize_i128(self, v: i128) -> Result<Self::Ok, Self::Error> {
        self.inner.serialize_i128(v)
    }
    fn serialize_u8(self, v: u8) -> Result<Self::Ok, Self::Error> {
        self.inner.serialize_u8(v)
    }
    fn serialize_u16(self, v: u16) -> Result<Self::Ok, Self::Error> {
        self.inner.serialize_u16(v)
    }
    fn serialize_u32(self, v: u32) -> Result<Self::Ok, Self::Error> {
        self.inner.serialize_u32(v)
    }
    fn serialize_u64(self, v: u64) -> Result<Self::Ok, Self::Error> {
        self.inner.serialize_u64(v)
    }
    fn serialize_u128(self, v: u128) -> Result<Self::Ok, Self::Error> {
        self.inner.serialize_u128(v)
    }
    fn serialize_f32(self, v: f32) -> Result<Self::Ok, Self::Error> {
        self.inner.serialize_f32(v)
    }
    fn serialize_f64(self, v: f64) -> Result<Self::Ok, Self::Error> {
        self.inner.serialize_f64(v)
    }
    fn serialize_char(self, v: char) -> Result<Self::Ok, Self::Error> {
        self.inner.serialize_char(v)
    }
    fn serialize_str(self, v: &str) -> Result<Self::Ok, Self::Error> {
        self.inner.serialize_str(v)
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<Self::Ok, Self::Error> {
        // The bytes may be key material, so do not leave the hex copy on the heap.
        self.inner.serialize_str(&zeroize::Zeroizing::new(hex::encode(v)))
    }
    fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
        self.inner.serialize_none()
    }
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<Self::Ok, Self::Error> {
        self.inner.serialize_some(&HexWrap(value))
    }
    fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
        self.inner.serialize_unit()
    }
    fn serialize_unit_struct(self, name: &'static str) -> Result<Self::Ok, Self::Error> {
        self.inner.serialize_unit_struct(name)
    }
    fn serialize_unit_variant(
        self,
        name: &'static str,
        variant_index: u32,
        variant: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        self.inner
            .serialize_unit_variant(name, variant_index, variant)
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        name: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        self.inner.serialize_newtype_struct(name, &HexWrap(value))
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        name: &'static str,
        variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        self.inner
            .serialize_newtype_variant(name, variant_index, variant, &HexWrap(value))
    }
    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        self.inner.serialize_seq(len).map(HexCompound)
    }
    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Self::Error> {
        self.inner.serialize_tuple(len).map(HexCompound)
    }
    fn serialize_tuple_struct(
        self,
        name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        self.inner.serialize_tuple_struct(name, len).map(HexCompound)
    }
    fn serialize_tuple_variant(
        self,
        name: &'static str,
        variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        self.inner
            .serialize_tuple_variant(name, variant_index, variant, len)
            .map(HexCompound)
    }
    fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        self.inner.serialize_map(len).map(HexCompound)
    }
    fn serialize_struct(
        self,
        name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        self.inner.serialize_struct(name, len).map(HexCompound)
    }
    fn serialize_struct_variant(
        self,
        name: &'static str,
        variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        self.inner
            .serialize_struct_variant(name, variant_index, variant, len)
            .map(HexCompound)
    }
}

struct HexHumanDeserializer<D> {
    inner: D,
}

struct HexSeed<S>(S);

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for HexSeed<S> {
    type Value = S::Value;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        self.0
            .deserialize(HexHumanDeserializer { inner: deserializer })
    }
}

struct HexMapKeySeed<S>(S);

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for HexMapKeySeed<S> {
    type Value = S::Value;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        let key_str = String::deserialize(deserializer)?;
        self.0
            .deserialize(MapKeyStringDeserializer { s: &key_str })
            .map_err(de::Error::custom)
    }
}

struct MapKeyStringDeserializer<'a> {
    s: &'a str,
}

struct SplitTupleAccess<'a> {
    iter: std::str::Split<'a, char>,
}

impl<'de> SeqAccess<'de> for SplitTupleAccess<'_> {
    type Error = de::value::Error;
    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        match self.iter.next() {
            Some(part) => seed.deserialize(MapKeyStringDeserializer { s: part }).map(Some),
            None => Ok(None),
        }
    }
}

macro_rules! parse_key_int {
    ($fn_name:ident, $visit:ident, $ty:ty) => {
        fn $fn_name<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
            let n: $ty = self.s.parse().map_err(de::Error::custom)?;
            visitor.$visit(n)
        }
    };
}

impl<'de> Deserializer<'de> for MapKeyStringDeserializer<'_> {
    type Error = de::value::Error;

    fn is_human_readable(&self) -> bool {
        true
    }

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_str(self.s)
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let b: bool = self.s.parse().map_err(de::Error::custom)?;
        visitor.visit_bool(b)
    }

    parse_key_int!(deserialize_i8, visit_i8, i8);
    parse_key_int!(deserialize_i16, visit_i16, i16);
    parse_key_int!(deserialize_i32, visit_i32, i32);
    parse_key_int!(deserialize_i64, visit_i64, i64);
    parse_key_int!(deserialize_i128, visit_i128, i128);
    parse_key_int!(deserialize_u8, visit_u8, u8);
    parse_key_int!(deserialize_u16, visit_u16, u16);
    parse_key_int!(deserialize_u32, visit_u32, u32);
    parse_key_int!(deserialize_u64, visit_u64, u64);
    parse_key_int!(deserialize_u128, visit_u128, u128);

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_str(self.s)
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_string(self.s.to_owned())
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let bytes = hex::decode(self.s).map_err(de::Error::custom)?;
        visitor.visit_byte_buf(bytes)
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let bytes = hex::decode(self.s).map_err(de::Error::custom)?;
        visitor.visit_byte_buf(bytes)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.s == "none" {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        let count = self.s.split(':').count();
        if count != len {
            return Err(de::Error::custom(format!(
                "expected {len}-part ':'-delimited map key, got '{0}'",
                self.s
            )));
        }
        visitor.visit_seq(SplitTupleAccess {
            iter: self.s.split(':'),
        })
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_enum(self.s.into_deserializer())
    }

    serde::forward_to_deserialize_any! {
        f32 f64 char unit unit_struct seq tuple_struct map struct identifier ignored_any
    }
}

struct HexBytesVisitor<V>(V);

impl<'de, V: Visitor<'de>> Visitor<'de> for HexBytesVisitor<V> {
    type Value = V::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a hexadecimal byte string")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        let bytes = hex::decode(v).map_err(|e| E::custom(format!("invalid hex bytes: {e}")))?;
        self.0.visit_byte_buf(bytes)
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        self.0.visit_bytes(v)
    }

    fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
        self.0.visit_byte_buf(v)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut bytes = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
        while let Some(b) = seq.next_element::<u8>()? {
            bytes.push(b);
        }
        self.0.visit_byte_buf(bytes)
    }
}

struct HexVisitor<V>(V);

struct HexSeqAccess<A>(A);

impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for HexSeqAccess<A> {
    type Error = A::Error;
    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        self.0.next_element_seed(HexSeed(seed))
    }
    fn size_hint(&self) -> Option<usize> {
        self.0.size_hint()
    }
}

struct HexMapAccess<A>(A);

impl<'de, A: MapAccess<'de>> MapAccess<'de> for HexMapAccess<A> {
    type Error = A::Error;
    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        self.0.next_key_seed(HexMapKeySeed(seed))
    }
    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        self.0.next_value_seed(HexSeed(seed))
    }
    fn size_hint(&self) -> Option<usize> {
        self.0.size_hint()
    }
}

struct HexEnumAccess<A>(A);

impl<'de, A: EnumAccess<'de>> EnumAccess<'de> for HexEnumAccess<A> {
    type Error = A::Error;
    type Variant = HexVariantAccess<A::Variant>;
    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let (v, var) = self.0.variant_seed(HexSeed(seed))?;
        Ok((v, HexVariantAccess(var)))
    }
}

struct HexVariantAccess<A>(A);

impl<'de, A: VariantAccess<'de>> VariantAccess<'de> for HexVariantAccess<A> {
    type Error = A::Error;
    fn unit_variant(self) -> Result<(), Self::Error> {
        self.0.unit_variant()
    }
    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value, Self::Error> {
        self.0.newtype_variant_seed(HexSeed(seed))
    }
    fn tuple_variant<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.0.tuple_variant(len, HexVisitor(visitor))
    }
    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.0.struct_variant(fields, HexVisitor(visitor))
    }
}

impl<'de, V: Visitor<'de>> Visitor<'de> for HexVisitor<V> {
    type Value = V::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.expecting(formatter)
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        self.0.visit_bool(v)
    }
    fn visit_i8<E: de::Error>(self, v: i8) -> Result<Self::Value, E> {
        self.0.visit_i8(v)
    }
    fn visit_i16<E: de::Error>(self, v: i16) -> Result<Self::Value, E> {
        self.0.visit_i16(v)
    }
    fn visit_i32<E: de::Error>(self, v: i32) -> Result<Self::Value, E> {
        self.0.visit_i32(v)
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        self.0.visit_i64(v)
    }
    fn visit_i128<E: de::Error>(self, v: i128) -> Result<Self::Value, E> {
        self.0.visit_i128(v)
    }
    fn visit_u8<E: de::Error>(self, v: u8) -> Result<Self::Value, E> {
        self.0.visit_u8(v)
    }
    fn visit_u16<E: de::Error>(self, v: u16) -> Result<Self::Value, E> {
        self.0.visit_u16(v)
    }
    fn visit_u32<E: de::Error>(self, v: u32) -> Result<Self::Value, E> {
        self.0.visit_u32(v)
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        self.0.visit_u64(v)
    }
    fn visit_u128<E: de::Error>(self, v: u128) -> Result<Self::Value, E> {
        self.0.visit_u128(v)
    }
    fn visit_f32<E: de::Error>(self, v: f32) -> Result<Self::Value, E> {
        self.0.visit_f32(v)
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        self.0.visit_f64(v)
    }
    fn visit_char<E: de::Error>(self, v: char) -> Result<Self::Value, E> {
        self.0.visit_char(v)
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        self.0.visit_str(v)
    }
    fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
        self.0.visit_borrowed_str(v)
    }
    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        self.0.visit_string(v)
    }
    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        self.0.visit_bytes(v)
    }
    fn visit_borrowed_bytes<E: de::Error>(self, v: &'de [u8]) -> Result<Self::Value, E> {
        self.0.visit_borrowed_bytes(v)
    }
    fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
        self.0.visit_byte_buf(v)
    }
    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.0.visit_none()
    }
    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        self.0
            .visit_some(HexHumanDeserializer { inner: deserializer })
    }
    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.0.visit_unit()
    }
    fn visit_newtype_struct<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        self.0
            .visit_newtype_struct(HexHumanDeserializer { inner: deserializer })
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        self.0.visit_seq(HexSeqAccess(seq))
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        self.0.visit_map(HexMapAccess(map))
    }
    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<Self::Value, A::Error> {
        self.0.visit_enum(HexEnumAccess(data))
    }
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for HexHumanDeserializer<D> {
    type Error = D::Error;

    fn is_human_readable(&self) -> bool {
        true
    }
    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_any(HexVisitor(visitor))
    }
    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_bool(HexVisitor(visitor))
    }
    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_i8(HexVisitor(visitor))
    }
    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_i16(HexVisitor(visitor))
    }
    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_i32(HexVisitor(visitor))
    }
    fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_i64(HexVisitor(visitor))
    }
    fn deserialize_i128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_i128(HexVisitor(visitor))
    }
    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_u8(HexVisitor(visitor))
    }
    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_u16(HexVisitor(visitor))
    }
    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_u32(HexVisitor(visitor))
    }
    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_u64(HexVisitor(visitor))
    }
    fn deserialize_u128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_u128(HexVisitor(visitor))
    }
    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_f32(HexVisitor(visitor))
    }
    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_f64(HexVisitor(visitor))
    }
    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_char(HexVisitor(visitor))
    }
    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_str(HexVisitor(visitor))
    }
    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_string(HexVisitor(visitor))
    }
    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_any(HexBytesVisitor(visitor))
    }
    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_any(HexBytesVisitor(visitor))
    }
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_option(HexVisitor(visitor))
    }
    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_unit(HexVisitor(visitor))
    }
    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_unit_struct(name, HexVisitor(visitor))
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner
            .deserialize_newtype_struct(name, HexVisitor(visitor))
    }
    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_seq(HexVisitor(visitor))
    }
    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_tuple(len, HexVisitor(visitor))
    }
    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner
            .deserialize_tuple_struct(name, len, HexVisitor(visitor))
    }
    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_map(HexVisitor(visitor))
    }
    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner
            .deserialize_struct(name, fields, HexVisitor(visitor))
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner
            .deserialize_enum(name, variants, HexVisitor(visitor))
    }
    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_identifier(HexVisitor(visitor))
    }
    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_ignored_any(HexVisitor(visitor))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_id::AccountId;
    use serde_bytes::{ByteArray, ByteBuf};
    use std::collections::BTreeMap;

    #[derive(Clone, Debug, PartialEq, Eq, Cbor)]
    struct SampleWireStruct {
        #[cbor(key = 1)]
        account: AccountId,
        #[cbor(key = 2)]
        digest: ByteArray<32>,
        #[cbor(key = 3)]
        payload: ByteBuf,
        #[cbor(key = 4)]
        pairs: BTreeMap<(u32, u32), ByteArray<32>>,
        #[cbor(key = 5)]
        by_digest: BTreeMap<ByteArray<32>, u64>,
    }

    #[test]
    fn hex_json_and_cbor_roundtrip_isomorphically() {
        let mut pairs = BTreeMap::new();
        pairs.insert((1, 2), ByteArray::new([0xAA; 32]));
        let mut by_digest = BTreeMap::new();
        by_digest.insert(ByteArray::new([0xBB; 32]), 42);
        let orig = SampleWireStruct {
            account: AccountId::from_u128(1 << 64),
            digest: ByteArray::new([0x11; 32]),
            payload: ByteBuf::from(vec![0xDE, 0xAD, 0xBE, 0xEF]),
            pairs,
            by_digest,
        };

        let json_bytes = WireFormat::Json.encode(&orig).unwrap();
        let json_val: serde_json::Value = serde_json::from_slice(&json_bytes).unwrap();
        assert_eq!(json_val["payload"].as_str().unwrap(), "deadbeef");
        assert_eq!(json_val["digest"].as_str().unwrap(), &"11".repeat(32));
        assert_eq!(
            json_val["pairs"]["1:2"].as_str().unwrap(),
            &"aa".repeat(32)
        );
        assert_eq!(
            json_val["by_digest"][&"bb".repeat(32)].as_u64().unwrap(),
            42
        );

        let from_json: SampleWireStruct = WireFormat::Json.decode(&json_bytes).unwrap();
        assert_eq!(from_json, orig);

        let cbor_bytes = WireFormat::Cbor.encode(&orig).unwrap();
        let from_cbor: SampleWireStruct = WireFormat::Cbor.decode(&cbor_bytes).unwrap();
        assert_eq!(from_cbor, orig);
    }

    #[test]
    fn accept_applies_the_most_specific_weight_before_choosing_a_format() {
        let get = |accept| WireFormat::negotiate_http("GET", None, Some(accept), None);
        assert!(get("*/*;q=0").is_err());
        assert!(get("application/json;q=0, application/cbor;q=0").is_err());
        assert!(get("application/*;q=0, */*").is_err());
        assert_eq!(get("application/json;q=0, */*").unwrap(), WireFormat::Cbor);
        assert_eq!(
            get("application/json;q=0.3, application/*;q=0.8").unwrap(),
            WireFormat::Cbor
        );
        assert_eq!(get("application/cbor, */*").unwrap(), WireFormat::Cbor);
        let no_cbor = Some("application/cbor;q=0, */*");
        assert!(WireFormat::negotiate_http("GET", Some("cbor"), no_cbor, None).is_err());
        assert!(
            WireFormat::negotiate_http("POST", None, no_cbor, Some("application/cbor")).is_err()
        );
        assert!(get("application/problem+json").is_err());
        assert!(WireFormat::from_content_type("application/problem+json").is_err());
    }

    #[test]
    fn content_negotiation_respects_single_format_invariants() {
        // Default GET -> JSON
        assert_eq!(
            WireFormat::negotiate_http("GET", None, Some("*/*"), None).unwrap(),
            WireFormat::Json
        );
        // Explicit Accept -> CBOR
        assert_eq!(
            WireFormat::negotiate_http("GET", None, Some("application/cbor"), None).unwrap(),
            WireFormat::Cbor
        );
        // POST mirrors Content-Type when Accept is omitted or wildcard
        assert_eq!(
            WireFormat::negotiate_http("POST", None, None, Some("application/cbor")).unwrap(),
            WireFormat::Cbor
        );
        assert_eq!(
            WireFormat::negotiate_http("POST", None, Some("*/*"), Some("application/cbor"))
                .unwrap(),
            WireFormat::Cbor
        );
        assert_eq!(
            WireFormat::negotiate_http("POST", None, None, Some("application/json")).unwrap(),
            WireFormat::Json
        );
        // Query ?format=cbor overrides wildcard Accept: */*
        assert_eq!(
            WireFormat::negotiate_http("GET", Some("cbor"), Some("*/*"), None).unwrap(),
            WireFormat::Cbor
        );
        // An Accept header that allows both formats never conflicts with the body or ?format=
        for accept in [
            "application/cbor, application/json",
            "application/json, text/plain, */*",
        ] {
            for (query, body) in [(None, Some("application/cbor")), (Some("cbor"), None)] {
                let method = if body.is_some() { "POST" } else { "GET" };
                assert_eq!(
                    WireFormat::negotiate_http(method, query, Some(accept), body).unwrap(),
                    WireFormat::Cbor
                );
            }
            assert_eq!(
                WireFormat::negotiate_http("GET", None, Some(accept), None).unwrap(),
                WireFormat::Json
            );
        }
        // Conflicting ?format=cbor and explicit Accept: application/json fails closed (406)
        assert!(
            WireFormat::negotiate_http("GET", Some("cbor"), Some("application/json"), None)
                .is_err()
        );
        // Non-JWS POST mixing Content-Type and Accept / ?format= fails closed (406),
        // while JWS POST (`application/jose+json`) remains free to negotiate JSON or CBOR responses.
        assert!(
            WireFormat::negotiate_http(
                "POST",
                None,
                Some("application/cbor"),
                Some("application/json")
            )
            .is_err()
        );
        assert!(
            WireFormat::negotiate_http(
                "POST",
                None,
                Some("application/json"),
                Some("application/cbor")
            )
            .is_err()
        );
        assert_eq!(
            WireFormat::negotiate_http(
                "POST",
                None,
                Some("application/cbor"),
                Some("application/jose+json")
            )
            .unwrap(),
            WireFormat::Cbor
        );
    }
}
