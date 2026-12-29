//! Account state, indexed stake membership and credential invariants.

use super::*;

/// COSE Algorithm Identifiers supporting WebAuthn transition to Post-Quantum (`RFC 9964`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(i32)]
pub enum CosePasskeyAlg {
    /// Classical WebAuthn `ES256` (NIST P-256 ECDSA, COSE alg `-7`) for legacy device onboarding.
    Es256Classical = -7,
    /// Post-Quantum WebAuthn / Hardware Passkey `ML-DSA-65` (COSE alg `-49`, IETF **RFC 9964**).
    MlDsa65PostQuantum = -49,
    /// Rootance-private policy. Both a UV WebAuthn assertion and an ML-DSA-65
    /// signature are mandatory. This is not an ACME JWS algorithm.
    HybridBiometricPq = -65570,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PasskeyCredential {
    #[cbor(key = 1)]
    pub cred_id: String,
    #[cbor(key = 2)]
    pub alg: CosePasskeyAlg,
    /// `MlDsa65PostQuantum`: exact 1,952 B FIPS 204 PK.
    /// `HybridBiometricPq`: compressed P-256, ML-DSA-65 and the RP digest.
    /// `Es256Classical`: canonical 33 B compressed SEC1 encoded NIST P-256 verifying key (`0x02`/`0x03`).
    #[cbor(key = 3)]
    pub public_key_bytes: ByteBuf,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn_rp_id_sha256: Option<ByteArray<32>>,
}

impl PasskeyCredential {
    /// Encodes this Passkey credential as a canonical RFC 9052 / RFC 9964 `COSE_Key` CBOR map:
    /// - `COSE -49 (ML-DSA-65)`: `kty = AKP (7)`, `alg = -49`, `pub (-1) = 1952 B` (RFC 9964)
    /// - `COSE -7 (ES256)`: `kty = EC2 (2)`, `alg = -7`, `crv (-1) = P-256 (1)`, `x (-2)`, `y (-3)`
    pub fn to_cose_key_cbor(&self) -> Result<Vec<u8>, String> {
        let mut key = CoseKey::new();
        key.set_kid(self.cred_id.as_bytes().to_vec());
        if self.webauthn_rp_id_sha256.is_some() {
            return Err("RP-bound credentials require the RTA credential encoding".into());
        }
        match self.alg {
            CosePasskeyAlg::HybridBiometricPq => {
                return Err("private hybrid key requires RP binding".into());
            }
            CosePasskeyAlg::MlDsa65PostQuantum => {
                if self.public_key_bytes.len() != PK_BYTES {
                    return Err("invalid ML-DSA-65 public key length for COSE_Key AKP".into());
                }
                key.set_kty(cose_iana::KeyTypeAKP);
                key.set_alg(cose_iana::AlgorithmML_DSA_65);
                key.0
                    .insert(cose_iana::AKPKeyParameterPub, self.public_key_bytes.to_vec());
            }
            CosePasskeyAlg::Es256Classical => {
                let vk = P256VerifyingKey::from_sec1_bytes(&self.public_key_bytes)
                    .map_err(|_| "invalid NIST P-256 SEC1 public key for COSE_Key EC2")?;
                let pt = vk.to_sec1_point(false);
                let x = pt.x().ok_or("missing P-256 x coordinate")?;
                let y = pt.y().ok_or("missing P-256 y coordinate")?;
                key.set_kty(cose_iana::KeyTypeEC2);
                key.set_alg(cose_iana::AlgorithmES256);
                key.0
                    .insert(cose_iana::EC2KeyParameterCrv, cose_iana::EllipticCurveP_256);
                key.0.insert(cose_iana::EC2KeyParameterX, x.to_vec());
                key.0.insert(cose_iana::EC2KeyParameterY, y.to_vec());
            }
        }
        key.to_vec().map_err(|e| format!("COSE_Key encode error: {}", e))
    }

    /// Decodes a canonical RFC 9052 / RFC 9964 `COSE_Key` CBOR byte slice back into `PasskeyCredential`.
    pub fn from_cose_key_cbor(cbor_bytes: &[u8]) -> Result<Self, String> {
        let key = CoseKey::from_slice(cbor_bytes)
            .map_err(|e| format!("COSE_Key decode error: {}", e))?;
        let kid_bytes = key
            .kid()
            .map_err(|e| e.to_string())?
            .ok_or("COSE_Key missing kid")?;
        let cred_id = String::from_utf8(kid_bytes.to_vec())
            .map_err(|_| "COSE_Key kid is not valid UTF-8")?;
        let kty = key
            .kty()
            .map_err(|e| e.to_string())?
            .ok_or("COSE_Key missing kty")?;
        let alg = key
            .alg()
            .map_err(|e| e.to_string())?
            .ok_or("COSE_Key missing alg")?;

        if kty == CoseLabel::Int(cose_iana::KeyTypeAKP)
            && alg == CoseLabel::Int(cose_iana::AlgorithmML_DSA_65)
        {
            let pub_bytes = key
                .0
                .get_bytes(cose_iana::AKPKeyParameterPub)
                .map_err(|e| e.to_string())?
                .ok_or("COSE_Key AKP missing pub (-1)")?;
            let pk_arr: [u8; PK_BYTES] = pub_bytes
                .try_into()
                .map_err(|_| "COSE_Key AKP pub must be 1952 bytes")?;
            ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                .map_err(|_| "malformed ML-DSA-65 public key in COSE_Key")?;
            Ok(Self {
                cred_id,
                webauthn_rp_id_sha256: None,
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: ByteBuf::from(pk_arr.to_vec()),
            })
        } else if kty == CoseLabel::Int(cose_iana::KeyTypeEC2)
            && alg == CoseLabel::Int(cose_iana::AlgorithmES256)
        {
            let crv = key
                .0
                .get_label(cose_iana::EC2KeyParameterCrv)
                .map_err(|e| e.to_string())?
                .ok_or("COSE_Key EC2 missing crv (-1)")?;
            if crv != CoseLabel::Int(cose_iana::EllipticCurveP_256) {
                return Err("COSE_Key EC2 must use P-256 (crv = 1)".into());
            }
            let x = key
                .0
                .get_bytes(cose_iana::EC2KeyParameterX)
                .map_err(|e| e.to_string())?
                .ok_or("COSE_Key EC2 missing x (-2)")?;
            let y = key
                .0
                .get_bytes(cose_iana::EC2KeyParameterY)
                .map_err(|e| e.to_string())?
                .ok_or("COSE_Key EC2 missing y (-3)")?;
            let x_arr: [u8; 32] = x.try_into().map_err(|_| "P-256 x must be 32 bytes")?;
            let y_arr: [u8; 32] = y.try_into().map_err(|_| "P-256 y must be 32 bytes")?;
            let pt = Sec1Point::from_affine_coordinates(&x_arr.into(), &y_arr.into(), false);
            let vk = P256VerifyingKey::from_sec1_point(&pt)
                .map_err(|_| "invalid P-256 point in COSE_Key")?;
            Ok(Self {
                cred_id,
                webauthn_rp_id_sha256: None,
                alg: CosePasskeyAlg::Es256Classical,
                public_key_bytes: ByteBuf::from(vk.to_sec1_point(true).as_bytes().to_vec()),
            })
        } else {
            Err("unsupported COSE_Key (kty, alg) combination".into())
        }
    }
}

/// Optional L1 proposer stateless-seed RANDAO commitment state.
/// Allocated exclusively on active L1 validator accounts; `None` for ordinary users.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Cbor)]
pub struct ValidatorConsensusState {
    /// Monotonic validator stateless-seed RANDAO reveal counter `k`.
    #[cbor(key = 1)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub randao_nonce: u64,
    /// Active stateless-seed RANDAO commitment `C_k`.
    #[cbor(key = 2)]
    #[serde(default)]
    pub randao_commit: ByteArray<32>,
}

impl ValidatorConsensusState {
    pub fn is_empty(&self) -> bool {
        self.randao_nonce == 0 && *self.randao_commit == [0u8; 32]
    }
}

/// Unified On-Chain Account Abstraction State with Irreversible Quantum Ratchet (`pq_lock`),
/// Pure-BME One-Hop `Gas` Balances (`minted_gas` + `received_gas`), and On-Demand Cold Extensions
/// (`stake`, `vesting`, `recovery`, `validator_consensus`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AccountState {
    #[cbor(key = 1)]
    pub account_id: AccountId,
    #[cbor(key = 2)]
    pub credentials: BTreeMap<String, PasskeyCredential>,
    /// Once `true`, classical `COSE -7 (ES256)` Passkeys are permanently barred from **ALL** txs
    /// and ACME v2 requests!
    #[cbor(key = 3)]
    pub pq_lock: bool,
    #[cbor(key = 4)]
    pub key_epoch: u64,
    #[cbor(key = 5)]
    pub tx_nonce: u64,
    /// Optional inline PQ-Auth root ciphertext anchor (`RFC-005` §5.2, zero extra `StateDb` keys).
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_pq_auth_anchor: Option<crate::records::InlinePqAuthAnchor>,
    /// Transferable, accumulable liquid native token balance.
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub liquid_urta: u64,
    /// One-hop transferable, non-redeemable `Gas` minted directly into this account via
    /// `BurnRtaForGas` (self-mint or third-party top-up). May be consumed or transferred ONCE
    /// via `TransferGas` (landing in the recipient's `received_gas`).
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub minted_gas: u64,
    /// Zero-hop (non-transferable, non-redeemable) `Gas` received via `TransferGas`.
    /// Consumed **before** `minted_gas` and cannot be re-transferred (blocks multi-hop DEX pools).
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub received_gas: u64,
    /// Escrowed verifiable-record storage bonds. Only liquid Gas can pay fees or transfers.
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub locked_storage_gas: u64,
    /// Escrowed governance proposal & ballot bonds.
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub locked_governance_gas: u64,
    /// On-demand per-source stake, delegations, unbonding tranches & lazy Q64.64 F1 reward cursors.
    /// Automatically collapses back to `None` when all principals, tranches, and earned units reach `0`.
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stake: Option<Box<crate::stake::AccountStakeState>>,
    /// Optional cliff + linear vesting lockup floor (`own_total >= unvested_floor(now_ms)`).
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vesting: Option<Box<crate::stake::VestingSchedule>>,
    /// Optional guardian / policy recovery configuration & pending recovery state.
    #[cbor(key = 14)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<Box<crate::records::AccountRecoveryState>>,
    /// Optional L1 block-proposer stateless-seed RANDAO commitment state.
    #[cbor(key = 15)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validator_consensus: Option<Box<ValidatorConsensusState>>,
}

/// Compatibility alias for [`AccountState`].
pub type PasskeyAccountState = AccountState;

impl AccountState {
    pub fn empty_system_pool(account_id: AccountId) -> Self {
        Self {
            account_id,
            credentials: BTreeMap::new(),
            pq_lock: true,
            key_epoch: 1,
            tx_nonce: 0,
            inline_pq_auth_anchor: None,
            liquid_urta: 0,
            minted_gas: 0,
            received_gas: 0,
            locked_storage_gas: 0,
            locked_governance_gas: 0,
            stake: None,
            vesting: None,
            recovery: None,
            validator_consensus: None,
        }
    }

    pub fn randao_nonce(&self) -> u64 {
        self.validator_consensus
            .as_ref()
            .map_or(0, |v| v.randao_nonce)
    }

    pub fn randao_commit(&self) -> [u8; 32] {
        self.validator_consensus
            .as_ref()
            .map_or([0u8; 32], |v| *v.randao_commit)
    }

    pub fn set_randao(&mut self, nonce: u64, commit: [u8; 32]) {
        if nonce == 0 && commit == [0u8; 32] {
            self.validator_consensus = None;
        } else {
            self.validator_consensus = Some(Box::new(ValidatorConsensusState {
                randao_nonce: nonce,
                randao_commit: ByteArray::new(commit),
            }));
        }
    }

    pub fn set_randao_commit(&mut self, commit: [u8; 32]) {
        let nonce = self.randao_nonce();
        self.set_randao(nonce, commit);
    }

    /// Returns `true` iff this entry is a pre-funded counterfactual account (`>= 1.0 RTA` liquid
    /// deposit awaiting the owner's self-signed `ActivateAccount` transaction, holding zero
    /// credentials, zero gas, zero stake/vesting/recovery/consensus extensions, and `key_epoch == 0`).
    pub fn is_unactivated_counterfactual(&self) -> bool {
        !self.account_id.is_system_reserved()
            && self.credentials.is_empty()
            && self.key_epoch == 0
            && self.tx_nonce == 0
            && !self.pq_lock
            && self.inline_pq_auth_anchor.is_none()
            && self.minted_gas == 0
            && self.received_gas == 0
            && self.locked_storage_gas == 0
            && self.locked_governance_gas == 0
            && self.stake.is_none()
            && self.vesting.is_none()
            && self.recovery.is_none()
            && self.validator_consensus.is_none()
            && self.liquid_urta >= MIN_COUNTERFACTUAL_DEPOSIT_URTA
    }

    /// Validate a non-system account against the same checkpoint in both restore modes.
    pub fn validate_restored_credentials(
        &self,
        now: u64,
        q4: Option<crate::records::Q4Schedule>,
    ) -> Result<(), String> {
        if self.is_unactivated_counterfactual() {
            return Ok(());
        }
        self.validate_recovery(now, q4)?;
        if self
            .validator_consensus
            .as_ref()
            .is_some_and(|v| v.is_empty())
        {
            return Err("non-canonical empty ValidatorConsensusState".into());
        }
        if let Some(v) = &self.vesting {
            v.validate()?;
            if self.own_total_urta()? < v.unvested_floor(now) {
                return Err("account balance is below active vesting floor".into());
            }
        }
        if let Some(anchor) = &self.inline_pq_auth_anchor {
            anchor.validate()?;
        }
        for c in self.credentials.values() {
            validate_passkey_credential(c)?;
        }
        check_credential_invariants(self)
    }

    /// Total spendable `Gas` balance (`received_gas + minted_gas`).
    pub fn total_gas(&self) -> u64 {
        self.received_gas.saturating_add(self.minted_gas)
    }

    /// Consumes `cost` units of `Gas`, spending non-transferable `received_gas` first so the
    /// account retains as much 1-hop transferable `minted_gas` as possible.
    pub(crate) fn consume_gas(&mut self, cost: u64) -> Result<(), String> {
        let total = self
            .received_gas
            .checked_add(self.minted_gas)
            .ok_or("gas balance overflow")?;
        if total < cost {
            return Err(format!(
                "INSUFFICIENT_GAS: need {} Gas, have {} Gas",
                cost, total
            ));
        }
        let from_received = self.received_gas.min(cost);
        self.received_gas -= from_received;
        self.minted_gas -= cost - from_received;
        Ok(())
    }

    /// Canonical account digest reported alongside the authenticated account row.
    pub fn canonical_hash(&self) -> Hash256 {
        let mut h = <Sha3_256 as sha3::Digest>::new();
        sha3::Digest::update(&mut h, b"RTA-ACCT-V6|");
        sha3::Digest::update(&mut h, self.account_id.as_bytes());
        sha3::Digest::update(&mut h, [u8::from(self.pq_lock)]);
        sha3::Digest::update(&mut h, self.key_epoch.to_be_bytes());
        sha3::Digest::update(&mut h, self.tx_nonce.to_be_bytes());
        sha3::Digest::update(&mut h, self.liquid_urta.to_be_bytes());
        sha3::Digest::update(&mut h, self.minted_gas.to_be_bytes());
        sha3::Digest::update(&mut h, self.received_gas.to_be_bytes());
        sha3::Digest::update(&mut h, self.locked_storage_gas.to_be_bytes());
        sha3::Digest::update(&mut h, self.locked_governance_gas.to_be_bytes());
        sha3::Digest::update(&mut h, (self.credentials.len() as u32).to_be_bytes());
        for (cid, cred) in &self.credentials {
            sha3::Digest::update(&mut h, (cid.len() as u32).to_be_bytes());
            sha3::Digest::update(&mut h, cid.as_bytes());
            sha3::Digest::update(&mut h, (cred.cred_id.len() as u32).to_be_bytes());
            sha3::Digest::update(&mut h, cred.cred_id.as_bytes());
            sha3::Digest::update(&mut h, (cred.alg as i32).to_be_bytes());
            sha3::Digest::update(&mut h, (cred.public_key_bytes.len() as u32).to_be_bytes());
            sha3::Digest::update(&mut h, &cred.public_key_bytes);
            if let Some(rp) = cred.webauthn_rp_id_sha256 {
                sha3::Digest::update(&mut h, b"RTA-RP-V1|");
                sha3::Digest::update(&mut h, *rp);
            }
        }
        if let Some(anchor) = &self.inline_pq_auth_anchor {
            sha3::Digest::update(&mut h, [1u8]);
            hash_ordered_cbor(&mut h, anchor);
        } else {
            sha3::Digest::update(&mut h, [0u8]);
        }
        if let Some(stake) = &self.stake {
            sha3::Digest::update(&mut h, [1u8]);
            hash_ordered_cbor(&mut h, stake);
        } else {
            sha3::Digest::update(&mut h, [0u8]);
        }
        if let Some(vesting) = &self.vesting {
            sha3::Digest::update(&mut h, [1u8]);
            hash_ordered_cbor(&mut h, vesting);
        } else {
            sha3::Digest::update(&mut h, [0u8]);
        }
        if let Some(recovery) = &self.recovery {
            sha3::Digest::update(&mut h, [1u8]);
            hash_ordered_cbor(&mut h, recovery);
        } else {
            sha3::Digest::update(&mut h, [0u8]);
        }
        if let Some(vc) = &self.validator_consensus {
            sha3::Digest::update(&mut h, [1u8]);
            sha3::Digest::update(&mut h, vc.randao_nonce.to_be_bytes());
            sha3::Digest::update(&mut h, vc.randao_commit.as_slice());
        } else {
            sha3::Digest::update(&mut h, [0u8]);
        }
        sha3::Digest::finalize(h).into()
    }
}

/// Structural credential validation: `cred_id` is `1..=128` visible ASCII bytes and the public
/// key is canonically encoded for its COSE algorithm.
pub fn validate_passkey_credential(cred: &PasskeyCredential) -> Result<(), String> {
    if cred.cred_id.is_empty() || cred.cred_id.len() > 128 {
        return Err("cred_id must be 1..=128 bytes".into());
    }
    if !cred.cred_id.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("cred_id must consist of visible ASCII characters".into());
    }
    cred.check_binding()?;
    validate_canonical_public_key_bytes(cred.alg, &cred.public_key_bytes)
        .map_err(|e| e.to_string())
}

/// Validates ADDING `new_cred` to `acct` (optionally enabling `pq_lock` in the same step):
/// an existing credential is NEVER overwritten, the same public key is never bound twice, the
/// per-account credential cap holds, and classical `COSE -7` keys are refused whenever the account
/// is (or is about to become) `pq_lock`ed.
pub fn validate_credential_addition(
    acct: &AccountState,
    new_cred: &PasskeyCredential,
    enable_pq_lock: bool,
) -> Result<(), String> {
    validate_passkey_credential(new_cred)?;
    if acct.credentials.contains_key(&new_cred.cred_id) {
        return Err(format!(
            "CREDENTIAL_EXISTS: cred_id '{}' is already bound (credentials are never overwritten; revoke it first or pick a new cred_id)",
            new_cred.cred_id
        ));
    }
    if acct
        .credentials
        .values()
        .any(|c| c.subkeys().any(|k| new_cred.subkeys().any(|p| p == k)))
    {
        return Err("CREDENTIAL_EXISTS: this public key is already bound to the account".into());
    }
    if acct.credentials.len() >= MAX_PASSKEY_CREDENTIALS {
        return Err(format!(
            "CREDENTIAL_LIMIT: at most {} credentials per account",
            MAX_PASSKEY_CREDENTIALS
        ));
    }
    if (acct.pq_lock || enable_pq_lock) && !new_cred.alg.is_pq() {
        return Err(
            "QUANTUM_RATCHET_REJECTED: classical COSE -7 credentials can not be added to a pq_lock account"
                .into(),
        );
    }
    Ok(())
}

/// Credential invariants that must hold after EVERY account mutation: at least one credential,
/// at most [`MAX_PASSKEY_CREDENTIALS`], map keys equal `cred_id`, and `pq_lock` or an inline anchor requires
/// one ML-DSA-65 or hybrid credential (otherwise the account would be permanently bricked).
pub fn check_credential_invariants(acct: &AccountState) -> Result<(), String> {
    if acct.credentials.is_empty() {
        return Err("LOCKOUT_GUARD: account must retain at least one Passkey credential".into());
    }
    if acct.credentials.len() > MAX_PASSKEY_CREDENTIALS {
        return Err(format!(
            "CREDENTIAL_LIMIT: at most {} credentials per account",
            MAX_PASSKEY_CREDENTIALS
        ));
    }
    if acct.credentials.iter().any(|(k, c)| *k != c.cred_id) {
        return Err("corrupt credential map: key != cred_id".into());
    }
    let mut components = BTreeSet::new();
    for cred in acct.credentials.values() {
        cred.check_binding()?;
        if cred.subkeys().any(|k| !components.insert(k)) {
            return Err("duplicate credential subkey".into());
        }
    }
    if (acct.pq_lock || acct.inline_pq_auth_anchor.is_some())
        && !acct.credentials.values().any(|c| c.alg.is_pq())
    {
        return Err(
            "LOCKOUT_GUARD: pq_lock or an inline anchor requires a PQ credential".into(),
        );
    }
    Ok(())
}

/// Returns `true` iff `acct` holds consensus/staking/system-pool state that must remain permanently
/// resident in `Chain.accounts` in QMDB paged mode (`RFC-005` §4.2).
///
/// Ordinary `PQ-Auth` / `ACME` / `record` user accounts (`99.99%+` of billion-user populations) —
/// as well as former stakers whose stake & rewards have returned to `0` (`acct.stake == None`) —
/// have `is_resident_core_account == false` and are served on demand from `StateDb` + `PagedChainCache`.
pub fn is_resident_core_account(acct: &AccountState) -> bool {
    acct.account_id.is_system_reserved()
        || acct.stake.is_some()
        || acct.locked_governance_gas > 0
        || acct.validator_consensus.is_some()
}

/// Authenticated account map tracking dirty keys for incremental `StateTree` updates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IndexedAccounts {
    entries: TrackedMap<AccountId, AccountState>,
}

pub(super) type AccountDelta = crate::mtc_plants::OverlayMapDelta<AccountId, AccountState>;

impl IndexedAccounts {
    pub(super) fn stop_tracking_changes(&mut self) {
        self.entries.stop_tracking_changes();
    }

    pub(super) fn insert(&mut self, id: AccountId, value: AccountState) -> Option<AccountState> {
        self.entries.insert(id, value)
    }

    pub(super) fn remove(&mut self, id: &AccountId) -> Option<AccountState> {
        self.entries.remove(id)
    }

    pub fn get_mut(&mut self, id: &AccountId) -> Option<&mut AccountState> {
        self.entries.get_mut(id)
    }

    pub(super) fn apply(&mut self, delta: AccountDelta) {
        delta.apply(&mut self.entries);
    }

    pub(super) fn apply_reversible(&mut self, delta: AccountDelta) -> AccountDelta {
        delta.apply_reversible(&mut self.entries)
    }

    /// See [`TrackedMap::take_changes`].
    pub(super) fn take_changes(&self, cursor: &mut u64) -> Option<BTreeSet<AccountId>> {
        self.entries.take_changes(cursor)
    }
}

impl FromIterator<(AccountId, AccountState)> for IndexedAccounts {
    fn from_iter<I: IntoIterator<Item = (AccountId, AccountState)>>(accounts: I) -> Self {
        let mut result = Self::default();
        for (id, value) in accounts {
            result.insert(id, value);
        }
        result
    }
}

impl std::ops::Deref for IndexedAccounts {
    type Target = BTreeMap<AccountId, AccountState>;
    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

impl MapRead<AccountId, AccountState> for IndexedAccounts {
    fn map_get<Q: Ord + ?Sized>(&self, key: &Q) -> Option<&AccountState>
    where
        AccountId: std::borrow::Borrow<Q>,
    {
        self.entries.get(key)
    }
}

impl Chain {
    /// Registers a new user account while strictly verifying `derive_account_id(alg, pk, derivation_nonce)`.
    #[cfg(test)]
    pub(crate) fn register_derived_account(
        &mut self,
        account_id: AccountId,
        initial_cred: PasskeyCredential,
        derivation_nonce: u128,
        pq_lock: bool,
        l1_bond_urta: u64,
        initial_liquid_urta: u64,
    ) -> Result<(), String> {
        self.register_derived_account_inner(
            account_id,
            initial_cred,
            derivation_nonce,
            pq_lock,
            l1_bond_urta,
            initial_liquid_urta,
            false,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn register_derived_account_inner(
        &mut self,
        account_id: AccountId,
        initial_cred: PasskeyCredential,
        derivation_nonce: u128,
        pq_lock: bool,
        l1_bond_urta: u64,
        initial_liquid_urta: u64,
        journaled: bool,
        dirty: Option<&mut DirtyStateTracker>,
    ) -> Result<(), String> {
        validate_passkey_credential(&initial_cred)?;
        verify_user_account_derivation(
            account_id,
            initial_cred.alg,
            &initial_cred.public_key_bytes,
            derivation_nonce,
        )
        .map_err(|e| e.to_string())?;
        self.register_passkey_account_inner(
            account_id,
            initial_cred,
            pq_lock,
            l1_bond_urta,
            initial_liquid_urta,
            journaled,
            dirty,
        )
    }

    /// ACME `keyChange` (RFC 8555 §7.3.5) credential rotation with the SAME guardrails as the
    /// `RotateOrAddPasskey` transaction: existing credentials are never overwritten (a fresh
    /// `acme-rot-<n>` id is chosen; an already-bound identical key is reused), the ratchet and the
    /// credential cap hold, and the post-state must satisfy [`check_credential_invariants`].
    /// Applied atomically; returns the credential id now backing the ACME account key.
    pub(crate) fn rotate_credential_from_gateway(
        &mut self,
        account: AccountId,
        alg: CosePasskeyAlg,
        public_key_bytes: Vec<u8>,
        enable_pq_lock: bool,
        revoke_cred_id: Option<&str>,
    ) -> Result<String, String> {
        if account.is_system_reserved() {
            return Err(
                "ACCOUNT_ID_SYSTEM_RESERVED: cannot attach or rotate credentials on a system account"
                    .into(),
            );
        }
        let mut next = self
            .accounts
            .get(&account)
            .cloned()
            .ok_or("unknown on-chain account")?;
        if alg == CosePasskeyAlg::HybridBiometricPq
            || next.credentials.values().any(|c| {
                c.webauthn_rp_id_sha256.is_some()
                    && (revoke_cred_id == Some(c.cred_id.as_str())
                        || c.subkeys().any(|k| k == public_key_bytes))
            })
        {
            return Err("ACME keyChange cannot manage WebAuthn credentials".into());
        }
        let reused = next
            .credentials
            .values()
            .find(|c| c.alg == alg && c.public_key_bytes.as_slice() == public_key_bytes.as_slice())
            .map(|c| c.cred_id.clone());
        let cid = match reused {
            Some(cid) => {
                if (next.pq_lock || enable_pq_lock) && alg != CosePasskeyAlg::MlDsa65PostQuantum {
                    return Err("QUANTUM_RATCHET_REJECTED: pq_lock requires an ML-DSA-65 key".into());
                }
                if let Some(old) = revoke_cred_id {
                    if old != cid {
                        next.credentials.remove(old);
                    }
                }
                cid
            }
            None => {
                let mut n = next.key_epoch.checked_add(1).ok_or("key_epoch overflow")?;
                let mut cid = format!("acme-rot-{}", n);
                while next.credentials.contains_key(&cid) {
                    n = n.checked_add(1).ok_or("key_epoch overflow")?;
                    cid = format!("acme-rot-{}", n);
                }
                let cred = PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: cid.clone(),
                    alg,
                    public_key_bytes: ByteBuf::from(public_key_bytes),
                };
                // Remove `revoke_cred_id` on the staged copy BEFORE checking `MAX_PASSKEY_CREDENTIALS`
                // so a 1-for-1 key rotation still succeeds when the account already holds 16 keys.
                if let Some(old) = revoke_cred_id {
                    if old != cid {
                        next.credentials.remove(old);
                    }
                }
                validate_credential_addition(&next, &cred, enable_pq_lock)?;
                next.credentials.insert(cid.clone(), cred);
                cid
            }
        };
        if enable_pq_lock {
            next.pq_lock = true;
        }
        next.bump_credential_epoch()?;
        check_credential_invariants(&next)?;
        self.accounts.insert(account, next);
        Ok(cid)
    }
}
