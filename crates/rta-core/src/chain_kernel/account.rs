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
    /// QTN-private policy. Both a UV WebAuthn assertion and an ML-DSA-65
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
            return Err("RP-bound credentials require the QTN credential encoding".into());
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

/// Unified On-Chain Account Abstraction State with Irreversible Quantum Ratchet (`pq_lock`),
/// Pure-BME One-Hop `Gas` Balances (`minted_gas` + `received_gas`), and 14-Day PoS Unbonding Queue.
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
    /// Active self-bonded PoS stake securing consensus & slashing (14-day cooldown; does NOT mint free `Gas`).
    #[cbor(key = 6)]
    pub locked_bond_uqtn: u64,
    /// Active stake delegated to L1 PoS-BFT validators (earns staking yield, 14-day unbond cooldown).
    #[cbor(key = 7)]
    #[serde(default)]
    pub delegated_uqtn: u64,
    /// Stake currently cooling down for 14 days.
    #[cbor(key = 8)]
    pub unbonding_uqtn: u64,
    #[cbor(key = 9)]
    pub unbond_unlock_height: u64,
    /// Transferable, accumulable `QTN` balance.
    #[cbor(key = 10)]
    pub liquid_uqtn: u64,
    /// One-hop transferable, non-redeemable `Gas` minted directly into this account via
    /// `BurnQtnForGas` (self-mint or third-party top-up). May be consumed or transferred ONCE
    /// via `TransferGas` (landing in the recipient's `received_gas`).
    #[cbor(key = 11)]
    #[serde(default)]
    pub minted_gas: u64,
    /// Zero-hop (non-transferable, non-redeemable) `Gas` received via `TransferGas`.
    /// Consumed **before** `minted_gas` and cannot be re-transferred (blocks multi-hop DEX pools).
    #[cbor(key = 12)]
    #[serde(default)]
    pub received_gas: u64,
    /// Optional recovery guardian account (protects `pq_lock` users against sole-device loss).
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guardian_account: Option<AccountId>,
    #[cbor(key = 28)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guardian_policy_ref: Option<crate::records::GuardianPolicyRef>,
    #[cbor(key = 29)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_recovery: Option<Box<crate::records::PendingAccountRecovery>>,
    #[cbor(key = 30)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub recovery_frozen_until_unix_ms: u64,
    /// When `true`, this account serves in the L2 threshold `ML-DSA-65` / HSM signer tier and is
    /// subject to the longer **28-day** unbonding cooldown (`L2_SIGNER_UNBOND_COOLDOWN_BLOCKS`).
    #[cbor(key = 14)]
    #[serde(default)]
    pub is_l2_signer: bool,
    /// Monotonic validator stateless-seed RANDAO reveal counter `k`.
    #[cbor(key = 24)]
    #[serde(default)]
    pub randao_nonce: u64,
    /// Active stateless-seed RANDAO commitment `C_k = SHA3-256("QTN-RANDAO-COMMIT-V1|" || ... || r_k)`.
    #[cbor(key = 25)]
    #[serde(default)]
    pub randao_commit: ByteArray<32>,
    /// BFT consensus wall-clock unbond unlock timestamp (UNIX ms; drift-immune across variable block pace).
    #[cbor(key = 26)]
    #[serde(default)]
    pub unbond_unlock_unix_ms: u64,
    /// Escrowed storage bonds. Only liquid Gas can pay fees or transfers.
    #[cbor(key = 27)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub locked_storage_gas: u64,
    #[cbor(key = 31)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stake_sheet: Option<Box<crate::stake::StakeSheet>>,
    #[cbor(key = 32)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub locked_governance_gas: u64,
    /// Optional inline PQ-Auth root ciphertext anchor (`RFC-005` §5.2, zero extra `StateDb` keys).
    #[cbor(key = 33)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_pq_auth_anchor: Option<crate::records::InlinePqAuthAnchor>,
}

/// Compatibility alias for [`AccountState`].
pub type PasskeyAccountState = AccountState;

impl AccountState {
    /// Validate a non-system account against the same checkpoint in both restore modes.
    pub fn validate_restored_credentials(
        &self,
        now: u64,
        q4: Option<crate::records::Q4Schedule>,
    ) -> Result<(), String> {
        self.validate_recovery(now, q4)?;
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
        sha3::Digest::update(&mut h, b"QTN-ACCT-V6|");
        sha3::Digest::update(&mut h, self.account_id.as_bytes());
        sha3::Digest::update(&mut h, [u8::from(self.pq_lock)]);
        sha3::Digest::update(&mut h, self.key_epoch.to_be_bytes());
        sha3::Digest::update(&mut h, self.tx_nonce.to_be_bytes());
        sha3::Digest::update(&mut h, self.locked_bond_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, self.delegated_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, self.unbonding_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, self.unbond_unlock_height.to_be_bytes());
        sha3::Digest::update(&mut h, self.liquid_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, self.minted_gas.to_be_bytes());
        sha3::Digest::update(&mut h, self.received_gas.to_be_bytes());
        sha3::Digest::update(&mut h, [u8::from(self.is_l2_signer)]);
        match self.guardian_account {
            Some(g) => {
                sha3::Digest::update(&mut h, [1u8]);
                sha3::Digest::update(&mut h, g);
            }
            None => sha3::Digest::update(&mut h, [0u8]),
        }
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
                sha3::Digest::update(&mut h, b"QTN-RP-V1|");
                sha3::Digest::update(&mut h, *rp);
            }
        }
        sha3::Digest::update(&mut h, self.randao_nonce.to_be_bytes());
        sha3::Digest::update(&mut h, self.randao_commit.as_slice());
        sha3::Digest::update(&mut h, self.unbond_unlock_unix_ms.to_be_bytes());
        if self.locked_storage_gas != 0 {
            sha3::Digest::update(&mut h, self.locked_storage_gas.to_be_bytes());
        }
        if self.locked_governance_gas != 0 {
            sha3::Digest::update(&mut h, b"QTN-GOV-LOCK-V1|");
            sha3::Digest::update(&mut h, self.locked_governance_gas.to_be_bytes());
        }
        if let Some(sheet) = &self.stake_sheet {
            sha3::Digest::update(&mut h, b"QTN-G0-SHEET-V1|");
            hash_ordered_cbor(&mut h, sheet);
        }
        if self.guardian_policy_ref.is_some()
            || self.pending_recovery.is_some()
            || self.recovery_frozen_until_unix_ms != 0
        {
            sha3::Digest::update(&mut h, b"QTN-ACCOUNT-RECOVERY-V1|");
            hash_ordered_cbor(
                &mut h,
                &(
                    self.guardian_policy_ref,
                    &self.pending_recovery,
                    self.recovery_frozen_until_unix_ms,
                ),
            );
        }
        if let Some(anchor) = &self.inline_pq_auth_anchor {
            sha3::Digest::update(&mut h, b"QTN-INLINE-PQ-AUTH-V1|");
            hash_ordered_cbor(&mut h, anchor);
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
        && !acct
            .credentials
            .values()
            .any(|c| c.alg.is_pq())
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
/// Ordinary `PQ-Auth` / `ACME` / `record` user accounts (`99.99%+` of billion-user populations) have
/// `is_resident_core_account == false` and are served on demand from `StateDb` + `PagedChainCache`.
pub fn is_resident_core_account(acct: &AccountState) -> bool {
    acct.account_id.is_system_reserved()
        || crate::rewards::validator_weight(acct) > 0
        || crate::rewards::signer_weight(acct) > 0
        || acct.locked_bond_uqtn > 0
        || acct.delegated_uqtn > 0
        || acct.unbonding_uqtn > 0
        || acct.is_l2_signer
        || acct.locked_governance_gas > 0
        || acct
            .stake_sheet
            .as_deref()
            .is_some_and(|s| *s != crate::stake::StakeSheet::default())
}

/// Derived reward index. Only the account map is serialized. Restrict mutable
/// access so direct genesis edits, speculative commits and undo all update it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IndexedAccounts {
    entries: TrackedMap<AccountId, AccountState>,
    active_stakers: BTreeSet<AccountId>,
}

pub(super) type AccountDelta = crate::mtc_plants::OverlayMapDelta<AccountId, AccountState>;

impl IndexedAccounts {
    pub(super) fn stop_tracking_changes(&mut self) {
        self.entries.stop_tracking_changes();
    }

    fn reindex(active: &mut BTreeSet<AccountId>, id: AccountId, account: Option<&AccountState>) {
        if account.is_some_and(|a| {
            crate::rewards::validator_weight(a) > 0 || crate::rewards::signer_weight(a) > 0
        }) {
            active.insert(id);
        } else {
            active.remove(&id);
        }
    }

    pub(super) fn insert(&mut self, id: AccountId, value: AccountState) -> Option<AccountState> {
        Self::reindex(&mut self.active_stakers, id, Some(&value));
        self.entries.insert(id, value)
    }

    pub(super) fn remove(&mut self, id: &AccountId) -> Option<AccountState> {
        self.active_stakers.remove(id);
        self.entries.remove(id)
    }

    pub fn get_mut(&mut self, id: &AccountId) -> Option<AccountEdit<'_>> {
        Some(AccountEdit {
            id: *id,
            account: self.entries.get_mut(id)?,
            active: &mut self.active_stakers,
        })
    }

    pub(super) fn apply(&mut self, delta: AccountDelta) {
        for (&id, value) in delta.changes() {
            Self::reindex(&mut self.active_stakers, id, value);
        }
        delta.apply(&mut self.entries);
    }

    pub(super) fn apply_reversible(&mut self, delta: AccountDelta) -> AccountDelta {
        for (&id, value) in delta.changes() {
            Self::reindex(&mut self.active_stakers, id, value);
        }
        delta.apply_reversible(&mut self.entries)
    }

    /// See [`TrackedMap::take_changes`].
    pub(super) fn take_changes(&self, cursor: &mut u64) -> Option<BTreeSet<AccountId>> {
        self.entries.take_changes(cursor)
    }

    pub(crate) fn active_len(&self) -> usize {
        self.active_stakers.len()
    }
    pub(crate) fn stakers(&self) -> impl Iterator<Item = &AccountState> {
        self.active_stakers.iter().map(|id| &self.entries[id])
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

pub struct AccountEdit<'a> {
    id: AccountId,
    account: &'a mut AccountState,
    active: &'a mut BTreeSet<AccountId>,
}

impl std::ops::Deref for AccountEdit<'_> {
    type Target = AccountState;
    fn deref(&self) -> &Self::Target {
        self.account
    }
}
impl std::ops::DerefMut for AccountEdit<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.account
    }
}
impl Drop for AccountEdit<'_> {
    fn drop(&mut self) {
        IndexedAccounts::reindex(self.active, self.id, Some(self.account));
    }
}

impl Chain {
    /// Registers a new user account while strictly verifying `derive_account_id(alg, pk, derivation_nonce)`.
    pub(crate) fn register_derived_account(
        &mut self,
        account_id: AccountId,
        initial_cred: PasskeyCredential,
        derivation_nonce: u128,
        pq_lock: bool,
        locked_bond_uqtn: u64,
        initial_liquid_uqtn: u64,
    ) -> Result<(), String> {
        validate_passkey_credential(&initial_cred)?;
        verify_user_account_derivation(
            account_id,
            initial_cred.alg,
            &initial_cred.public_key_bytes,
            derivation_nonce,
        )
        .map_err(|e| e.to_string())?;
        self.register_passkey_account(
            account_id,
            initial_cred,
            pq_lock,
            locked_bond_uqtn,
            initial_liquid_uqtn,
        )
    }

    /// Marks or clears an account's L2 threshold-HSM signer tier (`28-day` unbond cooldown vs `14-day` L1).
    /// Test helper only: the prototype has no transaction for joining the L2 signer tier yet.
    #[cfg(test)]
    pub(crate) fn set_l2_signer_status(
        &mut self,
        account_id: AccountId,
        is_l2_signer: bool,
    ) -> Result<(), String> {
        let mut acct = self
            .accounts
            .get_mut(&account_id)
            .ok_or("unknown account")?;
        acct.is_l2_signer = is_l2_signer;
        Ok(())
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
