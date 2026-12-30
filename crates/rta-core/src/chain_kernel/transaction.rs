//! Signed and canonical transactions, authentication and admission snapshots.

use super::*;

/// Optional algebraic fault proof for [`SystemPrimitivePayload::FinalizeTkdChallenge`] (`V05`):
/// proves on-chain that a delivered `PQ-TKD` aggregate fails key recovery under the order's
/// committed Ring-LWE transport public key `tpk`, entitling `debited_account` to a `received_gas`
/// refund when all signers stayed silent (while never penalizing silence on signer stake).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct TkdInvalidDeliveryProof {
    #[cbor(key = 1)]
    pub share_input: crate::pq_tkd::protocol::ShareInput,
    #[cbor(key = 2)]
    pub delivered_aggregate: AggregatedEncryptedTkdShare,
    #[cbor(key = 3)]
    pub tsk_cbor: ByteBuf,
}

/// Maximum new user accounts opened atomically in a single [`SystemPrimitivePayload::BatchRegisterAccounts`]
/// transaction (`RFC-005` §5.3).
pub const MAX_BATCH_REGISTER_ACCOUNTS: usize = 32;

/// Single account creation item inside [`SystemPrimitivePayload::BatchRegisterAccounts`] (`RFC-005` §5.3).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AccountRegistrationItem {
    #[cbor(key = 1)]
    pub new_account_id: AccountId,
    #[cbor(key = 2)]
    pub initial_cred: PasskeyCredential,
    #[cbor(key = 3)]
    #[serde(with = "serde_u128_nonce")]
    pub derivation_nonce: u128,
    #[cbor(key = 4)]
    pub pq_lock: bool,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub initial_bond_urta: u64,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub initial_liquid_urta: u64,
    /// Strict 1-hop `Gas` transfer (`tx.sender.minted_gas -> new_account.received_gas`, consume-only).
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "crate::records::zero")]
    pub initial_received_gas: u64,
    /// Optional inline PQ-Auth root ciphertext anchor bound into this item's `initial_pop` digest.
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_pq_auth_anchor: Option<crate::records::InlinePqAuthAnchor>,
}

/// First-class On-Chain System Primitives (`sys::rta`).
/// Calling module scope (`caller_module_id`) is kernel-injected — never user-spoofable.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum SystemPrimitivePayload {
    /// RFC-003 permanent inputs. The optional auxiliary signatures live on the outer tx.
    Records {
        #[cbor(key = 100)]
        request: Box<crate::records::RecordRequest>,
    },
    /// Adds/rotates a Passkey credential or irreversibly enables `pq_lock`.
    RotateOrAddPasskey {
        #[cbor(key = 1)]
        new_cred: PasskeyCredential,
        #[cbor(key = 2)]
        enable_pq_lock: bool,
    },
    /// Revokes a lost/compromised Passkey credential (refuses to remove the last credential, or the
    /// last `COSE -49 ML-DSA-65` credential when `pq_lock == true`).
    RevokePasskey {
        #[cbor(key = 3)]
        cred_id: String,
    },
    /// Configures or clears a single guardian account or a pinned Q4 policy.
    SetGuardianRecovery {
        #[cbor(key = 4)]
        guardian_account: Option<AccountId>,
        #[cbor(key = 101)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        guardian_policy_ref: Option<crate::records::GuardianPolicyRef>,
    },
    StageAccountRecovery {
        #[cbor(key = 102)]
        recovery: Box<crate::records::RecoveryRequest>,
    },
    VetoAccountRecovery {
        #[cbor(key = 103)]
        recovery_id: ByteArray<32>,
    },
    ExecuteAccountRecovery {
        #[cbor(key = 103)]
        recovery_id: ByteArray<32>,
        #[cbor(key = 104)]
        recovery_target: AccountId,
    },
    /// Opens and funds a brand-new unified account directly from `sender`'s liquid balance
    /// (zero unbacked inflation; strict supply conservation).
    ///
    /// Enforces:
    /// 1. `initial_cred` uses canonical public key encoding (33 B compressed SEC1 for `ES256`).
    /// 2. `new_account_id == derive_account_id(initial_cred.alg, &initial_cred.public_key_bytes, derivation_nonce)`.
    /// 3. `!new_account_id.is_system_reserved()` (`> u32::MAX`) and not already occupied.
    /// 4. Mandatory RFC 9052 `COSE_Sign1` Proof-of-Possession (`initial_pop`) signed by `initial_cred`.
    RegisterAccount {
        #[cbor(key = 5)]
        new_account_id: AccountId,
        #[cbor(key = 6)]
        initial_cred: PasskeyCredential,
        #[cbor(key = 7)]
        #[serde(with = "serde_u128_nonce")]
        derivation_nonce: u128,
        #[cbor(key = 8)]
        initial_pop: ByteBuf,
        #[cbor(key = 9)]
        pq_lock: bool,
        #[cbor(key = 10)]
        initial_bond_urta: u64,
        #[cbor(key = 11)]
        initial_liquid_urta: u64,
    },
    /// Transfers liquid `RTA` tokens.
    TransferRta {
        #[cbor(key = 12)]
        to: AccountId,
        #[cbor(key = 13)]
        amount_urta: u64,
    },
    /// Moves liquid `RTA` into L1 self-bonded PoS stake (`l1_self_bond_urta`), securing validator
    /// consensus and slashing collateral (14-day cooldown; does NOT mint free `Gas`).
    BondStake {
        #[cbor(key = 13)]
        amount_urta: u64,
    },
    /// Moves liquid `RTA` into independent L2 threshold signer bond (`l2_signer_bond_urta`, 28-day cooldown).
    BondL2SignerStake {
        #[cbor(key = 13)]
        amount_urta: u64,
    },
    InitiateL2Unbond {
        #[cbor(key = 13)]
        amount_urta: u64,
    },
    RedelegateStake {
        #[cbor(key = 14)]
        validator_account: AccountId,
        #[cbor(key = 105)]
        new_validator_account: AccountId,
        #[cbor(key = 13)]
        amount_urta: u64,
        #[cbor(key = 156)]
        max_commission_bps: u16,
    },
    /// Unidirectional pure-BME `RTA -> Gas` burn-and-mint primitive.
    /// Permanently burns `RTA` at the active capacity-anchored `mint_rate_urta` to credit
    /// 1-hop transferable `minted_gas` to `recipient` (self or third-party top-up).
    /// If `sender.total_gas() == 0`, automatically mints & consumes the `1 Gas` tx execution fee
    /// inline (included inside `max_burn_urta`) so funded `RTA` accounts can never soft-lock.
    BurnRtaForGas {
        #[cbor(key = 30)]
        recipient: AccountId,
        #[cbor(key = 31)]
        gas_amount: u64,
        #[cbor(key = 32)]
        max_burn_urta: u64,
    },
    /// One-hop `Gas` transfer (`sender.minted_gas -> to.received_gas`).
    /// Transferred `Gas` lands in `to.received_gas` (consume-only, cannot be re-transferred),
    /// supporting voluntary order refunds and account migration without enabling multi-hop DEX pools.
    TransferGas {
        #[cbor(key = 12)]
        to: AccountId,
        #[cbor(key = 33)]
        amount: u64,
    },
    /// Updates the validator's delegation commission rate (`0..=2_000 bps` = `0%..=20%`).
    /// Blended onto new deposits in `DelegatedStake::locked_commission_urta` (existing delegator
    /// principal is never retroactively hiked; callers bind `max_commission_bps` against front-running).
    SetValidatorCommission {
        #[cbor(key = 155)]
        commission_bps: u16,
    },
    /// Delegates liquid `RTA` to an active certified L1 PoS-BFT validator account.
    DelegateStake {
        #[cbor(key = 14)]
        validator_account: AccountId,
        #[cbor(key = 13)]
        amount_urta: u64,
        #[cbor(key = 156)]
        max_commission_bps: u16,
    },
    /// Undelegates stake from a validator into the 14-day unbonding cooldown queue.
    UndelegateStake {
        #[cbor(key = 14)]
        validator_account: AccountId,
        #[cbor(key = 13)]
        amount_urta: u64,
    },
    /// Submits or updates the validator's on-chain `r_reserve` minimum `Gas` rate vote (`uRTA/Gas`).
    /// Signed with the validator's Passkey (`COSE_Sign1`), enabling mobile operator apps to tune
    /// `r_reserve` live with zero SSH access and zero validator daemon restarts!
    SetReserveGasRateVote {
        #[cbor(key = 34)]
        reserve_rate_urta: u64,
    },
    /// Initiates refundable L1 PoS self-bond withdrawal (14-day cooldown).
    InitiateUnbond {
        #[cbor(key = 13)]
        amount_urta: u64,
    },
    /// Claims matured unbonded `RTA` tranches once `now_ms >= unlock_unix_ms` (or `height >= unlock_height` on clockless snapshots).
    ClaimUnbonded,
    /// Withdraws the caller's pending staking rewards (validator + L2 signer pools) to liquid `RTA`.
    ClaimStakingRewards,
    /// Invokes `sys::pq_tkd_derive` scoped to `"sys:tkd::dmsg-vault"` (requires valid ZK proof).
    CallAppVaultDerive {
        #[cbor(key = 16)]
        identity_suffix: String,
        #[cbor(key = 17)]
        ciphertext: PqTkdCiphertext,
        #[cbor(key = 18)]
        tpk: PqTransportPublicKey,
    },
    /// Invokes `sys::pq_tkd_derive` scoped to `"sys:tkd::timelock-seal"` if `height >= unlock_height`.
    CallTimelockDerive {
        #[cbor(key = 19)]
        unlock_height: u64,
        #[cbor(key = 17)]
        ciphertext: PqTkdCiphertext,
        #[cbor(key = 18)]
        tpk: PqTransportPublicKey,
    },
    /// Ciphertext-free Module-MP12 offline `PQ-TKD` V3 identity-key extraction across all three
    /// [`TkdIdentityScope`] authorization models (`AccountPrivate`, `VerifiedDomain`, `TimeLock`).
    DeriveTkdIdentityKey {
        #[cbor(key = 147)]
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        app_read_deps: Vec<ByteArray<32>>,
        #[cbor(key = 80)]
        scope: TkdIdentityScope,
        #[cbor(key = 81)]
        sub_identity: String,
        #[cbor(key = 18)]
        tpk: PqTransportPublicKey,
        #[cbor(key = 29)]
        #[serde(default)]
        dacme_attestations: Vec<DAcmeReplicaAttestation>,
    },
    /// Registers a native or CQRP MTC leaf entry in the Sparse Merkle CT tree (`<= 100-day` expiry).
    /// Setting `shortlived = true` issues a 7-day CQRP entry (`2 Gas` vs `5 Gas` for 90-day).
    ///
    /// `identity_uri` is bound through the on-chain identity registry ([`crate::identity`]):
    /// DNS-authority URIs (`scheme://<dns-name>/...`, `did:web:`) require `>= threshold` signed
    /// `dACME` attestations for that name bound to `spki_sha256`; opaque URIs are owner-only and
    /// `rta://<AccountId>/...` belongs to that account. Re-registering supersedes (revokes, reason
    /// 4) the identity's previous record.
    RegisterMtcCert {
        #[cbor(key = 20)]
        root_track: RootTrack,
        #[cbor(key = 21)]
        identity_uri: String,
        #[cbor(key = 22)]
        spki_sha256: ByteArray<32>,
        #[cbor(key = 29)]
        #[serde(default)]
        dacme_attestations: Vec<DAcmeReplicaAttestation>,
        #[cbor(key = 35)]
        #[serde(default)]
        shortlived: bool,
        /// Optional full DER `SubjectPublicKeyInfo` (`M12`). When supplied, the kernel validates
        /// canonical DER SPKI structure, verifies `SHA-256(spki_der) == spki_sha256`, and derives
        /// `spki_alg_tlv` and 20-byte `subjectKeyIdentifier` directly from `spki_der`.
        #[cbor(key = 82)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        spki_der: Option<ByteBuf>,
    },
    /// High-priority emergency certificate revocation (caller must own the certificate; **`0 Gas`**,
    /// prepaid at issuance for zero-friction WebPKI compromise response!).
    ///
    /// `reason_code` must be a subscriber reason (`0, 1, 3, 4, 5, 9`). The kernel ALWAYS stamps the
    /// block time as `revocationDate`; `revocation_utc` is kept for wire compatibility and must be
    /// empty or a well-formed RFC 5280 time (it is otherwise ignored).
    RevokeCert {
        #[cbor(key = 23)]
        serial_be: ByteBuf,
        #[cbor(key = 24)]
        reason_code: u8,
        #[cbor(key = 25)]
        revocation_utc: String,
    },
    /// Queues post-finality `9-of-13` `ML-DSA-65` X.509 signing (REQUIRES `>= threshold` verified
    /// `dACME` validator signatures for EVERY DNS SAN!).
    /// With no override, shortlived selects 7 or 90 days. A Q3 organization
    /// order can also request 45 days, charged at the 7-day price.
    RequestThresholdX509Cert {
        #[cbor(key = 148)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        org_claim_ref: Option<crate::records::OrgClaimInputRef>,
        #[cbor(key = 149)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        validity_days_override: Option<u16>,
        #[cbor(key = 70)]
        profile: crate::x509::CertProfile,
        #[cbor(key = 71)]
        uri_sans: Vec<String>,
        #[cbor(key = 72)]
        email_sans: Vec<String>,
        #[cbor(key = 26)]
        common_name: String,
        #[cbor(key = 27)]
        dns_sans: Vec<String>,
        #[cbor(key = 28)]
        subject_pk: ByteArray<PK_BYTES>,
        #[cbor(key = 29)]
        #[serde(default)]
        dacme_attestations: Vec<DAcmeReplicaAttestation>,
        #[cbor(key = 35)]
        #[serde(default)]
        shortlived: bool,
        #[cbor(key = 66)]
        max_gas: u64,
    },
    /// Registers or updates an L2 threshold signer account with its persistent `ML-DSA-65`
    /// identity key and canonical FIPS 203 `ML-KEM-768` encapsulation key (`1,184 B`).
    /// Requires the L2 minimum (`l2_signer_bond_urta` only; L1 self-bond does not count), and
    /// requires a fresh `ML-DSA-65` `liveness_sig` over the latest `StrongBeacon` round whenever
    /// clearing `l2_missed_duties > 0`.
    RegisterL2Signer {
        #[cbor(key = 36)]
        auth_pk: ByteArray<PK_BYTES>,
        #[cbor(key = 37)]
        kem_ek: ByteBuf,
        #[cbor(key = 38)]
        endpoint_hint: String,
        #[cbor(key = 157)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        liveness_sig: Option<ByteBuf>,
    },
    /// Proposes a committee rotation (`t-of-n -> t'-of-n'`) for `key_slot` (`Root`, `Ica`, `Tkd`),
    /// entering Phase 1 (`Dealing`). Caller must be an active member of the current committee.
    ProposeCommitteeRotation {
        #[cbor(key = 69)]
        consent: Option<crate::threshold::RotationConsent>,
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
        #[cbor(key = 40)]
        target_members: BTreeMap<NodeId, AccountId>,
        #[cbor(key = 41)]
        new_threshold: usize,
    },
    /// Phase 1 resharing dealing submitted by an outgoing committee member `dealer_id`.
    SubmitReshareDealing {
        #[cbor(key = 73)]
        rotation_id: ByteArray<32>,
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
        #[cbor(key = 42)]
        target_epoch: u64,
        #[cbor(key = 43)]
        dealer_id: NodeId,
        #[cbor(key = 44)]
        subshare_commitments: BTreeMap<NodeId, ByteArray<32>>,
        #[cbor(key = 45)]
        ciphertext_digests: BTreeMap<NodeId, ByteArray<32>>,
        #[cbor(key = 46)]
        deal_proof: ByteBuf,
    },
    /// Phase 2 resharing complaint filed by an incoming member `receiver_id` against `dealer_id`.
    FileReshareComplaint {
        #[cbor(key = 73)]
        rotation_id: ByteArray<32>,
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
        #[cbor(key = 42)]
        target_epoch: u64,
        #[cbor(key = 43)]
        dealer_id: NodeId,
        #[cbor(key = 47)]
        receiver_id: NodeId,
    },
    /// Phase 2 dealer response revealing `kem_seed_m` and `ciphertext_bytes` for deterministic
    /// on-chain replay. An invalid opening penalizes the dealer. Either result retires the round.
    RespondReshareComplaint {
        #[cbor(key = 73)]
        rotation_id: ByteArray<32>,
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
        #[cbor(key = 42)]
        target_epoch: u64,
        #[cbor(key = 47)]
        receiver_id: NodeId,
        #[cbor(key = 48)]
        kem_seed_m: ByteArray<32>,
        #[cbor(key = 49)]
        ciphertext_bytes: ByteBuf,
    },
    /// Permissionless deterministic phase transition / deadline timeout enforcer for `key_slot`
    /// (closes an uncontested `ComplaintWindow` into `Accumulating`, or aborts a timed-out attempt).
    AdvanceResharePhase {
        #[cbor(key = 73)]
        rotation_id: ByteArray<32>,
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
    },
    /// Phase 3 incoming member commitment `C_j^(e+1)` + accumulation proof.
    CommitResharedEpoch {
        #[cbor(key = 73)]
        rotation_id: ByteArray<32>,
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
        #[cbor(key = 42)]
        target_epoch: u64,
        #[cbor(key = 47)]
        receiver_id: NodeId,
        #[cbor(key = 50)]
        new_share_commitment: ByteArray<32>,
        #[cbor(key = 51)]
        acc_proof: ByteBuf,
    },
    /// Phase 4 activation gate: verifies the new committee's `ML-DSA-65` self-test signature
    /// against the preserved public key and atomically promotes `target_epoch` to `Active`.
    ActivateResharedEpoch {
        #[cbor(key = 73)]
        rotation_id: ByteArray<32>,
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
        #[cbor(key = 42)]
        target_epoch: u64,
        #[cbor(key = 52)]
        test_msg_sig: ByteBuf,
    },
    /// Submits non-repudiable threshold signing or L1 consensus fraud evidence (`BundleEquivocation`,
    /// `PairwiseMaskForgery`, or `L1ConsensusEquivocation`) to slash 50% of `culprit_account`'s bond
    /// and eject it from committee eligibility.
    SubmitSigningFraudProof {
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
        #[cbor(key = 53)]
        bundle_id: u64,
        #[cbor(key = 54)]
        slot_idx: u32,
        #[cbor(key = 55)]
        culprit_account: AccountId,
        #[cbor(key = 56)]
        evidence: ByteBuf,
    },
    /// Opens an on-chain `SignDisputeAir` challenge session for `(key_slot, bundle_id, slot_idx)`
    /// after verifying all `t` `COSE_Sign1`-signed [`WireSigShareBundle`]s and confirming on-chain
    /// that `HighBits(A * z - c * t1 * 2^D)` fails the deterministic honest carry envelope.
    OpenSigningDispute {
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
        #[cbor(key = 53)]
        bundle_id: u64,
        #[cbor(key = 54)]
        slot_idx: u32,
        #[cbor(key = 57)]
        signer_set: Vec<NodeId>,
        #[cbor(key = 58)]
        tbs_der: ByteBuf,
        #[cbor(key = 59)]
        w1_encoded: ByteBuf,
        #[cbor(key = 60)]
        nonce_commitments: BTreeMap<NodeId, ByteArray<32>>,
        #[cbor(key = 61)]
        signed_bundles: Vec<WireSigShareBundle>,
    },
    /// Answers an open [`SigningDisputeSession`] with a `COSE_Sign1`-signed
    /// [`WirePairwiseMaskOpening`] and a Plonky3 `SignDisputeAir` STARK proof exonerating `node_id`.
    RespondSigningDispute {
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
        #[cbor(key = 53)]
        bundle_id: u64,
        #[cbor(key = 54)]
        slot_idx: u32,
        #[cbor(key = 62)]
        node_id: NodeId,
        #[cbor(key = 63)]
        pairwise_opening: WirePairwiseMaskOpening,
        #[cbor(key = 64)]
        sign_dispute_proof: ByteBuf,
    },
    ReportThresholdFraud {
        #[cbor(key = 68)]
        header_evidence: ByteBuf,
    },
    /// Detached payer consent, only valid inside a gateway order.
    AuthorizeThresholdFee {
        #[cbor(key = 65)]
        order_digest: ByteArray<32>,
        #[cbor(key = 66)]
        max_gas: u64,
        #[cbor(key = 67)]
        valid_until: u64,
    },
    /// Close expired disputes without penalizing silence.
    FinalizeSigningDispute {
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
        #[cbor(key = 53)]
        bundle_id: u64,
        #[cbor(key = 54)]
        slot_idx: u32,
    },
    /// Submits a certified L1 validator's 32-byte encrypted `StrongBeacon` seed pre-commitment for
    /// `beacon_round` (`50 Gas` tx fee; at most one commitment per validator per round).
    SubmitBeaconSeed {
        #[cbor(key = 83)]
        beacon_round: u64,
        #[cbor(key = 17)]
        ciphertext: PqTkdCiphertext,
    },
    /// Quorum-authorized online replenishment of the active `PQ-TKD` epoch's offline perturbation
    /// pool capacity and refreshed member anchor commitments (`R2-VK-03`, `V04`).
    ReplenishTkdPerturbationPool {
        #[cbor(key = 84)]
        epoch: u64,
        #[cbor(key = 85)]
        new_capacity: u64,
        #[cbor(key = 86)]
        new_share_commitments: crate::threshold::Headers,
        #[cbor(key = 87)]
        votes: crate::threshold::Votes,
    },
    /// Opens a post-delivery optimistic `PQ-TKD` challenge without exposing private `tsk` (`V05`).
    ChallengeDeliveredTkd {
        #[cbor(key = 88)]
        delivery_anchor: crate::threshold::Id,
    },
    /// Submits a signer's deterministic `TkdExtractShareAir` dispute STARK proof answering an
    /// open post-delivery challenge (`V05`): valid proof matching the delivered `output_digest`
    /// exonerates the signer; invalid or equivocated proof slashes the signer and refunds
    /// `paid_gas` into `debited_account.received_gas`.
    SubmitTkdDisputeProof {
        #[cbor(key = 88)]
        delivery_anchor: crate::threshold::Id,
        #[cbor(key = 89)]
        share_input: crate::pq_tkd::protocol::ShareInput,
        #[cbor(key = 90)]
        contribution: crate::pq_tkd::protocol::Contribution,
    },
    /// Closes an expired post-delivery `PQ-TKD` challenge without penalizing silence (`V05`),
    /// optionally verifying an algebraic [`TkdInvalidDeliveryProof`] to refund `paid_gas` into
    /// `debited_account.received_gas` when no signer answered.
    FinalizeTkdChallenge {
        #[cbor(key = 88)]
        delivery_anchor: crate::threshold::Id,
        #[cbor(key = 92)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        refund_proof: Option<TkdInvalidDeliveryProof>,
    },
    /// Anchors a 32-byte digest into `NS_BEACON` bound to the executing finalized block's BFT
    /// height, millisecond timestamp, and beacons (`1 Gas`, multi-host PQ TSA — `R2-TB-06`, `B11`).
    AnchorTimestampDigest {
        #[cbor(key = 91)]
        digest: ByteArray<32>,
    },
    /// Compact, key-bound Protocol 21 input. No detached dACME witnesses:
    /// domains must already have a qualifying on-chain ownership record.
    DeriveTkdByKey {
        #[cbor(key = 147)]
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        app_read_deps: Vec<ByteArray<32>>,
        #[cbor(key = 93)]
        master_key_id: ByteArray<32>,
        #[cbor(key = 80)]
        scope: TkdIdentityScope,
        #[cbor(key = 81)]
        sub_identity: String,
        #[cbor(key = 94)]
        transport: crate::pq_tkd::TransportKeyRef,
    },
    /// Registers or renews an `84.5 KiB` Ring-LWE transport public key into `NS_TPK`
    /// (`50 Gas × periods`, `periods` in `1..=12`, global cap `1,024`, per-account cap `16`).
    RegisterTkdTransportKey {
        #[cbor(key = 18)]
        tpk: PqTransportPublicKey,
        #[cbor(key = 151)]
        periods: u8,
    },
    /// Pre-reserves one 5-attempt slot into `MasterBudget.targeted` (`10 Gas × periods`,
    /// `periods` in `1..=36`, up to `8` slots per `(K, sender)` and at most half of `F` or `R`).
    ReserveTkdUse {
        #[cbor(key = 93)]
        master_key_id: ByteArray<32>,
        #[cbor(key = 150)]
        from_recovery: bool,
        #[cbor(key = 151)]
        periods: u8,
    },
    /// Updates or sets the caller's compact inline PQ-Auth root ciphertext anchor (`1 Gas`,
    /// monotonic `active_gen` or same-gen `master_key_id` re-seal, zero extra `StateDb` keys; `RFC-005` §5.2).
    SetInlinePqAuthAnchor {
        #[cbor(key = 152)]
        inline_anchor: crate::records::InlinePqAuthAnchor,
    },
    /// Atomically opens `1..=32` new accounts funded from `sender` (optional 1-hop `initial_received_gas`
    /// from `sender.minted_gas -> new_account.received_gas` and optional inline PQ-Auth anchor;
    /// `reg_initial_pops` are detached into `DetachedWitnessBundle` under `RFC-004` / `RFC-005` §5.3).
    BatchRegisterAccounts {
        #[cbor(key = 153)]
        reg_items: Vec<AccountRegistrationItem>,
        #[cbor(key = 154)]
        reg_initial_pops: Vec<ByteBuf>,
    },
    /// Self-activates a counterfactually funded `AccountId` (created by `TransferRta >= 1.0 RTA`)
    /// by proving `(act_cred.alg, act_cred.public_key_bytes, act_derivation_nonce)` derives
    /// `tx.sender`, signing the outer `SignedPasskeyTx` with `act_cred`, and inline-burning
    /// `RTA -> Gas` for the `1 Gas` activation fee plus optional `act_gas_amount` (`minted_gas`).
    ActivateAccount {
        #[cbor(key = 160)]
        act_cred: PasskeyCredential,
        #[cbor(key = 161)]
        #[serde(with = "serde_u128_nonce")]
        act_derivation_nonce: u128,
        #[cbor(key = 162)]
        act_pq_lock: bool,
        #[cbor(key = 163)]
        act_gas_amount: u64,
        #[cbor(key = 164)]
        act_max_burn_urta: u64,
    },
}

pub(crate) fn hash_str(h: &mut Sha3_256, s: &str) {
    sha3::Digest::update(h, (s.len() as u32).to_be_bytes());
    sha3::Digest::update(h, s.as_bytes());
}

pub(super) fn hash_bytes(h: &mut Sha3_256, b: &[u8]) {
    sha3::Digest::update(h, (b.len() as u64).to_be_bytes());
    sha3::Digest::update(h, b);
}

pub(super) fn hash_tpk(h: &mut Sha3_256, tpk: &PqTransportPublicKey) {
    sha3::Digest::update(h, *tpk.rho_tpk);
    hash_bytes(h, &tpk.b_tpk_packed);
}

pub(super) fn hash_tkd_ct_and_tpk(h: &mut Sha3_256, ct: &PqTkdCiphertext, tpk: &PqTransportPublicKey) {
    sha3::Digest::update(h, [ct.version]);
    hash_str(h, &ct.canister_scope);
    hash_str(h, &ct.identity);
    hash_bytes(h, &ct.kem_packed);
    hash_bytes(h, &ct.encrypted_payload);
    sha3::Digest::update(h, *ct.aead_tag);
    if let Some(id) = ct.beacon_master_key_id {
        sha3::Digest::update(h, *id);
    }
    hash_tpk(h, tpk);
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SignedPasskeyTx {
    #[cbor(key = 1)]
    pub chain_id: String,
    #[cbor(key = 2)]
    pub sender: AccountId,
    #[cbor(key = 3)]
    pub cred_id: String,
    #[cbor(key = 4)]
    pub nonce: u64,
    #[cbor(key = 5)]
    pub payload: SystemPrimitivePayload,
    #[cbor(key = 6)]
    pub signature: ByteBuf,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_witness: Option<crate::records::RecordAuthWitnessBundle>,
}

impl SignedPasskeyTx {
    /// Complete, length-prefixed canonical transaction digest (`tx_id`) decoupled from transient
    /// authentication signatures (`signature`, `RegisterAccount.initial_pop`, `DAcmeReplicaAttestation.signature`)
    /// so `CanonicalTxEntry::tx_id() == SignedPasskeyTx::signing_digest()` (`RFC-004` §3.3).
    pub fn signing_digest(&self) -> [u8; 32] {
        let h = tx_digest_prefix(&self.chain_id, self.sender, &self.cred_id, self.nonce);
        signed_payload_digest(h, &self.chain_id, &self.payload)
    }
}

struct DigestWriter<'a>(&'a mut Sha3_256);
impl std::io::Write for DigestWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        sha3::Digest::update(self.0, buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// Only for definite structs with ascending integer keys, arrays and
// BTreeMaps of unsigned IDs (or fixed pairs of IDs). Their regular encoding
// is already canonical. Never stream a general unordered map this way.
pub(super) fn hash_ordered_cbor(h: &mut Sha3_256, value: &impl Serialize) {
    let len = cbor2::serialized_size(value).expect("serializable transaction field");
    sha3::Digest::update(h, len.to_be_bytes());
    cbor2::to_writer(value, DigestWriter(h)).expect("infallible hash sink");
}

pub(super) fn hash_ordered_threshold_value(domain: &str, value: &impl Serialize) -> Hash256 {
    let mut h = rta_zk::threshold::hash_prefix(domain).expect("static threshold domain");
    cbor2::to_writer(value, DigestWriter(&mut h)).expect("serializable threshold field");
    sha3::Digest::finalize(h).into()
}

fn tx_digest_prefix(chain_id: &str, sender: AccountId, cred_id: &str, nonce: u64) -> Sha3_256 {
    let mut h = <Sha3_256 as sha3::Digest>::new();
    sha3::Digest::update(&mut h, b"RTA-PASSKEY-TX|");
    hash_str(&mut h, chain_id);
    sha3::Digest::update(&mut h, sender.as_bytes());
    hash_str(&mut h, cred_id);
    sha3::Digest::update(&mut h, nonce.to_be_bytes());

    h
}

pub(crate) fn canonical_tx_digest(tx: &CanonicalTxEntry) -> Hash256 {
    let mut h = tx_digest_prefix(&tx.chain_id, tx.sender, &tx.cred_id, tx.nonce);
    match &tx.payload {
        CanonicalTxPayload::Standard { payload } => return signed_payload_digest(h, &tx.chain_id, payload),
        CanonicalTxPayload::SubmitBeaconSeed {
            beacon_round,
            ciphertext_digest,
        } => {
            sha3::Digest::update(&mut h, [0x24]);
            sha3::Digest::update(&mut h, beacon_round.to_be_bytes());
            sha3::Digest::update(&mut h, **ciphertext_digest);
        }
        CanonicalTxPayload::RegisterAccount {
            new_account_id,
            initial_cred,
            derivation_nonce,
            pq_lock,
            initial_bond_urta,
            initial_liquid_urta,
        } => hash_registration(
            &mut h,
            new_account_id,
            initial_cred,
            derivation_nonce,
            pq_lock,
            initial_bond_urta,
            initial_liquid_urta,
        ),
        CanonicalTxPayload::BatchRegisterAccounts { reg_items } => {
            hash_batch_registrations(&mut h, reg_items);
        }
        CanonicalTxPayload::DeriveTkdIdentityKey {
            scope,
            sub_identity,
            tpk,
            app_read_deps,
            dacme_attestations,
        } => hash_derivation(
            &mut h,
            &tx.chain_id,
            app_read_deps,
            scope,
            sub_identity,
            tpk,
            dacme_attestations.iter().map(|att| att.digest()),
        ),
        CanonicalTxPayload::RegisterMtcCert {
            root_track,
            identity_uri,
            spki_sha256,
            dacme_attestations,
            shortlived,
            spki_der,
        } => hash_mtc_registration(
            &mut h,
            root_track,
            identity_uri,
            spki_sha256,
            dacme_attestations.iter().map(|att| att.digest()),
            shortlived,
            spki_der,
        ),
        CanonicalTxPayload::RequestThresholdX509Cert {
            org_claim_ref,
            validity_days_override,
            profile,
            uri_sans,
            email_sans,
            common_name,
            dns_sans,
            subject_pk,
            dacme_attestations,
            shortlived,
            max_gas,
        } => hash_x509_request(
            &mut h,
            org_claim_ref,
            validity_days_override,
            profile,
            uri_sans,
            email_sans,
            common_name,
            dns_sans,
            subject_pk,
            dacme_attestations.iter().map(|att| att.digest()),
            shortlived,
            max_gas,
        ),
    }
    sha3::Digest::finalize(h).into()
}

#[allow(clippy::too_many_arguments)]
fn hash_registration(
    h: &mut Sha3_256,
    new_account_id: &AccountId,
    initial_cred: &PasskeyCredential,
    derivation_nonce: &u128,
    pq_lock: &bool,
    initial_bond_urta: &u64,
    initial_liquid_urta: &u64,
) {
    sha3::Digest::update(h, [0x0C]);
    sha3::Digest::update(h, new_account_id.as_bytes());
    hash_str(h, &initial_cred.cred_id);
    sha3::Digest::update(h, (initial_cred.alg as i32).to_be_bytes());
    hash_bytes(h, &initial_cred.public_key_bytes);
    sha3::Digest::update(h, derivation_nonce.to_be_bytes());
    sha3::Digest::update(h, [u8::from(*pq_lock)]);
    sha3::Digest::update(h, initial_bond_urta.to_be_bytes());
    sha3::Digest::update(h, initial_liquid_urta.to_be_bytes());
    if let Some(rp) = initial_cred.webauthn_rp_id_sha256 {
        sha3::Digest::update(h, *rp);
    }
}

fn hash_batch_registrations(h: &mut Sha3_256, reg_items: &[AccountRegistrationItem]) {
    sha3::Digest::update(h, [0x35]);
    hash_ordered_cbor(h, &reg_items);
}

#[allow(clippy::too_many_arguments)]
fn hash_derivation(
    h: &mut Sha3_256,
    chain: &str,
    deps: &[ByteArray<32>],
    scope: &TkdIdentityScope,
    sub_identity: &str,
    tpk: &PqTransportPublicKey,
    dacme_attestations: impl ExactSizeIterator<Item = Hash256>,
) {
    sha3::Digest::update(h, [0x23]);
    // Length-prefix the same display form without allocating a String.
    struct ScopeWriter<'a>(u32, Option<&'a mut Sha3_256>);
    impl std::fmt::Write for ScopeWriter<'_> {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            self.0 = self.0.wrapping_add(s.len() as u32);
            if let Some(out) = &mut self.1 {
                sha3::Digest::update(*out, s.as_bytes());
            }
            Ok(())
        }
    }
    let mut writer = ScopeWriter(0, None);
    let tag = crate::pq_tkd::ScopeTag(scope);
    // Preserve the original five scope vectors exactly.
    let scope_chain = if matches!(scope, TkdIdentityScope::AppStateGuarded { .. }) {
        chain
    } else {
        DEFAULT_CHAIN_ID
    };
    let args = format_args!("chain:{scope_chain}|{tag}");
    std::fmt::write(&mut writer, args).unwrap();
    sha3::Digest::update(h, writer.0.to_be_bytes());
    writer.1 = Some(h);
    std::fmt::write(&mut writer, args).unwrap();
    hash_str(
        h,
        crate::pq_tkd::normalize_tkd_sub_identity(scope, sub_identity),
    );
    hash_tpk(h, tpk);
    sha3::Digest::update(h, (dacme_attestations.len() as u32).to_be_bytes());
    for att in dacme_attestations {
        sha3::Digest::update(h, att);
    }
    if !deps.is_empty() {
        hash_ordered_cbor(h, &deps);
    }
}

#[allow(clippy::too_many_arguments)]
fn hash_mtc_registration(
    h: &mut Sha3_256,
    root_track: &RootTrack,
    identity_uri: &str,
    spki_sha256: &ByteArray<32>,
    dacme_attestations: impl ExactSizeIterator<Item = Hash256>,
    shortlived: &bool,
    spki_der: &Option<ByteBuf>,
) {
    sha3::Digest::update(h, [0x07]);
    sha3::Digest::update(h, [*root_track as u8]);
    hash_str(h, identity_uri);
    sha3::Digest::update(h, spki_sha256.as_slice());
    sha3::Digest::update(h, [u8::from(*shortlived)]);
    sha3::Digest::update(h, (dacme_attestations.len() as u32).to_be_bytes());
    for att in dacme_attestations {
        sha3::Digest::update(h, att);
    }
    if let Some(spki) = spki_der {
        sha3::Digest::update(h, [1u8]);
        hash_bytes(h, spki);
    }
}

#[allow(clippy::too_many_arguments)]
fn hash_x509_request(
    h: &mut Sha3_256,
    org_claim_ref: &Option<crate::records::OrgClaimInputRef>,
    validity_days_override: &Option<u16>,
    profile: &crate::x509::CertProfile,
    uri_sans: &[String],
    email_sans: &[String],
    common_name: &str,
    dns_sans: &[String],
    subject_pk: &ByteArray<PK_BYTES>,
    dacme_attestations: impl ExactSizeIterator<Item = Hash256>,
    shortlived: &bool,
    max_gas: &u64,
) {
    sha3::Digest::update(h, [0x09]);
    // Definite arrays of strings and a profile (at most a single
    // integer-keyed field) are already in canonical CBOR order.
    let identifiers = (profile, uri_sans, email_sans);
    hash_ordered_cbor(h, &identifiers);
    hash_str(h, common_name);
    sha3::Digest::update(h, (dns_sans.len() as u32).to_be_bytes());
    for d in dns_sans {
        hash_str(h, d);
    }
    sha3::Digest::update(h, subject_pk.as_slice());
    sha3::Digest::update(h, (dacme_attestations.len() as u32).to_be_bytes());
    for att in dacme_attestations {
        sha3::Digest::update(h, att);
    }
    sha3::Digest::update(h, [u8::from(*shortlived)]);
    sha3::Digest::update(h, max_gas.to_be_bytes());
    if org_claim_ref.is_some() || validity_days_override.is_some() {
        hash_ordered_cbor(h, &(org_claim_ref, validity_days_override));
    }
}

fn signed_payload_digest(
    mut h: Sha3_256,
    chain: &str,
    payload: &SystemPrimitivePayload,
) -> Hash256 {
    match payload {
        SystemPrimitivePayload::Records { request } => {
            sha3::Digest::update(&mut h, [0x2b]);
            let bytes = cbor2::to_canonical_vec(request).expect("record request CBOR");
            hash_bytes(&mut h, &bytes);
        }
        SystemPrimitivePayload::ReportThresholdFraud { header_evidence } => {
            sha3::Digest::update(&mut h, [0x22]);
            hash_bytes(&mut h, header_evidence);
        }
        SystemPrimitivePayload::AuthorizeThresholdFee {
            order_digest,
            max_gas,
            valid_until,
        } => {
            sha3::Digest::update(&mut h, [0x21]);
            sha3::Digest::update(&mut h, **order_digest);
            sha3::Digest::update(&mut h, max_gas.to_be_bytes());
            sha3::Digest::update(&mut h, valid_until.to_be_bytes());
        }
        SystemPrimitivePayload::RotateOrAddPasskey {
            new_cred,
            enable_pq_lock,
        } => {
            sha3::Digest::update(&mut h, [0x01]);
            hash_str(&mut h, &new_cred.cred_id);
            sha3::Digest::update(&mut h, (new_cred.alg as i32).to_be_bytes());
            hash_bytes(&mut h, &new_cred.public_key_bytes);
            sha3::Digest::update(&mut h, [u8::from(*enable_pq_lock)]);
            if let Some(rp) = new_cred.webauthn_rp_id_sha256 {
                sha3::Digest::update(&mut h, *rp);
            }
        }
        SystemPrimitivePayload::RevokePasskey { cred_id } => {
            sha3::Digest::update(&mut h, [0x0A]);
            hash_str(&mut h, cred_id);
        }
        SystemPrimitivePayload::SetGuardianRecovery {
            guardian_account,
            guardian_policy_ref,
        } => {
            sha3::Digest::update(&mut h, [0x0B]);
            match guardian_account {
                Some(g) => {
                    sha3::Digest::update(&mut h, [1u8]);
                    sha3::Digest::update(&mut h, g);
                }
                None => sha3::Digest::update(&mut h, [0u8]),
            }
            if let Some(r) = guardian_policy_ref {
                hash_ordered_cbor(&mut h, r);
            }
        }
        SystemPrimitivePayload::StageAccountRecovery { recovery } => {
            sha3::Digest::update(&mut h, [0x2c]);
            hash_ordered_cbor(&mut h, recovery);
        }
        SystemPrimitivePayload::VetoAccountRecovery { recovery_id } => {
            sha3::Digest::update(&mut h, [0x2d]);
            sha3::Digest::update(&mut h, **recovery_id);
        }
        SystemPrimitivePayload::ExecuteAccountRecovery {
            recovery_target,
            recovery_id,
        } => {
            sha3::Digest::update(&mut h, [0x2e]);
            sha3::Digest::update(&mut h, recovery_target.as_bytes());
            sha3::Digest::update(&mut h, **recovery_id);
        }
        SystemPrimitivePayload::RegisterAccount {
            new_account_id,
            initial_cred,
            derivation_nonce,
            initial_pop: _,
            pq_lock,
            initial_bond_urta,
            initial_liquid_urta,
        } => hash_registration(
            &mut h,
            new_account_id,
            initial_cred,
            derivation_nonce,
            pq_lock,
            initial_bond_urta,
            initial_liquid_urta,
        ),
        SystemPrimitivePayload::TransferRta { to, amount_urta } => {
            sha3::Digest::update(&mut h, [0x02]);
            sha3::Digest::update(&mut h, to);
            sha3::Digest::update(&mut h, amount_urta.to_be_bytes());
        }
        SystemPrimitivePayload::BondL2SignerStake { amount_urta } => {
            sha3::Digest::update(&mut h, [0x2f]);
            sha3::Digest::update(&mut h, amount_urta.to_be_bytes());
        }
        SystemPrimitivePayload::InitiateL2Unbond { amount_urta } => {
            sha3::Digest::update(&mut h, [0x30]);
            sha3::Digest::update(&mut h, amount_urta.to_be_bytes());
        }
        SystemPrimitivePayload::RedelegateStake {
            validator_account,
            new_validator_account,
            amount_urta,
            max_commission_bps,
        } => {
            sha3::Digest::update(&mut h, [0x31]);
            sha3::Digest::update(&mut h, validator_account.as_bytes());
            sha3::Digest::update(&mut h, new_validator_account.as_bytes());
            sha3::Digest::update(&mut h, amount_urta.to_be_bytes());
            sha3::Digest::update(&mut h, max_commission_bps.to_be_bytes());
        }
        SystemPrimitivePayload::BondStake { amount_urta } => {
            sha3::Digest::update(&mut h, [0x0D]);
            sha3::Digest::update(&mut h, amount_urta.to_be_bytes());
        }
        SystemPrimitivePayload::BurnRtaForGas {
            recipient,
            gas_amount,
            max_burn_urta,
        } => {
            sha3::Digest::update(&mut h, [0x11]);
            sha3::Digest::update(&mut h, recipient);
            sha3::Digest::update(&mut h, gas_amount.to_be_bytes());
            sha3::Digest::update(&mut h, max_burn_urta.to_be_bytes());
        }
        SystemPrimitivePayload::TransferGas { to, amount } => {
            sha3::Digest::update(&mut h, [0x12]);
            sha3::Digest::update(&mut h, to);
            sha3::Digest::update(&mut h, amount.to_be_bytes());
        }
        SystemPrimitivePayload::SetReserveGasRateVote { reserve_rate_urta } => {
            sha3::Digest::update(&mut h, [0x13]);
            sha3::Digest::update(&mut h, reserve_rate_urta.to_be_bytes());
        }
        SystemPrimitivePayload::DelegateStake {
            validator_account,
            amount_urta,
            max_commission_bps,
        } => {
            sha3::Digest::update(&mut h, [0x0E]);
            sha3::Digest::update(&mut h, validator_account);
            sha3::Digest::update(&mut h, amount_urta.to_be_bytes());
            sha3::Digest::update(&mut h, max_commission_bps.to_be_bytes());
        }
        SystemPrimitivePayload::UndelegateStake {
            validator_account,
            amount_urta,
        } => {
            sha3::Digest::update(&mut h, [0x0F]);
            sha3::Digest::update(&mut h, validator_account);
            sha3::Digest::update(&mut h, amount_urta.to_be_bytes());
        }
        SystemPrimitivePayload::InitiateUnbond { amount_urta } => {
            sha3::Digest::update(&mut h, [0x03]);
            sha3::Digest::update(&mut h, amount_urta.to_be_bytes());
        }
        SystemPrimitivePayload::ClaimUnbonded => {
            sha3::Digest::update(&mut h, [0x04]);
        }
        SystemPrimitivePayload::ClaimStakingRewards => {
            sha3::Digest::update(&mut h, [0x14]);
        }
        SystemPrimitivePayload::CallAppVaultDerive {
            identity_suffix,
            ciphertext,
            tpk,
        } => {
            sha3::Digest::update(&mut h, [0x05]);
            hash_str(&mut h, identity_suffix);
            hash_tkd_ct_and_tpk(&mut h, ciphertext, tpk);
        }
        SystemPrimitivePayload::CallTimelockDerive {
            unlock_height,
            ciphertext,
            tpk,
        } => {
            sha3::Digest::update(&mut h, [0x06]);
            sha3::Digest::update(&mut h, unlock_height.to_be_bytes());
            hash_tkd_ct_and_tpk(&mut h, ciphertext, tpk);
        }
        SystemPrimitivePayload::DeriveTkdIdentityKey {
            scope,
            sub_identity,
            tpk,
            app_read_deps,
            dacme_attestations,
        } => hash_derivation(
            &mut h,
            chain,
            app_read_deps,
            scope,
            sub_identity,
            tpk,
            dacme_attestations.iter().map(|att| att.digest()),
        ),
        SystemPrimitivePayload::RegisterMtcCert {
            root_track,
            identity_uri,
            spki_sha256,
            dacme_attestations,
            shortlived,
            spki_der,
        } => hash_mtc_registration(
            &mut h,
            root_track,
            identity_uri,
            spki_sha256,
            dacme_attestations.iter().map(|att| att.digest()),
            shortlived,
            spki_der,
        ),
        SystemPrimitivePayload::RevokeCert {
            serial_be,
            reason_code,
            revocation_utc,
        } => {
            sha3::Digest::update(&mut h, [0x08]);
            hash_bytes(&mut h, serial_be);
            sha3::Digest::update(&mut h, [*reason_code]);
            hash_str(&mut h, revocation_utc);
        }
        SystemPrimitivePayload::RequestThresholdX509Cert {
            org_claim_ref,
            validity_days_override,
            profile,
            uri_sans,
            email_sans,
            common_name,
            dns_sans,
            subject_pk,
            dacme_attestations,
            shortlived,
            max_gas,
        } => hash_x509_request(
            &mut h,
            org_claim_ref,
            validity_days_override,
            profile,
            uri_sans,
            email_sans,
            common_name,
            dns_sans,
            subject_pk,
            dacme_attestations.iter().map(|att| att.digest()),
            shortlived,
            max_gas,
        ),
        SystemPrimitivePayload::RegisterL2Signer {
            auth_pk,
            kem_ek,
            endpoint_hint,
            liveness_sig,
        } => {
            sha3::Digest::update(&mut h, [0x15]);
            sha3::Digest::update(&mut h, &**auth_pk);
            hash_bytes(&mut h, kem_ek);
            hash_str(&mut h, endpoint_hint);
            if let Some(sig) = liveness_sig {
                sha3::Digest::update(&mut h, [1u8]);
                hash_bytes(&mut h, sig);
            } else {
                sha3::Digest::update(&mut h, [0u8]);
            }
        }
        SystemPrimitivePayload::ProposeCommitteeRotation {
            consent,
            key_slot,
            target_members,
            new_threshold,
        } => {
            sha3::Digest::update(&mut h, [0x16]);
            if let Some(v) = consent {
                sha3::Digest::update(&mut h, hash_ordered_threshold_value("RotationConsent", v));
            }
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
            sha3::Digest::update(&mut h, (*new_threshold as u64).to_be_bytes());
            sha3::Digest::update(&mut h, (target_members.len() as u32).to_be_bytes());
            for (id, acct) in target_members {
                sha3::Digest::update(&mut h, id.to_be_bytes());
                sha3::Digest::update(&mut h, acct.as_bytes());
            }
        }
        SystemPrimitivePayload::SubmitReshareDealing {
            rotation_id,
            key_slot,
            target_epoch,
            dealer_id,
            subshare_commitments,
            ciphertext_digests,
            deal_proof,
        } => {
            sha3::Digest::update(&mut h, [0x17]);
            sha3::Digest::update(&mut h, rotation_id.as_slice());
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
            sha3::Digest::update(&mut h, target_epoch.to_be_bytes());
            sha3::Digest::update(&mut h, dealer_id.to_be_bytes());
            sha3::Digest::update(&mut h, (subshare_commitments.len() as u32).to_be_bytes());
            for (id, d) in subshare_commitments {
                sha3::Digest::update(&mut h, id.to_be_bytes());
                sha3::Digest::update(&mut h, &**d);
            }
            sha3::Digest::update(&mut h, (ciphertext_digests.len() as u32).to_be_bytes());
            for (id, d) in ciphertext_digests {
                sha3::Digest::update(&mut h, id.to_be_bytes());
                sha3::Digest::update(&mut h, &**d);
            }
            hash_bytes(&mut h, deal_proof);
        }
        SystemPrimitivePayload::FileReshareComplaint {
            rotation_id,
            key_slot,
            target_epoch,
            dealer_id,
            receiver_id,
        } => {
            sha3::Digest::update(&mut h, [0x18]);
            sha3::Digest::update(&mut h, rotation_id.as_slice());
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
            sha3::Digest::update(&mut h, target_epoch.to_be_bytes());
            sha3::Digest::update(&mut h, dealer_id.to_be_bytes());
            sha3::Digest::update(&mut h, receiver_id.to_be_bytes());
        }
        SystemPrimitivePayload::RespondReshareComplaint {
            rotation_id,
            key_slot,
            target_epoch,
            receiver_id,
            kem_seed_m,
            ciphertext_bytes,
        } => {
            sha3::Digest::update(&mut h, [0x19]);
            sha3::Digest::update(&mut h, rotation_id.as_slice());
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
            sha3::Digest::update(&mut h, target_epoch.to_be_bytes());
            sha3::Digest::update(&mut h, receiver_id.to_be_bytes());
            sha3::Digest::update(&mut h, &**kem_seed_m);
            hash_bytes(&mut h, ciphertext_bytes);
        }
        SystemPrimitivePayload::AdvanceResharePhase {
            rotation_id,
            key_slot,
        } => {
            sha3::Digest::update(&mut h, [0x1A]);
            sha3::Digest::update(&mut h, rotation_id.as_slice());
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
        }
        SystemPrimitivePayload::CommitResharedEpoch {
            rotation_id,
            key_slot,
            target_epoch,
            receiver_id,
            new_share_commitment,
            acc_proof,
        } => {
            sha3::Digest::update(&mut h, [0x1B]);
            sha3::Digest::update(&mut h, rotation_id.as_slice());
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
            sha3::Digest::update(&mut h, target_epoch.to_be_bytes());
            sha3::Digest::update(&mut h, receiver_id.to_be_bytes());
            sha3::Digest::update(&mut h, &**new_share_commitment);
            hash_bytes(&mut h, acc_proof);
        }
        SystemPrimitivePayload::ActivateResharedEpoch {
            rotation_id,
            key_slot,
            target_epoch,
            test_msg_sig,
        } => {
            sha3::Digest::update(&mut h, [0x1C]);
            sha3::Digest::update(&mut h, rotation_id.as_slice());
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
            sha3::Digest::update(&mut h, target_epoch.to_be_bytes());
            hash_bytes(&mut h, test_msg_sig);
        }
        SystemPrimitivePayload::SubmitSigningFraudProof {
            key_slot,
            bundle_id,
            slot_idx,
            culprit_account,
            evidence,
        } => {
            sha3::Digest::update(&mut h, [0x1D]);
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
            sha3::Digest::update(&mut h, bundle_id.to_be_bytes());
            sha3::Digest::update(&mut h, slot_idx.to_be_bytes());
            sha3::Digest::update(&mut h, culprit_account.as_bytes());
            hash_bytes(&mut h, evidence);
        }
        SystemPrimitivePayload::OpenSigningDispute {
            key_slot,
            bundle_id,
            slot_idx,
            signer_set,
            tbs_der,
            w1_encoded,
            nonce_commitments,
            signed_bundles,
        } => {
            sha3::Digest::update(&mut h, [0x1E]);
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
            sha3::Digest::update(&mut h, bundle_id.to_be_bytes());
            sha3::Digest::update(&mut h, slot_idx.to_be_bytes());
            sha3::Digest::update(&mut h, (signer_set.len() as u64).to_be_bytes());
            for id in signer_set {
                sha3::Digest::update(&mut h, id.to_be_bytes());
            }
            hash_bytes(&mut h, tbs_der);
            hash_bytes(&mut h, w1_encoded);
            sha3::Digest::update(&mut h, (nonce_commitments.len() as u64).to_be_bytes());
            for (id, com) in nonce_commitments {
                sha3::Digest::update(&mut h, id.to_be_bytes());
                sha3::Digest::update(&mut h, &**com);
            }
            sha3::Digest::update(&mut h, (signed_bundles.len() as u64).to_be_bytes());
            for b in signed_bundles {
                sha3::Digest::update(&mut h, b.canonical_digest());
                hash_bytes(&mut h, &b.replica_cose_sign1);
            }
        }
        SystemPrimitivePayload::RespondSigningDispute {
            key_slot,
            bundle_id,
            slot_idx,
            node_id,
            pairwise_opening,
            sign_dispute_proof,
        } => {
            sha3::Digest::update(&mut h, [0x1F]);
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
            sha3::Digest::update(&mut h, bundle_id.to_be_bytes());
            sha3::Digest::update(&mut h, slot_idx.to_be_bytes());
            sha3::Digest::update(&mut h, node_id.to_be_bytes());
            sha3::Digest::update(&mut h, pairwise_opening.canonical_digest());
            hash_bytes(&mut h, &pairwise_opening.replica_cose_sign1);
            hash_bytes(&mut h, sign_dispute_proof);
        }
        SystemPrimitivePayload::FinalizeSigningDispute {
            key_slot,
            bundle_id,
            slot_idx,
        } => {
            sha3::Digest::update(&mut h, [0x20]);
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
            sha3::Digest::update(&mut h, bundle_id.to_be_bytes());
            sha3::Digest::update(&mut h, slot_idx.to_be_bytes());
        }
        SystemPrimitivePayload::SubmitBeaconSeed {
            beacon_round,
            ciphertext,
        } => {
            sha3::Digest::update(&mut h, [0x24]);
            sha3::Digest::update(&mut h, beacon_round.to_be_bytes());
            sha3::Digest::update(&mut h, *ciphertext.beacon_digest());
        }
        SystemPrimitivePayload::ReplenishTkdPerturbationPool {
            epoch,
            new_capacity,
            new_share_commitments,
            votes,
        } => {
            sha3::Digest::update(&mut h, [0x25]);
            sha3::Digest::update(&mut h, epoch.to_be_bytes());
            sha3::Digest::update(&mut h, new_capacity.to_be_bytes());
            sha3::Digest::update(&mut h, (new_share_commitments.len() as u32).to_be_bytes());
            for (&nid, com) in new_share_commitments {
                sha3::Digest::update(&mut h, nid.to_be_bytes());
                sha3::Digest::update(&mut h, &**com);
            }
            sha3::Digest::update(&mut h, (votes.len() as u32).to_be_bytes());
            for (&nid, sig) in votes {
                sha3::Digest::update(&mut h, nid.to_be_bytes());
                hash_bytes(&mut h, sig);
            }
        }
        SystemPrimitivePayload::ChallengeDeliveredTkd { delivery_anchor } => {
            sha3::Digest::update(&mut h, [0x26]);
            sha3::Digest::update(&mut h, &**delivery_anchor);
        }
        SystemPrimitivePayload::SubmitTkdDisputeProof {
            delivery_anchor,
            share_input,
            contribution,
        } => {
            sha3::Digest::update(&mut h, [0x27]);
            sha3::Digest::update(&mut h, &**delivery_anchor);
            sha3::Digest::update(
                &mut h,
                hash_ordered_threshold_value("TkdShareInput", share_input),
            );
            hash_ordered_cbor(&mut h, contribution);
        }
        SystemPrimitivePayload::FinalizeTkdChallenge {
            delivery_anchor,
            refund_proof,
        } => {
            sha3::Digest::update(&mut h, [0x28]);
            sha3::Digest::update(&mut h, &**delivery_anchor);
            if let Some(rp) = refund_proof {
                sha3::Digest::update(&mut h, [1u8]);
                hash_ordered_cbor(&mut h, rp);
            } else {
                sha3::Digest::update(&mut h, [0u8]);
            }
        }
        SystemPrimitivePayload::DeriveTkdByKey {
            master_key_id,
            scope,
            sub_identity,
            transport,
            app_read_deps,
        } => {
            sha3::Digest::update(&mut h, [0x2a]);
            hash_ordered_cbor(&mut h, &(master_key_id, scope, sub_identity, transport));
            if !app_read_deps.is_empty() {
                hash_ordered_cbor(&mut h, app_read_deps);
            }
        }
        SystemPrimitivePayload::AnchorTimestampDigest { digest } => {
            sha3::Digest::update(&mut h, [0x29]);
            sha3::Digest::update(&mut h, &**digest);
        }
        SystemPrimitivePayload::RegisterTkdTransportKey { tpk, periods } => {
            sha3::Digest::update(&mut h, [0x32]);
            hash_tpk(&mut h, tpk);
            sha3::Digest::update(&mut h, [*periods]);
        }
        SystemPrimitivePayload::ReserveTkdUse {
            master_key_id,
            from_recovery,
            periods,
        } => {
            sha3::Digest::update(&mut h, [0x33]);
            sha3::Digest::update(&mut h, &**master_key_id);
            sha3::Digest::update(&mut h, [u8::from(*from_recovery), *periods]);
        }
        SystemPrimitivePayload::SetInlinePqAuthAnchor { inline_anchor } => {
            sha3::Digest::update(&mut h, [0x34]);
            hash_ordered_cbor(&mut h, inline_anchor);
        }
        SystemPrimitivePayload::BatchRegisterAccounts { reg_items, .. } => {
            hash_batch_registrations(&mut h, reg_items);
        }
        SystemPrimitivePayload::SetValidatorCommission { commission_bps } => {
            sha3::Digest::update(&mut h, [0x36]);
            sha3::Digest::update(&mut h, commission_bps.to_be_bytes());
        }
        SystemPrimitivePayload::ActivateAccount {
            act_cred,
            act_derivation_nonce,
            act_pq_lock,
            act_gas_amount,
            act_max_burn_urta,
        } => {
            sha3::Digest::update(&mut h, [0x37]);
            hash_str(&mut h, &act_cred.cred_id);
            sha3::Digest::update(&mut h, (act_cred.alg as i32).to_be_bytes());
            hash_bytes(&mut h, &act_cred.public_key_bytes);
            sha3::Digest::update(&mut h, act_derivation_nonce.to_be_bytes());
            sha3::Digest::update(&mut h, [u8::from(*act_pq_lock)]);
            sha3::Digest::update(&mut h, act_gas_amount.to_be_bytes());
            sha3::Digest::update(&mut h, act_max_burn_urta.to_be_bytes());
            if let Some(rp) = act_cred.webauthn_rp_id_sha256 {
                sha3::Digest::update(&mut h, *rp);
            }
        }
    }
    sha3::Digest::finalize(h).into()
}

const PASSKEY_COSE49_CTX: &[u8] = b"webauthn-cose-49-mldsa65-rfc9964";

struct PasskeyMlDsaSigner<'a> {
    kid: &'a [u8],
    sk: &'a ml_dsa_65::PrivateKey,
}

impl cose2::Signer for PasskeyMlDsaSigner<'_> {
    fn alg(&self) -> Option<CoseLabel> {
        Some(cose_iana::AlgorithmML_DSA_65.into())
    }
    fn kid(&self) -> Option<&[u8]> {
        Some(self.kid)
    }
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, CoseError> {
        self.sk
            .try_sign(data, PASSKEY_COSE49_CTX)
            .map(|s| s.to_vec())
            .map_err(|_| CoseError::custom("COSE -49 ML-DSA-65 sign failed"))
    }
}

struct PasskeyMlDsaDeterministicSigner<'a> {
    kid: &'a [u8],
    sk: &'a ml_dsa_65::PrivateKey,
}

impl cose2::Signer for PasskeyMlDsaDeterministicSigner<'_> {
    fn alg(&self) -> Option<CoseLabel> {
        Some(cose_iana::AlgorithmML_DSA_65.into())
    }
    fn kid(&self) -> Option<&[u8]> {
        Some(self.kid)
    }
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, CoseError> {
        self.sk
            .try_sign_with_seed(&[0u8; 32], data, PASSKEY_COSE49_CTX)
            .map(|s| s.to_vec())
            .map_err(|_| CoseError::custom("COSE -49 deterministic ML-DSA-65 sign failed"))
    }
}

struct PasskeyMlDsaVerifier<'a> {
    pk: &'a ml_dsa_65::PublicKey,
}

impl cose2::Verifier for PasskeyMlDsaVerifier<'_> {
    fn alg(&self) -> Option<CoseLabel> {
        Some(cose_iana::AlgorithmML_DSA_65.into())
    }
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CoseError> {
        let sig_arr: [u8; SIG_BYTES] = signature
            .try_into()
            .map_err(|_| CoseError::verify("bad ML-DSA-65 COSE sig length"))?;
        if self.pk.verify(data, &sig_arr, PASSKEY_COSE49_CTX) {
            Ok(())
        } else {
            Err(CoseError::verify("COSE -49 ML-DSA-65 Passkey signature invalid"))
        }
    }
}

struct PasskeyEs256Signer<'a> {
    kid: &'a [u8],
    sk: &'a P256SigningKey,
}

impl cose2::Signer for PasskeyEs256Signer<'_> {
    fn alg(&self) -> Option<CoseLabel> {
        Some(cose_iana::AlgorithmES256.into())
    }
    fn kid(&self) -> Option<&[u8]> {
        Some(self.kid)
    }
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, CoseError> {
        let sig: P256Signature = self.sk.sign(data);
        // RFC 9053 §2.1: ES256 COSE signatures are 64-byte raw `(r || s)` fixed width
        Ok(sig.to_bytes().to_vec())
    }
}

struct PasskeyEs256Verifier<'a> {
    vk: &'a P256VerifyingKey,
}

impl cose2::Verifier for PasskeyEs256Verifier<'_> {
    fn alg(&self) -> Option<CoseLabel> {
        Some(cose_iana::AlgorithmES256.into())
    }
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CoseError> {
        let sig = P256Signature::from_slice(signature)
            .map_err(|_| CoseError::verify("bad 64-byte RFC 9053 ES256 signature"))?;
        self.vk
            .verify(data, &sig)
            .map_err(|_| CoseError::verify("COSE -7 ES256 (NIST P-256) Passkey signature invalid"))
    }
}

fn tx_cose_aad(chain_id: &str, sender: &AccountId, nonce: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48 + chain_id.len());
    aad.extend_from_slice(b"RTA-COSE-TX-V5|");
    aad.extend_from_slice(&(chain_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(chain_id.as_bytes());
    aad.extend_from_slice(sender.as_bytes());
    aad.extend_from_slice(&nonce.to_be_bytes());
    aad
}

/// Canonical digest signed by the newly registered account's initial private key as its
/// mandatory RFC 9052 `COSE_Sign1` Proof-of-Possession (`RegisterAccount::initial_pop`).
pub fn account_registration_pop_digest(
    chain_id: &str,
    new_account_id: AccountId,
    derivation_nonce: u128,
    cred_id: &str,
    pq_lock: bool,
) -> [u8; 32] {
    account_registration_item_pop_digest(
        chain_id,
        new_account_id,
        derivation_nonce,
        cred_id,
        pq_lock,
        0,
        None,
    )
}

/// Extended registration PoP digest committing optional `initial_received_gas` and
/// `inline_pq_auth_anchor` (`RFC-005` §5.3). Bit-identical to [`account_registration_pop_digest`]
/// when `initial_received_gas == 0 && inline_pq_auth_anchor.is_none()`.
pub fn account_registration_item_pop_digest(
    chain_id: &str,
    new_account_id: AccountId,
    derivation_nonce: u128,
    cred_id: &str,
    pq_lock: bool,
    initial_received_gas: u64,
    inline_pq_auth_anchor: Option<&crate::records::InlinePqAuthAnchor>,
) -> [u8; 32] {
    let mut h = <Sha3_256 as sha3::Digest>::new();
    sha3::Digest::update(&mut h, b"RTA-ACCOUNT-POP-V5|");
    hash_str(&mut h, chain_id);
    sha3::Digest::update(&mut h, new_account_id.as_bytes());
    sha3::Digest::update(&mut h, derivation_nonce.to_be_bytes());
    hash_str(&mut h, cred_id);
    sha3::Digest::update(&mut h, [u8::from(pq_lock)]);
    if initial_received_gas != 0 || inline_pq_auth_anchor.is_some() {
        sha3::Digest::update(&mut h, b"|RFC005-EXT|");
        sha3::Digest::update(&mut h, initial_received_gas.to_be_bytes());
        match inline_pq_auth_anchor {
            Some(anchor) => {
                sha3::Digest::update(&mut h, [1u8]);
                hash_ordered_cbor(&mut h, anchor);
            }
            None => sha3::Digest::update(&mut h, [0u8]),
        }
    }
    sha3::Digest::finalize(h).into()
}

fn account_pop_cose_aad(
    chain_id: &str,
    new_account_id: AccountId,
    derivation_nonce: u128,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + chain_id.len());
    aad.extend_from_slice(b"RTA-COSE-POP-V5|");
    aad.extend_from_slice(&(chain_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(chain_id.as_bytes());
    aad.extend_from_slice(new_account_id.as_bytes());
    aad.extend_from_slice(&derivation_nonce.to_be_bytes());
    aad
}

/// Signs the mandatory `COSE_Sign1` Proof-of-Possession envelope required by `RegisterAccount`.
#[inline(never)]
pub fn sign_account_registration_pop(
    chain_id: &str,
    new_account_id: AccountId,
    derivation_nonce: u128,
    cred_id: &str,
    pq_lock: bool,
    mldsa_sk: Option<&ml_dsa_65::PrivateKey>,
    p256_sk: Option<&P256SigningKey>,
) -> Vec<u8> {
    let digest = account_registration_pop_digest(
        chain_id,
        new_account_id,
        derivation_nonce,
        cred_id,
        pq_lock,
    );
    let aad = account_pop_cose_aad(chain_id, new_account_id, derivation_nonce);
    let mut msg = Sign1Message::new(Some(digest.to_vec()));
    if let Some(sk) = mldsa_sk {
        let signer = PasskeyMlDsaSigner {
            kid: cred_id.as_bytes(),
            sk,
        };
        msg.sign_and_encode(&signer, Some(&aad))
            .expect("encode COSE_Sign1 PoP (-49)")
    } else if let Some(sk) = p256_sk {
        let signer = PasskeyEs256Signer {
            kid: cred_id.as_bytes(),
            sk,
        };
        msg.sign_and_encode(&signer, Some(&aad))
            .expect("encode COSE_Sign1 PoP (-7)")
    } else {
        panic!("sign_account_registration_pop requires mldsa_sk or p256_sk");
    }
}

/// Verifies the mandatory `COSE_Sign1` Proof-of-Possession envelope for `RegisterAccount`.
#[inline(never)]
pub fn verify_account_registration_pop(
    chain_id: &str,
    new_account_id: AccountId,
    derivation_nonce: u128,
    cred: &PasskeyCredential,
    pq_lock: bool,
    pop_sig: &[u8],
) -> Result<(), String> {
    verify_registration_at(
        chain_id,
        new_account_id,
        derivation_nonce,
        cred,
        pq_lock,
        pop_sig,
        None,
    )
}

/// Signs the mandatory `COSE_Sign1` Proof-of-Possession envelope for a [`AccountRegistrationItem`].
#[inline(never)]
pub fn sign_account_registration_item_pop(
    chain_id: &str,
    item: &AccountRegistrationItem,
    mldsa_sk: Option<&ml_dsa_65::PrivateKey>,
    p256_sk: Option<&P256SigningKey>,
) -> Vec<u8> {
    let digest = account_registration_item_pop_digest(
        chain_id,
        item.new_account_id,
        item.derivation_nonce,
        &item.initial_cred.cred_id,
        item.pq_lock,
        item.initial_received_gas,
        item.inline_pq_auth_anchor.as_ref(),
    );
    let aad = account_pop_cose_aad(chain_id, item.new_account_id, item.derivation_nonce);
    let mut msg = Sign1Message::new(Some(digest.to_vec()));
    if let Some(sk) = mldsa_sk {
        let signer = PasskeyMlDsaSigner {
            kid: item.initial_cred.cred_id.as_bytes(),
            sk,
        };
        msg.sign_and_encode(&signer, Some(&aad))
            .expect("encode COSE_Sign1 PoP (-49)")
    } else if let Some(sk) = p256_sk {
        let signer = PasskeyEs256Signer {
            kid: item.initial_cred.cred_id.as_bytes(),
            sk,
        };
        msg.sign_and_encode(&signer, Some(&aad))
            .expect("encode COSE_Sign1 PoP (-7)")
    } else {
        panic!("sign_account_registration_item_pop requires mldsa_sk or p256_sk");
    }
}

pub(super) fn verify_registration_at(
    chain_id: &str,
    new_account_id: AccountId,
    derivation_nonce: u128,
    cred: &PasskeyCredential,
    pq_lock: bool,
    pop_sig: &[u8],
    q4: Option<crate::records::Q4Schedule>,
) -> Result<(), String> {
    verify_registration_item_at(
        chain_id,
        new_account_id,
        derivation_nonce,
        cred,
        pq_lock,
        0,
        None,
        pop_sig,
        q4,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_registration_item_at(
    chain_id: &str,
    new_account_id: AccountId,
    derivation_nonce: u128,
    cred: &PasskeyCredential,
    pq_lock: bool,
    initial_received_gas: u64,
    inline_pq_auth_anchor: Option<&crate::records::InlinePqAuthAnchor>,
    pop_sig: &[u8],
    q4: Option<crate::records::Q4Schedule>,
) -> Result<(), String> {
    if pop_sig.is_empty() {
        return Err("INVALID_ACCOUNT_POP: missing mandatory COSE_Sign1 Proof-of-Possession".into());
    }
    let digest = account_registration_item_pop_digest(
        chain_id,
        new_account_id,
        derivation_nonce,
        &cred.cred_id,
        pq_lock,
        initial_received_gas,
        inline_pq_auth_anchor,
    );
    if cred.webauthn_rp_id_sha256.is_some() {
        return cred.verify_assertion(q4, crate::records::REGISTER_CONTEXT, &digest, 0, pop_sig);
    }
    let aad = account_pop_cose_aad(chain_id, new_account_id, derivation_nonce);
    let verified_msg = match cred.alg {
        CosePasskeyAlg::HybridBiometricPq => return Err("missing WebAuthn RP".into()),
        CosePasskeyAlg::MlDsa65PostQuantum => {
            let pk_arr: [u8; PK_BYTES] = cred
                .public_key_bytes
                .as_ref()
                .try_into()
                .map_err(|_| "bad ML-DSA-65 Passkey PK length (expected 1952 B)")?;
            let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr).map_err(|_| "bad PK")?;
            let verifier = PasskeyMlDsaVerifier { pk: &pk };
            Sign1Message::verify_and_decode(&verifier, pop_sig, Some(&aad))
                .map_err(|e| format!("INVALID_ACCOUNT_POP: COSE_Sign1 (-49 ML-DSA-65) failed: {}", e))?
        }
        CosePasskeyAlg::Es256Classical => {
            let vk = P256VerifyingKey::from_sec1_bytes(&cred.public_key_bytes)
                .map_err(|_| "bad NIST P-256 SEC1 Passkey public key")?;
            let verifier = PasskeyEs256Verifier { vk: &vk };
            Sign1Message::verify_and_decode(&verifier, pop_sig, Some(&aad))
                .map_err(|e| format!("INVALID_ACCOUNT_POP: COSE_Sign1 (-7 ES256) failed: {}", e))?
        }
    };
    if verified_msg.payload.as_deref() != Some(digest.as_slice()) {
        return Err("INVALID_ACCOUNT_POP: COSE_Sign1 payload digest mismatch".into());
    }
    Ok(())
}

/// Deterministic FIPS 204 (`rnd = 0^32`, `COSE -49 ML-DSA-65`) variant of [`sign_passkey_tx`]
/// for single-seed deterministic consensus simulations. Production callers should use hedged
/// [`sign_passkey_tx`].
#[inline(never)]
pub fn sign_passkey_tx_deterministic(
    chain_id: &str,
    sender: AccountId,
    cred_id: &str,
    nonce: u64,
    payload: SystemPrimitivePayload,
    mldsa_sk: &ml_dsa_65::PrivateKey,
) -> SignedPasskeyTx {
    let mut tx = SignedPasskeyTx {
        chain_id: chain_id.to_string(),
        sender,
        cred_id: cred_id.to_string(),
        nonce,
        payload,
        record_witness: None,
        signature: ByteBuf::new(),
    };
    let digest = tx.signing_digest();
    let aad = tx_cose_aad(&tx.chain_id, &tx.sender, tx.nonce);
    let mut msg = Sign1Message::new(Some(digest.to_vec()));
    let signer = PasskeyMlDsaDeterministicSigner {
        kid: cred_id.as_bytes(),
        sk: mldsa_sk,
    };
    tx.signature = ByteBuf::from(
        msg.sign_and_encode(&signer, Some(&aad))
            .expect("COSE_Sign1 deterministic ML-DSA-65 signing"),
    );
    tx
}

/// Signs a transaction into a standards-compliant **RFC 9052 `COSE_Sign1`** byte envelope
/// (`cose2::Sign1Message`) using either real **`COSE -49 (ML-DSA-65, RFC 9964)`** or real
/// **`COSE -7 (ES256 / NIST P-256 ECDSA, RFC 9053)`** bound to `DEFAULT_CHAIN_ID`.
pub fn sign_passkey_tx(
    sender: AccountId,
    cred_id: &str,
    nonce: u64,
    payload: SystemPrimitivePayload,
    mldsa_sk: Option<&ml_dsa_65::PrivateKey>,
    p256_sk: Option<&P256SigningKey>,
) -> SignedPasskeyTx {
    sign_passkey_tx_for_chain(
        DEFAULT_CHAIN_ID,
        sender,
        cred_id,
        nonce,
        payload,
        mldsa_sk,
        p256_sk,
    )
}

/// Signs a `COSE_Sign1` Passkey transaction explicitly bound to `chain_id`.
pub fn sign_passkey_tx_for_chain(
    chain_id: &str,
    sender: AccountId,
    cred_id: &str,
    nonce: u64,
    payload: SystemPrimitivePayload,
    mldsa_sk: Option<&ml_dsa_65::PrivateKey>,
    p256_sk: Option<&P256SigningKey>,
) -> SignedPasskeyTx {
    let mut tx = SignedPasskeyTx {
        chain_id: chain_id.to_string(),
        sender,
        cred_id: cred_id.to_string(),
        nonce,
        payload,
        record_witness: None,
        signature: ByteBuf::new(),
    };
    let digest = tx.signing_digest();
    let aad = tx_cose_aad(&tx.chain_id, &tx.sender, tx.nonce);
    let mut msg = Sign1Message::new(Some(digest.to_vec()));
    if let Some(sk) = mldsa_sk {
        let signer = PasskeyMlDsaSigner {
            kid: cred_id.as_bytes(),
            sk,
        };
        tx.signature = ByteBuf::from(
            msg.sign_and_encode(&signer, Some(&aad))
                .expect("encode COSE_Sign1 (-49)"),
        );
    } else if let Some(sk) = p256_sk {
        let signer = PasskeyEs256Signer {
            kid: cred_id.as_bytes(),
            sk,
        };
        tx.signature = ByteBuf::from(
            msg.sign_and_encode(&signer, Some(&aad))
                .expect("encode COSE_Sign1 (-7)"),
        );
    }
    tx
}

/// Pre-verified transaction signature token produced outside the consensus lock (`ChainAuthSnapshot`)
/// and consumed by Stage-1 block execution (`verify_passkey_auth_stage1`) so already-verified
/// `MicroBatch` / RPC transactions pay zero redundant `ML-DSA-65` signature verifications.
///
/// Only admission can construct a token. The transaction ID does not cover the outer signature,
/// and the same key epoch in two snapshots need not refer to the same credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreverifiedTxAuth {
    tx_digest: [u8; 32],
    signature_digest: [u8; 32],
    credential_digest: [u8; 32],
    key_epoch: u64,
    alg: CosePasskeyAlg,
    q4: Option<crate::records::Q4Schedule>,
    record_witness: Option<Arc<crate::records::PreverifiedRecordWitness>>,
}

impl PreverifiedTxAuth {
    pub fn tx_digest(&self) -> Hash256 {
        self.tx_digest
    }
}

fn credential_digest(cred: &PasskeyCredential) -> Hash256 {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update((cred.alg as i32).to_be_bytes());
    h.update((cred.public_key_bytes.len() as u64).to_be_bytes());
    h.update(&cred.public_key_bytes);
    if let Some(rp) = cred.webauthn_rp_id_sha256 {
        h.update(*rp);
    }
    h.finalize().into()
}

fn tx_signature_digest(tx: &SignedPasskeyTx) -> [u8; 32] {
    <sha2::Sha256 as sha2::Digest>::digest(tx.signature.as_slice()).into()
}

const MLDSA_PK_CACHE_SHARDS: usize = 256;
const MLDSA_PK_CACHE_PER_SHARD: usize = 16;

type MlDsaPkShard =
    std::sync::RwLock<Vec<(u64, Box<[u8; PK_BYTES]>, Arc<ml_dsa_65::PublicKey>)>>;

/// 256-shard (`4,096`-slot) bounded cache of parsed FIPS 204 `ML-DSA-65` public keys
/// (`tr = SHAKE256(pk)` + expanded NTT matrices), using an inline 64-bit tag to skip
/// non-matching entries without dereferencing `Box<[u8; 1952]>` (`Task 3.1`).
pub(crate) fn cached_ml_dsa_65_pk(raw: &[u8]) -> Result<Arc<ml_dsa_65::PublicKey>, &'static str> {
    static CACHE: std::sync::OnceLock<Box<[MlDsaPkShard]>> = std::sync::OnceLock::new();
    let pk_arr: &[u8; PK_BYTES] = raw
        .try_into()
        .map_err(|_| "bad ML-DSA-65 Passkey PK length (expected 1952 B)")?;
    let shards = CACHE.get_or_init(|| {
        (0..MLDSA_PK_CACHE_SHARDS)
            .map(|_| std::sync::RwLock::new(Vec::with_capacity(MLDSA_PK_CACHE_PER_SHARD)))
            .collect::<Vec<_>>()
            .into_boxed_slice()
    });
    let shard_idx = (u64::from_le_bytes(pk_arr[0..8].try_into().unwrap()) as usize)
        & (MLDSA_PK_CACHE_SHARDS - 1);
    let tag = u64::from_le_bytes(pk_arr[8..16].try_into().unwrap());
    let shard = &shards[shard_idx];
    if let Ok(guard) = shard.read() {
        for (t, k, parsed) in guard.iter() {
            if *t == tag && k.as_slice() == pk_arr {
                return Ok(Arc::clone(parsed));
            }
        }
    }
    let parsed = Arc::new(ml_dsa_65::PublicKey::try_from_bytes(*pk_arr).map_err(|_| "bad PK")?);
    if let Ok(mut guard) = shard.write() {
        if !guard.iter().any(|(t, k, _)| *t == tag && k.as_slice() == pk_arr) {
            if guard.len() >= MLDSA_PK_CACHE_PER_SHARD {
                guard.remove(0);
            }
            guard.push((tag, Box::new(*pk_arr), Arc::clone(&parsed)));
        }
    }
    Ok(parsed)
}

/// Maximum non-staker hot accounts kept in `ChainAuthSnapshot`'s lock-free `rpds` ring when
/// `Chain` runs in QMDB paged mode (`RFC-005` §4.4, `~35 MiB` hard ceiling).
pub const MAX_HOT_AUTH_PAGED_ACCOUNTS: usize = 16_384;
/// Byte ceiling (`64 MiB`) for cold accounts seeded on demand from QMDB during RPC / `MicroBatch`
/// lock-free admission.
pub const DEFAULT_COLD_AUTH_SEED_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Persistent, lock-free, byte-bounded cold account cache shared across `ChainAuthSnapshot`
/// generations via structural sharing (`O(1)` clone, `O(|delta| log N)` incremental update, `F-03`).
///
/// Old snapshots remain 100% immutable when `updated_with_delta` produces a child snapshot, and
/// late `seed_cold_accounts` writes on an older snapshot stay isolated in that snapshot's own
/// `cold_seeded_accounts` buffer without leaking across heights.
#[derive(Clone, Debug)]
struct PersistentColdAuthBase {
    max_bytes: usize,
    used_bytes: usize,
    next_seq: u64,
    entries: rpds::RedBlackTreeMapSync<AccountId, (u64, usize, Option<Arc<PasskeyAccountState>>)>,
    order: rpds::RedBlackTreeMapSync<u64, AccountId>,
}

impl PersistentColdAuthBase {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            used_bytes: 0,
            next_seq: 0,
            entries: rpds::RedBlackTreeMapSync::new_sync(),
            order: rpds::RedBlackTreeMapSync::new_sync(),
        }
    }

    #[inline]
    fn get(&self, id: &AccountId) -> Option<&Option<Arc<PasskeyAccountState>>> {
        self.entries.get(id).map(|(_, _, opt)| opt)
    }

    fn remove(&mut self, id: &AccountId) {
        if let Some(&(old_seq, old_cost, _)) = self.entries.get(id) {
            self.order.remove_mut(&old_seq);
            self.entries.remove_mut(id);
            self.used_bytes = self.used_bytes.saturating_sub(old_cost);
        }
    }

    fn put(&mut self, id: AccountId, opt: Option<Arc<PasskeyAccountState>>) {
        let cost = opt
            .as_deref()
            .map_or(96, |a| paged_cache::account_cache_row_bytes(a).saturating_add(96));
        if self.max_bytes == 0 || cost > self.max_bytes {
            self.remove(&id);
            return;
        }
        self.remove(&id);
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        self.entries.insert_mut(id, (seq, cost, opt));
        self.order.insert_mut(seq, id);
        self.used_bytes = self.used_bytes.saturating_add(cost);
        while self.used_bytes > self.max_bytes {
            let Some((&oldest_seq, &oldest_id)) = self.order.first() else {
                break;
            };
            self.order.remove_mut(&oldest_seq);
            if let Some(&(_, c, _)) = self.entries.get(&oldest_id) {
                self.entries.remove_mut(&oldest_id);
                self.used_bytes = self.used_bytes.saturating_sub(c);
            }
        }
    }
}

#[derive(Debug)]
struct ColdAuthCache {
    /// Per-snapshot cold accounts seeded on demand at `self.height` (folded into the next
    /// snapshot's `PersistentColdAuthBase` during `updated_with_delta`).
    rows: paged_cache::BoundedRowCache<AccountId, Option<Arc<PasskeyAccountState>>>,
}

/// Lock-free immutable account-credential & `dACME` snapshot backed by persistent
/// [`rpds::RedBlackTreeMapSync`] (`RFC-004` §5.3 & `RFC-005` §4.4).
///
/// Updated incrementally in `O(|StateDelta.accounts| log A)` on block finalization so RPC worker
/// threads and `MicroBatchActor` verify `ML-DSA-65`, `ES256`, `RegisterAccount` PoP, and `dACME`
/// replica attestations completely outside `Mutex<ConsensusState>`.
#[derive(Clone, Debug)]
pub struct ChainAuthSnapshot {
    reveals: crate::records::RevealIndex,
    ica_ski: [u8; 20],
    live_certs: rpds::RedBlackTreeMapSync<Hash256, AccountId>,
    /// Present only in full-RAM mode; `None` in paged QMDB mode so `ChainAuthSnapshot` never holds
    /// an unbounded `O(N_apps)` key set in memory.
    live_app_keys: Option<rpds::RedBlackTreeSetSync<Hash256>>,
    pub chain_id: String,
    pub height: u64,
    pub last_block_timestamp_ms: u64,
    records: Option<crate::records::RecordsEconomics>,
    is_paged: bool,
    accounts: rpds::RedBlackTreeMapSync<AccountId, Arc<PasskeyAccountState>>,
    hot_paged_order: Arc<VecDeque<AccountId>>,
    cold_base: Option<PersistentColdAuthBase>,
    cold_seeded_accounts: Option<Arc<std::sync::RwLock<ColdAuthCache>>>,
    dacme_attestor_pks: Arc<BTreeMap<NodeId, [u8; PK_BYTES]>>,
}

impl ChainAuthSnapshot {
    pub fn from_chain(chain: &Chain) -> Self {
        let is_paged = chain.is_paged_mode();
        let mut accounts = rpds::RedBlackTreeMapSync::new_sync();
        for (id, acct) in chain.accounts.iter() {
            if !is_paged || is_resident_core_account(acct) {
                accounts.insert_mut(*id, Arc::new(acct.clone()));
            }
        }
        let mut hot_order = VecDeque::new();
        let (cold_base, cold_seeded_accounts) = if let Some(ref pc) = chain.paged_cache {
            let mut base = PersistentColdAuthBase::new(DEFAULT_COLD_AUTH_SEED_CACHE_BYTES);
            for (&id, acct_opt) in pc.account_cache.iter() {
                if let Some(acct) = acct_opt {
                    if hot_order.len() < MAX_HOT_AUTH_PAGED_ACCOUNTS
                        && !accounts.contains_key(&id)
                    {
                        accounts.insert_mut(id, Arc::new(acct.clone()));
                        hot_order.push_back(id);
                    } else {
                        base.put(id, Some(Arc::new(acct.clone())));
                    }
                }
            }
            (
                Some(base),
                Some(Arc::new(std::sync::RwLock::new(ColdAuthCache {
                    rows: paged_cache::BoundedRowCache::new(DEFAULT_COLD_AUTH_SEED_CACHE_BYTES),
                }))),
            )
        } else {
            (None, None)
        };
        let mut live_certs = rpds::RedBlackTreeMapSync::new_sync();
        for (serial, owner) in chain.cert_owners.iter() {
            let smt_key = crate::mtc_plants::leaf_or_mtc_cert_smt_key(
                &chain.ica_ski,
                RTA_DEFAULT_PEN,
                serial,
            );
            if chain
                .cert_registry
                .records
                .get(&smt_key)
                .is_some_and(|r| r.status == crate::mtc_plants::CertLifecycleStatus::Active)
            {
                live_certs.insert_mut(smt_key, *owner);
            }
        }
        let mut reveals = crate::records::RevealIndex::default();
        let live_app_keys = if let Some(ref pc) = chain.paged_cache {
            if chain.records.is_some_and(|q| q.g3.is_some()) {
                reveals.apply(
                    chain.last_block_timestamp_ms,
                    pc.active_sealed_proposals
                        .iter()
                        .chain(pc.active_sealed_ballots.iter())
                        .map(|(k, v)| (k, Some(v))),
                    chain
                        .beacon_entries
                        .iter()
                        .chain(pc.active_sealed_timelocks.iter())
                        .map(|(k, v)| (k, Some(v))),
                );
            }
            None
        } else {
            let mut set = rpds::RedBlackTreeSetSync::new_sync();
            for k in chain.app_rows.keys() {
                set.insert_mut(*k);
            }
            if chain.records.is_some_and(|q| q.g3.is_some()) {
                reveals.apply(
                    chain.last_block_timestamp_ms,
                    chain.app_rows.iter().map(|(k, v)| (k, Some(v))),
                    chain.beacon_entries.iter().map(|(k, v)| (k, Some(v))),
                );
            }
            Some(set)
        };
        Self {
            reveals,
            ica_ski: chain.ica_ski,
            live_certs,
            live_app_keys,
            chain_id: chain.chain_id.clone(),
            height: chain.height,
            last_block_timestamp_ms: chain.last_block_timestamp_ms,
            records: chain.records,
            is_paged,
            accounts,
            hot_paged_order: Arc::new(hot_order),
            cold_base,
            cold_seeded_accounts,
            dacme_attestor_pks: Arc::new(chain.dacme_attestor_pks.clone()),
        }
    }

    /// Incrementally produces a new immutable `ChainAuthSnapshot` in `O(|delta.accounts| log A)`
    /// without touching or locking any concurrent reader.
    pub fn updated_with_delta(&self, delta: &StateDelta) -> Self {
        let mut next = self.accounts.clone();
        let mut next_hot_order = if self.is_paged && !delta.accounts.is_empty() {
            (*self.hot_paged_order).clone()
        } else {
            VecDeque::new()
        };
        let mut evicted_hot: Vec<(AccountId, Arc<PasskeyAccountState>)> = Vec::new();
        for (id, opt) in &delta.accounts {
            let was_hot = self.is_paged && next.get(id).is_some_and(|a| !is_resident_core_account(a));
            let now_hot = self.is_paged && opt.as_ref().is_some_and(|a| !is_resident_core_account(a));
            if now_hot && !was_hot {
                if next_hot_order.len() == MAX_HOT_AUTH_PAGED_ACCOUNTS {
                    let evicted = next_hot_order.pop_front().unwrap();
                    if let Some(ev_arc) = next.get(&evicted).cloned() {
                        evicted_hot.push((evicted, ev_arc));
                    }
                    next.remove_mut(&evicted);
                }
                next_hot_order.push_back(*id);
            } else if was_hot && !now_hot {
                next_hot_order.retain(|x| x != id);
            }
            match opt {
                Some(acct) => next.insert_mut(*id, Arc::new(acct.clone())),
                None => { next.remove_mut(id); }
            }
        }
        let mut next_cold_base = self.cold_base.clone();
        if let Some(ref mut base) = next_cold_base {
            // Retain accounts seeded during `self.height` into the next snapshot's persistent
            // lock-free base without mutating `self` (`F-03`).
            if let Some(ref prev_local) = self.cold_seeded_accounts {
                if let Ok(guard) = prev_local.read() {
                    for (&id, opt) in guard.rows.iter() {
                        if !next.contains_key(&id) && !delta.accounts.contains_key(&id) {
                            base.put(id, opt.clone());
                        }
                    }
                }
            }
            for (ev_id, ev_arc) in evicted_hot {
                if !delta.accounts.contains_key(&ev_id) {
                    base.put(ev_id, Some(ev_arc));
                }
            }
            for (id, opt) in &delta.accounts {
                if next.contains_key(id) {
                    base.remove(id);
                } else {
                    base.put(*id, opt.as_ref().map(|a| Arc::new(a.clone())));
                }
            }
        }
        let cold_seeded_accounts = self.is_paged.then(|| {
            Arc::new(std::sync::RwLock::new(ColdAuthCache {
                rows: paged_cache::BoundedRowCache::new(DEFAULT_COLD_AUTH_SEED_CACHE_BYTES),
            }))
        });
        let mut live_certs = self.live_certs.clone();
        for (smt_key, st) in &delta.cert_states {
            if st.record.status == crate::mtc_plants::CertLifecycleStatus::Active {
                if let Some(owner) = st.owner {
                    live_certs.insert_mut(*smt_key, owner);
                } else {
                    live_certs.remove_mut(smt_key);
                }
            } else {
                live_certs.remove_mut(smt_key);
            }
        }
        let live_app_keys = self.live_app_keys.as_ref().map(|prev_set| {
            let mut set = prev_set.clone();
            for (k, opt) in &delta.app_rows {
                if opt.is_some() {
                    set.insert_mut(*k);
                } else {
                    set.remove_mut(k);
                }
            }
            set
        });
        let mut reveals = self.reveals.clone();
        if self.records.is_some_and(|q| q.g3.is_some()) {
            reveals.apply(
                delta.global_economics.last_block_timestamp_ms,
                delta.app_rows.iter().map(|(k, v)| (k, v.as_ref())),
                delta.beacon_entries.iter().map(|(k, v)| (k, v.as_ref())),
            );
        }
        let hot_paged_order = if self.is_paged && !delta.accounts.is_empty() {
            Arc::new(next_hot_order)
        } else {
            Arc::clone(&self.hot_paged_order)
        };
        Self {
            reveals,
            ica_ski: self.ica_ski,
            live_certs,
            live_app_keys,
            chain_id: self.chain_id.clone(),
            height: delta.global_economics.height,
            last_block_timestamp_ms: delta.global_economics.last_block_timestamp_ms,
            records: delta.global_economics.records,
            is_paged: self.is_paged,
            accounts: next,
            hot_paged_order,
            cold_base: next_cold_base,
            cold_seeded_accounts,
            dacme_attestor_pks: match &delta.governed_dacme {
                Some(Some(d)) => Arc::new(crate::records::dacme_map(d)),
                _ => Arc::clone(&self.dacme_attestor_pks),
            },
        }
    }

    #[inline]
    pub fn is_paged(&self) -> bool {
        self.is_paged
    }

    #[inline]
    pub fn get_account_arc(&self, id: &AccountId) -> Option<Arc<PasskeyAccountState>> {
        if let Some(a) = self.accounts.get(id) {
            return Some(Arc::clone(a));
        }
        if let Some(opt) = self.cold_base.as_ref().and_then(|b| b.get(id)) {
            return opt.as_ref().cloned();
        }
        let cold = self.cold_seeded_accounts.as_ref()?;
        let guard = cold.read().ok()?;
        guard.rows.peek(id).and_then(|opt| opt.as_ref().cloned())
    }

    #[inline]
    pub fn get_account(&self, id: &AccountId) -> Option<&PasskeyAccountState> {
        self.accounts.get(id).map(Arc::as_ref)
    }

    fn visit_auth_accounts(tx: &SignedPasskeyTx, mut visit: impl FnMut(AccountId)) {
        visit(tx.sender);
        let signers = match &tx.payload {
            SystemPrimitivePayload::Records { request } => {
                if request.rotation_keys().is_some() {
                    if let Ok(owner) = request.target.ns_owner.account() {
                        visit(owner);
                    }
                }
                &request.projection.co_signers
            }
            SystemPrimitivePayload::StageAccountRecovery { recovery } => {
                visit(recovery.target);
                &recovery.projection.co_signers
            }
            _ => return,
        };
        for signer in signers {
            visit(signer.account);
        }
    }

    /// Account rows to fetch from this snapshot's StateDb height before admission.
    pub fn missing_cold_accounts_for_txs(&self, txs: &[SignedPasskeyTx]) -> Vec<AccountId> {
        let Some(cache) = &self.cold_seeded_accounts else {
            return Vec::new();
        };
        let cold = cache.read().ok();
        let mut needed = BTreeSet::new();
        let mut visit = |id| {
            if !self.accounts.contains_key(&id)
                && !self.cold_base.as_ref().is_some_and(|b| b.get(&id).is_some())
                && !cold.as_ref().is_some_and(|c| c.rows.peek(&id).is_some())
            {
                needed.insert(id);
            }
        };
        for tx in txs {
            Self::visit_auth_accounts(tx, &mut visit);
            match &tx.payload {
                SystemPrimitivePayload::RegisterAccount { new_account_id, .. } => {
                    visit(*new_account_id);
                }
                SystemPrimitivePayload::BatchRegisterAccounts { reg_items, .. }
                    if reg_items.len() <= MAX_BATCH_REGISTER_ACCOUNTS =>
                {
                    for item in reg_items {
                        visit(item.new_account_id);
                    }
                }
                _ => {}
            }
        }
        needed.into_iter().collect()
    }

    /// Inserts cold accounts fetched from QMDB at `self.height` into this snapshot's own
    /// bounded admission seed cache (`64 MiB`).
    pub fn seed_cold_accounts(&self, fetched: &[(AccountId, Option<PasskeyAccountState>)]) -> bool {
        let Some(ref cold) = self.cold_seeded_accounts else {
            return false;
        };
        let Ok(mut guard) = cold.write() else {
            return false;
        };
        for (id, opt) in fetched {
            if self.accounts.contains_key(id)
                || self.cold_base.as_ref().is_some_and(|b| b.get(id).is_some())
                || guard.rows.peek(id).is_some()
            {
                continue;
            }
            match opt {
                Some(acct) => {
                    let wlen = paged_cache::account_cache_row_bytes(acct);
                    guard.rows.put(*id, wlen, Some(Arc::new(acct.clone())));
                }
                None => {
                    guard.rows.put(*id, 0, None);
                }
            }
        }
        true
    }

    /// Verifies Passkey `COSE_Sign1` auth, `pq_lock`, bounded pipelined nonce
    /// (`acct.tx_nonce + 1 ..= acct.tx_nonce + MAX_MEMPOOL_NONCE_AHEAD`), `RegisterAccount` PoP,
    /// and any attached `dACME` replica attestation signatures outside the consensus lock.
    pub fn verify_mempool_tx_admission(&self, tx: &SignedPasskeyTx) -> Result<CosePasskeyAlg, String> {
        self.verify_admission(tx).map(|(alg, _, _)| alg)
    }

    fn verify_admission(
        &self,
        tx: &SignedPasskeyTx,
    ) -> Result<
        (
            CosePasskeyAlg,
            Hash256,
            Arc<crate::records::PreverifiedRecordWitness>,
        ),
        String,
    > {
        let acct_arc = self
            .get_account_arc(&tx.sender)
            .ok_or_else(|| "unknown sender PasskeyAccount".to_string())?;
        let acct = acct_arc.as_ref();
        let min_nonce = acct
            .tx_nonce
            .checked_add(1)
            .ok_or("account nonce overflow")?;
        let max_nonce = acct.tx_nonce.saturating_add(MAX_MEMPOOL_NONCE_AHEAD);
        if tx.nonce < min_nonce || tx.nonce > max_nonce {
            return Err(format!(
                "invalid tx nonce: expected in {}..={}, got {}",
                min_nonce, max_nonce, tx.nonce
            ));
        }
        if tx.payload.is_zero_gas() {
            if acct.total_gas() == 0 && tx.nonce != min_nonce {
                return Err(
                    "ZERO_GAS_PIPELINE_DENIED: zero-balance accounts cannot pipeline multiple 0-Gas transactions"
                        .into(),
                );
            }
            if tx.nonce == min_nonce
                || matches!(tx.payload, SystemPrimitivePayload::RevokeCert { .. })
            {
                self.check_zero_gas_target_exists(acct, tx)?;
            }
        }
        let digest = tx.signing_digest();
        let q4 = self
            .records
            .and_then(|q| q.q4_at(self.height.saturating_add(1)));
        let alg = Chain::verify_signature_at(&self.chain_id, acct, tx, &digest, q4)?;
        if let SystemPrimitivePayload::DeriveTkdByKey {
            scope,
            app_read_deps,
            ..
        }
        | SystemPrimitivePayload::DeriveTkdIdentityKey {
            scope,
            app_read_deps,
            ..
        } = &tx.payload
        {
            scope.validate_app_deps(app_read_deps)?;
            if matches!(scope, TkdIdentityScope::AppStateGuarded { .. }) {
                let q = self
                    .records
                    .filter(|q| q.q2_active(self.height.saturating_add(1)))
                    .ok_or("records Q2 inactive")?;
                match &tx.payload {
                    SystemPrimitivePayload::DeriveTkdByKey {
                        transport:
                            crate::pq_tkd::TransportKeyRef::Inline { .. }
                            | crate::pq_tkd::TransportKeyRef::Registered { .. },
                        ..
                    } => {}
                    SystemPrimitivePayload::DeriveTkdIdentityKey {
                        dacme_attestations, ..
                    } if q.q2.is_some_and(|a| a.allow_k0) && dacme_attestations.is_empty() => {}
                    _ => return Err("unsupported application derivation route".into()),
                }
            }
        }
        if let SystemPrimitivePayload::RequestThresholdX509Cert {
            profile,
            shortlived,
            org_claim_ref,
            validity_days_override,
            max_gas,
            ..
        } = &tx.payload
        {
            let days = crate::records::certificate_days(
                *shortlived,
                *validity_days_override,
                org_claim_ref.as_ref(),
                *profile,
            )?;
            let base_gas = crate::records::certificate_gas(days)?;
            if *max_gas < base_gas {
                return Err(format!(
                    "X509_MAX_GAS_BELOW_BASE: max_gas {} < base certificate Gas {}",
                    max_gas, base_gas
                ));
            }
            if org_claim_ref.is_some()
                && !self
                    .records
                    .is_some_and(|q| q.q3_active(self.height.saturating_add(1)))
            {
                return Err("records Q3 inactive".into());
            }
        }
        if let SystemPrimitivePayload::Records { request } = &tx.payload {
            let height = self.height.saturating_add(1);
            if (request.action.requires_q3() || request.target.ns_owner.is_ra())
                && !self.records.is_some_and(|q| q.q3_active(height))
            {
                return Err("records Q3 inactive".into());
            }
            if request.action.requires_q2() && !self.records.is_some_and(|q| q.q2_active(height)) {
                return Err("records Q2 inactive".into());
            }
            let q = self.records.filter(|q| height >= q.activation_height).ok_or("records inactive")?;
            if request.requires_g3() && q.g3_at(height).is_none() {
                return Err("G3 inactive".into());
            }
            self.reveals.check(request, &self.chain_id)?;
            if request.requires_g2() && q.g2_at(height).is_none() {
                return Err("records G2 inactive".into());
            }
            if matches!(request.action, crate::records::RecordAction::GovernanceV1 { .. })
                && !q.g1_active(height)
            {
                return Err("records G1 inactive".into());
            }
            if !q.q1_active(height)
                && (request.action.requires_q1() || request.target.ns_owner.account()? != tx.sender)
            {
                return Err("records Q1 inactive".into());
            }
        }
        let record_tok = Arc::new(self.verify_record_auth(tx, &digest, q4, acct)?);
        match &tx.payload {
            SystemPrimitivePayload::RegisterAccount {
                new_account_id,
                initial_cred,
                derivation_nonce,
                initial_pop,
                pq_lock,
                ..
            } => {
                if self
                    .get_account_arc(new_account_id)
                    .is_some_and(|a| !a.is_unactivated_counterfactual())
                {
                    return Err("ACCOUNT_ID_ALREADY_EXISTS: new_account_id is already registered".into());
                }
                validate_passkey_credential(initial_cred)?;
                verify_user_account_derivation(
                    *new_account_id,
                    initial_cred.alg,
                    &initial_cred.public_key_bytes,
                    *derivation_nonce,
                )
                .map_err(|e| e.to_string())?;
                verify_registration_at(
                    &self.chain_id,
                    *new_account_id,
                    *derivation_nonce,
                    initial_cred,
                    *pq_lock,
                    initial_pop,
                    q4,
                )?;
            }
            SystemPrimitivePayload::SetInlinePqAuthAnchor { inline_anchor } => {
                inline_anchor.validate()?;
            }
            SystemPrimitivePayload::BatchRegisterAccounts {
                reg_items,
                reg_initial_pops,
            } => {
                if !(1..=MAX_BATCH_REGISTER_ACCOUNTS).contains(&reg_items.len())
                    || reg_items.len() != reg_initial_pops.len()
                {
                    return Err("INVALID_BATCH_REGISTER_ACCOUNTS: count out of 1..=32 or PoP count mismatch".into());
                }
                let mut seen_new = BTreeSet::new();
                for (item, pop) in reg_items.iter().zip(reg_initial_pops) {
                    if item.new_account_id == tx.sender || !seen_new.insert(item.new_account_id) {
                        return Err("INVALID_BATCH_REGISTER_ACCOUNTS: duplicate or self new_account_id".into());
                    }
                    if self
                        .get_account_arc(&item.new_account_id)
                        .is_some_and(|a| !a.is_unactivated_counterfactual())
                    {
                        return Err("ACCOUNT_ID_ALREADY_EXISTS: new_account_id is already registered".into());
                    }
                    validate_passkey_credential(&item.initial_cred)?;
                    verify_user_account_derivation(
                        item.new_account_id,
                        item.initial_cred.alg,
                        &item.initial_cred.public_key_bytes,
                        item.derivation_nonce,
                    )
                    .map_err(|e| e.to_string())?;
                    if item.pq_lock && !item.initial_cred.alg.is_pq() {
                        return Err(
                            "cannot enable pq_lock on new account without COSE -49 ML-DSA-65 credential"
                                .into(),
                        );
                    }
                    if let Some(ref anchor) = item.inline_pq_auth_anchor {
                        anchor.validate()?;
                        if !item.pq_lock && !item.initial_cred.alg.is_pq() {
                            return Err("inline_pq_auth_anchor requires PQ credential".into());
                        }
                    }
                    verify_registration_item_at(
                        &self.chain_id,
                        item.new_account_id,
                        item.derivation_nonce,
                        &item.initial_cred,
                        item.pq_lock,
                        item.initial_received_gas,
                        item.inline_pq_auth_anchor.as_ref(),
                        pop,
                        q4,
                    )?;
                }
            }
            SystemPrimitivePayload::DeriveTkdIdentityKey {
                dacme_attestations, ..
            }
            | SystemPrimitivePayload::RequestThresholdX509Cert {
                dacme_attestations, ..
            }
            | SystemPrimitivePayload::RegisterMtcCert {
                dacme_attestations, ..
            } if !dacme_attestations.is_empty() => {
                if dacme_attestations.len() > MAX_DACME_ATTESTATIONS_PER_TX {
                    return Err(format!(
                        "DACME_REJECTED: at most {} attestations per transaction",
                        MAX_DACME_ATTESTATIONS_PER_TX
                    ));
                }
                Chain::validate_dacme_witnesses(
                    &self.dacme_attestor_pks,
                    dacme_attestations,
                )?;
                for att in dacme_attestations {
                    if !att.verify(&self.dacme_attestor_pks[&att.validator_id]) {
                        return Err(format!(
                            "DACME_REJECTED: invalid ML-DSA-65 signature on attestation from validator {}",
                            att.validator_id
                        ));
                    }
                }
            }
            _ => {}
        }
        Ok((alg, digest, record_tok))
    }

    fn check_zero_gas_target_exists(
        &self,
        acct: &PasskeyAccountState,
        tx: &SignedPasskeyTx,
    ) -> Result<(), String> {
        use crate::records::{
            accreditation_ref, app_record_state_key, GovernanceCommand as Gov, ModuleRole,
            RecordAction, SecurityAction, FORMAL_SLOT, STAGED_SLOT,
        };
        match &tx.payload {
            SystemPrimitivePayload::VetoAccountRecovery { recovery_id } => {
                if !acct
                    .pending_recovery()
                    .is_some_and(|r| r.recovery_id == *recovery_id)
                {
                    return Err("ZERO_GAS_TARGET_MISSING: no matching pending recovery".into());
                }
            }
            SystemPrimitivePayload::RevokeCert {
                serial_be,
                reason_code,
                revocation_utc,
            } => {
                if serial_be.is_empty() || serial_be.len() > 32 {
                    return Err("ZERO_GAS_TARGET_MISSING: invalid certificate serial".into());
                }
                validate_subscriber_revocation_reason(*reason_code)?;
                if !revocation_utc.is_empty() && parse_x509_time(revocation_utc).is_none() {
                    return Err(
                        "INVALID_REVOCATION_TIME: revocation_utc must be empty or an RFC 5280 UTCTime/GeneralizedTime (the kernel stamps the block time)"
                            .into(),
                    );
                }
                let smt_key = crate::mtc_plants::leaf_or_mtc_cert_smt_key(
                    &self.ica_ski,
                    RTA_DEFAULT_PEN,
                    serial_be,
                );
                if self.live_certs.get(&smt_key) != Some(&tx.sender) {
                    return Err(
                        "ZERO_GAS_TARGET_MISSING: unknown, unowned or already-revoked certificate"
                            .into(),
                    );
                }
            }
            SystemPrimitivePayload::Records { request } => {
                let Some(ref live_app_keys) = self.live_app_keys else {
                    return Ok(());
                };
                let target_col = request.target.key()?;
                match &request.action {
                    RecordAction::RevokeAppRecord { record_key, .. }
                    | RecordAction::DeleteOrSweepAppRecord { record_key, .. } => {
                        let k = request.target.record_key(FORMAL_SLOT, record_key)?;
                        if !live_app_keys.contains(&target_col)
                            || !live_app_keys.contains(&k)
                        {
                            return Err("ZERO_GAS_TARGET_MISSING: absent formal record".into());
                        }
                    }
                    RecordAction::VetoStagedAppRecord { record_key, .. }
                    | RecordAction::SweepStagedAppRecord { record_key, .. } => {
                        let k = request.target.record_key(STAGED_SLOT, record_key)?;
                        if !live_app_keys.contains(&target_col)
                            || !live_app_keys.contains(&k)
                        {
                            return Err(
                                "ZERO_GAS_TARGET_MISSING: absent staged candidate".into(),
                            );
                        }
                    }
                    RecordAction::DeleteAppCollection => {
                        if !live_app_keys.contains(&target_col) {
                            return Err("ZERO_GAS_TARGET_MISSING: absent record collection".into());
                        }
                    }
                    RecordAction::GovernanceV1 { command } => match command.as_ref() {
                        Gov::UninstallAppModule => {
                            if !live_app_keys.contains(&target_col) {
                                return Err(
                                    "ZERO_GAS_TARGET_MISSING: absent governance module".into(),
                                );
                            }
                        }
                        Gov::VetoOrCancelGovernanceProposal { proposal }
                        | Gov::ReportGovernanceMirrorOutage { proposal, .. } => {
                            let props_slug = if request.target.ns_owner.is_gov() {
                                "proposals".to_owned()
                            } else {
                                let name = request
                                    .target
                                    .collection_slug
                                    .strip_suffix("-config")
                                    .ok_or("invalid governance config slug")?;
                                ModuleRole::Proposals.slug(name)?
                            };
                            let k = app_record_state_key(
                                &request.target.ns_owner,
                                &props_slug,
                                FORMAL_SLOT,
                                &proposal.proposal_id.to_be_bytes(),
                            )?;
                            if !live_app_keys.contains(&target_col)
                                || !live_app_keys.contains(&k)
                            {
                                return Err(
                                    "ZERO_GAS_TARGET_MISSING: absent governance proposal".into(),
                                );
                            }
                        }
                        Gov::PruneGovernanceProposal { proposal_id, .. } => {
                            let props_slug = if request.target.ns_owner.is_gov() {
                                "proposals".to_owned()
                            } else {
                                let name = request
                                    .target
                                    .collection_slug
                                    .strip_suffix("-config")
                                    .ok_or("invalid governance config slug")?;
                                ModuleRole::Proposals.slug(name)?
                            };
                            let k = app_record_state_key(
                                &request.target.ns_owner,
                                &props_slug,
                                FORMAL_SLOT,
                                &proposal_id.to_be_bytes(),
                            )?;
                            if !live_app_keys.contains(&target_col)
                                || !live_app_keys.contains(&k)
                            {
                                return Err(
                                    "ZERO_GAS_TARGET_MISSING: absent governance proposal".into(),
                                );
                            }
                        }
                        Gov::EmergencyRestriction {
                            restriction: SecurityAction::RevokeAuthority { slug, .. },
                        } => {
                            let k = accreditation_ref()
                                .record_key(FORMAL_SLOT, slug.as_bytes())?;
                            if !live_app_keys.contains(&k) {
                                return Err(
                                    "ZERO_GAS_TARGET_MISSING: absent RA accreditation".into(),
                                );
                            }
                        }
                        _ => {}
                    },
                    _ => {}
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn verify_record_auth(
        &self,
        tx: &SignedPasskeyTx,
        digest: &Hash256,
        q4: Option<crate::records::Q4Schedule>,
        sender: &AccountState,
    ) -> Result<crate::records::PreverifiedRecordWitness, String> {
        let mut cold = BTreeMap::new();
        if self.is_paged {
            Self::visit_auth_accounts(tx, |id| {
                if id != tx.sender && !self.accounts.contains_key(&id) {
                    if let Some(row) = self.get_account_arc(&id) {
                        cold.insert(id, row);
                    }
                }
            });
        }
        crate::records::verify_authorization_with_token(tx, digest, q4, |id| {
            if *id == tx.sender {
                Some(sender)
            } else {
                self.get_account(id)
                    .or_else(|| cold.get(id).map(Arc::as_ref))
            }
        })
    }

    /// Cryptographically verifies a transaction's `chain_id`, Passkey `COSE_Sign1` signature,
    /// `pq_lock`, and record co-signer authorization against `self` without enforcing a future
    /// nonce window (used to authenticate recently finalized in-flight duplicates inside a
    /// `MicroBatch` without opening an unsigned stale-nonce bypass).
    pub fn verify_tx_signature_only(&self, tx: &SignedPasskeyTx) -> Result<CosePasskeyAlg, String> {
        let acct_arc = self
            .get_account_arc(&tx.sender)
            .ok_or_else(|| "unknown sender PasskeyAccount".to_string())?;
        let acct = acct_arc.as_ref();
        let digest = tx.signing_digest();
        let q4 = self
            .records
            .and_then(|q| q.q4_at(self.height.saturating_add(1)));
        let alg = Chain::verify_signature_at(&self.chain_id, acct, tx, &digest, q4)?;
        self.verify_record_auth(tx, &digest, q4, acct)?;
        Ok(alg)
    }

    /// Multi-core `Rayon` parallel pre-verification for transaction batches (`RFC-004` §5.3).
    pub fn preverify_tx_batch_parallel(
        &self,
        txs: &[SignedPasskeyTx],
    ) -> Vec<Result<CosePasskeyAlg, String>> {
        if txs.len() < 4 {
            return txs
                .iter()
                .map(|tx| self.verify_mempool_tx_admission(tx))
                .collect();
        }
        txs.par_iter()
            .map(|tx| self.verify_mempool_tx_admission(tx))
            .collect()
    }

    /// Verifies mempool admission and returns a [`PreverifiedTxAuth`] token reusable during
    /// Stage-1 block proposal & follower verification without re-running `ML-DSA-65`.
    pub fn verify_mempool_tx_admission_with_token(
        &self,
        tx: &SignedPasskeyTx,
    ) -> Result<PreverifiedTxAuth, String> {
        let (alg, tx_digest, record_tok) = self.verify_admission(tx)?;
        let acct_arc = self
            .get_account_arc(&tx.sender)
            .ok_or_else(|| "unknown sender PasskeyAccount".to_string())?;
        let acct = acct_arc.as_ref();
        let q4 = self
            .records
            .and_then(|q| q.q4_at(self.height.saturating_add(1)));
        let cred_for_digest = match &tx.payload {
            SystemPrimitivePayload::ActivateAccount { act_cred, .. }
                if acct.is_unactivated_counterfactual() =>
            {
                act_cred
            }
            _ => &acct.credentials[&tx.cred_id],
        };
        Ok(PreverifiedTxAuth {
            tx_digest,
            signature_digest: tx_signature_digest(tx),
            credential_digest: credential_digest(cred_for_digest),
            key_epoch: acct.key_epoch,
            alg,
            q4,
            record_witness: Some(record_tok),
        })
    }

    /// Parallel batch admission returning reusable [`PreverifiedTxAuth`] tokens.
    pub fn preverify_tx_batch_tokens_parallel(
        &self,
        txs: &[SignedPasskeyTx],
    ) -> Vec<Result<PreverifiedTxAuth, String>> {
        if txs.len() < 4 {
            return txs
                .iter()
                .map(|tx| self.verify_mempool_tx_admission_with_token(tx))
                .collect();
        }
        txs.par_iter()
            .map(|tx| self.verify_mempool_tx_admission_with_token(tx))
            .collect()
    }
}

impl Chain {
    /// Verifies tx `chain_id`, credential binding, **`pq_lock` quantum ratchet**, and
    /// `COSE_Sign1` cryptographic signature against `acct` without checking sequential `tx.nonce`
    /// (allowing parallel pre-verification of multi-tx sender pipelines).
    pub fn verify_passkey_sig_against_account(
        chain_id: &str,
        acct: &PasskeyAccountState,
        tx: &SignedPasskeyTx,
        precomputed_digest: &[u8; 32],
    ) -> Result<CosePasskeyAlg, String> {
        Self::verify_signature_at(chain_id, acct, tx, precomputed_digest, None)
    }

    fn verify_signature_at(
        chain_id: &str,
        acct: &PasskeyAccountState,
        tx: &SignedPasskeyTx,
        precomputed_digest: &[u8; 32],
        q4: Option<crate::records::Q4Schedule>,
    ) -> Result<CosePasskeyAlg, String> {
        if tx.chain_id != chain_id {
            return Err(format!(
                "wrong chain_id: expected '{}', got '{}'",
                chain_id, tx.chain_id
            ));
        }
        if tx.sender.is_system_reserved() {
            return Err(
                "ACCOUNT_ID_SYSTEM_RESERVED: system reserved accounts cannot sign transactions"
                    .into(),
            );
        }
        let (cred, effective_pq_lock) = if acct.is_unactivated_counterfactual() {
            let SystemPrimitivePayload::ActivateAccount {
                act_cred,
                act_derivation_nonce,
                act_pq_lock,
                ..
            } = &tx.payload
            else {
                return Err(
                    "UNACTIVATED_COUNTERFACTUAL_ACCOUNT: account must execute ActivateAccount first"
                        .into(),
                );
            };
            if tx.nonce != 1 {
                return Err(format!(
                    "UNACTIVATED_COUNTERFACTUAL_ACCOUNT: ActivateAccount requires nonce == 1, got {}",
                    tx.nonce
                ));
            }
            if tx.cred_id != act_cred.cred_id {
                return Err("ACTIVATE_ACCOUNT_CRED_MISMATCH: tx.cred_id != act_cred.cred_id".into());
            }
            validate_passkey_credential(act_cred)?;
            verify_user_account_derivation(
                tx.sender,
                act_cred.alg,
                &act_cred.public_key_bytes,
                *act_derivation_nonce,
            )
            .map_err(|e| e.to_string())?;
            if *act_pq_lock && !act_cred.alg.is_pq() {
                return Err(
                    "cannot enable pq_lock on ActivateAccount without COSE -49 ML-DSA-65 credential"
                        .into(),
                );
            }
            (act_cred, *act_pq_lock)
        } else {
            if matches!(tx.payload, SystemPrimitivePayload::ActivateAccount { .. }) {
                return Err("ACCOUNT_ALREADY_ACTIVATED: sender already holds Passkey credentials".into());
            }
            let c = acct
                .credentials
                .get(&tx.cred_id)
                .ok_or_else(|| format!("credential '{}' not bound to account", tx.cred_id))?;
            (c, acct.pq_lock)
        };
        if effective_pq_lock && cred.alg == CosePasskeyAlg::Es256Classical {
            return Err(
                "QUANTUM_RATCHET_REJECTED: pq_lock is active; classical COSE -7 key is permanently barred from all transactions"
                    .into(),
            );
        }
        if cred.webauthn_rp_id_sha256.is_some() {
            cred.verify_assertion(
                q4,
                crate::records::PRIMARY_CONTEXT,
                precomputed_digest,
                0,
                &tx.signature,
            )?;
            return Ok(cred.alg);
        }
        let aad = tx_cose_aad(&tx.chain_id, &tx.sender, tx.nonce);
        let verified_msg = match cred.alg {
            CosePasskeyAlg::HybridBiometricPq => return Err("missing WebAuthn RP".into()),
            CosePasskeyAlg::MlDsa65PostQuantum => {
                let pk = cached_ml_dsa_65_pk(&cred.public_key_bytes)?;
                let verifier = PasskeyMlDsaVerifier { pk: &pk };
                Sign1Message::verify_and_decode(&verifier, &tx.signature, Some(&aad)).map_err(
                    |e| format!("COSE_Sign1 (-49 ML-DSA-65) verification failed: {}", e),
                )?
            }
            CosePasskeyAlg::Es256Classical => {
                let vk = P256VerifyingKey::from_sec1_bytes(&cred.public_key_bytes)
                    .map_err(|_| "bad NIST P-256 SEC1 Passkey public key")?;
                let verifier = PasskeyEs256Verifier { vk: &vk };
                Sign1Message::verify_and_decode(&verifier, &tx.signature, Some(&aad))
                    .map_err(|e| format!("COSE_Sign1 (-7 ES256) verification failed: {}", e))?
            }
        };
        if verified_msg.payload.as_deref() != Some(precomputed_digest.as_slice()) {
            return Err("COSE_Sign1 payload digest does not match transaction body".into());
        }
        Ok(cred.alg)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn verify_passkey_auth_stage1<A: MapRead<AccountId, PasskeyAccountState>>(
        chain_id: &str,
        accounts: &A,
        mutated_cred_accounts: &BTreeSet<AccountId>,
        tx: &SignedPasskeyTx,
        precomputed_digest: &Hash256,
        preverified_sig: Option<(u64, CosePasskeyAlg)>,
        preverified_records: Option<&crate::records::PreverifiedRecordWitness>,
        q4: Option<crate::records::Q4Schedule>,
        witness_free_replay: bool,
    ) -> Result<CosePasskeyAlg, String> {
        if tx.chain_id != chain_id {
            return Err(format!(
                "wrong chain_id: expected '{}', got '{}'",
                chain_id, tx.chain_id
            ));
        }
        if tx.sender.is_system_reserved() {
            return Err(
                "ACCOUNT_ID_SYSTEM_RESERVED: system reserved accounts cannot sign transactions"
                    .into(),
            );
        }
        let acct = accounts
            .map_get(&tx.sender)
            .ok_or_else(|| "unknown sender PasskeyAccount".to_string())?;
        let expected_nonce = acct
            .tx_nonce
            .checked_add(1)
            .ok_or("account nonce overflow")?;
        if tx.nonce != expected_nonce {
            return Err(format!(
                "invalid tx nonce: expected {}, got {}",
                expected_nonce, tx.nonce
            ));
        }
        if matches!(
            tx.payload,
            SystemPrimitivePayload::Records { .. }
                | SystemPrimitivePayload::StageAccountRecovery { .. }
                | SystemPrimitivePayload::ExecuteAccountRecovery { .. }
                | SystemPrimitivePayload::VetoAccountRecovery { .. }
                | SystemPrimitivePayload::SetGuardianRecovery { .. }
                | SystemPrimitivePayload::RotateOrAddPasskey { .. }
                | SystemPrimitivePayload::RegisterAccount { .. }
                | SystemPrimitivePayload::BatchRegisterAccounts { .. }
        ) || tx.record_witness.is_some()
        {
            let fast_record_ok = !witness_free_replay
                && preverified_records.is_some_and(|qw| {
                    qw.witness_digest
                        == crate::records::compute_record_witness_digest(tx.record_witness.as_ref())
                        && qw.watched_accounts.iter().all(|&(id, ep, pq)| {
                            !mutated_cred_accounts.contains(&id)
                                && accounts
                                    .map_get(&id)
                                    .is_some_and(|a| a.key_epoch == ep && a.pq_lock == pq)
                        })
                });
            if !fast_record_ok {
                crate::records::verify_authorization(
                    tx,
                    precomputed_digest,
                    witness_free_replay,
                    q4,
                    |id| accounts.map_get(id),
                )?;
            }
        }
        if witness_free_replay {
            if acct.is_unactivated_counterfactual() {
                let SystemPrimitivePayload::ActivateAccount {
                    act_cred,
                    act_derivation_nonce,
                    act_pq_lock,
                    ..
                } = &tx.payload
                else {
                    return Err(
                        "UNACTIVATED_COUNTERFACTUAL_ACCOUNT: account must execute ActivateAccount first"
                            .into(),
                    );
                };
                if tx.cred_id != act_cred.cred_id {
                    return Err("ACTIVATE_ACCOUNT_CRED_MISMATCH: tx.cred_id != act_cred.cred_id".into());
                }
                validate_passkey_credential(act_cred)?;
                verify_user_account_derivation(
                    tx.sender,
                    act_cred.alg,
                    &act_cred.public_key_bytes,
                    *act_derivation_nonce,
                )
                .map_err(|e| e.to_string())?;
                if *act_pq_lock && !act_cred.alg.is_pq() {
                    return Err(
                        "cannot enable pq_lock on ActivateAccount without COSE -49 ML-DSA-65 credential"
                            .into(),
                    );
                }
                return Ok(act_cred.alg);
            }
            if matches!(tx.payload, SystemPrimitivePayload::ActivateAccount { .. }) {
                return Err("ACCOUNT_ALREADY_ACTIVATED: sender already holds Passkey credentials".into());
            }
            let cred = acct
                .credentials
                .get(&tx.cred_id)
                .ok_or_else(|| format!("credential '{}' not bound to account", tx.cred_id))?;
            if acct.pq_lock && cred.alg == CosePasskeyAlg::Es256Classical {
                return Err(
                    "PQ_LOCK_ENFORCED: classical ES256 credential permanently barred once pq_lock is enabled"
                        .into(),
                );
            }
            return Ok(cred.alg);
        }
        if let Some((pv_epoch, alg)) = preverified_sig {
            if !mutated_cred_accounts.contains(&tx.sender) && acct.key_epoch == pv_epoch {
                if acct.pq_lock && alg == CosePasskeyAlg::Es256Classical {
                    return Err(
                        "QUANTUM_RATCHET_REJECTED: pq_lock is active; classical COSE -7 key is permanently barred from all transactions"
                            .into(),
                    );
                }
                return Ok(alg);
            }
        }
        Self::verify_signature_at(chain_id, acct, tx, precomputed_digest, q4)
    }

    pub(super) fn preverify_stage1_inputs_parallel<A>(
        &self,
        inputs: &[(SignedPasskeyTx, Option<SignedPasskeyTx>)],
        base_accounts: &A,
        tx_hints: Option<&[Option<PreverifiedTxAuth>]>,
        q4: Option<crate::records::Q4Schedule>,
    ) -> Vec<PreverifiedStage1Input>
    where
        A: MapRead<AccountId, PasskeyAccountState> + Sync,
    {
        let chain_id = &self.chain_id;
        let dacme_pks = &self.dacme_attestor_pks;
        inputs
            .par_iter()
            .enumerate()
            .map(|(idx, (tx, fee))| {
                let tx_digest = tx.signing_digest();
                let matched_hint = base_accounts.map_get(&tx.sender).and_then(|acct| {
                    tx_hints
                        .and_then(|h| h.get(idx).and_then(Option::as_ref))
                        .filter(|pv| {
                            let cred_opt = match &tx.payload {
                                SystemPrimitivePayload::ActivateAccount { act_cred, .. }
                                    if acct.is_unactivated_counterfactual() =>
                                {
                                    Some(act_cred)
                                }
                                _ => acct.credentials.get(&tx.cred_id),
                            };
                            pv.q4 == q4
                                && pv.key_epoch == acct.key_epoch
                                && pv.tx_digest == tx_digest
                                && pv.signature_digest == tx_signature_digest(tx)
                                && cred_opt.is_some_and(|cred| {
                                    pv.credential_digest == credential_digest(cred)
                                })
                        })
                });
                let tx_sig_ok = base_accounts.map_get(&tx.sender).and_then(|acct| {
                    let alg = match matched_hint {
                        Some(pv) => pv.alg,
                        None => {
                            Self::verify_signature_at(chain_id, acct, tx, &tx_digest, q4).ok()?
                        }
                    };
                    Some((acct.key_epoch, alg))
                });
                let needs_records = matches!(
                    tx.payload,
                    SystemPrimitivePayload::Records { .. }
                        | SystemPrimitivePayload::StageAccountRecovery { .. }
                        | SystemPrimitivePayload::ExecuteAccountRecovery { .. }
                        | SystemPrimitivePayload::VetoAccountRecovery { .. }
                        | SystemPrimitivePayload::SetGuardianRecovery { .. }
                        | SystemPrimitivePayload::RotateOrAddPasskey { .. }
                        | SystemPrimitivePayload::RegisterAccount { .. }
                        | SystemPrimitivePayload::BatchRegisterAccounts { .. }
                ) || tx.record_witness.is_some();
                let record_witness_ok = if needs_records {
                    let from_hint = matched_hint
                        .and_then(|pv| pv.record_witness.as_ref())
                        .filter(|qw| {
                            qw.witness_digest
                                == crate::records::compute_record_witness_digest(
                                    tx.record_witness.as_ref(),
                                )
                                && qw.watched_accounts.iter().all(|&(id, ep, pq)| {
                                    base_accounts
                                        .map_get(&id)
                                        .is_some_and(|a| a.key_epoch == ep && a.pq_lock == pq)
                                })
                        })
                        .cloned();
                    from_hint.or_else(|| {
                        crate::records::verify_authorization_with_token(tx, &tx_digest, q4, |id| {
                            base_accounts.map_get(id)
                        })
                        .ok()
                        .map(Arc::new)
                    })
                } else {
                    None
                };
                let fee_preverified = fee.as_ref().map(|proof| {
                    let fd = proof.signing_digest();
                    let fsig = base_accounts.map_get(&proof.sender).and_then(|acct| {
                        Self::verify_signature_at(chain_id, acct, proof, &fd, q4)
                            .ok()
                            .map(|alg| (acct.key_epoch, alg))
                    });
                    (fd, fsig)
                });
                let reg_pop_ok = match &tx.payload {
                    SystemPrimitivePayload::RegisterAccount {
                        new_account_id,
                        initial_cred,
                        derivation_nonce,
                        initial_pop,
                        pq_lock,
                        ..
                    } => verify_registration_at(
                        chain_id,
                        *new_account_id,
                        *derivation_nonce,
                        initial_cred,
                        *pq_lock,
                        initial_pop,
                        q4,
                    )
                    .is_ok(),
                    SystemPrimitivePayload::BatchRegisterAccounts {
                        reg_items,
                        reg_initial_pops,
                    } if (1..=MAX_BATCH_REGISTER_ACCOUNTS).contains(&reg_items.len())
                        && reg_items.len() == reg_initial_pops.len() =>
                    {
                        reg_items.iter().zip(reg_initial_pops).all(|(item, pop)| {
                            verify_registration_item_at(
                                chain_id,
                                item.new_account_id,
                                item.derivation_nonce,
                                &item.initial_cred,
                                item.pq_lock,
                                item.initial_received_gas,
                                item.inline_pq_auth_anchor.as_ref(),
                                pop,
                                q4,
                            )
                            .is_ok()
                        })
                    }
                    _ => false,
                };
                let dacme_slice = match &tx.payload {
                    SystemPrimitivePayload::DeriveTkdIdentityKey {
                        dacme_attestations, ..
                    }
                    | SystemPrimitivePayload::RequestThresholdX509Cert {
                        dacme_attestations,
                        ..
                    }
                    | SystemPrimitivePayload::RegisterMtcCert {
                        dacme_attestations, ..
                    } if !dacme_attestations.is_empty()
                        && dacme_attestations.len() <= MAX_DACME_ATTESTATIONS_PER_TX =>
                    {
                        Some(dacme_attestations.as_slice())
                    }
                    _ => None,
                };
                let mut has_invalid_active_dacme_sig = false;
                let valid_dacme_digests = dacme_slice.map(|atts| {
                    let mut out = BTreeSet::new();
                    for att in atts {
                        if let Some(pk) = dacme_pks.get(&att.validator_id) {
                            if att.verify(pk) {
                                out.insert(att.digest());
                            } else {
                                has_invalid_active_dacme_sig = true;
                            }
                        }
                    }
                    out
                });
                PreverifiedStage1Input {
                    tx_digest,
                    tx_sig_ok,
                    record_witness_ok,
                    fee_preverified,
                    reg_pop_ok,
                    valid_dacme_digests,
                    has_invalid_active_dacme_sig,
                }
            })
            .collect()
    }

    /// Verifies tx `chain_id`, nonce, credential binding, **complete `pq_lock` quantum ratchet**,
    /// and real `COSE -49 (ML-DSA-65, RFC 9964)` or real `COSE -7 (ES256 / NIST P-256)` signature.
    pub fn verify_passkey_auth_on<A: MapRead<AccountId, PasskeyAccountState>>(
        chain_id: &str,
        accounts: &A,
        tx: &SignedPasskeyTx,
    ) -> Result<CosePasskeyAlg, String> {
        Self::verify_auth_at(chain_id, accounts, tx, None)
    }

    pub fn verify_auth_at<A: MapRead<AccountId, PasskeyAccountState>>(
        chain_id: &str,
        accounts: &A,
        tx: &SignedPasskeyTx,
        q4: Option<crate::records::Q4Schedule>,
    ) -> Result<CosePasskeyAlg, String> {
        if tx.chain_id != chain_id {
            return Err(format!(
                "wrong chain_id: expected '{}', got '{}'",
                chain_id, tx.chain_id
            ));
        }
        if tx.sender.is_system_reserved() {
            return Err(
                "ACCOUNT_ID_SYSTEM_RESERVED: system reserved accounts cannot sign transactions"
                    .into(),
            );
        }
        let acct = accounts
            .map_get(&tx.sender)
            .ok_or_else(|| "unknown sender PasskeyAccount".to_string())?;
        let expected_nonce = acct
            .tx_nonce
            .checked_add(1)
            .ok_or("account nonce overflow")?;
        if tx.nonce != expected_nonce {
            return Err(format!(
                "invalid tx nonce: expected {}, got {}",
                expected_nonce, tx.nonce
            ));
        }
        let digest = tx.signing_digest();
        let alg = Self::verify_signature_at(chain_id, acct, tx, &digest, q4)?;
        crate::records::verify_authorization(tx, &digest, false, q4, |id| accounts.map_get(id))?;
        Ok(alg)
    }
}
