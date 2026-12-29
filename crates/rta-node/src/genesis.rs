//! Public-only validator genesis. The pinned validator identities come from
//! operator configuration. No threshold private key or ceremony RNG is loaded.
use crate::{consensus_node::GenesisTemplate, mldsa_scheme::MlDsa65PublicKey};
pub use rta_core::genesis::{EpochStart, PublicGenesis};
use rta_core::{
    account_id::AccountId,
    chain_kernel::{bft_quorum, Chain, MAX_VALIDATOR_DELEGATION_MULTIPLIER},
    committee::{validate_ml_kem_768_ek, ThresholdKeySlot as Slot},
    dkg::PqKeyTranscript,
    p2p_node::verify_threshold_vote,
    ring::{compute_tr, expand_a, pk_decode, Poly, K, PK_BYTES},
    state_delta::GenesisStaticAnchor,
    storage::STORAGE_SCHEMA_VERSION,
    threshold::{Id, Roster},
    x509::compute_ski_20,
};
use rta_zk::threshold::{hash, VERSION};
#[cfg(test)]
use serde_bytes::{ByteArray, ByteBuf};
#[cfg(test)]
use rta_core::stable_codec::to_canonical_compact_vec;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
#[cfg(test)]
type Pk = ByteArray<PK_BYTES>;

pub(crate) trait CheckEpochStart {
    fn check_block(&self, block: &crate::consensus_node::SimplexBlock) -> Result<(), String>;
}

impl CheckEpochStart for EpochStart {
    /// A validator may first encounter the signed boundary during catch-up or journal replay.
    fn check_block(&self, block: &crate::consensus_node::SimplexBlock) -> Result<(), String> {
        let fits = if block.height <= self.height {
            block.epoch < self.epoch
                && (block.height != self.height
                    || block.digest().as_ref() == self.digest.as_slice())
        } else {
            block.epoch == self.epoch
                && (block.height != self.height + 1 || block.parent_digest == self.digest)
        };
        if !fits {
            return Err(format!(
                "EPOCH_START_MISMATCH: block #{} in epoch {} conflicts with epoch {} starting after #{}",
                block.height, block.epoch, self.epoch, self.height,
            ));
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) struct Trust {
    pub q3: Option<rta_core::records::OrgTestSchedule>,
    pub validator_count: usize,
    pub anchor: GenesisStaticAnchor,
    pub attestors: BTreeMap<u32, [u8; PK_BYTES]>,
    pub digest: [u8; 32],
    pub landmark_wots: Option<(u64, Vec<Id>)>,
    pub epoch_start: Option<EpochStart>,
}

impl GenesisTemplate {
    /// Where Simplex `epoch` starts. Epoch 0 starts at genesis. A later epoch needs a start signed
    /// by the validators: nodes that took it from their own tips could disagree about it.
    pub fn epoch_start(&self, epoch: u64) -> Result<EpochStart, String> {
        match self.trust.as_ref().and_then(|t| t.epoch_start) {
            Some(start) if start.epoch == epoch => Ok(start),
            Some(start) => Err(format!(
                "EPOCH_START_MISMATCH: the genesis file starts epoch {}, not {epoch}",
                start.epoch
            )),
            None if epoch == 0 => Ok(EpochStart {
                epoch,
                height: 0,
                digest: Id::new(crate::consensus_node::digest_bytes(&self.genesis_digest())),
            }),
            None => Err(format!(
                "EPOCH_START_MISSING: epoch {epoch} needs a genesis file with a signed epoch start"
            )),
        }
    }

    pub fn landmark_wots(&self) -> Option<&(u64, Vec<Id>)> {
        self.trust.as_ref()?.landmark_wots.as_ref()
    }
}

/// Computes a genesis validator's initial stateless-seed `RANDAO` commitment `C_0` (`nonce = 0`).
pub fn initial_validator_randao_commit(
    chain_id: &str,
    account: AccountId,
    sk: &crate::mldsa_scheme::MlDsa65PrivateKey,
) -> [u8; 32] {
    let seed = rta_core::chain_kernel::derive_validator_randao_master_seed(sk.seed_bytes());
    let (r0, _) = rta_core::chain_kernel::derive_randao_step(&seed, chain_id, account, 0);
    rta_core::chain_kernel::compute_randao_commit(chain_id, account, 0, &r0)
}

/// Node-specific validator pinning and ceremony verification for the shared wire document.
pub trait LoadPublicGenesis {
    fn load(
        bytes: &[u8],
        chain_id: &str,
        validators: BTreeMap<MlDsa65PublicKey, AccountId>,
    ) -> Result<GenesisTemplate, String>;
    fn load_local_testnet(
        bytes: &[u8],
        chain_id: &str,
        validators: BTreeMap<MlDsa65PublicKey, AccountId>,
    ) -> Result<GenesisTemplate, String>;
}

impl LoadPublicGenesis for PublicGenesis {
    fn load(
        bytes: &[u8],
        chain_id: &str,
        validators: BTreeMap<MlDsa65PublicKey, AccountId>,
    ) -> Result<GenesisTemplate, String> {
        if validators.len() != 64 {
            return Err("public network requires 64 validators".into());
        }
        GenesisTemplate::load_pinned(bytes, chain_id, validators)
    }

    /// Explicit, isolated test policy. Never selected from the signed document.
    fn load_local_testnet(
        bytes: &[u8],
        chain_id: &str,
        validators: BTreeMap<MlDsa65PublicKey, AccountId>,
    ) -> Result<GenesisTemplate, String> {
        if !(4..64).contains(&validators.len()) {
            return Err("local test network requires 4..63 validators".into());
        }
        GenesisTemplate::load_pinned(bytes, chain_id, validators)
    }
}

impl GenesisTemplate {
    fn load_pinned(
        bytes: &[u8],
        chain_id: &str,
        validators: BTreeMap<MlDsa65PublicKey, AccountId>,
    ) -> Result<GenesisTemplate, String> {
        let g = PublicGenesis::decode(bytes)?;
        if chain_id.is_empty()
            || g.anchor.chain_id != chain_id
            || !g
                .validators
                .iter()
                .map(|x| &**x)
                .eq(validators.keys().map(|p| p.as_array()))
            || g.validator_votes.len() < bft_quorum(validators.len())
            || g.member_votes.len() != 16 + 13 + 13
            || g.dkg_transcripts.len() != 3
            || g.attestors.is_empty()
            || g.attestors.values().collect::<BTreeSet<_>>().len() != g.attestors.len()
        {
            return Err("untrusted genesis configuration".into());
        }
        if let Some((epoch, roots)) = &g.landmark_wots {
            if *epoch > (u64::MAX >> rta_zk::WOTS_SLOT_TREE_DEPTH)
                || roots.len() != validators.len()
                || roots.iter().collect::<BTreeSet<_>>().len() != roots.len()
            {
                return Err("invalid genesis WOTS roster".into());
            }
            let leaves: Vec<_> = roots.iter().map(|r| **r).collect();
            rta_zk::build_validator_merkle_tree(&leaves)?;
        }
        if g.epoch_start.is_some_and(|s| s.epoch == 0 || s.height == 0) {
            return Err("invalid genesis epoch start".into());
        }
        let digest = g.digest()?;
        let vote_digest = g.validator_vote_digest()?;
        for (&id, vote) in &g.validator_votes {
            let pk = g
                .validators
                .get(id.checked_sub(1).ok_or("invalid validator index")? as usize)
                .ok_or("unknown validator")?;
            verify_threshold_vote(id, "Genesis", &vote_digest, vote, pk)?;
        }
        let snapshot = g.ledger_snapshot()?;
        if snapshot.gas_rate.window_index != 0
            || snapshot.gas_rate.window_gas_minted != 0
            || snapshot.gas_rate.window_x509_gas_consumed != 0
            || snapshot.gas_rate.price_epoch != 0
            || snapshot.gas_rate.window_open_height != 0
            || !(rta_core::chain_kernel::MIN_GAS_MINT_RATE_URTA
                ..=rta_core::chain_kernel::MAX_GAS_MINT_RATE_URTA)
                .contains(&snapshot.gas_rate.gas_price_urta)
            || snapshot.gas_rate.x509_target_gas_per_window == 0
            || snapshot.header_log_tree_size != 0
            || !snapshot.header_log_peaks.is_empty()
            || snapshot.genesis_unix_ms == 0
            || snapshot.last_block_timestamp_ms < snapshot.genesis_unix_ms
            || snapshot.beacon_window_blocks == 0
            || !snapshot.beacon_buffer.is_empty()
            || !snapshot.beacon_entries.is_empty()
            || !snapshot.threshold_history.is_empty()
            || snapshot.next_call_id != 1
            || !snapshot.pending_syscalls.is_empty()
            || !snapshot.completed_receipts.is_empty()
            || !snapshot.pending_system_ops.is_empty()
            || snapshot.threshold_accounting.master.used != 0
            || snapshot.threshold_accounting.master.retired
            || !snapshot.threshold_accounting.spent_bundles.is_empty()
            || !snapshot.threshold_accounting.retired_masters.is_empty()
            || !snapshot.threshold_accounting.crls.is_empty()
            || !snapshot.threshold_accounting.ceremonies.is_empty()
            || !snapshot.threshold_accounting.rotation_seq.is_empty()
            || snapshot.committee_epochs.len() != 3
            || !(2..=rta_core::pq_tkd::MAX_TKD_THRESHOLD)
                .contains(&g.anchor.tkd_mpk.threshold)
            || g.anchor.tkd_mpk.threshold > g.anchor.tkd_mpk.num_parties
            || g.anchor.tkd_mpk.num_parties > 31
        {
            return Err("invalid fresh genesis state".into());
        }
        snapshot
            .threshold_accounting
            .validate(g.anchor.tkd_mpk.master_key_id()?)?;
        let mut roles: BTreeSet<_> = g.validators.iter().copied().collect();
        for pk in g.attestors.values() {
            if !roles.insert(*pk) {
                return Err("shared attestor identity".into());
            }
        }
        let accounts: BTreeMap<_, _> = snapshot
            .accounts
            .iter()
            .map(|a| (a.account_id, a))
            .collect();
        let min_l1_bond = Chain::min_l1_validator_bond_for_records(snapshot.records);
        let min_l2_bond = Chain::min_l2_signer_bond_for_records(snapshot.records);
        for (pk, account) in &validators {
            let derived = rta_core::chain_kernel::derive_account_id(
                rta_core::chain_kernel::CosePasskeyAlg::MlDsa65PostQuantum,
                pk.as_array(),
                0,
            );
            if derived != *account
                || accounts.get(account).is_none_or(|a| {
                    a.validator_bond() < min_l1_bond
                        || a.inbound_delegated()
                            .div_ceil(MAX_VALIDATOR_DELEGATION_MULTIPLIER)
                            > a.validator_bond()
                        || a.randao_nonce() != 0
                        || a.randao_commit() == [0u8; 32]
                })
            {
                return Err("missing, underbonded, or mismatched validator account".into());
            }
        }
        let regs: BTreeMap<_, _> = snapshot.l2_signers.iter().cloned().collect();
        let committees: BTreeMap<_, _> = snapshot
            .committee_epochs
            .iter()
            .map(|(s, c)| (*s, c))
            .collect();
        let mut transport_keys = BTreeSet::new();
        if regs.len() != snapshot.l2_signers.len() {
            return Err("duplicate registration".into());
        }
        for slot in [Slot::Root, Slot::Ica, Slot::Tkd] {
            let state = *committees.get(&slot).ok_or("missing committee")?;
            if state.key_slot != slot
                || state.epoch != 1
                || state.pending_reshare.is_some()
                || (!state.transport_keys.is_empty()
                    && !state.transport_keys.keys().eq(state.members.keys()))
                || (slot != Slot::Tkd
                    && (!state.pairwise_seed_commitments.is_empty()
                        || !state.pair_versions.is_empty()))
                || !state.active_signing_disputes.is_empty()
                || g.dkg_transcripts.get(&slot).is_none_or(|x| **x == [0; 32])
            {
                return Err("invalid genesis ceremony".into());
            }
            let roster = Roster {
                state,
                registrations: &regs,
            };
            roster.root()?;
            if slot == Slot::Tkd {
                roster.pair_root()?;
                if state.public_key_bytes.as_slice()
                    != cbor2::to_canonical_vec(&g.anchor.tkd_mpk).map_err(|e| e.to_string())?
                {
                    return Err("unexpected master key".into());
                }
            } else {
                MlDsa65PublicKey::from_bytes(
                    state
                        .public_key_bytes
                        .as_slice()
                        .try_into()
                        .map_err(|_| "invalid CA key")?,
                )
                .map_err(|_| "invalid CA key")?;
            }
            for (&node, &id) in &state.members {
                let r = regs.get(&id).ok_or("unregistered signer")?;
                let acct = accounts.get(&id).ok_or("missing signer account")?;
                if !r.active
                    || id.is_system_reserved()
                    || acct.signer_bond() < min_l2_bond
                    || !acct.l2_reward_active()
                    || !roles.insert(r.auth_pk)
                {
                    return Err("ineligible or shared signer identity".into());
                }
                let transport = state.transport_keys.get(&node).unwrap_or(&r.kem_ek);
                validate_ml_kem_768_ek(transport)?;
                if !transport_keys.insert(transport) {
                    return Err("reused member transport key".into());
                }
                let message = hash("GenesisMember", &(Id::new(digest), slot.tag_byte(), node))?;
                verify_threshold_vote(
                    node,
                    "GenesisMember",
                    &message,
                    g.member_votes
                        .get(&(slot, node))
                        .ok_or("missing holder consent")?,
                    &r.auth_pk,
                )?;
            }
        }
        let pk: [u8; PK_BYTES] = committees[&Slot::Ica]
            .public_key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "invalid ICA")?;
        if *g.anchor.ica_ski != compute_ski_20(&pk)
            || g.anchor.ica_transcript_pk_sha256 != Some(Id::new(Sha256::digest(pk).into()))
        {
            return Err("ICA identity mismatch".into());
        }
        let (rho, t1) = pk_decode(&pk);
        // A validator never performs secret-dependent signing. The full signing
        // transcript is confined to holders of the corresponding signing key.
        let transcript = PqKeyTranscript {
            key_id: "ica-public".into(),
            threshold: 9,
            num_parties: 13,
            dealer_count: 5,
            generation: 1,
            rho,
            a_hat: expand_a(&rho),
            t1,
            pk_bytes: pk,
            tr: compute_tr(&pk),
            t_full: [Poly::ZERO; K],
            t0: [Poly::ZERO; K],
            key_slot_tag: rta_core::committee::ThresholdKeySlot::Ica.tag_byte(),
            s1_poseidon_commitments: BTreeMap::new(),
            pairwise_seed_commitments: BTreeMap::new(),
        };
        let trust = Trust {
            q3: snapshot.records.and_then(|q| q.q3),
            landmark_wots: g.landmark_wots,
            epoch_start: g.epoch_start,
            validator_count: validators.len(),
            anchor: g.anchor.clone(),
            attestors: g.attestors.into_iter().map(|(i, p)| (i, *p)).collect(),
            digest,
        };
        let template = GenesisTemplate {
            chain_id: chain_id.into(),
            genesis_unix_ms: snapshot.last_block_timestamp_ms,
            ica_transcript: Arc::new(transcript),
            tkd_mpk: Arc::new(g.anchor.tkd_mpk),
            genesis_snapshot: snapshot,
            validator_accounts: validators,
            trust: Some(Arc::new(trust)),
        };
        let chain = template.instantiate_chain(&template.genesis_snapshot)?;
        if chain.export_genesis_static_anchor() != template.trust.as_ref().unwrap().anchor {
            return Err("genesis static anchor mismatch".into());
        }
        Ok(template)
    }
}

/// Bind a new directory before the storage runtime opens its first partition.
/// Existing directories require an exact identity, schema and genesis match.
pub fn bind_validator_directory(
    dir: &std::path::Path,
    genesis: [u8; 32],
    identity: &[u8; PK_BYTES],
) -> Result<(), String> {
    use std::{fs, io::Write};
    let expected = hash(
        "ValidatorDirectory",
        &(
            VERSION,
            STORAGE_SCHEMA_VERSION,
            Id::new(genesis),
            serde_bytes::Bytes::new(identity),
        ),
    )?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let marker = dir.join("rta-validator-v21");
    if fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .next()
        .is_some()
    {
        if fs::symlink_metadata(&marker).is_ok_and(|m| m.is_file() && m.len() == 32)
            && fs::read(&marker).map_err(|e| e.to_string())? == expected
        {
            return Ok(());
        }
        return Err("foreign or incomplete validator directory".into());
    }
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(marker)
        .map_err(|e| e.to_string())?;
    file.write_all(&expected)
        .and_then(|_| file.sync_all())
        .and_then(|_| fs::File::open(dir)?.sync_all())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mldsa_scheme::MlDsa65PrivateKey;
    use commonware_cryptography::Signer as _;
    use rta_core::{
        chain_kernel::{
            derive_account_id, Chain, CosePasskeyAlg, PasskeyCredential, MICRO_RTA,
            MIN_L2_SIGNER_BOND_URTA,
        },
        committee::{CommitteeEpochState, L2SignerRegistration},
        p2p_node::sign_threshold_vote,
        pq_tkd::run_pq_tkd_dkg_with_ids,
        shamir::setup_pairwise_prf_network,
        system_ops::SystemOp,
        threshold::Accounting,
    };
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn register(chain: &mut Chain, key: &MlDsa65PrivateKey) -> AccountId {
        let pk = key.public_key();
        let alg = CosePasskeyAlg::MlDsa65PostQuantum;
        let account = derive_account_id(alg, pk.as_array(), 0);
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account,
                add_bond_urta: MIN_L2_SIGNER_BOND_URTA,
                add_liquid_urta: 0,
                credential: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: "auth".to_owned(),
                    alg,
                    public_key_bytes: pk.as_array().to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        account
    }

    #[test]
    fn validator_directory_binds_one_genesis() {
        let dir = std::env::temp_dir().join(format!("rta-validator-bind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        bind_validator_directory(&dir, [1; 32], &[2; PK_BYTES]).unwrap();
        bind_validator_directory(&dir, [1; 32], &[2; PK_BYTES]).unwrap();
        assert!(bind_validator_directory(&dir, [3; 32], &[2; PK_BYTES]).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn signed_public_genesis_pins_all_roles_and_requires_self_tests() {
        check_signed_genesis(64);
        check_signed_genesis(4);
    }

    fn check_signed_genesis(n: u8) {
        // Test-only ceremony outputs. The validator receives only public data.
        let id = "signed-genesis-test";
        let mut rng = ChaCha20Rng::seed_from_u64(634);
        let t = GenesisTemplate::deterministic(id, 31, 1_770_000_000_000, BTreeMap::new());
        let mut chain = t.instantiate_chain(&t.genesis_snapshot).unwrap();
        let prf = setup_pairwise_prf_network(13, &mut rng);
        let ids_13: Vec<u32> = (1..=13).collect();
        let (tkd_mpk, tkd_replicas) =
            run_pq_tkd_dkg_with_ids(1, 9, &ids_13, 4, &prf, &mut rng).unwrap();
        chain.tkd_mpk = tkd_mpk;
        let (root_tr, root_reps) =
            rta_core::dkg::run_distributed_keygen("rta-root-genesis", 11, 16, &mut rng);
        let (ica_tr, ica_reps) =
            rta_core::dkg::run_distributed_keygen("rta-ica-genesis", 9, 13, &mut rng);
        chain.ica_transcript = ica_tr;
        chain.ica_ski = compute_ski_20(&chain.ica_transcript.pk_bytes);
        chain.threshold_accounting = Accounting::genesis(chain.tkd_mpk.master_key_id().unwrap());
        chain.threshold_accounting.signed_genesis = true;
        let mut validators = BTreeMap::new();
        let mut keys = BTreeMap::new();
        let mut holders = BTreeMap::new();
        for i in 1..=n {
            let k = MlDsa65PrivateKey::from_seed_bytes([i; 32]);
            let acct = register(&mut chain, &k);
            chain
                .accounts
                .get_mut(&acct)
                .unwrap()
                .set_randao_commit(initial_validator_randao_commit(id, acct, &k));
            validators.insert(k.public_key(), acct);
            keys.insert(k.public_key(), k);
        }
        chain.set_beacon_l1_validators(validators.values().copied());
        let mut transcripts = BTreeMap::new();
        let mut seed = 100;
        for slot in [Slot::Ica, Slot::Root, Slot::Tkd] {
            let n = if slot == Slot::Root { 16 } else { 13 };
            let mut members = BTreeMap::new();
            let mut commitments = BTreeMap::new();
            let mut pairs = BTreeMap::new();
            for node in 1..=n {
                seed += 1;
                let k = MlDsa65PrivateKey::from_seed_bytes([seed; 32]);
                let account = register(&mut chain, &k);
                chain
                    .move_genesis_l1_bond_to_l2_signer(account, MIN_L2_SIGNER_BOND_URTA)
                    .unwrap();
                let ek =
                    rta_zk::kem_delivery::ml_kem_768_keygen_from_seed([seed; 32], [seed; 32]).0;
                chain.l2_signers.insert(
                    account,
                    L2SignerRegistration {
                        account,
                        auth_pk: Pk::new(*k.public_key().as_array()),
                        kem_ek: ByteBuf::from(ek.to_vec()),
                        endpoint_hint: format!("node-{seed}"),
                        registered_height: 0,
                        active: true,
                        key_lock_until_height: 0,
                    },
                );
                members.insert(node, account);
                let share_com = match slot {
                    Slot::Root => rta_core::committee::compute_mldsa_share_commitment(
                        Slot::Root,
                        1,
                        node,
                        &root_reps[&node].s1_share,
                        &[seed; 32],
                    )
                    .unwrap(),
                    Slot::Ica => rta_core::committee::compute_mldsa_share_commitment(
                        Slot::Ica,
                        1,
                        node,
                        &ica_reps[&node].s1_share,
                        &[seed; 32],
                    )
                    .unwrap(),
                    Slot::Tkd => rta_core::committee::compute_tkd_share_commitment(
                        1,
                        node,
                        &tkd_replicas[&node],
                    )
                    .unwrap(),
                };
                commitments.insert(node, Id::new(share_com));
                if slot == Slot::Tkd {
                    for j in 1..node {
                        let domain = hash(
                            "PairRoot",
                            &(
                                21u8,
                                id,
                                3u8,
                                chain.tkd_mpk.master_key_id().unwrap(),
                                1u64,
                                j,
                                node,
                                1u64,
                            ),
                        )
                        .unwrap();
                        let pair_seed = prf[&j].peer_seeds[&node];
                        pairs.insert(
                            (j, node),
                            Id::new(rta_zk::tkd_air::pair::derive(&domain, &pair_seed)),
                        );
                    }
                }
                holders.insert((slot, node), k);
            }
            let pk = match slot {
                Slot::Ica => chain.ica_transcript.pk_bytes.to_vec(),
                Slot::Root => root_tr.pk_bytes.to_vec(),
                Slot::Tkd => cbor2::to_canonical_vec(&chain.tkd_mpk).unwrap(),
            };
            transcripts.insert(slot, Id::new([slot.tag_byte(); 32]));
            chain
                .bootstrap_committee_epoch(CommitteeEpochState {
                    key_slot: slot,
                    epoch: 1,
                    threshold: if n == 16 { 11 } else { 9 },
                    public_key_bytes: pk.into(),
                    members,
                    share_commitments: commitments,
                    pair_versions: pairs.keys().map(|&k| (k, 1)).collect(),
                    pairwise_seed_commitments: pairs,
                    transport_keys: BTreeMap::new(),
                    pending_reshare: None,
                    active_signing_disputes: BTreeMap::new(),
                })
                .unwrap();
        }
        chain.clear_genesis_system_ops();
        let mut g = PublicGenesis {
            version: VERSION,
            schema: STORAGE_SCHEMA_VERSION,
            anchor: chain.export_genesis_static_anchor(),
            snapshot: to_canonical_compact_vec(&chain.export_ledger_snapshot())
                .unwrap()
                .into(),
            validators: keys.keys().map(|pk| Pk::new(*pk.as_array())).collect(),
            attestors: (1..=13)
                .map(|i| {
                    (
                        i,
                        Pk::new(
                            *MlDsa65PrivateKey::from_seed_bytes([150 + i as u8; 32])
                                .public_key()
                                .as_array(),
                        ),
                    )
                })
                .collect(),
            dkg_transcripts: transcripts,
            member_votes: BTreeMap::new(),
            validator_votes: BTreeMap::new(),
            landmark_wots: (n == 4).then(|| {
                let roots = (0..n).map(|i| Id::new([i + 1; 32])).collect();
                (0, roots)
            }),
            epoch_start: None,
        };
        let digest = g.digest().unwrap();
        for (&(slot, i), k) in &holders {
            let msg = hash("GenesisMember", &(Id::new(digest), slot.tag_byte(), i)).unwrap();
            g.member_votes.insert(
                (slot, i),
                sign_threshold_vote(i, "GenesisMember", &msg, k.raw_sk_bytes()).unwrap(),
            );
        }
        let quorum = bft_quorum(n as usize);
        for (index, k) in keys.values().take(quorum).enumerate() {
            let node = index as u32 + 1;
            g.validator_votes.insert(
                node,
                sign_threshold_vote(node, "Genesis", &digest, k.raw_sk_bytes()).unwrap(),
            );
        }
        let load = |g: &PublicGenesis| {
            let bytes = cbor2::to_canonical_vec(g).unwrap();
            if n == 64 {
                PublicGenesis::load(&bytes, id, validators.clone())
            } else {
                assert!(PublicGenesis::load(&bytes, id, validators.clone()).is_err());
                PublicGenesis::load_local_testnet(&bytes, id, validators.clone())
            }
        };
        let loaded = load(&g).unwrap();
        assert_eq!(loaded.landmark_wots(), g.landmark_wots.as_ref());
        if g.landmark_wots.is_some() {
            let resign_snapshot = |snap: &rta_core::chain_kernel::ChainLedgerSnapshot| {
                let mut cand = g.clone();
                cand.snapshot = to_canonical_compact_vec(snap).unwrap().into();
                let d = cand.digest().unwrap();
                for (&(slot, i), k) in &holders {
                    let msg = hash("GenesisMember", &(Id::new(d), slot.tag_byte(), i)).unwrap();
                    cand.member_votes.insert(
                        (slot, i),
                        sign_threshold_vote(i, "GenesisMember", &msg, k.raw_sk_bytes()).unwrap(),
                    );
                }
                for (index, k) in keys.values().take(quorum).enumerate() {
                    let node = index as u32 + 1;
                    cand.validator_votes.insert(
                        node,
                        sign_threshold_vote(node, "Genesis", &d, k.raw_sk_bytes()).unwrap(),
                    );
                }
                cand
            };
            // Mismatched `beacon_l1_validators` vs `PublicGenesis.validators` MUST be rejected!
            let mut wrong_roster = chain.export_ledger_snapshot();
            wrong_roster.beacon_l1_validators.pop();
            assert!(load(&resign_snapshot(&wrong_roster)).is_err());

            // Pinned `min_l1_validator_bond_urta` / `min_l2_signer_bond_urta` higher than actual
            // bonds (`100 RTA`) MUST be rejected by `PublicGenesis::load_local_testnet`!
            let mut with_g2 = chain.export_ledger_snapshot();
            let council: [AccountId; 5] = std::array::from_fn(|idx| {
                *validators
                    .values()
                    .nth(idx % validators.len())
                    .unwrap()
            });
            // Use distinct accounts from L2 signers for 5-seat council + sponsor + reviewer.
            let signer_ids: Vec<AccountId> = with_g2.l2_signers.iter().map(|(a, _)| *a).collect();
            let _ = council;
            with_g2
                .accounts
                .iter_mut()
                .find(|a| a.account_id == signer_ids[5])
                .unwrap()
                .minted_gas = 20_000;
            with_g2.total_gas_supply += 20_000;
            with_g2.schedule_records(1).unwrap();
            with_g2.schedule_records_q1(1).unwrap();
            with_g2.schedule_records_q2(1, false).unwrap();
            with_g2.schedule_records_g1(1).unwrap();
            with_g2
                .schedule_records_g2(
                    1,
                    signer_ids[5],
                    signer_ids[6],
                    std::array::from_fn(|i| signer_ids[i]),
                    2_000,
                )
                .unwrap();
            let mut high_l1 = with_g2.clone();
            high_l1
                .set_genesis_min_bonds(200 * MICRO_RTA, MIN_L2_SIGNER_BOND_URTA)
                .unwrap();
            assert!(load(&resign_snapshot(&high_l1)).is_err());
            let mut high_l2 = with_g2;
            high_l2
                .set_genesis_min_bonds(10 * MICRO_RTA, 200 * MICRO_RTA)
                .unwrap();
            assert!(load(&resign_snapshot(&high_l2)).is_err());

            let mut changed = g.clone();
            changed.landmark_wots = None;
            assert!(load(&changed).is_err());

            // The next epoch reuses the network identity and every committee vote. Only the
            // validators sign again, and their votes cover where the epoch starts.
            assert_eq!(loaded.epoch_start(0).unwrap().height, 0);
            assert!(loaded.epoch_start(1).is_err());
            let start = EpochStart {
                epoch: 1,
                height: 42,
                digest: Id::new([7; 32]),
            };
            let resign = |start: EpochStart| {
                let mut next = g.clone();
                next.epoch_start = Some(start);
                let message = next.validator_vote_digest().unwrap();
                for (index, k) in keys.values().take(quorum).enumerate() {
                    let node = index as u32 + 1;
                    let vote = sign_threshold_vote(node, "Genesis", &message, k.raw_sk_bytes());
                    next.validator_votes.insert(node, vote.unwrap());
                }
                next
            };
            let next = resign(start);
            let template = load(&next).unwrap();
            assert_eq!(template.genesis_digest(), loaded.genesis_digest());
            assert_eq!(template.epoch_start(1).unwrap(), start);
            assert!(template.epoch_start(0).is_err());
            assert!(template.epoch_start(2).is_err());
            for tampered in [
                None,
                Some(EpochStart {
                    height: 43,
                    ..start
                }),
            ] {
                let mut bad = next.clone();
                bad.epoch_start = tampered;
                assert!(load(&bad).is_err());
            }
            let mut unsigned = g.clone();
            unsigned.epoch_start = Some(start);
            assert!(load(&unsigned).is_err());
            assert!(load(&resign(EpochStart { epoch: 0, ..start })).is_err());
            assert!(load(&resign(EpochStart { height: 0, ..start })).is_err());
        }
        let mut primary = loaded.instantiate_chain(&loaded.genesis_snapshot).unwrap();
        let mut replica = loaded.instantiate_chain(&loaded.genesis_snapshot).unwrap();
        let (first_pk, &first_acct) = validators.iter().next().unwrap();
        let first_seed = rta_core::chain_kernel::derive_validator_randao_master_seed(
            keys[first_pk].seed_bytes(),
        );
        let (r0, c1) =
            rta_core::chain_kernel::derive_randao_step(&first_seed, id, first_acct, 0);
        assert!(primary
            .execute_simplex_block(first_acct, 1, loaded.genesis_unix_ms + 2000, 1, [9; 32], vec![], vec![])
            .is_err());
        let mut bad_r0 = r0;
        bad_r0[0] ^= 1;
        assert!(primary
            .execute_simplex_block_with_randao(
                first_acct,
                1,
                loaded.genesis_unix_ms + 2000,
                1,
                [9; 32],
                Some((bad_r0, c1)),
                vec![],
                vec![],
            )
            .is_err());
        let apply = |chain: &mut Chain| {
            chain
                .execute_simplex_block_with_randao(
                    first_acct,
                    1,
                    loaded.genesis_unix_ms + 2000,
                    1,
                    [9; 32],
                    Some((r0, c1)),
                    vec![],
                    vec![],
                )
                .unwrap()
        };
        let block = apply(&mut primary);
        assert_eq!(block.header_hash(), apply(&mut replica).header_hash());
        assert!(primary.pending_syscalls.is_empty());
        let restored = loaded
            .instantiate_chain(&primary.export_ledger_snapshot())
            .unwrap();
        assert_eq!(restored.pending_syscalls, primary.pending_syscalls);
        g.member_votes.get_mut(&(Slot::Ica, 1)).unwrap()[12] ^= 1;
        assert!(load(&g).is_err());
        g.member_votes.get_mut(&(Slot::Ica, 1)).unwrap()[12] ^= 1;
        g.validator_votes.remove(&(quorum as u32));
        assert!(load(&g).is_err());
    }
}
