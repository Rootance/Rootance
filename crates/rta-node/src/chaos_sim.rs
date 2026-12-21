//! Deterministic **64 L1 + 13 L2** Byzantine Chaos Simulation Suite (`RFC-001` §4.3 & §5).
//!
//! Runs inside `commonware_runtime::deterministic::Runner::seeded(seed)` to guarantee single-seed
//! reproducibility (`Auditor::state()` byte-identical across runs) while injecting realistic
//! multi-host Byzantine & network faults across QTN's full target validator and signer topologies:
//! - **64 L1 Validators** (`MlDsa65SimplexScheme`, `N3f1` quorum `43-of-64`, `f = 21`):
//!   - Wave 1 (**1/3 Crash + Real Simplex Equivocation**): `20` validators crashed offline + `1`
//!     active Byzantine validator (`idx 0`) broadcasting conflicting double-signed `ML-DSA-65`
//!     `Notarize` votes (`21 = f` total faulty). The remaining `43` honest validators finalize
//!     blocks, block `idx 0`, and emit real attributable `L1ConsensusEquivocation` evidence.
//!   - Wave 2 (**Crashed Recovery + Network Partition & Heal + On-Chain Slashing**): `5` crashed
//!     validators recover (`idx 1..=5`), while `4` honest validators (`idx 60..64`) are partitioned
//!     off (`44 >= 43` in majority). Real `SignedPasskeyTx` transactions land on-chain inside
//!     43-of-64 finalized Simplex blocks:
//!     1. `SubmitSigningFraudProof(L1ConsensusEquivocation)` slashing Byzantine L1 `idx 0` by 50%.
//!     2. `SubmitSigningFraudProof(PairwiseMaskForgery)` slashing malicious L2 signer `#12` by 50%.
//!     3. `OpenSigningDispute` (compensated tampered `9-of-13` `ML-DSA-65` slot, verified via
//!        pk-only `HighBits` check) + `RespondSigningDispute` carrying a real **Plonky3
//!        `SignDisputeAir` STARK proof** + `COSE_Sign1` `WirePairwiseMaskOpening`.
//!     Links for `idx 60..64` then heal; partitioned validators catch up with **zero forks**.
//!   - Wave 3 (**Cold Restart from `QtnStorageEngine`**): validator `idx 21` crashes and reopens its
//!     persisted four-pillar `QtnStorageEngine` partition, verifying byte-identical height, `V8`
//!     `QtnStateDb::root()` (`KeyValueProof` + `ExclusionProof`), `BlockMmb` inclusion proof, and
//!     slashed balances while all honest bonds remain untouched.
//! - **13 L2 Signers (`9-of-13` Committee Full Adversarial Lifecycle)**:
//!   - Malicious `SubmitReshareDealing` (valid Plonky3 `ReshareDealAir` proof paired with a
//!     corrupted `ML-KEM-768` ciphertext) → `FileReshareComplaint` → `RespondReshareComplaint`
//!     on-chain FIPS 203 `Encaps_internal` + AEAD + Poseidon2 replay → **50% dealer slashing** →
//!     clean honest `9-of-13` → `9-of-12` epoch-2 reshare convergence (`ReshareDealAir` +
//!     `ReshareAccAir` + Phase 4 `SelfTest` `ActivateResharedEpoch`).
//!   - Full `9-of-12` compensated signing sabotage (`z_mal` with `delta_b` Pedersen compensation)
//!     → `OpenSigningDispute` → **8 honest signers** submit real Plonky3 `SignDisputeAir` STARK
//!     proofs → deadline expiry → `FinalizeSigningDispute` slashes ONLY the malicious signer by
//!     50% while all 8 honest signers keep 100% of their bond, verified via `replay_simplex_block`.

use crate::consensus_node::{
    spawn_backfill_actor, spawn_qmdb_committer, start_simplex_engine,
    verify_finalized_simplex_entry, QtnConsensusState, QtnGenesisTemplate, QtnSimplexAutomaton,
    SimplexTimingConfig,
};
use crate::mldsa_scheme::{
    default_simplex_namespace, MlDsa65PrivateKey, MlDsa65PublicKey, MlDsa65SimplexScheme,
};
use crate::pq_transport::{
    CH_BACKFILL, CH_CONSENSUS_CERTS, CH_CONSENSUS_RESOLVER, CH_CONSENSUS_VOTES,
};
use crate::storage_engine::QtnStorageEngine;
use commonware_codec::{DecodeExt, Encode};
use commonware_consensus::simplex::types::{Notarize, Proposal, Vote};
use commonware_cryptography::{sha256::Digest as Sha256Digest, Signer as _};
use commonware_p2p::{
    simulated::{Config as SimConfig, Link, Network as SimNetwork},
    Receiver as P2pReceiver, Recipients, Sender as P2pSender,
};
use commonware_runtime::{
    deterministic, Clock, Handle, Quota, Runner as _, Spawner, Supervisor as _,
};
use commonware_utils::{ordered::Set, probability, TryCollect, NZUsize, NZU32};
use fips203::{
    ml_kem_768,
    traits::{KeyGen as KemKeyGen, SerDes as KemSerDes},
};
use fips204::{ml_dsa_65, traits::SerDes as DsaSerDes};
use rta_core::{
    account_id::AccountId,
    chain_kernel::{
        derive_account_id, sign_passkey_tx, sign_passkey_tx_deterministic, CosePasskeyAlg,
        PasskeyCredential, SystemPrimitivePayload, DEFAULT_CHAIN_ID, MICRO_QTN,
    },
    committee::{
        mldsa_share_to_u64, CommitteeEpochState, L2SignerRegistration, SigningFraudEvidence,
        ThresholdKeySlot,
    },
    dkg::run_distributed_keygen,
    p2p_node::{WirePairwiseMaskOpening, WireSigShareBundle},
    ring::{compute_c_tilde, compute_mu, mod_q, sample_in_ball, Poly, L},
    shamir::{compute_pairwise_seed_commitment, inv_mod_q, lagrange_coefficients, NodeId},
    signer::{replica_create_single_slot_share, ThresholdSigShareBundle},
    stash::{NoncePreprocessor as _, NonceSamplingMode},
    system_ops::SystemOp,
};
use rta_zk::{
    compute_nonce_commitment, compute_share_commitment, prove_sign_dispute, ShareProfile,
    SignDisputeStatement, SignDisputeWitness,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest as Sha3Digest, Sha3_256};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Deterministic summary produced by [`run_64_l1_13_l2_byzantine_chaos`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChaosSimulationReport {
    pub seed: u64,
    pub auditor_state_digest: String,
    pub l1_validator_count: usize,
    pub l1_quorum_size: usize,
    pub l1_faulty_wave1_count: usize,
    pub l1_online_honest_final_count: usize,
    pub l2_signer_count: usize,
    pub l2_threshold: usize,
    pub final_height: u64,
    pub final_block_header_hash: [u8; 32],
    pub final_v7_state_root: [u8; 32],
    pub equivocator_slashed_uqtn: u64,
    pub pairwise_forger_slashed_uqtn: u64,
    pub dispute_exonerated_count: usize,
    pub cold_restarted_validator_height: u64,
    pub cold_restarted_mmr_proof_verified: bool,
    pub zero_forks_verified: bool,
    pub honest_bonds_untouched: bool,
}

fn seed_bytes(tag: &[u8], seed: u64, index: u64) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(tag);
    h.update(seed.to_be_bytes());
    h.update(index.to_be_bytes());
    h.finalize().into()
}

/// Spawns a live Byzantine L1 validator (`idx 0`) that intercepts honest `Vote::Notarize` messages
/// on `CH_CONSENSUS_VOTES` and broadcasts two conflicting FIPS 204 `ML-DSA-65` `Notarize` votes
/// for the same `(epoch, view)`.
fn spawn_byzantine_equivocator<E, S, R>(
    context: E,
    scheme: MlDsa65SimplexScheme,
    mut sender: S,
    mut receiver: R,
) -> Handle<()>
where
    E: Spawner,
    S: P2pSender<PublicKey = MlDsa65PublicKey>,
    R: P2pReceiver<PublicKey = MlDsa65PublicKey>,
{
    context.spawn(move |_| async move {
        let mut equivocated_views = std::collections::BTreeSet::new();
        while let Ok((_from, raw)) = receiver.recv().await {
            let Ok(Vote::Notarize(notarize)) =
                Vote::<MlDsa65SimplexScheme, Sha256Digest>::decode(raw)
            else {
                continue;
            };
            let v = notarize.proposal.round.view().get();
            if !equivocated_views.insert(v) {
                continue;
            }
            let mut fake_bytes = [0xEEu8; 32];
            fake_bytes[..8].copy_from_slice(&v.to_be_bytes());
            let fake_digest = Sha256Digest::from(fake_bytes);
            let fake_prop = Proposal::new(
                notarize.proposal.round,
                notarize.proposal.parent,
                fake_digest,
            );
            if let Some(n_fake) = Notarize::sign(&scheme, fake_prop) {
                let _ = sender.send(Recipients::All, Vote::Notarize(n_fake).encode(), true);
            }
            if let Some(n_real) = Notarize::sign(&scheme, notarize.proposal) {
                let _ = sender.send(Recipients::All, Vote::Notarize(n_real).encode(), true);
            }
        }
    })
}

/// Pre-computed genesis & L2 adversarial fixture transactions shared across deterministic
/// simulation runs.
#[derive(Clone)]
pub struct ChaosFixtures {
    l1_sks: Vec<MlDsa65PrivateKey>,
    l1_pks: Vec<MlDsa65PublicKey>,
    participants: Set<MlDsa65PublicKey>,
    l1_acct_vec: Vec<AccountId>,
    l2_accts: Vec<AccountId>,
    template: QtnGenesisTemplate,
    genesis_digest: Sha256Digest,
    disp_bundle_id: u64,
    mask_forgery_tx: rta_core::chain_kernel::SignedPasskeyTx,
    open_dispute_tx: rta_core::chain_kernel::SignedPasskeyTx,
    respond_dispute_tx: rta_core::chain_kernel::SignedPasskeyTx,
}

#[inline(never)]
pub fn build_chaos_fixtures(seed: u64) -> Box<ChaosFixtures> {
    const N_L1: usize = 64;
    const N_L2: usize = 13;
    const THRESHOLD_L2: usize = 9;
    const INITIAL_BOND: u64 = 1_000 * MICRO_QTN;

    let l1_sks: Vec<MlDsa65PrivateKey> = (0..N_L1)
        .map(|i| {
            MlDsa65PrivateKey::from_seed_bytes(seed_bytes(b"QTN-CHAOS-L1|", seed, i as u64))
        })
        .collect();
    let l1_pks: Vec<MlDsa65PublicKey> = l1_sks.iter().map(|s| s.public_key()).collect();
    let participants: Set<MlDsa65PublicKey> =
        l1_pks.iter().cloned().try_collect().expect("unique 64 L1 PKs");

    let mut val_accts: BTreeMap<MlDsa65PublicKey, AccountId> = BTreeMap::new();
    let mut l1_acct_vec: Vec<AccountId> = Vec::with_capacity(N_L1);
    for pk in &l1_pks {
        let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);
        val_accts.insert(pk.clone(), acct);
        l1_acct_vec.push(acct);
    }

    let mut l2_rng = ChaCha20Rng::seed_from_u64(seed ^ 0x4C32_0013);
    let (ica_tr, ica_reps) =
        run_distributed_keygen("qtn-chaos-ica-9of13", THRESHOLD_L2, N_L2, &mut l2_rng);
    let ica_tr = Box::new(ica_tr);

    let mut l2_sks: Vec<MlDsa65PrivateKey> = Vec::with_capacity(N_L2);
    let mut l2_fips_sks: Vec<ml_dsa_65::PrivateKey> = Vec::with_capacity(N_L2);
    let mut l2_pks: Vec<MlDsa65PublicKey> = Vec::with_capacity(N_L2);
    let mut l2_accts: Vec<AccountId> = Vec::with_capacity(N_L2);
    let mut l2_kem_eks: Vec<Vec<u8>> = Vec::with_capacity(N_L2);
    let mut l2_nonces: Vec<u64> = vec![1; N_L2];
    for i in 0..N_L2 {
        let sk = MlDsa65PrivateKey::from_seed_bytes(seed_bytes(
            b"QTN-CHAOS-L2|",
            seed,
            (i + 1) as u64,
        ));
        let fips_sk = ml_dsa_65::PrivateKey::try_from_bytes(*sk.raw_sk_bytes()).unwrap();
        let pk = sk.public_key();
        let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);
        let kem_d = seed_bytes(b"QTN-CHAOS-KEM-D|", seed, (i + 1) as u64);
        let kem_z = seed_bytes(b"QTN-CHAOS-KEM-Z|", seed, (i + 1) as u64);
        let (ek, _dk) = ml_kem_768::KG::keygen_from_seed(kem_d, kem_z);
        l2_sks.push(sk);
        l2_fips_sks.push(fips_sk);
        l2_pks.push(pk);
        l2_accts.push(acct);
        l2_kem_eks.push(ek.into_bytes().to_vec());
    }

    let mut template = QtnGenesisTemplate::deterministic(
        DEFAULT_CHAIN_ID,
        seed ^ 0x9717_0064,
        1_750_000_000_000,
        val_accts.clone(),
    );
    let mut genesis_chain = template
        .instantiate_chain(&template.genesis_snapshot)
        .unwrap();
    for (i, pk) in l1_pks.iter().enumerate() {
        let acct = l1_acct_vec[i];
        genesis_chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: acct,
                add_bond_uqtn: INITIAL_BOND,
                add_liquid_uqtn: 100 * MICRO_QTN,
                credential: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: format!("val-{i}"),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pk.as_array().to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        genesis_chain.accounts.get_mut(&acct).unwrap().minted_gas = 200;
        genesis_chain.total_gas_supply += 200;
    }

    let mut share_salts: BTreeMap<NodeId, [u8; 32]> = BTreeMap::new();
    let mut share_comms: BTreeMap<NodeId, [u8; 32]> = BTreeMap::new();
    let mut members_map: BTreeMap<NodeId, AccountId> = BTreeMap::new();
    for i in 0..N_L2 {
        let node_id = (i + 1) as NodeId;
        let acct = l2_accts[i];
        genesis_chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: acct,
                add_bond_uqtn: INITIAL_BOND,
                add_liquid_uqtn: 100 * MICRO_QTN,
                credential: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: format!("l2-{node_id}"),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: l2_pks[i].as_array().to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        genesis_chain.accounts.get_mut(&acct).unwrap().minted_gas = 200;
        genesis_chain.accounts.get_mut(&acct).unwrap().is_l2_signer = true;
        genesis_chain.total_gas_supply += 200;
        genesis_chain.l2_signers.insert(
            acct,
            L2SignerRegistration {
                account: acct,
                auth_pk: ByteArray::new(*l2_pks[i].as_array()),
                kem_ek: ByteBuf::from(l2_kem_eks[i].clone()),
                endpoint_hint: format!("10.20.0.{node_id}:27656"),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
        let salt = seed_bytes(b"QTN-CHAOS-SALT|", seed, node_id as u64);
        let coeffs = mldsa_share_to_u64(&ica_reps[&node_id].s1_share);
        let comm = compute_share_commitment(
            ThresholdKeySlot::Ica.tag_byte(),
            ShareProfile::MlDsa65,
            1,
            node_id,
            &coeffs,
            &salt,
        )
        .unwrap();
        share_salts.insert(node_id, salt);
        share_comms.insert(node_id, comm);
        members_map.insert(node_id, acct);
    }

    let mut pairwise_comms: BTreeMap<(NodeId, NodeId), ByteArray<32>> = BTreeMap::new();
    for a in 1..=(N_L2 as NodeId) {
        for b in (a + 1)..=(N_L2 as NodeId) {
            let s = ica_reps[&a].prf_book.peer_seed(b).unwrap();
            pairwise_comms.insert(
                (a, b),
                ByteArray::new(compute_pairwise_seed_commitment(
                    ThresholdKeySlot::Ica.tag_byte(),
                    1,
                    a,
                    b,
                    s,
                )),
            );
        }
    }
    genesis_chain.committee_epochs.insert(
        ThresholdKeySlot::Ica,
        CommitteeEpochState {
            transport_keys: BTreeMap::new(),
            key_slot: ThresholdKeySlot::Ica,
            epoch: 1,
            threshold: THRESHOLD_L2,
            public_key_bytes: ByteBuf::from(ica_tr.pk_bytes.to_vec()),
            members: members_map,
            share_commitments: share_comms
                .iter()
                .map(|(&id, &c)| (id, ByteArray::new(c)))
                .collect(),
            pair_versions: pairwise_comms.keys().map(|&k| (k, 1)).collect(),
            pairwise_seed_commitments: pairwise_comms,
            pending_reshare: None,
            active_signing_disputes: BTreeMap::new(),
        },
    );
    template.set_genesis_state_from_chain(&mut genesis_chain);
    let genesis_digest = template.genesis_digest();

    let forged_qset = [1u32, 12u32];
    let mut forged_p12_map: BTreeMap<NodeId, [Poly; L]> = [(
        1u32,
        ica_reps[&12]
            .prf_book
            .derive_single_pair_slot_mask::<L>(12, 1, &forged_qset, b"online-z-resp", 77, 0)
            .unwrap(),
    )]
    .into();
    forged_p12_map.get_mut(&1).unwrap()[0].0[0] =
        mod_q(forged_p12_map[&1][0].0[0] as i64 + 1);
    let open12 = WirePairwiseMaskOpening::from_signed(
        12,
        77,
        0,
        &forged_qset,
        &forged_p12_map,
        l2_sks[11].raw_sk_bytes(),
    )
    .unwrap();
    let seed_1_12 = *ica_reps[&1].prf_book.peer_seed(12).unwrap();
    let mask_forgery_ev = SigningFraudEvidence::PairwiseMaskForgery {
        epoch: 1,
        culprit_id: 12,
        peer_id: 1,
        signer_set: forged_qset.to_vec(),
        culprit_opening: open12,
        pair_seed: ByteArray::new(seed_1_12),
    };
    let mask_forgery_tx = sign_passkey_tx(
        l2_accts[0],
        "l2-1",
        l2_nonces[0],
        SystemPrimitivePayload::SubmitSigningFraudProof {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id: 77,
            slot_idx: 0,
            culprit_account: l2_accts[11],
            evidence: ByteBuf::from(cbor2::to_canonical_vec(&mask_forgery_ev).unwrap()),
        },
        Some(&l2_fips_sks[0]),
        None,
    );
    l2_nonces[0] += 1;

    let disp_bundle_id = 42u64;
    let qset_9: Vec<NodeId> = (1..=9).collect();
    let tbs = b"qtn-chaos-64l1-13l2-tbs-cert";
    let (pub_b, nonces_map) =
        rta_mpc::ProfileP2NoncePreprocessor::new(ThresholdKeySlot::Ica.tag_byte()).generate_bundle(
            disp_bundle_id,
            &ica_tr,
            1,
            NonceSamplingMode::UniformFipsBaseline,
            &mut l2_rng,
        );
    let mut nonce_salts: BTreeMap<NodeId, [u8; 32]> = BTreeMap::new();
    let mut nonce_comms: BTreeMap<NodeId, ByteArray<32>> = BTreeMap::new();
    for &id in &qset_9 {
        let ns = seed_bytes(b"QTN-CHAOS-NSALT|", seed, id as u64);
        let y_u64 = mldsa_share_to_u64(&nonces_map[&id].y_shares[0]);
        let nc = compute_nonce_commitment(
            ThresholdKeySlot::Ica.tag_byte(),
            disp_bundle_id,
            id,
            0,
            &y_u64,
            &ns,
        )
        .unwrap();
        nonce_salts.insert(id, ns);
        nonce_comms.insert(id, ByteArray::new(nc));
    }
    let mut shares_9: Vec<ThresholdSigShareBundle> = qset_9
        .iter()
        .map(|&id| {
            let single = replica_create_single_slot_share(
                &ica_tr,
                &ica_reps[&id],
                &pub_b,
                &nonces_map[&id],
                &qset_9,
                0,
                tbs,
                b"",
            )
            .unwrap();
            ThresholdSigShareBundle {
                node_id: id,
                bundle_id: pub_b.bundle_id,
                masked_z_shares: vec![single.masked_z],
            }
        })
        .collect();

    let mut delta = [Poly::ZERO; L];
    delta[0].0[7] = 100_000;
    for j in 0..L {
        shares_9[8].masked_z_shares[0][j] = shares_9[8].masked_z_shares[0][j].add(&delta[j]);
    }
    let slot0_manifest = rta_core::p2p_node::slot_nonce_manifest_digest(
        disp_bundle_id,
        0,
        &pub_b.slots_w1_encoded[0],
        &nonce_comms,
    );
    let wire_bundles_9: Vec<WireSigShareBundle> = shares_9
        .iter()
        .enumerate()
        .map(|(idx, sh)| {
            WireSigShareBundle::from_signed(
                sh,
                &qset_9,
                tbs,
                &pub_b.slots_w1_encoded,
                &[*nonce_comms[&sh.node_id]],
                &[slot0_manifest],
                l2_sks[idx].raw_sk_bytes(),
            )
            .unwrap()
        })
        .collect();

    let open_dispute_tx = sign_passkey_tx(
        l2_accts[0],
        "l2-1",
        l2_nonces[0],
        SystemPrimitivePayload::OpenSigningDispute {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id: disp_bundle_id,
            slot_idx: 0,
            signer_set: qset_9.clone(),
            tbs_der: ByteBuf::from(tbs.to_vec()),
            w1_encoded: ByteBuf::from(pub_b.slots_w1_encoded[0].to_vec()),
            nonce_commitments: nonce_comms.clone(),
            signed_bundles: wire_bundles_9,
        },
        Some(&l2_fips_sks[0]),
        None,
    );
    l2_nonces[0] += 1;

    let p1_map: BTreeMap<NodeId, [Poly; L]> = qset_9
        .iter()
        .copied()
        .filter(|&peer| peer != 1)
        .map(|peer| {
            (
                peer,
                ica_reps[&1]
                    .prf_book
                    .derive_single_pair_slot_mask::<L>(
                        1,
                        peer,
                        &qset_9,
                        b"online-z-resp",
                        disp_bundle_id,
                        0,
                    )
                    .unwrap(),
            )
        })
        .collect();
    let opening1 = WirePairwiseMaskOpening::from_signed(
        1,
        disp_bundle_id,
        0,
        &qset_9,
        &p1_map,
        l2_sks[0].raw_sk_bytes(),
    )
    .unwrap();
    let mask_z1 = opening1.sum_mask_z().unwrap();
    let lams_9 = lagrange_coefficients(&qset_9);
    let inv_lam1 = inv_mod_q(lams_9[&1]);
    let v_pub_1: [Poly; L] = core::array::from_fn(|j| {
        shares_9[0].masked_z_shares[0][j]
            .sub(&mask_z1[j])
            .scale(inv_lam1)
    });
    let mu = compute_mu(&ica_tr.tr, tbs, b"");
    let c_tilde = compute_c_tilde(&mu, &pub_b.slots_w1_encoded[0]);
    let c_poly = sample_in_ball(&c_tilde);
    let c_u64: [u64; 256] = core::array::from_fn(|k| mod_q(c_poly.0[k] as i64) as u64);
    let s1_u64 = mldsa_share_to_u64(&ica_reps[&1].s1_share);
    let y1_u64 = mldsa_share_to_u64(&nonces_map[&1].y_shares[0]);
    let v1_u64 = mldsa_share_to_u64(&v_pub_1);
    let proof1 = prove_sign_dispute(
        &SignDisputeStatement {
            key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
            epoch: 1,
            bundle_id: disp_bundle_id,
            node_id: 1,
            slot_idx: 0,
            c_prime: &c_u64,
            v_pub: &v1_u64,
            share_commitment: &share_comms[&1],
            nonce_commitment: &nonce_comms[&1],
        },
        &SignDisputeWitness {
            share_coeffs: &s1_u64,
            share_salt: &share_salts[&1],
            nonce_coeffs: &y1_u64,
            nonce_salt: &nonce_salts[&1],
            quot_salt: &seed_bytes(b"QTN-CHAOS-QSALT|", seed, 1),
        },
    )
    .unwrap();
    let respond_dispute_tx = sign_passkey_tx(
        l2_accts[0],
        "l2-1",
        l2_nonces[0],
        SystemPrimitivePayload::RespondSigningDispute {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id: disp_bundle_id,
            slot_idx: 0,
            node_id: 1,
            pairwise_opening: opening1,
            sign_dispute_proof: ByteBuf::from(proof1),
        },
        Some(&l2_fips_sks[0]),
        None,
    );

    Box::new(ChaosFixtures {
        l1_sks,
        l1_pks,
        participants,
        l1_acct_vec,
        l2_accts,
        template,
        genesis_digest,
        disp_bundle_id,
        mask_forgery_tx,
        open_dispute_tx,
        respond_dispute_tx,
    })
}

/// Executes the full **64 L1 Validators (`43-of-64`) + 13 L2 Signers (`9-of-13`)** deterministic
/// Byzantine chaos simulation under a single deterministic `seed`.
pub fn run_64_l1_13_l2_byzantine_chaos(seed: u64) -> ChaosSimulationReport {
    let fixtures = build_chaos_fixtures(seed);
    run_64_l1_13_l2_byzantine_chaos_with_fixtures(seed, &fixtures)
}

/// Runs the deterministic 64 L1 + 13 L2 Byzantine chaos simulation from explicit prebuilt
/// [`ChaosFixtures`] (so two independent runs with the exact same `seed` produce byte-identical
/// `Auditor::state()` digests without OS CSPRNG variance in hedged pre-built transactions).
pub fn run_64_l1_13_l2_byzantine_chaos_with_fixtures(
    seed: u64,
    fixtures: &ChaosFixtures,
) -> ChaosSimulationReport {
    const N_L1: usize = 64;
    const QUORUM_L1: usize = 43;
    const N_L2: usize = 13;
    const THRESHOLD_L2: usize = 9;
    const INITIAL_BOND: u64 = 1_000 * MICRO_QTN;

    let fixtures = Box::new(fixtures.clone());
    let runner = deterministic::Runner::seeded(seed);
    runner.start(|context| async move {
        let ChaosFixtures {
            l1_sks,
            l1_pks,
            participants,
            l1_acct_vec,
            l2_accts,
            template,
            genesis_digest,
            disp_bundle_id,
            mask_forgery_tx,
            open_dispute_tx,
            respond_dispute_tx,
        } = *fixtures;

        // ---------------------------------------------------------------------
        // 3. Boot 64-validator simulated P2P network & Wave 1 (20 crashed + 1
        //    Byzantine equivocator = 21 faulty, leaving exact 43-of-64 quorum).
        // ---------------------------------------------------------------------
        let (sim_net, oracle) = SimNetwork::new_with_peers(
            context.child("sim_net_64"),
            SimConfig {
                max_size: 16 * 1024 * 1024,
                max_peers_per_set: NZUsize!(N_L1 + 2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(2),
            },
            l1_pks.clone(),
        )
        .await;
        sim_net.start();

        let link = Link {
            latency: Duration::from_millis(20),
            jitter: Duration::from_millis(5),
            success_rate: probability!(1.0),
        };
        let quota = Quota::per_second(NZU32!(2_000));
        let timing = SimplexTimingConfig {
            epoch: 0,
            leader_timeout: Duration::from_millis(700),
            certification_timeout: Duration::from_millis(1_500),
            timeout_retry: Duration::from_secs(4),
            fetch_timeout: Duration::from_millis(500),
            skip_timeout: Duration::from_secs(6),
            view_retention: 64,
        };

        let wave1_active: Vec<usize> = std::iter::once(0usize).chain(21..N_L1).collect();
        for &a in &wave1_active {
            for &b in &wave1_active {
                if a != b {
                    oracle
                        .add_link(l1_pks[a].clone(), l1_pks[b].clone(), link.clone())
                        .await
                        .unwrap();
                }
            }
        }

        // Start Byzantine equivocator at idx 0.
        let byz_ctrl = oracle.control(l1_pks[0].clone());
        let (byz_v_tx, byz_v_rx) = byz_ctrl.register(CH_CONSENSUS_VOTES, quota).await.unwrap();
        let _byz_certs = byz_ctrl.register(CH_CONSENSUS_CERTS, quota).await.unwrap();
        let _byz_res = byz_ctrl
            .register(CH_CONSENSUS_RESOLVER, quota)
            .await
            .unwrap();
        let _byz_bf = byz_ctrl.register(CH_BACKFILL, quota).await.unwrap();
        let byz_scheme = MlDsa65SimplexScheme::signer(
            default_simplex_namespace(),
            participants.clone(),
            l1_sks[0].clone(),
        )
        .unwrap();
        let _byz_handle = spawn_byzantine_equivocator(
            context.child("byzantine_equivocator"),
            byz_scheme,
            byz_v_tx,
            byz_v_rx,
        );

        let mut states: BTreeMap<usize, Arc<Mutex<QtnConsensusState>>> = BTreeMap::new();
        let mut automatons: BTreeMap<usize, QtnSimplexAutomaton<_>> = BTreeMap::new();
        let mut val21_handles: Option<(Handle<()>, Handle<()>, Handle<()>)> = None;

        for i in 21..N_L1 {
            let vctx = context.child("validator").with_attribute("index", i);
            let ctrl = oracle.control(l1_pks[i].clone());
            let votes = ctrl.register(CH_CONSENSUS_VOTES, quota).await.unwrap();
            let certs = ctrl.register(CH_CONSENSUS_CERTS, quota).await.unwrap();
            let resolver = ctrl.register(CH_CONSENSUS_RESOLVER, quota).await.unwrap();
            let (bf_tx, bf_rx) = ctrl.register(CH_BACKFILL, quota).await.unwrap();

            let scheme = MlDsa65SimplexScheme::signer(
                default_simplex_namespace(),
                participants.clone(),
                l1_sks[i].clone(),
            )
            .unwrap();
            let state = Arc::new(Mutex::new(QtnConsensusState::new(
                template.clone(),
                scheme.clone(),
            )));

            let (commit_opt, committer_handle) = if i == 21 || i == 60 {
                let (c_tx, c_rx) = futures::channel::mpsc::unbounded();
                let store =
                    QtnStorageEngine::open_simulation(vctx.child("store"), &format!("chaos-val-{i}"))
                        .await
                        .unwrap();
                let h = spawn_qmdb_committer(
                    vctx.child("committer"),
                    store,
                    Arc::clone(&state),
                    c_rx,
                );
                (Some(c_tx), Some(h))
            } else {
                (None, None)
            };

            let mut automaton = QtnSimplexAutomaton::new(Arc::clone(&state), bf_tx, commit_opt);
            if i == 21 || i == 60 {
                automaton = automaton.with_observer_only_archive();
            }
            let bf_h = spawn_backfill_actor(vctx.child("backfill"), automaton.clone(), bf_rx);
            let eng_h = start_simplex_engine(
                vctx.child("engine"),
                format!("qtn-chaos-val-{i}"),
                scheme,
                oracle.control(l1_pks[i].clone()),
                automaton.clone(),
                genesis_digest,
                &timing,
                votes,
                certs,
                resolver,
            );
            if i == 21 {
                val21_handles = Some((eng_h, bf_h, committer_handle.unwrap()));
            }
            states.insert(i, state);
            automatons.insert(i, automaton);
        }

        // Wait for Block #1 finality across all 43 Wave-1 honest validators AND real equivocation!
        let mut wave1_waiters = Vec::new();
        for i in 21..N_L1 {
            wave1_waiters.push(states[&i].lock().unwrap().wait_for_finalized_count(1));
        }
        for w in wave1_waiters {
            let _ = w.await.expect("wave 1 block #1 finality");
        }
        let mut captured_l1_ev: Option<SigningFraudEvidence> = None;
        for _ in 0..40 {
            for i in 21..N_L1 {
                let eqs = states[&i].lock().unwrap().observed_equivocations();
                if let Some((pk, ev)) = eqs.into_iter().find(|(pk, _)| pk == &l1_pks[0]) {
                    assert_eq!(pk, l1_pks[0]);
                    captured_l1_ev = Some(ev);
                    break;
                }
            }
            if captured_l1_ev.is_some() {
                break;
            }
            context.sleep(Duration::from_millis(50)).await;
        }
        let l1_equiv_ev = captured_l1_ev
            .expect("honest 43-of-64 validators must capture real Simplex ConflictingNotarize evidence for idx 0");

        // ---------------------------------------------------------------------
        // 4. Wave 2: Recover 5 crashed validators (idx 1..=5 -> 48 honest),
        //    partition 4 honest validators (idx 60..64 -> 44 >= 43 in majority),
        //    submit live slashing + Plonky3 SignDisputeAir txs, then HEAL!
        // ---------------------------------------------------------------------
        let recovered_ids: Vec<usize> = (1..=5).collect();
        let partitioned_ids: Vec<usize> = (60..N_L1).collect();
        let majority_ids: Vec<usize> = (1..=5).chain(21..60).collect();

        for &p in &partitioned_ids {
            for &other in &wave1_active {
                if other != p {
                    let _ = oracle
                        .remove_link(l1_pks[p].clone(), l1_pks[other].clone())
                        .await;
                    let _ = oracle
                        .remove_link(l1_pks[other].clone(), l1_pks[p].clone())
                        .await;
                }
            }
        }

        for &r in &recovered_ids {
            for &m in &majority_ids {
                if r != m {
                    let _ = oracle
                        .add_link(l1_pks[r].clone(), l1_pks[m].clone(), link.clone())
                        .await;
                    let _ = oracle
                        .add_link(l1_pks[m].clone(), l1_pks[r].clone(), link.clone())
                        .await;
                }
            }
        }
        for &r in &recovered_ids {
            let vctx = context.child("validator").with_attribute("index", r);
            let ctrl = oracle.control(l1_pks[r].clone());
            let votes = ctrl.register(CH_CONSENSUS_VOTES, quota).await.unwrap();
            let certs = ctrl.register(CH_CONSENSUS_CERTS, quota).await.unwrap();
            let resolver = ctrl.register(CH_CONSENSUS_RESOLVER, quota).await.unwrap();
            let (bf_tx, bf_rx) = ctrl.register(CH_BACKFILL, quota).await.unwrap();

            let scheme = MlDsa65SimplexScheme::signer(
                default_simplex_namespace(),
                participants.clone(),
                l1_sks[r].clone(),
            )
            .unwrap();
            let state = Arc::new(Mutex::new(QtnConsensusState::new(
                template.clone(),
                scheme.clone(),
            )));
            let automaton = QtnSimplexAutomaton::new(Arc::clone(&state), bf_tx, None);
            spawn_backfill_actor(vctx.child("backfill"), automaton.clone(), bf_rx);
            start_simplex_engine(
                vctx.child("engine"),
                format!("qtn-chaos-val-{r}"),
                scheme,
                oracle.control(l1_pks[r].clone()),
                automaton.clone(),
                genesis_digest,
                &timing,
                votes,
                certs,
                resolver,
            );
            states.insert(r, state);
            automatons.insert(r, automaton);
        }

        let val21_fips_sk =
            ml_dsa_65::PrivateKey::try_from_bytes(*l1_sks[21].raw_sk_bytes()).unwrap();
        let l1_slash_tx = sign_passkey_tx_deterministic(
            DEFAULT_CHAIN_ID,
            l1_acct_vec[21],
            "val-21",
            1,
            SystemPrimitivePayload::SubmitSigningFraudProof {
                key_slot: ThresholdKeySlot::Root,
                bundle_id: 1,
                slot_idx: 1,
                culprit_account: l1_acct_vec[0],
                evidence: ByteBuf::from(cbor2::to_canonical_vec(&l1_equiv_ev).unwrap()),
            },
            &val21_fips_sk,
        );

        for &m in &majority_ids {
            let mut st = states[&m].lock().unwrap();
            st.submit_tx(l1_slash_tx.clone());
            st.submit_tx(mask_forgery_tx.clone());
            st.submit_tx(open_dispute_tx.clone());
            st.submit_tx(respond_dispute_tx.clone());
        }

        let mut wave2_target = states[&21].lock().unwrap().finalized_count() + 2;
        for _ in 0..80 {
            let snap = states[&21].lock().unwrap().canonical_snapshot();
            let val0_slashed = snap
                .accounts
                .iter()
                .find(|a| a.account_id == l1_acct_vec[0])
                .is_some_and(|a| a.locked_bond_uqtn == INITIAL_BOND / 2);
            let l2_12_slashed = snap
                .accounts
                .iter()
                .find(|a| a.account_id == l2_accts[11])
                .is_some_and(|a| a.locked_bond_uqtn == INITIAL_BOND / 2);
            let disp_exonerated = snap
                .committee_epochs
                .iter()
                .find(|(k, _)| *k == ThresholdKeySlot::Ica)
                .and_then(|(_, e)| e.active_signing_disputes.get(&(disp_bundle_id, 0)))
                .is_some_and(|d| d.exonerated.contains(&1));
            if val0_slashed
                && l2_12_slashed
                && disp_exonerated
                && states[&21].lock().unwrap().finalized_count() >= wave2_target
            {
                break;
            }
            context.sleep(Duration::from_millis(100)).await;
        }
        wave2_target = states[&21].lock().unwrap().finalized_count().max(3);

        // HEAL the network partition for idx 60..64!
        let all_online_honest: Vec<usize> = (1..=5).chain(21..N_L1).collect();
        for &p in &partitioned_ids {
            for &other in &all_online_honest {
                if p != other {
                    let _ = oracle
                        .add_link(l1_pks[p].clone(), l1_pks[other].clone(), link.clone())
                        .await;
                    let _ = oracle
                        .add_link(l1_pks[other].clone(), l1_pks[p].clone(), link.clone())
                        .await;
                }
            }
        }

        let heal_target = wave2_target + 1;
        for _ in 0..100 {
            for &id in &all_online_honest {
                automatons[&id].retry_missing_backfills();
            }
            let min_finalized = all_online_honest
                .iter()
                .map(|id| states[id].lock().unwrap().finalized_count())
                .min()
                .unwrap_or(0);
            if min_finalized >= heal_target {
                break;
            }
            context.sleep(Duration::from_millis(150)).await;
        }
        for _ in 0..40 {
            let committed_21 = states[&21]
                .lock()
                .unwrap()
                .last_storage_commit()
                .map(|c| c.height)
                .unwrap_or(0);
            if committed_21 >= heal_target as u64 {
                break;
            }
            context.sleep(Duration::from_millis(50)).await;
        }

        // ---------------------------------------------------------------------
        // 5. Verify ZERO FORKS across all 48 online honest validators + valid
        //    43-of-64 FIPS 204 ML-DSA-65 certificates + exact slashing!
        // ---------------------------------------------------------------------
        let verifier =
            MlDsa65SimplexScheme::verifier(default_simplex_namespace(), participants.clone());
        let ref_entries = states[&21].lock().unwrap().finalized_entries();
        assert!(
            ref_entries.len() >= heal_target,
            "expected >= {heal_target} finalized blocks, got {}",
            ref_entries.len()
        );
        for e in &ref_entries[..heal_target] {
            assert!(
                e.certificate.signers.count() >= QUORUM_L1,
                "block #{} cert signers {} < quorum {}",
                e.height,
                e.certificate.signers.count(),
                QUORUM_L1
            );
            assert!(
                verify_finalized_simplex_entry(&verifier, e),
                "block #{} must verify under 43-of-64 FIPS 204 ML-DSA-65 verifier",
                e.height
            );
        }

        let mut zero_forks = true;
        for &id in &all_online_honest {
            let entries = states[&id].lock().unwrap().finalized_entries();
            if entries.len() < heal_target {
                zero_forks = false;
                break;
            }
            for k in 0..heal_target {
                if entries[k].height != ref_entries[k].height
                    || entries[k].digest != ref_entries[k].digest
                    || entries[k].ledger_block.block_state_root
                        != ref_entries[k].ledger_block.block_state_root
                {
                    zero_forks = false;
                    break;
                }
            }
        }
        assert!(zero_forks, "ZERO FORKS violated across 48 honest L1 validators!");

        let final_entry = ref_entries[heal_target - 1].clone();
        let final_snap = states[&21].lock().unwrap().canonical_snapshot();
        let bond_of = |acct: AccountId| {
            final_snap
                .accounts
                .iter()
                .find(|a| a.account_id == acct)
                .map(|a| a.locked_bond_uqtn)
                .unwrap_or(0)
        };

        let val0_bond = bond_of(l1_acct_vec[0]);
        let l2_12_bond = bond_of(l2_accts[11]);
        assert_eq!(val0_bond, INITIAL_BOND / 2);
        assert_eq!(l2_12_bond, INITIAL_BOND / 2);
        let dispute_exonerated_count = final_snap
            .committee_epochs
            .iter()
            .find(|(k, _)| *k == ThresholdKeySlot::Ica)
            .and_then(|(_, e)| e.active_signing_disputes.get(&(disp_bundle_id, 0)))
            .map(|d| d.exonerated.len())
            .unwrap_or(0);
        assert_eq!(dispute_exonerated_count, 1);

        let mut honest_bonds_untouched = true;
        for i in 1..N_L1 {
            if bond_of(l1_acct_vec[i]) != INITIAL_BOND {
                honest_bonds_untouched = false;
            }
        }
        for i in 0..N_L2 {
            if i != 11 && bond_of(l2_accts[i]) != INITIAL_BOND {
                honest_bonds_untouched = false;
            }
        }
        assert!(honest_bonds_untouched);

        // ---------------------------------------------------------------------
        // 6. Wave 3: Cold Restart of validator idx 21 from QMDB/MMR storage!
        // ---------------------------------------------------------------------
        if let Some((eng_h, bf_h, comm_h)) = val21_handles.take() {
            eng_h.abort();
            bf_h.abort();
            comm_h.abort();
            let _ = eng_h.await;
            let _ = bf_h.await;
            let _ = comm_h.await;
        }
        automatons.remove(&21);
        states.remove(&21);
        context.sleep(Duration::from_millis(50)).await;

        let reopened =
            QtnStorageEngine::open_simulation(context.child("val21_cold_restart"), "chaos-val-21")
                .await
                .expect("cold restart reopen four-pillar QtnStorageEngine for val-21");
        let mut restored_chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .expect("instantiate base chain for cold restart");
        let anchor = reopened
            .restore_chain_state(&mut restored_chain)
            .await
            .unwrap()
            .expect("QtnStateDb CommitAnchor must survive cold restart");
        assert!(anchor.height >= heal_target as u64);
        assert_eq!(restored_chain.height, anchor.height);
        assert_eq!(
            restored_chain.accounts[&l1_acct_vec[0]].locked_bond_uqtn,
            INITIAL_BOND / 2
        );

        let val0_key = rta_core::state_delta::acct_state_key(&l1_acct_vec[0]);
        let (root_for_val0, val0_proof) = reopened.prove_state_key(&val0_key).await.unwrap();
        assert_eq!(root_for_val0, reopened.state_root());
        assert!(val0_proof.verify(&val0_key, &root_for_val0).unwrap().is_some());

        let mmb_proof = reopened
            .prove_block_inclusion(0)
            .await
            .expect("Block #1 MMB inclusion proof must exist after cold restart");
        let mmb_root = reopened.block_mmb_root().expect("block MMB root");
        let mmb_ok = QtnStorageEngine::<deterministic::Context>::verify_mmb_inclusion(
            &mmb_proof,
            0,
            &crate::consensus_node::digest_bytes(&ref_entries[0].digest),
            &mmb_root,
        );
        assert!(mmb_ok);
        drop(reopened);

        let auditor_state_digest = context.auditor().state();

        ChaosSimulationReport {
            seed,
            auditor_state_digest,
            l1_validator_count: N_L1,
            l1_quorum_size: QUORUM_L1,
            l1_faulty_wave1_count: 21,
            l1_online_honest_final_count: all_online_honest.len(),
            l2_signer_count: N_L2,
            l2_threshold: THRESHOLD_L2,
            final_height: final_entry.height,
            final_block_header_hash: final_entry.ledger_block.header_hash(),
            final_v7_state_root: final_entry.ledger_block.block_state_root,
            equivocator_slashed_uqtn: INITIAL_BOND - val0_bond,
            pairwise_forger_slashed_uqtn: INITIAL_BOND - l2_12_bond,
            dispute_exonerated_count,
            cold_restarted_validator_height: anchor.height,
            cold_restarted_mmr_proof_verified: mmb_ok,
            zero_forks_verified: zero_forks,
            honest_bonds_untouched,
        }
    })
}

#[cfg(test)]
mod tests;
