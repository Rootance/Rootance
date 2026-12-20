use super::*;
use commonware_runtime::{deterministic, Runner as _, Storage as _, Supervisor as _};
use qtn_core::pq_vetkd::try_replica_vetkd_share_to_vault_bytes;
use qtn_core::{pq_vetkd::run_pq_vetkd_dkg_with_rho, shamir::setup_pairwise_prf_network};
use rand::SeedableRng;

type Fixture = (ReplicaVetKdShare, ConsumedNonceFrame, VetKdDerivedBinding);

fn fixture_with_slots(n: u8, pool_slots: usize) -> (SignerVaultData, [u8; 32], Vec<Fixture>) {
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(147);
    let books = setup_pairwise_prf_network(5, &mut rng);
    let data = SignerVaultData::generate_fresh_vetkd(
        1,
        1,
        Zeroizing::new(vec![]),
        books[&1].peer_seeds.clone(),
    );
    let rho = [47; 32];
    let mut fixtures = vec![];
    for tag in 1..=n {
        let (mpk, mut shares) = run_pq_vetkd_dkg_with_rho(
            1,
            3,
            &[1, 2, 3, 4, 5],
            pool_slots,
            &books,
            rho,
            &mut rng,
        )
        .unwrap();
        let rep = shares.remove(&1).unwrap();
        let frame = ConsumedNonceFrame {
            kind: NonceTombstoneKind::VetKdSession,
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 1,
            primary_id: 1,
            sub_slot: 1,
            bitmap: 0,
            key_id: mpk.master_key_id().unwrap(),
            request_digest: [tag; 32],
            binding_digest: [tag + 1; 32],
        };
        let binding = VetKdDerivedBinding {
            decision: ByteArray::new(frame.binding_digest),
            epoch: 1,
            session_id: 1,
            slot_id: 0,
            delta_z_digest: ByteArray::new([tag + 2; 32]),
            transcript_digest: ByteArray::new([3; 32]),
            output_digest: ByteArray::new([4; 32]),
            retain_through: 101,
            path: None,
            public_tpk_verified: false,
        };
        fixtures.push((rep, frame, binding));
    }
    (data, rho, fixtures)
}

fn fixture(n: u8) -> (SignerVaultData, [u8; 32], Vec<Fixture>) {
    fixture_with_slots(n, 1)
}

mod handover;
mod legacy;
mod refill;
mod retention;
mod slots;
