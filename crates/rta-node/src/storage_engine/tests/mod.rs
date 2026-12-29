use super::*;
use commonware_runtime::{deterministic, Runner as _};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes};
use rta_core::{
    chain_kernel::{
        derive_account_id, sign_passkey_tx, CosePasskeyAlg, PasskeyCredential,
        SystemPrimitivePayload, MICRO_RTA,
    },
    dkg::run_distributed_keygen,
    fast_plane::FastConsensusPlane,
    mtc_plants::{
        cert_smt_key, encode_mtc_serial, leaf_or_mtc_cert_smt_key, CertLifecycleStatus,
        CertRegistryLedger, CtCertRecord, TbsCertLogEntryParams, DER_ALG_ID_ML_DSA_65,
    },
    p2p_node::{spawn_replica_tcp_daemon, NetworkedP2pCluster},
    pq_tkd::run_pq_tkd_dkg_with_ids,
    shamir::setup_pairwise_prf_network,
    system_ops::SystemOp,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

mod g0;
mod records_org;

pub(crate) fn make_small_chain_for_stateless_test(seed: u64) -> Box<Chain> {
    Box::new(make_small_chain(seed))
}

fn make_small_chain(seed: u64) -> Chain {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let (tr, reps) = run_distributed_keygen("qmdb-test-ica", 2, 3, &mut rng);
    let prf = setup_pairwise_prf_network(3, &mut rng);
    let (tkd_mpk, tkd_reps) =
        run_pq_tkd_dkg_with_ids(1, 2, &[1, 2, 3], 2, &prf, &mut rng).unwrap();
    let (coord_pk, coord_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x5A; 32]);
    let coord_pk_bytes = coord_pk.into_bytes();
    let mut addrs = BTreeMap::new();
    let mut pks = BTreeMap::new();
    for id in 1..=3u32 {
        let (addr, pk) = spawn_replica_tcp_daemon(
            tr.clone(),
            reps[&id].clone(),
            Some(tkd_reps[&id].clone()),
            coord_pk_bytes,
            None,
        );
        addrs.insert(id, addr);
        pks.insert(id, pk);
    }
    let cluster = std::sync::Arc::new(NetworkedP2pCluster::new(
        addrs,
        pks,
        coord_sk.into_bytes(),
    ));
    let fast = FastConsensusPlane::bootstrap(2, 3, &mut rng);
    let mut chain = Chain::new(
        CertRegistryLedger::new(),
        fast,
        cluster,
        tr,
        rta_core::x509::DistinguishedName {
            country: "US".into(),
            organization: "Rootance Test".into(),
            common_name: "RTA Test ICA".into(),
        },
        [0x11; 20],
        Vec::new(),
        Vec::new(),
        tkd_mpk,
        std::collections::VecDeque::new(),
    );
    chain.chain_id = rta_core::chain_kernel::DEFAULT_CHAIN_ID.into();
    chain
}

mod anchors;
mod audit_hardening;
mod mtc;
mod restart;
mod visibility;
