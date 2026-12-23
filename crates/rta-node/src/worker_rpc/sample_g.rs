//! The supervisor names a finalized decision. All SampleG traffic stays
//! between its authenticated participants, including the final transcript echo.
use super::*;
use crate::ceremony_net::MeshAbort;
use rta_mpc::active::{MpcTransport, Packet};

pub(crate) const DOMAIN: u8 = 47;
pub(crate) const MAX_PACKET: usize = 4 * rta_core::mp12_mpc::MAX_VETKD_MPC_PACKET_SCALARS + 4096;

impl WorkerNetwork {
    pub(super) fn authorize_vetkd<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        call_id: u64,
        decision: Id,
        action: Hash,
    ) -> Result<VerifiedOrder, String> {
        let (head, proofs) = self.fresh(v, call_id, action)?;
        head.authorize(
            action,
            call_id,
            &self.genesis.ica_transcript.pk_bytes,
            &[],
            &proofs,
            *decision,
            false,
        )
    }

    pub(super) fn sample_g_mesh<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        auth: &VerifiedOrder,
        decision: Id,
    ) -> Result<(Mesh, Hash), String> {
        let e = auth.call()?.execution().ok_or("missing execution")?;
        let d = e.derivation.as_ref().ok_or("missing decision")?;
        if d.signers.len() != auth.state.threshold
            || !d.signers.contains(&v.data.node_id)
            || d.signers.windows(2).any(|w| w[0] >= w[1])
            || auth.expected != *decision
        {
            return Err("wrong SampleG quorum".into());
        }
        let mut peers = BTreeMap::new();
        for &id in &d.signers {
            let member = auth.members.get(&id).ok_or("missing SampleG participant")?;
            let peer = [&self.peers, &self.successor_peers]
                .into_iter()
                .filter_map(|m| m.get(&id))
                .find(|p| member.active && member.auth_pk == p.auth && member.kem_ek == p.transport)
                .ok_or_else(|| format!("unverified SampleG endpoint {id}"))?;
            if let Some(key) = &v.data.offline {
                let tag = Id::new(hash("OfflinePeer", &(id, &peer.auth, &peer.transport))?);
                if key.roster.get(&id) != Some(&tag) {
                    return Err("SampleG DKG pin mismatch".into());
                }
            }
            peers.insert(id, peer.clone());
        }
        let net = Network {
            plan: Plan {
                chain: e.context.chain_id.clone(),
                slot: Slot::VetKd,
                key: e.context.key_id,
                epoch: auth.state.epoch,
                number: d.session_id,
                participants: d.signers.clone(),
                roster_root: Network::root(&peers)?,
                width: 1,
                proving_parallelism: 1,
            },
            peers,
        };
        let session = hash("vetkd-sample-g", &(decision, net.plan.roster_root))?;
        let io = SealedDelivery::for_network(&net, &v.data)?;
        Ok((Mesh::connect_online(&net, &v.data, &io, session)?, session))
    }
}

pub(super) fn run(
    mesh: &mut Mesh,
    session: Hash,
    mut state: InteractiveObliviousSampleG,
    mut msg: VetKdSampleGRoundMsg,
) -> Result<(Vec<u8>, (Hash, Hash)), String> {
    let node = state.node_id;
    let start = std::time::Instant::now();
    loop {
        if start.elapsed() >= Duration::from_secs(60) {
            return Err("SampleG session expired".into());
        }
        let round = u64::from(msg.round) + 1;
        let packet = |receiver, payload, previous, phase, round| Packet {
            session,
            sender: node,
            receiver,
            previous,
            domain: DOMAIN,
            phase,
            round,
            payload: Zeroizing::new(payload),
            signature: Vec::new(),
        };
        let packets = state
            .signer_set
            .iter()
            .map(|&id| {
                let payload =
                    cbor2::to_canonical_vec(&msg.for_recipient(id)).map_err(|e| e.to_string())?;
                Ok::<_, String>(packet(id, payload, *msg.prev_transcript_digest, 0, round))
            })
            .collect::<Result<_, _>>()?;
        let mut incoming = Vec::with_capacity(state.signer_set.len());
        for p in mesh.exchange(packets)? {
            let m: VetKdSampleGRoundMsg = decode(&p.payload, MAX_PACKET)?;
            if m.sender_id != p.sender
                || !m.auth_sig.is_empty()
                || !p.signature.is_empty()
                || m.private_envelopes
                    .iter()
                    .any(|(&id, env)| id != node && !env.ciphertext.is_empty())
            {
                return Err("invalid SampleG mesh sender or envelope".into());
            }
            incoming.push(m);
        }
        match state.step(incoming)? {
            ObliviousSampleGStepOut::NextRound(m) => msg = m,
            ObliviousSampleGStepOut::Done {
                delta_z_packed,
                delta_z_digest,
                final_transcript_digest,
            } => {
                let echo = state
                    .signer_set
                    .iter()
                    .map(|&id| {
                        packet(
                            id,
                            delta_z_digest.to_vec(),
                            final_transcript_digest,
                            1,
                            round + 1,
                        )
                    })
                    .collect();
                if mesh
                    .exchange(echo)?
                    .iter()
                    .any(|p| p.payload.as_slice() != delta_z_digest || !p.signature.is_empty())
                {
                    return Err("SampleG transcript mismatch".into());
                }
                eprintln!(
                    "[vetkd] sample_g_rounds={round} elapsed_ms={}",
                    start.elapsed().as_millis()
                );
                return Ok((delta_z_packed, (delta_z_digest, final_transcript_digest)));
            }
        }
    }
}

use rta_core::mp12_mpc::{
    prepare_batch_on_links, PreparedSampleG, DEFAULT_SAMPLE_G_BATCH_SIZE,
};

pub(crate) const MAX_SAMPLE_G_PREPARATIONS: usize = 32;

pub(super) struct Preparation {
    ids: Vec<u32>,
    seq: u64,
    epoch: u64,
    batch_size: usize,
    abort: MeshAbort,
    task: Option<std::thread::JoinHandle<Result<Vec<PreparedSampleG>, String>>>,
    batch_digest: Option<Id>,
    data: std::collections::VecDeque<PreparedSampleG>,
}

impl Drop for Preparation {
    fn drop(&mut self) {
        self.abort.shutdown();
        if let Some(task) = self.task.take() {
            let _ = task.join();
        }
    }
}

impl Preparation {
    fn start(
        mut mesh: Mesh,
        session: Hash,
        node: u32,
        epoch: u64,
        ids: Vec<u32>,
        threshold: usize,
        batch_size: usize,
        seq: u64,
    ) -> Result<Self, String> {
        let abort = mesh.abort_handle()?;
        let seeds = mesh.preparation_seeds()?;
        let members = ids.clone();
        let task = std::thread::Builder::new()
            .name("vetkd-prepare".into())
            .spawn(move || {
                prepare_group(
                    &mut mesh,
                    session,
                    node,
                    epoch,
                    &members,
                    threshold,
                    batch_size,
                    seeds,
                )
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            ids,
            seq,
            epoch,
            batch_size,
            abort,
            task: Some(task),
            batch_digest: None,
            data: std::collections::VecDeque::new(),
        })
    }

    fn slot_count(&self) -> usize {
        if self.task.is_some() {
            self.batch_size
        } else {
            self.data.len()
        }
    }

    pub(super) fn matches_epoch(&self, epoch: u64) -> bool {
        self.epoch == epoch && (self.task.is_some() || !self.data.is_empty())
    }

    #[cfg(test)]
    pub(super) fn stub_inflight_for_test(epoch: u64, seq: u64) -> Self {
        Self {
            ids: vec![1, 2, 3],
            seq,
            epoch,
            batch_size: 1,
            abort: MeshAbort::default(),
            task: Some(std::thread::spawn(|| Ok(Vec::new()))),
            batch_digest: None,
            data: std::collections::VecDeque::new(),
        }
    }

    fn poll(&mut self) -> Result<Option<Id>, String> {
        if self.task.as_ref().is_some_and(|t| t.is_finished()) {
            let task = self.task.take().ok_or("missing preparation task")?;
            let slots = task.join().map_err(|_| "preparation stopped")??;
            let first = slots.first().ok_or("empty preparation batch")?;
            self.batch_digest = Some(Id::new(first.digest()));
            self.data = slots.into();
            self.abort = MeshAbort::default();
        }
        Ok(self.batch_digest)
    }

    #[cfg(test)]
    fn poll_slot(
        slot: &mut Option<Self>,
        ids: &[u32],
        epoch: u64,
    ) -> Result<Option<Option<Id>>, String> {
        let Some(p) = slot.as_mut() else {
            return Ok(None);
        };
        if p.ids != ids || p.epoch != epoch {
            *slot = None;
            return Ok(None);
        }
        match p.poll() {
            Ok(prepared) => Ok(Some(prepared)),
            Err(e) => {
                *slot = None;
                Err(e)
            }
        }
    }

    fn poll_queue(
        queue: &mut std::collections::VecDeque<Self>,
        ids: &[u32],
        seq: u64,
        epoch: u64,
    ) -> Result<Option<Option<Id>>, String> {
        queue.retain(|p| p.epoch == epoch && (p.task.is_some() || !p.data.is_empty()));
        if let Some(pos) = queue.iter().position(|p| p.ids == ids && p.seq == seq) {
            return match queue[pos].poll() {
                Ok(prepared) => Ok(Some(prepared)),
                Err(e) => {
                    queue.remove(pos);
                    Err(e)
                }
            };
        }
        Ok(None)
    }

    pub(super) fn take_matching(
        queue: &mut std::collections::VecDeque<Self>,
        digest: Id,
        epoch: u64,
    ) -> Result<PreparedSampleG, String> {
        queue.retain(|p| p.epoch == epoch);
        let mut idx = 0;
        while idx < queue.len() {
            match queue[idx].poll() {
                Ok(Some(_)) => {
                    if let Some(s_pos) = queue[idx]
                        .data
                        .iter()
                        .position(|slot| slot.digest() == *digest)
                    {
                        let taken = queue[idx]
                            .data
                            .remove(s_pos)
                            .ok_or("missing SampleG preparation")?;
                        if queue[idx].data.is_empty() {
                            queue.remove(idx);
                        }
                        return Ok(taken);
                    }
                    idx += 1;
                }
                Ok(None) => idx += 1,
                Err(_) => {
                    queue.remove(idx);
                }
            }
        }
        Err("missing SampleG preparation".into())
    }

    #[cfg(test)]
    pub(super) fn take(mut self, digest: Id, epoch: u64) -> Result<PreparedSampleG, String> {
        if self.epoch != epoch || self.poll()?.is_none() {
            return Err("stale SampleG preparation".into());
        }
        let pos = self
            .data
            .iter()
            .position(|s| s.digest() == *digest)
            .ok_or_else(|| String::from("stale SampleG preparation"))?;
        self.data
            .remove(pos)
            .ok_or_else(|| "missing SampleG preparation".into())
    }
}

impl WorkerNetwork {
    pub(super) fn prepare_sample_g<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        live: &mut Session,
        ids: Vec<u32>,
        seq: u64,
        batch: u32,
    ) -> Result<Reply, String> {
        if ids.is_empty() {
            if seq == 0 {
                live.preparations.clear();
            } else {
                live.preparations.retain(|p| p.seq != seq);
            }
            return Ok(Reply::Discarded);
        }
        let node = v.data.node_id;
        let epoch = v.data.epoch;
        if v.data.key_slot != Slot::VetKd
            || v.pending_rotation()?.is_some()
            || ids.len() < 3
            || !ids.contains(&node)
            || ids.windows(2).any(|w| w[0] >= w[1])
        {
            return Err("invalid preparation group".into());
        }
        let seq_num = seq.max(1);
        let batch_size = (batch.max(1) as usize).min(DEFAULT_SAMPLE_G_BATCH_SIZE);
        if let Some(prepared) =
            Preparation::poll_queue(&mut live.preparations, &ids, seq_num, epoch)?
        {
            return Ok(Reply::SampleGPreparation { prepared });
        }
        let (chain, key_id, threshold, peers) = if v.imported_mode() && v.data.offline.is_none() {
            if !v.has_scoped_masters()? {
                return Ok(Reply::Discarded);
            }
            let chain = self.genesis.chain_id.clone();
            let key_id = Id::new(hash("ScopedSampleGPrep", &(&chain, epoch))?);
            let (head, proofs) = self.fresh(
                v,
                0,
                action_digest(
                    "PrepareSampleG",
                    node,
                    &hash("PrepGroup", &(key_id, seq_num, batch_size as u32, &ids))?,
                )?,
            )?;
            let DecodedStateEntry::CommitteeEpoch(state) =
                head.lookup(&proofs, comm_state_key(Slot::VetKd))?
            else {
                return Err("missing committee for SampleG preparation".into());
            };
            if state.epoch != epoch
                || ids.len() < state.threshold
                || ids.len() > state.members.len()
            {
                return Err("invalid preparation group".into());
            }
            let mut roster_pins = BTreeMap::new();
            for &id in &ids {
                let who = state.members.get(&id).ok_or("unverified preparation peer")?;
                let DecodedStateEntry::L2Signer(mut reg) =
                    head.lookup(&proofs, signer_state_key(who))?
                else {
                    return Err("missing L2Signer for SampleG preparation".into());
                };
                if let Some(ek) = state.transport_keys.get(&id) {
                    reg.kem_ek = ek.clone();
                }
                if !reg.active {
                    return Err("inactive preparation peer".into());
                }
                roster_pins.insert(
                    id,
                    Id::new(hash("OfflinePeer", &(id, &reg.auth_pk, &reg.kem_ek))?),
                );
            }
            head.still_fresh()?;
            let peers =
                select_preparation_peers(&self.peers, &self.successor_peers, &ids, &roster_pins)?;
            (chain, key_id, state.threshold, peers)
        } else {
            let key = self.vetkd_key(v)?;
            if key.chain != self.genesis.chain_id
                || ids.len() < key.threshold()
                || ids.len() > key.roster.len()
            {
                return Err("invalid preparation group".into());
            }
            let peers =
                select_preparation_peers(&self.peers, &self.successor_peers, &ids, &key.roster)?;
            (key.chain.clone(), key.key_id, key.threshold(), peers)
        };
        let net = Network {
            plan: Plan {
                chain,
                slot: Slot::VetKd,
                key: key_id,
                epoch,
                number: seq_num,
                participants: ids.clone(),
                roster_root: Network::root(&peers)?,
                width: batch_size as u8,
                proving_parallelism: 1,
            },
            peers,
        };
        let session = hash("VetKdPreparation", &net.plan)?;
        let io = SealedDelivery::for_network(&net, &v.data)?;
        let mesh = Mesh::connect_online(&net, &v.data, &io, session)?;
        while live
            .preparations
            .iter()
            .map(Preparation::slot_count)
            .sum::<usize>()
            + batch_size
            > MAX_SAMPLE_G_PREPARATIONS
            && !live.preparations.is_empty()
        {
            let pop_whole = live
                .preparations
                .front()
                .is_none_or(|front| front.task.is_some() || front.data.len() <= 1);
            if pop_whole {
                live.preparations.pop_front();
            } else if let Some(front) = live.preparations.front_mut() {
                front.data.pop_front();
            }
        }
        live.preparations.push_back(Preparation::start(
            mesh, session, node, epoch, ids, threshold, batch_size, seq_num,
        )?);
        Ok(Reply::SampleGPreparation { prepared: None })
    }
}

fn select_preparation_peers(
    primary: &BTreeMap<u32, Peer>,
    successor: &BTreeMap<u32, Peer>,
    ids: &[u32],
    roster: &BTreeMap<u32, Id>,
) -> Result<BTreeMap<u32, Peer>, String> {
    let mut peers = BTreeMap::new();
    for &id in ids {
        let expected = roster.get(&id).ok_or("unverified preparation peer")?;
        let mut found = None;
        for table in [primary, successor] {
            let Some(peer) = table.get(&id) else {
                continue;
            };
            let pin = Id::new(hash("OfflinePeer", &(id, &peer.auth, &peer.transport))?);
            if pin == *expected {
                found = Some(peer.clone());
                break;
            }
        }
        let peer = found.ok_or("unverified preparation peer")?;
        peers.insert(id, peer);
    }
    Ok(peers)
}

#[allow(clippy::too_many_arguments)]
fn prepare_group(
    mesh: &mut Mesh,
    session: Hash,
    node: u32,
    epoch: u64,
    members: &[u32],
    threshold: usize,
    batch_size: usize,
    seeds: BTreeMap<u32, Hash>,
) -> Result<Vec<PreparedSampleG>, String> {
    prepare_batch_on_links(
        node,
        epoch,
        members,
        threshold,
        batch_size,
        seeds,
        session,
        |r, previous, packets| {
            let out = packets
                .into_iter()
                .map(|(receiver, payload)| Packet {
                    session,
                    sender: node,
                    receiver,
                    round: u64::from(r) + 1,
                    domain: DOMAIN,
                    phase: 2,
                    previous,
                    payload,
                    signature: vec![],
                })
                .collect();
            mesh.exchange(out)?
                .into_iter()
                .map(|p| {
                    if !p.signature.is_empty() {
                        return Err("unexpected preparation signature".into());
                    }
                    Ok((p.sender, p.payload))
                })
                .collect()
        },
    )
}

#[cfg(test)]
#[test]
fn preparation_peers_follow_rotated_pins_and_clear_failed_polls() {
    let peer = |id: u32, transport: u8| Peer {
        addr: format!("127.0.0.1:{}", 19000 + id),
        auth: ByteArray::new([id as u8; rta_core::ring::PK_BYTES]),
        transport: ByteBuf::from(vec![transport; 32]),
    };
    let pin = |id: u32, p: &Peer| {
        Id::new(hash("OfflinePeer", &(id, &p.auth, &p.transport)).unwrap())
    };
    let primary = BTreeMap::from([(1, peer(1, 1)), (2, peer(2, 1)), (3, peer(3, 1))]);
    let successor = BTreeMap::from([(1, peer(1, 2)), (2, peer(2, 2)), (4, peer(4, 2))]);
    let rotated_roster = successor
        .iter()
        .map(|(&id, p)| (id, pin(id, p)))
        .collect::<BTreeMap<_, _>>();
    let selected =
        select_preparation_peers(&primary, &successor, &[1, 2, 4], &rotated_roster).unwrap();
    assert_eq!(selected, successor);
    assert!(select_preparation_peers(&primary, &BTreeMap::new(), &[1, 2, 4], &rotated_roster).is_err());

    let mut failed = Some(Preparation {
        ids: vec![1, 2, 3],
        seq: 1,
        epoch: 1,
        batch_size: 1,
        abort: MeshAbort::default(),
        task: Some(std::thread::spawn(|| Err("mpc peer 2: connection timeout".into()))),
        batch_digest: None,
        data: std::collections::VecDeque::new(),
    });
    while !failed.as_ref().unwrap().task.as_ref().unwrap().is_finished() {
        std::thread::sleep(Duration::from_millis(1));
    }
    let err = Preparation::poll_slot(&mut failed, &[1, 2, 3], 1).unwrap_err();
    assert_eq!(err, "mpc peer 2: connection timeout");
    assert!(failed.is_none());
    assert_eq!(Preparation::poll_slot(&mut failed, &[1, 2, 3], 1).unwrap(), None);
}

#[cfg(test)]
#[test]
fn cancelling_preparation_releases_the_listener_port() {
    crate::ceremony_net::assert_mesh_released_on_drop(|mesh, session| {
        Preparation::start(mesh, session, 1, 1, vec![1, 2, 3], 3, 1, 1).unwrap()
    });
}

#[cfg(test)]
#[test]
fn mesh_routes_private_sample_g_and_recovers_the_identity() {
    use crate::signer_vault::SignerVaultData;
    use rta_core::pq_vetkd::*;
    use rand::SeedableRng;

    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(4321);
    let books = rta_core::shamir::setup_pairwise_prf_network(7, &mut rng);
    let (master, reps) =
        run_pq_vetkd_dkg_with_ids(1, 5, &[1, 2, 3, 4, 5, 6, 7], 1, &books, &mut rng).unwrap();
    let ids = vec![1, 2, 4, 5, 7];
    let mut peers = BTreeMap::new();
    let mut vaults = Vec::new();
    let mut sockets = Vec::new();
    for &node in &ids {
        let v =
            SignerVaultData::generate_fresh(node, Slot::VetKd, 1, vec![], vec![], BTreeMap::new());
        let key = MlDsa65PrivateKey::from_seed_bytes(*v.auth_sk_seed);
        let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        peers.insert(
            node,
            Peer {
                addr: sock.local_addr().unwrap().to_string(),
                auth: ByteArray::new(*key.raw_pk_bytes()),
                transport: v.kem_ek.clone(),
            },
        );
        sockets.push(sock);
        vaults.push(v);
    }
    let net = Network {
        plan: Plan {
            chain: "bench".into(),
            slot: Slot::VetKd,
            key: Id::new(master.master_key_id().unwrap()),
            epoch: 1,
            number: 42,
            participants: ids.clone(),
            roster_root: Network::root(&peers).unwrap(),
            width: 1,
            proving_parallelism: 1,
        },
        peers,
    };
    let session = hash("vetkd-sample-g", &(Id::new([9; 32]), net.plan.roster_root)).unwrap();
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    drop(sockets);
    let preparation = hash("VetKdPreparation", &net.plan).unwrap();
    let threshold = master.threshold;
    let mut jobs = std::thread::scope(|scope| {
        let mut handles = vec![];
        for v in &vaults {
            let (net, ids) = (&net, ids.clone());
            handles.push(scope.spawn(move || {
                let io = SealedDelivery::for_network(net, v).unwrap();
                let mesh = Mesh::connect_online(net, v, &io, preparation).unwrap();
                Preparation::start(mesh, preparation, v.node_id, 1, ids, threshold, 1, 1).unwrap()
            }));
        }
        handles
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect::<Vec<_>>()
    });
    // Only the first worker has seen an idle status poll. The rest must
    // harvest their completed job directly when the order arrives.
    let until = std::time::Instant::now() + Duration::from_secs(90);
    while jobs.iter().any(|p| !p.task.as_ref().unwrap().is_finished()) {
        assert!(std::time::Instant::now() < until, "preparation timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
    let digest = jobs[0].poll().unwrap().unwrap();
    let shares = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for (v, job) in vaults.iter().zip(jobs) {
            let (net, ids, rep, tpk) = (&net, &ids, &reps[&v.node_id], &tpk);
            handles.push(scope.spawn(move || {
                let prepared = job.take(digest, 1).unwrap();
                let io = SealedDelivery::for_network(net, v).unwrap();
                let mut mesh = Mesh::connect_online(net, v, &io, session).unwrap();
                let (state, msg) = InteractiveObliviousSampleG::start_prepared(
                    rep,
                    ids,
                    42,
                    0,
                    "test",
                    "alice",
                    None,
                    None,
                    Some(prepared),
                )
                .unwrap();
                let (delta, _) = run(&mut mesh, session, state, msg).unwrap();
                replica_derive_encrypted_vetkd_share_with_delta(
                    rep, ids, 42, 0, "test", "alice", None, tpk, &delta,
                )
                .unwrap()
            }));
        }
        handles
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect::<Vec<_>>()
    });
    let agg = aggregate_encrypted_vetkd_shares(&shares, ids.len()).unwrap();
    client_recover_and_verify_identity_key(&master, &tsk, "test", "alice", &agg).unwrap();
}
