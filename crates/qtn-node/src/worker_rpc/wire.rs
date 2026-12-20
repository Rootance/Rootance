use super::*;

/// Computes the deterministic stream digest binding `(call_id, decision, total_shares, ordered shares)`
/// for chunked [`Job::WitnessBegin`] / [`Job::WitnessPart`] / [`Job::WitnessFinish`] streaming (`V12`).
pub fn witness_session_digest(
    call_id: u64,
    decision: Id,
    shares: &[Contribution],
) -> Result<Id, String> {
    let mut claims = Vec::with_capacity(shares.len());
    for (idx, c) in shares.iter().enumerate() {
        claims.push((idx as u32, c.node, c.claim()?));
    }
    Ok(Id::new(hash(
        "WitnessStreamV3",
        &(call_id, decision, shares.len() as u32, claims),
    )?))
}

/// Streams a `Contribution` slice to a worker over `WitnessBegin -> WitnessPart* -> WitnessFinish`
/// so the size of an individual CBOR frame is independent of committee threshold.
pub fn stream_witness_to_worker(
    reader: &mut impl Read,
    writer: &mut impl Write,
    call_id: u64,
    decision: Id,
    shares: &[Contribution],
) -> Result<Reply, String> {
    let mut replies = stream_witness(call_id, decision, shares, |job| {
        write_frame(writer, job)?;
        let raw = read_frame(reader)?.ok_or("worker closed stream")?;
        Ok(vec![(0, decode(&raw, MAX_JOB)?)])
    })?;
    Ok(replies.pop().ok_or("missing witness reply")?.1)
}

/// Share the framing and acknowledgement checks between a pipe and the
/// supervised fan-out. There is only one contribution in flight at a time.
pub fn stream_witness(
    call_id: u64,
    decision: Id,
    shares: &[Contribution],
    mut exchange: impl FnMut(&Job) -> Result<Vec<(u32, Reply)>, String>,
) -> Result<Vec<(u32, Reply)>, String> {
    let session_digest = witness_session_digest(call_id, decision, shares)?;
    let mut roster = None;
    for n in 0..=shares.len() {
        let job = if n == 0 {
            Job::WitnessBegin {
                call_id,
                decision,
                total_shares: shares.len() as u32,
                session_digest,
            }
        } else {
            Job::WitnessPart {
                call_id,
                decision,
                index: (n - 1) as u32,
                share: shares[n - 1].clone(),
            }
        };
        let replies = exchange(&job)?;
        let participants: Vec<_> = replies.iter().map(|r| r.0).collect();
        if participants.is_empty()
            || *roster.get_or_insert_with(|| participants.clone()) != participants
        {
            return Err("witness participant change".into());
        }
        if replies
            .iter()
            .any(|(_, r)| matches!(r, Reply::Refused { .. }))
        {
            return Ok(replies);
        }
        if !replies
            .iter()
            .all(|(_, r)| matches!(r,Reply::WitnessAck {accepted} if *accepted == n as u32))
        {
            return Err("unexpected witness acknowledgement".into());
        }
    }
    let replies = exchange(&Job::WitnessFinish {
        call_id,
        decision,
        session_digest,
    })?;
    if !replies.iter().map(|r| r.0).eq(roster.unwrap_or_default()) {
        return Err("missing witness".into());
    }
    Ok(replies)
}

/// Drives the synchronized Distributed Secret `SampleG` (`VK-01`) + optimistic `Job::Derive` (`VK-06`)
/// across `threshold` live `qtn-signer` worker pipes (`0` critical-path STARKs!).
pub fn drive_distributed_vetkd_derive_on_pipes<R: Read, W: Write>(
    pipes: &mut [(u32, &mut R, &mut W)],
    call_id: u64,
    decision: Id,
    enforced_scope: &str,
    enforced_identity: &str,
) -> Result<(Vec<Contribution>, Vec<u8>), String> {
    let _ = (enforced_scope, enforced_identity);
    drive_vetkd_rounds(call_id, decision, |job| {
        let mut framed = Vec::new();
        write_frame(&mut framed, job)?;
        let mut replies = Vec::with_capacity(pipes.len());
        // Dispatch to all peers before waiting. No worker depends on the
        // previous worker's result within one round.
        for (_, _, writer) in pipes.iter_mut() {
            writer
                .write_all(&framed)
                .and_then(|_| writer.flush())
                .map_err(|e| e.to_string())?;
        }
        for (id, reader, _) in pipes.iter_mut() {
            let raw = read_frame(*reader)?.ok_or("worker closed stream")?;
            replies.push((*id, decode(&raw, MAX_JOB)?));
        }
        Ok(replies)
    })
}

/// The transport must return one reply per participant for each barrier.
pub fn drive_vetkd_rounds(
    call_id: u64,
    decision: Id,
    mut exchange: impl FnMut(&Job) -> Result<Vec<(u32, Reply)>, String>,
) -> Result<(Vec<Contribution>, Vec<u8>), String> {
    let result = drive_vetkd_inner(call_id, decision, &mut exchange);
    if result.is_err() {
        // Only remove ephemeral state. Never undo durable consumption.
        let _ = exchange(&Job::CancelVetKd { call_id, decision });
    }
    result
}

pub(super) fn drive_vetkd_inner(
    call_id: u64,
    decision: Id,
    exchange: &mut impl FnMut(&Job) -> Result<Vec<(u32, Reply)>, String>,
) -> Result<(Vec<Contribution>, Vec<u8>), String> {
    let mut meta: Option<(Id, u64, u64, u64)> = None;
    let mut current_msgs: Vec<VetKdSampleGRoundMsg> = Vec::new();

    let begin_job = Job::VetKdSampleGBegin { call_id, decision };
    for (expected_id, reply) in exchange(&begin_job)? {
        match reply {
            Reply::VetKdSampleGRound {
                node,
                mpk_digest,
                epoch,
                session_id,
                slot_id,
                msg,
            } if node == expected_id && msg.sender_id == expected_id => {
                if let Some((md, ep, sid, sl)) = meta {
                    if (md, ep, sid, sl) != (mpk_digest, epoch, session_id, slot_id) {
                        return Err("SampleG metadata disagreement across workers".into());
                    }
                } else {
                    meta = Some((mpk_digest, epoch, session_id, slot_id));
                }
                current_msgs.push(msg);
            }
            Reply::Refused { reason } => return Err(reason),
            _ => return Err("unexpected VetKdSampleGBegin reply".into()),
        }
    }
    let meta = meta.ok_or("empty worker pipe list")?;
    let participants: Vec<_> = current_msgs.iter().map(|m| m.sender_id).collect();
    if participants.windows(2).any(|w| w[0] >= w[1]) {
        return Err("unordered SampleG participants".into());
    }

    let delta_z_packed = loop {
        let step_job = Job::VetKdSampleGStep {
            call_id,
            decision,
            incoming: current_msgs,
        };
        let mut next_msgs = Vec::new();
        let mut agreed_done: Option<(Vec<u8>, Id, Id)> = None;
        let replies = exchange(&step_job)?;
        if !replies.iter().map(|(id, _)| id).eq(participants.iter()) {
            return Err("SampleG participant change".into());
        }
        for (expected_id, reply) in replies {
            match reply {
                Reply::VetKdSampleGRound {
                    node,
                    msg,
                    mpk_digest,
                    epoch,
                    session_id,
                    slot_id,
                } if node == expected_id
                    && msg.sender_id == expected_id
                    && (mpk_digest, epoch, session_id, slot_id) == meta =>
                {
                    next_msgs.push(msg);
                }
                Reply::VetKdSampleGDone {
                    node,
                    delta_z_packed,
                    delta_z_digest,
                    final_transcript_digest,
                } if node == expected_id && delta_z_packed.len() == VETKD_DELTA_Z_PACKED_BYTES => {
                    let dz = delta_z_packed.into_vec();
                    if let Some((ref prev_dz, prev_dig, tr)) = agreed_done {
                        if tr != final_transcript_digest
                            || prev_dig != delta_z_digest
                            || prev_dz != &dz
                        {
                            return Err(
                                "Oblivious SampleG delta disagreement across workers".into()
                            );
                        }
                    } else {
                        agreed_done = Some((dz, delta_z_digest, final_transcript_digest));
                    }
                }
                Reply::Refused { reason } => return Err(reason),
                _ => return Err("unexpected VetKdSampleGStep reply".into()),
            }
        }
        if let Some((dz, _, _)) = agreed_done {
            if !next_msgs.is_empty() {
                return Err("Oblivious SampleG round desync across workers".into());
            }
            break dz;
        }
        current_msgs = next_msgs;
    };

    let derive_job = Job::Derive {
        call_id,
        decision,
        delta_z_packed: ByteBuf::from(delta_z_packed.clone()),
    };
    let mut shares = Vec::new();
    for (expected_id, reply) in exchange(&derive_job)? {
        match reply {
            Reply::Share { contribution } if contribution.node == expected_id => {
                shares.push(contribution);
            }
            Reply::Refused { reason } => return Err(reason),
            _ => return Err("unexpected Job::Derive reply".into()),
        }
    }
    if !shares
        .iter()
        .map(|c| c.node)
        .eq(participants.iter().copied())
    {
        return Err("missing derivation share".into());
    }
    Ok((shares, delta_z_packed))
}

/// Dispute-fallback coordinator over worker pipes (`R2-VK-02`): requests deterministic
/// `Job::ProveDisputedDerivation` STARK proofs from every signer in `pipes`, returning
/// `(received_contributions, refusing_or_erroring_signers)` so faulty signers can be slashed.
pub fn drive_vetkd_dispute_on_pipes(
    pipes: &mut [(u32, &mut dyn Read, &mut dyn Write)],
    call_id: u64,
    decision: Id,
    delta_z_packed: &[u8],
) -> (Vec<Contribution>, BTreeMap<u32, String>) {
    let mut scratch = Vec::with_capacity(128 * 1024);
    let mut ask = |r: &mut dyn Read, w: &mut dyn Write, job: &Job| -> Result<Reply, String> {
        scratch.clear();
        scratch.extend_from_slice(&[0u8; 4]);
        cbor2::to_canonical_vec_into(job, &mut scratch).map_err(|e| e.to_string())?;
        let payload_len = scratch.len() - 4;
        if payload_len > MAX_JOB {
            return Err("oversized worker request".into());
        }
        scratch[..4].copy_from_slice(&(payload_len as u32).to_be_bytes());
        w.write_all(&scratch)
            .and_then(|_| w.flush())
            .map_err(|e| e.to_string())?;
        let raw = read_frame(&mut *r)?.ok_or("worker closed stream")?;
        decode(&raw, MAX_JOB)
    };
    let job = Job::ProveDisputedDerivation {
        call_id,
        decision,
        delta_z_packed: ByteBuf::from(delta_z_packed.to_vec()),
    };
    let mut shares = Vec::with_capacity(pipes.len());
    let mut faults = BTreeMap::new();
    for (expected_id, r, w) in pipes.iter_mut() {
        match ask(*r, *w, &job) {
            Ok(Reply::Share { contribution }) if contribution.node == *expected_id => {
                shares.push(contribution);
            }
            Ok(Reply::Refused { reason }) => {
                faults.insert(*expected_id, reason);
            }
            Ok(_) => {
                faults.insert(
                    *expected_id,
                    "unexpected ProveDisputedDerivation reply".into(),
                );
            }
            Err(e) => {
                faults.insert(*expected_id, e);
            }
        }
    }
    shares.sort_by_key(|c| c.node);
    (shares, faults)
}

pub(super) fn decode_worker_job(bytes: &[u8]) -> Result<Job, String> {
    // Keep the reconnect-capable writer's explicit key 47 for existing peers.
    // The original finish frame had just key 45. Check that exact schema canonically too.
    #[derive(Cbor)]
    enum OriginalFinish {
        BeaconAcceptFinish {
            #[cbor(key = 45)]
            batch_id: u64,
        },
    }
    decode(bytes, MAX_JOB).or_else(|err| {
        // Map and field headers take 23 bytes, a u64 at most 9.
        if bytes.len() > 32 {
            return Err(err);
        }
        match decode::<OriginalFinish>(bytes, MAX_JOB) {
            Ok(OriginalFinish::BeaconAcceptFinish { batch_id }) => Ok(Job::BeaconAcceptFinish {
                batch_id,
                active_batch_id: None,
                finish_params: None,
            }),
            Err(_) => Err(err),
        }
    })
}

pub fn read_frame(reader: &mut (impl Read + ?Sized)) -> Result<Option<Vec<u8>>, String> {
    let mut len = [0; 4];
    loop {
        match reader.read(&mut len[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    reader
        .read_exact(&mut len[1..])
        .map_err(|e| e.to_string())?;
    let n = u32::from_be_bytes(len) as usize;
    if n == 0 || n > MAX_JOB {
        return Err("invalid worker frame size".into());
    }
    let mut bytes = vec![0; n];
    reader.read_exact(&mut bytes).map_err(|e| e.to_string())?;
    Ok(Some(bytes))
}
pub fn write_frame(
    writer: &mut (impl Write + ?Sized),
    msg: &impl serde::Serialize,
) -> Result<(), String> {
    let mut framed = vec![0u8; 4];
    cbor2::to_canonical_vec_into(msg, &mut framed).map_err(|e| e.to_string())?;
    let payload_len = framed.len() - 4;
    if payload_len > MAX_JOB {
        return Err("oversized worker response".into());
    }
    framed[..4].copy_from_slice(&(payload_len as u32).to_be_bytes());
    writer
        .write_all(&framed)
        .and_then(|_| writer.flush())
        .map_err(|e| e.to_string())
}
