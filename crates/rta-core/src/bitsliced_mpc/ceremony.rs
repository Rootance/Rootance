use super::*;

// ============================================================================
// Public Helpers & Entrypoints Executed Inside Each Isolated Replica Daemon
// ============================================================================

pub fn build_bucket_shifts_and_limits(expected_w1: &[Poly; K]) -> (Vec<i32>, Vec<u32>) {
    let two_g2 = 2 * GAMMA2;
    let mut shifts = Vec::with_capacity(K * 256);
    let mut limits = Vec::with_capacity(K * 256);
    for k_idx in 0..K {
        for &w1 in &expected_w1[k_idx].0 {
            let (s, lim) = if w1 == 0 {
                (GAMMA2, (two_g2 + 1) as u32)
            } else {
                (GAMMA2 - 1, two_g2 as u32)
            };
            shifts.push(mod_q(-(w1 as i64) * (two_g2 as i64) + s as i64));
            limits.push(lim);
        }
    }
    (shifts, limits)
}

pub fn build_envelope_shifts_and_limits(expected_w1: &[Poly; K]) -> (Vec<i32>, Vec<u32>) {
    let two_g2 = 2 * GAMMA2;
    let mut shifts = Vec::with_capacity(K * 256);
    let mut limits = Vec::with_capacity(K * 256);
    for k_idx in 0..K {
        for &w1 in &expected_w1[k_idx].0 {
            let low_b = (w1 - 1).rem_euclid(16);
            let start = if low_b == 0 {
                Q - GAMMA2
            } else {
                low_b * two_g2 - GAMMA2 + 1
            };
            let extra = u32::from(matches!(w1, 15 | 0 | 1));
            shifts.push(mod_q(-(start as i64)));
            limits.push((3 * two_g2) as u32 + extra);
        }
    }
    (shifts, limits)
}

pub fn mldsa_share_to_u64(polys: &[Poly; L]) -> Vec<u64> {
    let mut out = Vec::with_capacity(L * 256);
    for p in polys {
        for &c in &p.0 {
            out.push(mod_q(c as i64) as u64);
        }
    }
    out
}

/// Runs a dealerless 16-slot peer-to-peer `ML-KEM-768` + `ChaCha20-Poly1305` pre-signature
/// ceremony directly across isolated replica TCP daemons (`TS-01`, `TS-08`).
#[allow(clippy::too_many_arguments)]
pub fn run_replica_peer_presig_ceremony(
    bundle_id: u64,
    transcript: &PqKeyTranscript,
    my_id: NodeId,
    my_auth_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
    my_kem_dk_bytes: &[u8; ML_KEM_768_DK_BYTES],
    participants: &[NodeId],
    peer_endpoints: &BTreeMap<NodeId, PeerMpcEndpoint>,
    pinned_peer_auth_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
    mailbox: &PeerStreamMailbox,
) -> Result<(PreSignatureBundlePublic, ReplicaNonceBundleShare), String> {
    let m = participants.len();
    let t = transcript.threshold;
    if t < 3 || m < t || participants[0] == 0 || participants.windows(2).any(|w| w[0] >= w[1]) {
        return Err("INVALID_REPLICA_PEER_PRESIG_PARTICIPANTS".into());
    }
    let f = ((t - 1) / 2).max(1);
    if m < 2 * f + 1 {
        return Err("REPLICA_PEER_PRESIG_REQUIRES_2F_PLUS_1".into());
    }

    let mut session_id = [0u8; 32];
    {
        let mut h = Sha3_256::new();
        h.update(b"RTA-P2P-DEALERLESS-PRESIG-V4|");
        h.update(transcript.key_id.as_bytes());
        h.update([transcript.key_slot_tag]);
        h.update(transcript.generation.to_be_bytes());
        h.update(bundle_id.to_be_bytes());
        for &id in participants {
            h.update(id.to_be_bytes());
        }
        session_id.copy_from_slice(&h.finalize());
    }

    let mut mesh = establish_replica_aead_mesh(
        session_id,
        transcript.key_slot_tag,
        bundle_id,
        my_id,
        my_auth_sk_bytes,
        my_kem_dk_bytes,
        participants,
        peer_endpoints,
        pinned_peer_auth_pks,
        mailbox,
    )?;

    let mut seq_round_no = 0u64;
    let k_dealers = f + 1;
    let mut csa_triples = 0usize;
    let mut rem_ops = k_dealers;
    while rem_ops > 2 {
        let tr = rem_ops / 3;
        csa_triples += tr;
        rem_ops = 2 * tr + (rem_ops % 3);
    }
    let y_total_est = PRESIG_BUNDLE_SLOTS_V3 * L * 256;
    let w_total_est = PRESIG_BUNDLE_SLOTS_V3 * K * 256;
    let est_gates = (csa_triples * 25 + 109) * (y_total_est + w_total_est)
        + 489 * w_total_est
        + if k_dealers >= 8 { w_total_est } else { 0 }
        + 4_096;
    let rotated_participants = rotate_mpc_roster_for_session(participants, &session_id);
    let mut engine = MaliciousBitslicedMpcEngine::bootstrap(
        my_id,
        &rotated_participants,
        f,
        est_gates,
        |phase, per_peer| {
            seq_round_no += 1;
            exchange_encrypted_mesh_round(my_id, participants, seq_round_no, phase, per_peer, &mut mesh)
        },
    )?;

    let y_total = PRESIG_BUNDLE_SLOTS_V3 * L * 256;
    let w_total = PRESIG_BUNDLE_SLOTS_V3 * K * 256;
    let (y_deg_f, y_deg_target, rw_fq, s_w_bits_26) =
        engine.sample_offline_20bit_y_and_w_masks(y_total, w_total, t - 1)?;

    let mut y_shares = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
    let mut y_salts = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
    let mut my_slot_comms = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
    let mut w_minus_rw_bytes = Vec::with_capacity(3 * w_total + PRESIG_BUNDLE_SLOTS_V3 * 32);

    for slot in 0..PRESIG_BUNDLE_SLOTS_V3 {
        let y_base = slot * L * 256;
        let w_base = slot * K * 256;
        let mut yf_polys: [Poly; L] = core::array::from_fn(|j| {
            Poly(core::array::from_fn(|n| y_deg_f[y_base + j * 256 + n]))
        });
        let mut wf_polys = mat_vec_mul(&transcript.a_hat, &yf_polys);
        yf_polys.iter_mut().for_each(Zeroize::zeroize);

        for k_idx in 0..K {
            for n in 0..256 {
                let idx = w_base + k_idx * 256 + n;
                let diff = mod_q(wf_polys[k_idx].0[n] as i64 - rw_fq[idx] as i64) as u32;
                w_minus_rw_bytes.extend_from_slice(&diff.to_le_bytes()[..3]);
            }
        }
        wf_polys.iter_mut().for_each(Zeroize::zeroize);

        let yt_polys: [Poly; L] = core::array::from_fn(|j| {
            Poly(core::array::from_fn(|n| y_deg_target[y_base + j * 256 + n]))
        });
        let mut salt = [0u8; 32];
        engine.rng.fill(&mut salt);
        let comm = compute_slot_nonce_poseidon_commitment(
            transcript.key_slot_tag,
            bundle_id,
            my_id,
            slot as u32,
            &yt_polys,
            &salt,
        )?;
        y_shares.push(yt_polys);
        y_salts.push(salt);
        my_slot_comms.push(comm);
    }
    for c in &my_slot_comms {
        w_minus_rw_bytes.extend_from_slice(c);
    }
    drop(y_deg_f);
    drop(y_deg_target);
    drop(rw_fq);

    let mut nonce_poseidon_commitments: Vec<BTreeMap<NodeId, [u8; 32]>> =
        (0..PRESIG_BUNDLE_SLOTS_V3)
            .map(|_| BTreeMap::new())
            .collect();
    let num_dealers = engine.num_dealers;
    let is_core = engine.is_core();
    let expected_row_len = 3 * w_total + PRESIG_BUNDLE_SLOTS_V3 * 32;
    let w1_bit_planes = engine.reconstruct_sum_high_bits_mod_q_with_delta_bcast(
        &s_w_bits_26,
        num_dealers,
        w_total,
        &w_minus_rw_bytes,
        |fq_ctx, delta_and_comm_rows| {
            let mut delta_shares_d: Vec<Vec<i32>> = Vec::with_capacity(m);
            for (p_idx, row) in delta_and_comm_rows.iter().enumerate() {
                if row.len() != expected_row_len {
                    return Err("INVALID_DELTA_AND_COMM_ROW_LEN".into());
                }
                let peer = rotated_participants[p_idx];
                let mut d_vec = Vec::with_capacity(w_total);
                for chunk in row[..3 * w_total].chunks_exact(3) {
                    let v = (chunk[0] as i32)
                        | ((chunk[1] as i32) << 8)
                        | ((chunk[2] as i32) << 16);
                    if v >= Q {
                        return Err("NON_CANONICAL_DELTA_W_SHARE".into());
                    }
                    d_vec.push(v);
                }
                delta_shares_d.push(d_vec);

                let comm_slice = &row[3 * w_total..];
                for s in 0..PRESIG_BUNDLE_SLOTS_V3 {
                    let c: [u8; 32] = comm_slice[s * 32..(s + 1) * 32].try_into().unwrap();
                    nonce_poseidon_commitments[s].insert(peer, c);
                }
            }
            let delta_w_i32 = fq_ctx.open_degree_d(&delta_shares_d)?;
            Ok(delta_w_i32
                .into_iter()
                .map(|v| mod_q(v as i64) as u32)
                .collect())
        },
    )?;
    w_minus_rw_bytes.zeroize();
    drop(s_w_bits_26);

    let w1_refs: [&PackedShareBits; 4] = [
        &w1_bit_planes[0],
        &w1_bit_planes[1],
        &w1_bit_planes[2],
        &w1_bit_planes[3],
    ];
    let w1_packed = PackedShareBits::concat(&w1_refs, is_core);
    let opened_w1_bits =
        engine.authenticate_and_open_bits_with_spdz_mac(session_id, bundle_id, &w1_packed, false)?;

    let mut slots_w1_encoded = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
    let mut slots_w1_polys = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
    for slot in 0..PRESIG_BUNDLE_SLOTS_V3 {
        let w_base = slot * K * 256;
        let w1_p: [Poly; K] = core::array::from_fn(|k_idx| {
            Poly(core::array::from_fn(|n| {
                let idx = w_base + k_idx * 256 + n;
                let mut val = 0i32;
                for b in 0..4 {
                    val |= (opened_w1_bits[b * w_total + idx] as i32) << b;
                }
                val
            }))
        });
        slots_w1_encoded.push(w1_encode(&w1_p));
        slots_w1_polys.push(w1_p);
    }

    Ok((
        PreSignatureBundlePublic {
            bundle_id,
            bundle_width: PRESIG_BUNDLE_SLOTS_V3,
            slots_w1_encoded,
            slots_w1_polys,
            nonce_poseidon_commitments,
        },
        ReplicaNonceBundleShare {
            bundle_id,
            y_shares,
            y_salts,
        },
    ))
}

/// Computes the deterministic online MPC session ID for `(transcript, bundle_id, signer_set, tbs_der, ctx)`.
pub fn compute_peer_online_session_id(
    transcript: &PqKeyTranscript,
    bundle_id: u64,
    signer_set: &[NodeId],
    tbs_der: &[u8],
    ctx: &[u8],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"RTA-P2P-PRIVATE-ONLINE-SIGN-V4|");
    h.update(transcript.key_id.as_bytes());
    h.update([transcript.key_slot_tag]);
    h.update(transcript.generation.to_be_bytes());
    h.update(bundle_id.to_be_bytes());
    for &id in signer_set {
        h.update(id.to_be_bytes());
    }
    h.update(Sha3_256::digest(tbs_der));
    h.update((ctx.len() as u32).to_be_bytes());
    h.update(ctx);
    h.finalize().into()
}

/// Runs a zero-rejected-`z`-leakage online signing ceremony directly across the `t = 2f + 1`
/// selected replica TCP daemons (`TS-01`, `TS-02`, `TS-05`, `TS-06`, `TS-08`).
#[allow(clippy::too_many_arguments)]
pub fn run_replica_peer_online_sign<FOnReject, FOnWinner>(
    transcript: &PqKeyTranscript,
    my_rep: &ReplicaState,
    pub_bundle: &PreSignatureBundlePublic,
    my_nonce: &ReplicaNonceBundleShare,
    my_auth_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
    my_kem_dk_bytes: &[u8; ML_KEM_768_DK_BYTES],
    signer_set: &[NodeId],
    tbs_der: &[u8],
    ctx: &[u8],
    poison_slot0_delta: Option<i32>,
    peer_endpoints: &BTreeMap<NodeId, PeerMpcEndpoint>,
    pinned_peer_auth_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
    mailbox: &PeerStreamMailbox,
    mut on_rejected_slot: FOnReject,
    mut on_winner_permitted: FOnWinner,
) -> Result<ReplicaOnlineSignOutcome, String>
where
    FOnReject: FnMut(usize) -> Result<(), String>,
    FOnWinner: FnMut(usize) -> Result<(), String>,
{
    if ctx.len() > 255 {
        return Err("FIPS 204 context exceeds 255 bytes".into());
    }
    let my_id = my_rep.node_id;
    let t = signer_set.len();
    if t != transcript.threshold || t < 3 || signer_set.windows(2).any(|w| w[0] >= w[1]) {
        return Err("INVALID_REPLICA_ONLINE_SIGNER_SET".into());
    }
    let f = ((t - 1) / 2).max(1);
    if t < 2 * f + 1 {
        return Err("REPLICA_ONLINE_MPC_REQUIRES_2F_PLUS_1".into());
    }

    let session_id =
        compute_peer_online_session_id(transcript, pub_bundle.bundle_id, signer_set, tbs_der, ctx);
    let mut mesh = establish_replica_aead_mesh(
        session_id,
        transcript.key_slot_tag,
        pub_bundle.bundle_id,
        my_id,
        my_auth_sk_bytes,
        my_kem_dk_bytes,
        signer_set,
        peer_endpoints,
        pinned_peer_auth_pks,
        mailbox,
    )?;

    let mut seq_round_no = 0u64;
    let mut engine = MaliciousBitslicedMpcEngine::bootstrap(
        my_id,
        signer_set,
        f,
        3_250_000,
        |phase, per_peer| {
            seq_round_no += 1;
            exchange_encrypted_mesh_round(my_id, signer_set, seq_round_no, phase, per_peer, &mut mesh)
        },
    )?;

    let mu = compute_mu(&transcript.tr, tbs_der, ctx);
    let num_dealers = engine.num_dealers;
    let my_idx = engine.my_idx;
    let mut echo_hasher = Sha3_256::new();
    echo_hasher.update(b"RTA-P2P-ONLINE-ECHO-V4|");
    echo_hasher.update(session_id);

    let mut rejected_slots_zeroized = 0usize;
    const MICRO_BATCH: usize = 2;
    let mut batch_start = 0usize;

    while batch_start < pub_bundle.bundle_width {
        let batch_end = (batch_start + MICRO_BATCH).min(pub_bundle.bundle_width);
        let batch_slots = batch_end - batch_start;
        let z_wires = batch_slots * L * 256;
        let v_wires = batch_slots * K * 256;
        let mask_wires = z_wires + v_wires;

        // Deal 23-bit masks `M_d` AND per-dealer `F_Q` shares `[M_{z, d}]_f` (`k * z_wires`) so
        // Dispute Mode can verify `blind_z_i` in pure zero-knowledge WITHOUT opening `M_{z, d}`!
        let (my_m_u32, dealer_23bit_shares) = engine.deal_online_23bit_masks(mask_wires)?;
        let my_mz_fq_sh = if my_idx < num_dealers {
            let mz_sec: Zeroizing<Vec<i32>> =
                Zeroizing::new(my_m_u32[..z_wires].iter().map(|&v| v as i32).collect());
            Some(engine.fq_ctx.share_vec(&mz_sec, f, &mut engine.rng))
        } else {
            None
        };
        let mut out_mz_fq: BTreeMap<NodeId, Vec<u8>> =
            signer_set.iter().map(|&id| (id, Vec::new())).collect();
        if let Some(ref sh) = my_mz_fq_sh {
            for (p_idx, &tid) in signer_set.iter().enumerate() {
                let buf = out_mz_fq.get_mut(&tid).unwrap();
                buf.reserve(3 * z_wires);
                for &v in &sh[p_idx] {
                    buf.extend_from_slice(&(v as u32).to_le_bytes()[..3]);
                }
            }
        }
        let phase_mz = engine.next_phase();
        let in_mz_fq = (engine.exchange_fn)(phase_mz, out_mz_fq)?;
        let mut dealer_mz_fq_shares_by_dealer = Zeroizing::new(vec![0i32; num_dealers * z_wires]);
        for d in 0..num_dealers {
            let pkt = &in_mz_fq[&signer_set[d]];
            if pkt.len() != 3 * z_wires {
                return Err("INVALID_DEALER_MZ_FQ_SHARE_LEN".into());
            }
            for (i, chunk) in pkt.chunks_exact(3).enumerate() {
                let v = (chunk[0] as i32)
                    | ((chunk[1] as i32) << 8)
                    | ((chunk[2] as i32) << 16);
                if v >= Q {
                    return Err("NON_CANONICAL_DEALER_MZ_FQ_SHARE".into());
                }
                dealer_mz_fq_shares_by_dealer[d * z_wires + i] = v;
            }
        }

        let mut batch_singles: Vec<SingleSlotSigShare> = Vec::with_capacity(batch_slots);
        let mut batch_c_polys: Vec<Poly> = Vec::with_capacity(batch_slots);
        let mut batch_ct0s: Vec<[Poly; K]> = Vec::with_capacity(batch_slots);
        let mut blind_payload = vec![0u8; 3 * mask_wires];

        for rel in 0..batch_slots {
            let slot = batch_start + rel;
            let mut single = replica_create_single_slot_share(
                transcript,
                my_rep,
                pub_bundle,
                my_nonce,
                signer_set,
                slot,
                tbs_der,
                ctx,
            )
            .map_err(|e| format!("{e:?}"))?;
            if let Some(delta) = poison_slot0_delta {
                if slot == 0 {
                    single.masked_z[0].0[0] = mod_q(single.masked_z[0].0[0] as i64 + delta as i64);
                }
            }

            let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[slot]);
            let c_poly = sample_in_ball(&c_tilde);
            let ct_full: [Poly; K] =
                core::array::from_fn(|k_idx| poly_mul(&c_poly, &transcript.t_full[k_idx]));
            let ct0: [Poly; K] =
                core::array::from_fn(|k_idx| poly_mul(&c_poly, &transcript.t0[k_idx]));
            let az_part = mat_vec_mul(&transcript.a_hat, &single.masked_z);

            for j in 0..L {
                for n in 0..256 {
                    let z_idx = rel * (L * 256) + j * 256 + n;
                    let mut val = single.masked_z[j].0[n] as i64;
                    if my_idx < num_dealers {
                        val -= my_m_u32[z_idx] as i64;
                    }
                    let c = mod_q(val) as u32;
                    blind_payload[3 * z_idx..3 * z_idx + 3].copy_from_slice(&c.to_le_bytes()[..3]);
                }
            }
            for k_idx in 0..K {
                for n in 0..256 {
                    let v_idx = z_wires + rel * (K * 256) + k_idx * 256 + n;
                    let mut val = az_part[k_idx].0[n] as i64;
                    if my_id == signer_set[0] {
                        val -= ct_full[k_idx].0[n] as i64;
                    }
                    if my_idx < num_dealers {
                        val -= my_m_u32[v_idx] as i64;
                    }
                    let c = mod_q(val) as u32;
                    blind_payload[3 * v_idx..3 * v_idx + 3].copy_from_slice(&c.to_le_bytes()[..3]);
                }
            }

            batch_singles.push(single);
            batch_c_polys.push(c_poly);
            batch_ct0s.push(ct0);
        }
        drop(my_m_u32);

        let bcast_rows = engine.broadcast_vec(&blind_payload)?;
        blind_payload.zeroize();

        let mut delta_all = vec![0u32; mask_wires];
        for (p_idx, row) in bcast_rows.iter().enumerate() {
            echo_hasher.update(signer_set[p_idx].to_be_bytes());
            echo_hasher.update(Sha3_256::digest(row));
            for (dst, chunk) in delta_all.iter_mut().zip(row.chunks_exact(3)) {
                let v = (chunk[0] as i32) | ((chunk[1] as i32) << 8) | ((chunk[2] as i32) << 16);
                if v >= Q {
                    return Err("NON_CANONICAL_ONLINE_BCAST_COEFF".into());
                }
                *dst = mod_q(*dst as i64 + v as i64) as u32;
            }
        }

        let zv_bits_24 = engine.reconstruct_masked_mod_q_bits(dealer_23bit_shares, &delta_all)?;

        let is_core = engine.is_core();
        let total_checks = batch_slots * (K * 256 + L * 256 + K * 256 + K * 256);
        let mut chk_parts: Vec<Vec<PackedShareBits>> =
            (0..24).map(|_| Vec::with_capacity(4 * batch_slots)).collect();
        let mut chk_shifts = Vec::with_capacity(total_checks);
        let mut chk_bounds = Vec::with_capacity(total_checks);

        let z_shift_u32 = (GAMMA1 - BETA - 1) as u32;
        let z_lim_u32 = (2 * (GAMMA1 - BETA) - 1) as u32;
        let r0_lim_u32 = (2 * (GAMMA2 - BETA) - 1) as u32;
        let two_g2 = 2 * GAMMA2;

        for rel in 0..batch_slots {
            let slot = batch_start + rel;
            let expected_w1 = if slot < pub_bundle.slots_w1_polys.len() {
                pub_bundle.slots_w1_polys[slot]
            } else {
                w1_decode(&pub_bundle.slots_w1_encoded[slot])
            };
            let (env_shifts, env_limits) = build_envelope_shifts_and_limits(&expected_w1);
            let (bucket_shifts, bucket_limits) = build_bucket_shifts_and_limits(&expected_w1);
            let ct0 = &batch_ct0s[rel];

            let z_off = rel * (L * 256);
            let v_off = z_wires + rel * (K * 256);

            for b in 0..24 {
                let v_sl = zv_bits_24[b].slice(v_off, K * 256);
                let z_sl = zv_bits_24[b].slice(z_off, L * 256);
                chk_parts[b].push(v_sl.clone());
                chk_parts[b].push(z_sl);
                chk_parts[b].push(v_sl.clone());
                chk_parts[b].push(v_sl);
            }
            for &s in &env_shifts {
                chk_shifts.push(mod_q(s as i64) as u32);
            }
            chk_bounds.extend_from_slice(&env_limits);

            chk_shifts.resize(chk_shifts.len() + L * 256, z_shift_u32);
            chk_bounds.resize(chk_bounds.len() + L * 256, z_lim_u32);

            for k_idx in 0..K {
                for &w1 in &expected_w1[k_idx].0 {
                    chk_shifts.push(
                        mod_q(-(w1 as i64) * (two_g2 as i64) + (GAMMA2 - BETA - 1) as i64) as u32,
                    );
                }
            }
            chk_bounds.resize(chk_bounds.len() + K * 256, r0_lim_u32);

            for k_idx in 0..K {
                for n in 0..256 {
                    let idx = k_idx * 256 + n;
                    chk_shifts
                        .push(mod_q(ct0[k_idx].0[n] as i64 + bucket_shifts[idx] as i64) as u32);
                }
            }
            chk_bounds.extend_from_slice(&bucket_limits);
        }
        let chk_planes: Vec<PackedShareBits> = chk_parts
            .iter()
            .map(|parts| {
                let refs: Vec<&PackedShareBits> = parts.iter().collect();
                PackedShareBits::concat(&refs, is_core)
            })
            .collect();
        drop(chk_parts);

        let all_lt =
            engine.secret_shared_modular_interval_lt(&chk_planes, &chk_shifts, &chk_bounds)?;
        let per_slot_stride = K * 256 + L * 256 + K * 256 + K * 256;

        let mut tree_vecs: Vec<PackedShareBits> = Vec::with_capacity(2 * batch_slots);
        let mut diff_vecs: Vec<PackedShareBits> = Vec::with_capacity(batch_slots);
        let mut ct0_oks: Vec<bool> = Vec::with_capacity(batch_slots);
        for rel in 0..batch_slots {
            let base = rel * per_slot_stride;
            let env_slice = all_lt.slice(base, K * 256);
            let zr0_slice = all_lt.slice(base + K * 256, L * 256 + K * 256);
            let h_same_slice = all_lt.slice(base + K * 256 + L * 256 + K * 256, K * 256);

            tree_vecs.push(env_slice);
            tree_vecs.push(zr0_slice);
            diff_vecs.push(engine.not_packed(&h_same_slice));
            ct0_oks.push(vec_inf_norm(&batch_ct0s[rel]) < GAMMA2);
        }
        let tree_outs = engine.and_reduce_tree_multi(&tree_vecs)?;
        let hint_outs = engine.popcount_le_public_multi(&diff_vecs, OMEGA as u32)?;

        let zr0_parts: Vec<PackedShareBits> =
            (0..batch_slots).map(|rel| tree_outs.slice(2 * rel + 1, 1)).collect();
        let zr0_refs: Vec<&PackedShareBits> = zr0_parts.iter().collect();
        let zr0_lhs = PackedShareBits::concat(&zr0_refs, is_core);
        let accept_raw = engine.and_batch_packed(&zr0_lhs, &hint_outs)?;

        let zero_1 = PackedShareBits::zeros(1, is_core);
        let mut dec_parts: Vec<PackedShareBits> = Vec::with_capacity(2 * batch_slots);
        for rel in 0..batch_slots {
            dec_parts.push(tree_outs.slice(2 * rel, 1));
            dec_parts.push(if ct0_oks[rel] {
                accept_raw.slice(rel, 1)
            } else {
                zero_1.clone()
            });
        }
        let dec_refs: Vec<&PackedShareBits> = dec_parts.iter().collect();
        let decision_bits = PackedShareBits::concat(&dec_refs, is_core);

        let opened_decisions = engine.authenticate_and_open_bits_with_spdz_mac(
            session_id,
            (batch_start as u64) + 1,
            &decision_bits,
            false,
        )?;

        // Check carry-envelope integrity strictly BEFORE opening any `z` (`TS-02`: ZERO `masked_z` released!).
        if let Some(poison_rel) = (0..batch_slots).find(|&rel| opened_decisions[2 * rel] == 0) {
            let disputed_slot = batch_start + poison_rel;
            drop(batch_singles); // immediately zeroize all `masked_z` shares!

            let slot_z_byte_s = 3 * poison_rel * (L * 256);
            let slot_z_byte_e = slot_z_byte_s + 3 * (L * 256);
            let mut slot_blind_z_by_signer = BTreeMap::new();
            for (p_idx, row) in bcast_rows.iter().enumerate() {
                let mut vec_z = Vec::with_capacity(L * 256);
                for chunk in row[slot_z_byte_s..slot_z_byte_e].chunks_exact(3) {
                    let v = (chunk[0] as i32)
                        | ((chunk[1] as i32) << 8)
                        | ((chunk[2] as i32) << 16);
                    vec_z.push(v);
                }
                slot_blind_z_by_signer.insert(signer_set[p_idx], vec_z);
            }
            let mut slot_dealer_mz = Zeroizing::new(vec![0i32; num_dealers * L * 256]);
            for d in 0..num_dealers {
                let src_base = d * z_wires + poison_rel * (L * 256);
                slot_dealer_mz[d * (L * 256)..(d + 1) * (L * 256)].copy_from_slice(
                    &dealer_mz_fq_shares_by_dealer[src_base..src_base + L * 256],
                );
            }

            let (my_pkt, _) = engine.run_zero_z_online_dispute_ceremony(
                session_id,
                transcript,
                my_rep,
                pub_bundle,
                my_nonce,
                my_auth_sk_bytes,
                signer_set,
                disputed_slot,
                &batch_c_polys[poison_rel],
                tbs_der,
                ctx,
                &slot_blind_z_by_signer,
                &slot_dealer_mz,
            )?;

            return Ok(ReplicaOnlineSignOutcome::Dispute {
                disputed_slot,
                packet: my_pkt,
            });
        }

        let mut winner_rel = None;
        for rel in 0..batch_slots {
            let slot = batch_start + rel;
            if opened_decisions[2 * rel + 1] == 1 {
                winner_rel = Some(rel);
                break;
            } else {
                on_rejected_slot(slot)?;
                rejected_slots_zeroized += 1;
            }
        }

        let Some(win_rel) = winner_rel else {
            drop(batch_singles);
            batch_start = batch_end;
            continue;
        };

        let win_slot = batch_start + win_rel;
        let win_single = batch_singles[win_rel].clone();
        drop(batch_singles);

        // Pre-release quorum `WireSlotAcceptPermit` gate (`TS-05`: full 32-byte `echo_digest`!):
        let echo_digest: [u8; 32] = echo_hasher.finalize().into();
        let my_permit = WireSlotAcceptPermit::sign(
            &session_id,
            my_id,
            pub_bundle.bundle_id,
            win_slot as u32,
            echo_digest,
            my_auth_sk_bytes,
        )?;
        let my_permit_cbor = cbor2::to_canonical_vec(&my_permit).map_err(|e| e.to_string())?;
        let permit_rows = engine.broadcast_vec(&my_permit_cbor)?;
        drop(engine);

        let mut verified_permits = Vec::with_capacity(t);
        for (p_idx, row) in permit_rows.iter().enumerate() {
            let expected_peer = signer_set[p_idx];
            let p: WireSlotAcceptPermit =
                cbor2::from_slice(row).map_err(|e| format!("BAD_PERMIT_CBOR_{expected_peer}: {e}"))?;
            if p.signer_id != expected_peer
                || p.bundle_id != pub_bundle.bundle_id
                || p.slot_idx != win_slot as u32
                || *p.echo_digest != echo_digest
                || !p.verify(&session_id, &pinned_peer_auth_pks[&expected_peer])
            {
                return Err(format!("INVALID_SLOT_ACCEPT_PERMIT_FROM_{expected_peer}"));
            }
            verified_permits.push(p);
        }

        on_winner_permitted(win_slot)?;

        return Ok(ReplicaOnlineSignOutcome::Winner {
            winning_slot: win_slot,
            rejected_slots_zeroized,
            masked_z: win_single.masked_z,
            permits: verified_permits,
        });
    }

    Ok(ReplicaOnlineSignOutcome::AllRejected {
        evaluated_slots: pub_bundle.bundle_width,
    })
}
