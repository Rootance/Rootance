use super::*;
use rta_zk::reshare::prove_zk_sign_dispute_v4_with_rng;

impl<'a, FExchange: BitslicedMpcExchange> MaliciousBitslicedMpcEngine<'a, FExchange> {
    /// Executes the zero-`z`-leakage online signing dispute ceremony (`TS-02`, `TS-06`) across
    /// `signer_set` when `!env_ok` fires on `disputed_slot`, returning this signer's signed
    /// [`WireReplicaSlotDisputePacket`] and all received peer packets.
    ///
    /// Invariants:
    /// - **Zero `z` / `v_pub` / `masked_z` leakage (`TS-02`)**: Signers commit to `v_i` and a fresh
    ///   uniform random mask `b_i in F_Q^1280`, open ONLY uniformly-blinded `F_{q^6}` scalars
    ///   `\tilde{e}_j = E(v_j) + \rho_D * E(b_j)`, and prove `ZkSignDisputeProofV4`.
    /// - **Single-culprit pairwise mask exoneration (`TS-06`)**: Pairwise mask evaluations are
    ///   checked in `F_{q^6}`; if `e_{m, a, b} + e_{m, b, a} != 0`, `revealed_broken_pair_seeds`
    ///   exposes ONLY that broken pair's 32-byte seed against `compute_pairwise_seed_commitment`
    ///   so only the lying party is blamed.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_zero_z_online_dispute_ceremony_async(
        &mut self,
        session_id: [u8; 32],
        transcript: &PqKeyTranscript,
        my_rep: &ReplicaState,
        pub_bundle: &PreSignatureBundlePublic,
        my_nonce: &ReplicaNonceBundleShare,
        my_auth_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
        signer_set: &[NodeId],
        disputed_slot: usize,
        c_poly: &Poly,
        tbs_der: &[u8],
        ctx: &[u8],
        slot_blind_z_by_signer: &BTreeMap<NodeId, Vec<i32>>,
        slot_dealer_mz_fq_share: &[i32],
    ) -> Result<(WireReplicaSlotDisputePacket, BTreeMap<NodeId, WireReplicaSlotDisputePacket>), String>
    {
        let my_id = my_rep.node_id;
        let epoch = transcript.generation.max(1);
        let c_prime_u64: [u64; 256] =
            core::array::from_fn(|k| mod_q(c_poly.0[k] as i64) as u64);

        // 1. Compute my local `v_i = y_i + c * s_{1,i} mod (X^256 + 1, q)` and fresh uniform `b_i in [0, Q)^1280`:
        let v_polys: [Poly; L] = core::array::from_fn(|j| {
            let cs1 = poly_mul(c_poly, &my_rep.s1_share[j]);
            my_nonce.y_shares[disputed_slot][j].add(&cs1)
        });
        let v_coeffs_u64 = Zeroizing::new(mldsa_share_to_u64(&v_polys));
        let blind_i32: Zeroizing<Vec<i32>> =
            Zeroizing::new((0..(L * 256)).map(|_| self.rng.random_range(0..Q)).collect());
        let blind_coeffs_u64: Zeroizing<Vec<u64>> =
            Zeroizing::new(blind_i32.iter().map(|&x| x as u64).collect());

        let mut v_salt = Zeroizing::new([0u8; 32]);
        let mut blind_salt = Zeroizing::new([0u8; 32]);
        let mut quot_salt = Zeroizing::new([0u8; 32]);
        self.rng.fill(&mut *v_salt);
        self.rng.fill(&mut *blind_salt);
        self.rng.fill(&mut *quot_salt);

        let v_com = compute_sign_v_commitment(
            transcript.key_slot_tag,
            pub_bundle.bundle_id,
            my_id,
            disputed_slot as u32,
            &v_coeffs_u64,
            &v_salt,
        )?;
        let blind_com = compute_sign_blind_commitment(
            transcript.key_slot_tag,
            pub_bundle.bundle_id,
            my_id,
            disputed_slot as u32,
            &blind_coeffs_u64,
            &blind_salt,
        )?;

        // Deal degree-`f` `F_Q` Shamir shares `[b_i]_f` alongside `(v_com, blind_com)` ordered by
        // `self.roster` (which may be rotated per session relative to `signer_set`, `R2-TS-05`!):
        let blind_sh = self.fq_ctx.share_vec(&blind_i32, self.f, &mut self.rng);
        let mut out_d1: BTreeMap<NodeId, Vec<u8>> = BTreeMap::new();
        for (p_idx, &tid) in self.roster.iter().enumerate() {
            let mut buf = Vec::with_capacity(64 + 3 * L * 256);
            buf.extend_from_slice(&v_com);
            buf.extend_from_slice(&blind_com);
            for &val in &blind_sh[p_idx] {
                buf.extend_from_slice(&(val as u32).to_le_bytes()[..3]);
            }
            out_d1.insert(tid, buf);
        }
        let phase_d1 = self.next_phase();
        let in_d1 = self.exchange_fn.exchange_round(phase_d1, out_d1).await?;

        let mut peer_v_coms: BTreeMap<NodeId, [u8; 32]> = BTreeMap::new();
        let mut peer_b_coms: BTreeMap<NodeId, [u8; 32]> = BTreeMap::new();
        let mut peer_blind_shares: BTreeMap<NodeId, Zeroizing<Vec<u64>>> = BTreeMap::new();
        for &pid in signer_set {
            let pkt = &in_d1[&pid];
            if pkt.len() != 64 + 3 * L * 256 {
                return Err("INVALID_ZERO_Z_DISPUTE_D1_PACKET_LEN".into());
            }
            let vc: [u8; 32] = pkt[0..32].try_into().unwrap();
            let bc: [u8; 32] = pkt[32..64].try_into().unwrap();
            peer_v_coms.insert(pid, vc);
            peer_b_coms.insert(pid, bc);
            let mut bvec = Zeroizing::new(Vec::with_capacity(L * 256));
            for chunk in pkt[64..].chunks_exact(3) {
                let v = (chunk[0] as u32)
                    | ((chunk[1] as u32) << 8)
                    | ((chunk[2] as u32) << 16);
                if v >= Q as u32 {
                    return Err("NON_CANONICAL_DISPUTE_BLIND_SHARE".into());
                }
                bvec.push(v as u64);
            }
            peer_blind_shares.insert(pid, bvec);
        }

        // 2. Post-commitment commit-and-open challenge `(alpha_d, gamma_d, rho_d) in (F_{q^6}^*)^3`:
        let mut coin_d = self
            .sample_commit_and_open_coin_async(b"ZERO-Z-DISPUTE-CHAL", &session_id)
            .await?;
        let sample_fq6_nonzero = |rng: &mut ChaCha20Rng| -> Fq6 {
            loop {
                let e = Fq6(core::array::from_fn(|_| rng.random_range(0..Q_MLDSA)));
                if e != Fq6::ZERO {
                    return e;
                }
            }
        };
        let alpha_d = sample_fq6_nonzero(&mut coin_d);
        let gamma_d = sample_fq6_nonzero(&mut coin_d);
        let rho_d = sample_fq6_nonzero(&mut coin_d);

        // 3. Broadcast pairwise mask scalar evaluations `e_{m, i, j} = E_{alpha_d, gamma_d}(m_{i, j})` (`48 B`/peer):
        let mut my_pair_evals: BTreeMap<NodeId, [u64; 6]> = BTreeMap::new();
        let mut pair_eval_bytes = Vec::with_capacity((signer_set.len() - 1) * 52);
        for &peer in signer_set {
            if peer == my_id {
                continue;
            }
            let mask_polys = my_rep
                .prf_book
                .derive_single_pair_slot_mask::<L>(
                    my_id,
                    peer,
                    signer_set,
                    b"online-z-resp",
                    pub_bundle.bundle_id,
                    disputed_slot as u32,
                )
                .unwrap_or([Poly::ZERO; L]);
            let mask_u64 = Zeroizing::new(mldsa_share_to_u64(&mask_polys));
            let ev = Fq6::eval_mldsa_share(&mask_u64, alpha_d, gamma_d);
            my_pair_evals.insert(peer, ev.0);
            pair_eval_bytes.extend_from_slice(&peer.to_be_bytes());
            for &limb in &ev.0 {
                pair_eval_bytes.extend_from_slice(&limb.to_le_bytes());
            }
        }
        let pair_rows = self.broadcast_vec_async(&pair_eval_bytes).await?;
        self.verify_broadcast_echo_async(b"DISPUTE-PAIR-EVALS", &pair_rows)
            .await?;
        let expected_pair_peers = signer_set.len().saturating_sub(1);
        let mut all_pair_evals: BTreeMap<NodeId, BTreeMap<NodeId, Fq6>> = BTreeMap::new();
        for (p_idx, row) in pair_rows.iter().enumerate() {
            let sid = self.roster[p_idx];
            if row.len() != expected_pair_peers * 52 {
                return Err("MALFORMED_DISPUTE_PAIR_MASK_ROW_LEN".into());
            }
            let mut m = BTreeMap::new();
            for rec in row.chunks_exact(52) {
                let peer = u32::from_be_bytes(rec[0..4].try_into().unwrap());
                if peer == sid || !signer_set.contains(&peer) {
                    return Err("INVALID_DISPUTE_PAIR_MASK_PEER_ID".into());
                }
                let mut limbs = [0u64; 6];
                for l in 0..6 {
                    limbs[l] = u64::from_le_bytes(rec[4 + l * 8..12 + l * 8].try_into().unwrap());
                    if limbs[l] >= Q_MLDSA {
                        return Err("NON_CANONICAL_DISPUTE_PAIR_MASK_EVAL".into());
                    }
                }
                if m.insert(peer, Fq6(limbs)).is_some() {
                    return Err("DUPLICATE_DISPUTE_PAIR_MASK_PEER_ID".into());
                }
            }
            if m.len() != expected_pair_peers {
                return Err("INCOMPLETE_DISPUTE_PAIR_MASK_PEER_SET".into());
            }
            all_pair_evals.insert(sid, m);
        }

        // Check if any peer `peer` broke anti-symmetry `e_{m, my_id, peer} + e_{m, peer, my_id} != 0`
        // (`TS-06`, `R2-TS-08`): NEVER reveal the pairwise seed when `peer` omitted its evaluation;
        // omission is attributed directly without exposing long-term pairwise PRF seeds.
        let mut revealed_broken_pair_seeds: BTreeMap<NodeId, ByteArray<32>> = BTreeMap::new();
        for &peer in signer_set {
            if peer == my_id {
                continue;
            }
            let my_ev = Fq6(my_pair_evals[&peer]);
            let Some(&peer_ev) = all_pair_evals.get(&peer).and_then(|m| m.get(&my_id)) else {
                continue;
            };
            if my_ev.add(peer_ev) != Fq6::ZERO {
                if let Some(seed) = my_rep.prf_book.peer_seed(peer) {
                    revealed_broken_pair_seeds.insert(peer, ByteArray::new(*seed));
                }
            }
        }

        // 4. Reconstruct ONLY the uniformly-blinded `F_{q^6}` scalars `\tilde{e}_j` via degree-`f` Shamir open!
        //    For signer `j`, `[masked_z_j]_f(x_me) = blind_z_j + [M_{z, j}]_f(x_me)`:
        //    `[\tilde{e}_j]_f(x_me) = \lambda_j^{-1} * (E([masked_z_j]_f(x_me)) - \sum_{u != j} e_{m, j, u}) + \rho_d * E([b_j]_f(x_me))`.
        let lambdas = lagrange_coefficients(signer_set);
        let mut my_blinded_eval_shares = Vec::with_capacity(signer_set.len() * 6);
        for &target_id in signer_set {
            let blind_z_j = &slot_blind_z_by_signer[&target_id];
            let dealer_pos = self.roster.iter().position(|&id| id == target_id);
            let mut mz_share_u64 = Zeroizing::new(Vec::with_capacity(L * 256));
            for idx in 0..(L * 256) {
                let mut v = blind_z_j[idx] as i64;
                if let Some(d_idx) = dealer_pos {
                    if d_idx < self.num_dealers {
                        v += slot_dealer_mz_fq_share[d_idx * (L * 256) + idx] as i64;
                    }
                }
                mz_share_u64.push(mod_q(v) as u64);
            }
            let e_mz_sh = Fq6::eval_mldsa_share(&mz_share_u64, alpha_d, gamma_d);
            // Constant term `sum_{u != j} e_{m, j, u}` subtracted on EVERY Shamir evaluation point:
            let mask_sum_j = all_pair_evals[&target_id]
                .values()
                .fold(Fq6::ZERO, |acc, &ev| acc.add(ev));
            let inv_lam = inv_mod_q(lambdas[&target_id]) as u64;
            let unblinded_sh = e_mz_sh.sub(mask_sum_j).scale(inv_lam);
            let blind_ev_sh = Fq6::eval_mldsa_share(&peer_blind_shares[&target_id], alpha_d, gamma_d);
            let total_sh = unblinded_sh.add(rho_d.mul(blind_ev_sh));
            for &limb in &total_sh.0 {
                my_blinded_eval_shares.push(limb as i32);
            }
        }

        let mut eval_share_bytes = Vec::with_capacity(3 * my_blinded_eval_shares.len());
        for &v in &my_blinded_eval_shares {
            eval_share_bytes.extend_from_slice(&(v as u32).to_le_bytes()[..3]);
        }
        let eval_rows_raw = self.broadcast_vec_async(&eval_share_bytes).await?;
        self.verify_broadcast_echo_async(b"DISPUTE-BLINDED-EVALS", &eval_rows_raw)
            .await?;
        let mut eval_rows_i32 = Vec::with_capacity(signer_set.len());
        for r in &eval_rows_raw {
            let mut row = Vec::with_capacity(my_blinded_eval_shares.len());
            for chunk in r.chunks_exact(3) {
                let v = (chunk[0] as i32)
                    | ((chunk[1] as i32) << 8)
                    | ((chunk[2] as i32) << 16);
                if v >= Q {
                    return Err("NON_CANONICAL_BLINDED_EVAL_SHARE".into());
                }
                row.push(v);
            }
            eval_rows_i32.push(row);
        }
        let opened_evals_flat = self.fq_ctx.open_degree_d(&eval_rows_i32)?;
        let mut blinded_evals: BTreeMap<NodeId, [u64; 6]> = BTreeMap::new();
        for (j_idx, &target_id) in signer_set.iter().enumerate() {
            let base = j_idx * 6;
            let limbs: [u64; 6] =
                core::array::from_fn(|l| mod_q(opened_evals_flat[base + l] as i64) as u64);
            blinded_evals.insert(target_id, limbs);
        }

        // 5. Generate my zero-`z`-leakage `ZkSignDisputeProofV4` & sign attestation:
        let w1_digest: [u8; 32] =
            Sha3_256::digest(&pub_bundle.slots_w1_encoded[disputed_slot]).into();
        let nonce_cmap = pub_bundle
            .nonce_poseidon_commitments
            .get(disputed_slot)
            .ok_or("MISSING_BUNDLE_NONCE_COMMITMENTS_AT_DISPUTED_SLOT")?;
        let nonce_bmap: BTreeMap<NodeId, ByteArray<32>> = signer_set
            .iter()
            .filter_map(|&id| nonce_cmap.get(&id).map(|&c| (id, ByteArray::new(c))))
            .collect();
        let manifest_digest = slot_nonce_manifest_digest(
            pub_bundle.bundle_id,
            disputed_slot as u32,
            &pub_bundle.slots_w1_encoded[disputed_slot],
            &nonce_bmap,
        );

        let mut attestation = WireZeroKnowledgeDisputeAttestation {
            signer_id: my_id,
            key_slot_tag: transcript.key_slot_tag,
            epoch,
            bundle_id: pub_bundle.bundle_id,
            slot_idx: disputed_slot as u32,
            signer_set: signer_set.to_vec(),
            tbs_sha3: ByteArray::new(Sha3_256::digest(tbs_der).into()),
            ctx_sha3: ByteArray::new(Sha3_256::digest(ctx).into()),
            w1_digest: ByteArray::new(w1_digest),
            nonce_manifest_digest: ByteArray::new(manifest_digest),
            alpha_d: alpha_d.0,
            gamma_d: gamma_d.0,
            rho_d: rho_d.0,
            v_commitment: ByteArray::new(v_com),
            blind_commitment: ByteArray::new(blind_com),
            pairwise_mask_evals: my_pair_evals,
            blinded_evals: blinded_evals.clone(),
            signature: ByteBuf::new(),
        };
        attestation.sign_with_rng(my_auth_sk_bytes, &mut self.rng)?;

        let share_coeffs = Zeroizing::new(mldsa_share_to_u64(&my_rep.s1_share));
        let nonce_coeffs = Zeroizing::new(mldsa_share_to_u64(&my_nonce.y_shares[disputed_slot]));
        let proof_bytes = if let (Some(my_share_com), Some(my_nonce_com)) = (
            transcript.s1_poseidon_commitments.get(&my_id),
            nonce_cmap.get(&my_id),
        ) {
            let stmt = ZkSignDisputeStatementV4 {
                key_slot_tag: transcript.key_slot_tag,
                epoch,
                bundle_id: pub_bundle.bundle_id,
                node_id: my_id,
                slot_idx: disputed_slot as u32,
                c_prime: &c_prime_u64,
                share_commitment: my_share_com,
                nonce_commitment: my_nonce_com,
                v_commitment: &v_com,
                blind_commitment: &blind_com,
                alpha_d,
                gamma_d,
                rho_d,
                blinded_eval: Fq6(blinded_evals[&my_id]),
            };
            let wit = ZkSignDisputeWitnessV4 {
                share_coeffs: &share_coeffs,
                share_salt: &my_rep.s1_salt,
                nonce_coeffs: &nonce_coeffs,
                nonce_salt: &my_nonce.y_salts[disputed_slot],
                v_coeffs: &v_coeffs_u64,
                v_salt: &v_salt,
                blind_coeffs: &blind_coeffs_u64,
                blind_salt: &blind_salt,
                quot_salt: &quot_salt,
            };
            match prove_zk_sign_dispute_v4_with_rng(&stmt, &wit, &mut self.rng) {
                Ok(bytes) => bytes,
                // If this signer's own broadcast share contradicted its commitment (`MLDSA_LINEAR_RELATION_UNSATISFIED`),
                // still exchange the signed attestation with an empty proof so honest peers do not hang in
                // `exchange_fn`, while preserving real prover/commitment errors as `Err` (`S04`).
                Err(e) if e == "MLDSA_LINEAR_RELATION_UNSATISFIED" => Vec::new(),
                Err(e) => return Err(format!("LOCAL_DISPUTE_PROOF_GEN_FAILED: {e}")),
            }
        } else {
            return Err("MISSING_LOCAL_DISPUTE_COMMITMENTS".into());
        };

        let my_pkt = WireReplicaSlotDisputePacket {
            node_id: my_id,
            bundle_id: pub_bundle.bundle_id,
            disputed_slot: disputed_slot as u32,
            attestation,
            zk_sign_dispute_proof: ByteBuf::from(proof_bytes),
            revealed_broken_pair_seeds,
        };
        let my_pkt_cbor = cbor2::to_canonical_vec(&my_pkt).map_err(|e| e.to_string())?;

        // Exchange variable-length CBOR packets across all signers:
        let out_pkts: BTreeMap<NodeId, Vec<u8>> = signer_set
            .iter()
            .map(|&id| (id, my_pkt_cbor.clone()))
            .collect();
        let phase_p = self.next_phase();
        let in_pkts = self.exchange_fn.exchange_round(phase_p, out_pkts).await?;
        let mut all_pkts = BTreeMap::new();
        for (&pid, raw) in &in_pkts {
            if let Ok(decoded) = cbor2::from_slice::<WireReplicaSlotDisputePacket>(raw) {
                if decoded.node_id == pid {
                    all_pkts.insert(pid, decoded);
                }
            }
        }
        Ok((my_pkt, all_pkts))
    }
}

impl<'a, FExchange> MaliciousBitslicedMpcEngine<'a, FExchange>
where
    FExchange:
        FnMut(u8, BTreeMap<NodeId, Vec<u8>>) -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>,
{
    #[allow(clippy::too_many_arguments)]
    pub fn run_zero_z_online_dispute_ceremony(
        &mut self,
        session_id: [u8; 32],
        transcript: &PqKeyTranscript,
        my_rep: &ReplicaState,
        pub_bundle: &PreSignatureBundlePublic,
        my_nonce: &ReplicaNonceBundleShare,
        my_auth_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
        signer_set: &[NodeId],
        disputed_slot: usize,
        c_poly: &Poly,
        tbs_der: &[u8],
        ctx: &[u8],
        slot_blind_z_by_signer: &BTreeMap<NodeId, Vec<i32>>,
        slot_dealer_mz_fq_share: &[i32],
    ) -> Result<(WireReplicaSlotDisputePacket, BTreeMap<NodeId, WireReplicaSlotDisputePacket>), String>
    {
        poll_ready_mpc_future(self.run_zero_z_online_dispute_ceremony_async(
            session_id,
            transcript,
            my_rep,
            pub_bundle,
            my_nonce,
            my_auth_sk_bytes,
            signer_set,
            disputed_slot,
            c_poly,
            tbs_der,
            ctx,
            slot_blind_z_by_signer,
            slot_dealer_mz_fq_share,
        ))
    }
}
