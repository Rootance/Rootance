use super::*;

impl<'a, FExchange: BitslicedMpcExchange> MaliciousBitslicedMpcEngine<'a, FExchange> {
    /// Executes the 3-Phase Pre-Open `dZK` verification across all `2f + 1` parties strictly
    /// **before** opening any output bit in `packed_bits` (`TS-01`):
    /// - **Phase 1**: Commit-and-open public coin -> degree-`<= f` Reed-Solomon check across all
    ///   `2f + 1` parties on all recorded `base_sharings` + `packed_bits`.
    /// - **Phase 2**: Streaming `BGIN19` fan-in-16 polynomial inner-product folding + Pairwise
    ///   Beaver Sacrifice in `GF(2^128)` over all recorded Booleanity & multiplication triples.
    /// - **Phase 3**: Degree-`f` Reed-Solomon `consistent_open` of `packed_bits` (asserting every
    ///   reconstructed secret lies in `{0, 1} ⊂ GF(2^8)`), executed **only after** Phases 1 & 2 pass.
    pub async fn authenticate_and_open_bits_with_spdz_mac_async(
        &mut self,
        session_id: [u8; 32],
        context_tag: u64,
        packed_bits: &PackedShareBits,
        corrupt_local_check: bool,
    ) -> Result<Vec<u8>, String> {
        let (bits, _) = self
            .authenticate_and_open_bits_with_spdz_mac_and_piggyback_async(
                session_id,
                context_tag,
                packed_bits,
                corrupt_local_check,
                |_| Ok(Vec::new()),
            )
            .await?;
        Ok(bits)
    }

    /// Returns `rec_2f_gf16[self.my_idx]^{-1}` in `GF(2^4)` so the adversarial one-rule-dropped
    /// audit (`RuleId::SpdzMacBeforeZRelease`) can perturb a single bit of `decision_bits` on any
    /// core party (causing an immediate Pre-Open `dZK` / RS abort when enabled, and flipping the
    /// unauthenticated degree-`2f` opening when the SPDZ MAC / `dZK` rule is dropped).
    #[cfg(any(test, feature = "__internal_rule_drop_audit"))]
    #[doc(hidden)]
    pub fn __audit_my_gf16_deg2f_inv_weight(&self) -> u8 {
        if self.is_core() {
            gf16_inv(self.rec_2f_gf16[self.my_idx])
        } else {
            0
        }
    }

    /// Adversarial rule-dropped opening (`RuleId::SpdzMacBeforeZRelease` disabled ONLY):
    /// skips Pre-Open `BGIN19 dZK`, `GF(2^128)` SPDZ MAC sacrifice, and degree-`f` RS consistency
    /// checks, interpolating `packed_bits` at `0` using degree-`2f` weights across `0..m_core`.
    #[cfg(any(test, feature = "__internal_rule_drop_audit"))]
    #[doc(hidden)]
    pub async fn __audit_open_degree_2f_boolean_unchecked_async(
        &mut self,
        packed_bits: &PackedShareBits,
    ) -> Result<Vec<u8>, String> {
        let k_len = packed_bits.bit_len;
        if k_len == 0 {
            return Ok(Vec::new());
        }
        let words = k_len.div_ceil(128);
        let mut out_bits_words = vec![0u128; words];
        let mut word_off = 0usize;
        while word_off < words {
            let chunk_w = (words - word_off).min(self.max_words_per_round);
            let my_slice = if self.is_core() {
                PackedShareBits {
                    planes: packed_bits.planes[word_off..word_off + chunk_w].to_vec(),
                    bit_len: chunk_w * 128,
                }
                .to_bytes()
            } else {
                Vec::new()
            };
            let core_rows = self
                .broadcast_core_to_all_async(chunk_w * WORD_WIRE_BYTES, &my_slice)
                .await?;
            let mut parsed = Vec::with_capacity(self.m_core);
            for r in &core_rows {
                parsed.push(PackedShareBits::from_bytes(r, chunk_w * 128)?);
            }
            for w in 0..chunk_w {
                let mut acc = [0u128; SHAMIR_SUBFIELD_PLANES];
                for p in 0..self.m_core {
                    let term = gf16_scale_bitsliced(&parsed[p].planes[w], self.rec_2f_gf16[p]);
                    gf16_xor_in_place(&mut acc, &term);
                }
                out_bits_words[word_off + w] = acc[0];
            }
            word_off += chunk_w;
        }
        let mut out_bits = Vec::with_capacity(k_len);
        for idx in 0..k_len {
            out_bits.push(((out_bits_words[idx >> 7] >> (idx & 127)) & 1) as u8);
        }
        Ok(out_bits)
    }

    pub(super) fn decode_rs_boolean_core_rows(
        &self,
        core_rows: &[&[u8]],
        chunk_w: usize,
        k_len: usize,
    ) -> Result<Vec<u8>, String> {
        let mut parsed = Vec::with_capacity(self.m_core);
        for r in core_rows {
            parsed.push(PackedShareBits::from_bytes(r, chunk_w * 128)?);
        }
        let need = self.f + 1;
        for (k, w_row) in &self.check_f_gf16 {
            for w in 0..chunk_w {
                let mut acc = [0u128; SHAMIR_SUBFIELD_PLANES];
                for p in 0..need {
                    let term = gf16_scale_bitsliced(&parsed[p].planes[w], w_row[p]);
                    gf16_xor_in_place(&mut acc, &term);
                }
                if acc != parsed[*k].planes[w] {
                    return Err(format!("OPEN_OUTPUT_GF16_DEGREE_F_RS_FAILED_PARTY_{k}"));
                }
            }
        }
        let mut out_bits_words = vec![0u128; chunk_w];
        for w in 0..chunk_w {
            let mut acc = [0u128; SHAMIR_SUBFIELD_PLANES];
            for p in 0..need {
                let term = gf16_scale_bitsliced(&parsed[p].planes[w], self.rec_f_gf16[p]);
                gf16_xor_in_place(&mut acc, &term);
            }
            for plane_hi in &acc[1..] {
                if *plane_hi != 0 {
                    return Err("OPEN_OUTPUT_NON_BOOLEAN_GF16_SECRET".into());
                }
            }
            out_bits_words[w] = acc[0];
        }
        if let Some(last) = out_bits_words.last() {
            if (*last & !tail_mask(k_len)) != 0 {
                return Err("OPEN_OUTPUT_NON_ZERO_TAIL_BITS".into());
            }
        }
        let mut out_bits = Vec::with_capacity(k_len);
        for idx in 0..k_len {
            out_bits.push(((out_bits_words[idx >> 7] >> (idx & 127)) & 1) as u8);
        }
        Ok(out_bits)
    }

    /// Degree-`f` Reed-Solomon verified opening of `packed_bits` (used both for one-time-pad
    /// intermediate bit masks after recording onto `base_sharings`, and in Phase 3 after `dZK`).
    async fn rs_open_boolean_packed_bits_async(
        &mut self,
        packed_bits: &PackedShareBits,
    ) -> Result<Vec<u8>, String> {
        let k_len = packed_bits.bit_len;
        if k_len == 0 {
            return Ok(Vec::new());
        }
        let words = k_len.div_ceil(128);
        let mut out_bits_words = vec![0u128; words];
        let mut word_off = 0usize;
        while word_off < words {
            let chunk_w = (words - word_off).min(self.max_words_per_round);
            let my_slice = if self.is_core() {
                PackedShareBits {
                    planes: packed_bits.planes[word_off..word_off + chunk_w].to_vec(),
                    bit_len: chunk_w * 128,
                }
                .to_bytes()
            } else {
                Vec::new()
            };
            let core_rows = self
                .broadcast_core_to_all_async(chunk_w * WORD_WIRE_BYTES, &my_slice)
                .await?;

            let mut parsed = Vec::with_capacity(self.m_core);
            for r in &core_rows {
                parsed.push(PackedShareBits::from_bytes(r, chunk_w * 128)?);
            }

            let need = self.f + 1;
            for (k, w_row) in &self.check_f_gf16 {
                for w in 0..chunk_w {
                    let mut acc = [0u128; SHAMIR_SUBFIELD_PLANES];
                    for p in 0..need {
                        let term = gf16_scale_bitsliced(&parsed[p].planes[w], w_row[p]);
                        gf16_xor_in_place(&mut acc, &term);
                    }
                    if acc != parsed[*k].planes[w] {
                        return Err(format!("OPEN_OUTPUT_GF16_DEGREE_F_RS_FAILED_PARTY_{k}"));
                    }
                }
            }
            for w in 0..chunk_w {
                let mut acc = [0u128; SHAMIR_SUBFIELD_PLANES];
                for p in 0..need {
                    let term = gf16_scale_bitsliced(&parsed[p].planes[w], self.rec_f_gf16[p]);
                    gf16_xor_in_place(&mut acc, &term);
                }
                for plane_hi in &acc[1..] {
                    if *plane_hi != 0 {
                        return Err("OPEN_OUTPUT_NON_BOOLEAN_GF16_SECRET".into());
                    }
                }
                out_bits_words[word_off + w] = acc[0];
            }
            word_off += chunk_w;
        }
        if let Some(last) = out_bits_words.last() {
            if (*last & !tail_mask(k_len)) != 0 {
                return Err("OPEN_OUTPUT_NON_ZERO_TAIL_BITS".into());
            }
        }
        let mut out_bits = Vec::with_capacity(k_len);
        for idx in 0..k_len {
            out_bits.push(((out_bits_words[idx >> 7] >> (idx & 127)) & 1) as u8);
        }
        Ok(out_bits)
    }

    pub(super) async fn open_one_time_padded_bits_deferred_dzk_async(
        &mut self,
        padded_bits: &PackedShareBits,
    ) -> Result<Vec<u8>, String> {
        self.extra_base_sharings.push(padded_bits.clone());
        self.rs_open_boolean_packed_bits_async(padded_bits).await
    }

    /// Executes 1 `BGIN19` folding round in 2 RTTs (`0` rushing bias):
    /// - Sub-round A: degree-`2f` opening of `h_2f ^ prss_2f` + SHA3-256 commitment `Commit(seed_r)`.
    /// - Sub-round B: degree-`f` RS-checked opening of `checks_f` + reveal `seed_r -> r_chal`.
    async fn bgin19_degree_reduce_and_sample_rng_async<FCheck>(
        &mut self,
        domain_tag: &[u8],
        context: &[u8],
        h_2f: &[u128],
        n_coeffs: usize,
        check_count: usize,
        build_checks_f: FCheck,
    ) -> Result<(Vec<u128>, Vec<u128>, ChaCha20Rng), String>
    where
        FCheck: FnOnce(&[u128]) -> Vec<u128>,
    {
        let is_core = self.is_core();
        let (prss_f, prss_2f) = self.sample_prss_double_gf128(n_coeffs);
        let mut my_seed = [0u8; 32];
        self.rng.fill(&mut my_seed);
        let commit_of = |node_id: NodeId, seed: &[u8]| -> [u8; 32] {
            let mut h = Sha3_256::new();
            h.update(b"RTA-DZK-COIN-COM-V4|");
            h.update(domain_tag);
            h.update(context);
            h.update(node_id.to_be_bytes());
            h.update(seed);
            h.finalize().into()
        };
        let my_com = commit_of(self.my_id, &my_seed);

        // Sub-round A (`1` RTT): `[H]_{2f} ^ [R]_{2f}` (core parties) + `my_com` (all parties).
        let mut my_pkt_a = Vec::with_capacity(if is_core { 16 * n_coeffs + 32 } else { 32 });
        if is_core {
            for t in 0..n_coeffs {
                my_pkt_a.extend_from_slice(&(h_2f[t] ^ prss_2f[t]).to_le_bytes());
            }
        }
        my_pkt_a.extend_from_slice(&my_com);
        let out_a: BTreeMap<NodeId, Vec<u8>> = self
            .roster
            .iter()
            .map(|&id| (id, my_pkt_a.clone()))
            .collect();
        my_pkt_a.zeroize();
        let phase_a = self.next_phase();
        let in_a = self.exchange_fn.exchange_round(phase_a, out_a).await?;

        let mut commits = Vec::with_capacity(self.roster.len());
        let mut opened_m = vec![0u128; n_coeffs];
        for (p_idx, &pid) in self.roster.iter().enumerate() {
            let pkt = &in_a[&pid];
            let m_bytes = if p_idx < self.m_core { 16 * n_coeffs } else { 0 };
            if pkt.len() != m_bytes + 32 {
                return Err("INVALID_BGIN19_SUBROUND_A_LEN".into());
            }
            if p_idx < self.m_core && n_coeffs > 0 {
                let w_p = self.rec_2f_gf128[p_idx];
                for (t, chunk) in pkt[..m_bytes].chunks_exact(16).enumerate() {
                    let val = u128::from_le_bytes(chunk.try_into().unwrap());
                    opened_m[t] ^= gf2_128_mul(w_p, val);
                }
            }
            let com: [u8; 32] = pkt[m_bytes..].try_into().unwrap();
            commits.push(com);
        }

        let h_f: Vec<u128> = if is_core {
            (0..n_coeffs).map(|t| opened_m[t] ^ prss_f[t]).collect()
        } else {
            Vec::new()
        };
        let my_checks_f = if is_core {
            let v = build_checks_f(&h_f);
            debug_assert_eq!(v.len(), check_count);
            v
        } else {
            Vec::new()
        };

        // Sub-round B (`1` RTT): `my_checks_f` (core parties, RS-verified) + `my_seed` (all parties).
        let mut my_pkt_b = Vec::with_capacity(if is_core { 16 * check_count + 32 } else { 32 });
        if is_core {
            for &v in &my_checks_f {
                my_pkt_b.extend_from_slice(&v.to_le_bytes());
            }
        }
        my_pkt_b.extend_from_slice(&my_seed);
        let out_b: BTreeMap<NodeId, Vec<u8>> = self
            .roster
            .iter()
            .map(|&id| (id, my_pkt_b.clone()))
            .collect();
        my_pkt_b.zeroize();
        let phase_b = self.next_phase();
        let in_b = self.exchange_fn.exchange_round(phase_b, out_b).await?;

        let mut parsed_checks = vec![vec![0u128; check_count]; self.m_core];
        let mut joint = Sha3_256::new();
        joint.update(b"RTA-DZK-COIN-OUT-V4|");
        joint.update(domain_tag);
        joint.update(context);

        for (p_idx, &pid) in self.roster.iter().enumerate() {
            let pkt = &in_b[&pid];
            let c_bytes = if p_idx < self.m_core { 16 * check_count } else { 0 };
            if pkt.len() != c_bytes + 32 {
                return Err("INVALID_BGIN19_SUBROUND_B_LEN".into());
            }
            if p_idx < self.m_core && check_count > 0 {
                for (i, chunk) in pkt[..c_bytes].chunks_exact(16).enumerate() {
                    parsed_checks[p_idx][i] = u128::from_le_bytes(chunk.try_into().unwrap());
                }
            }
            let rev = &pkt[c_bytes..];
            if commit_of(pid, rev) != commits[p_idx] {
                return Err("DZK_COIN_COMMITMENT_MISMATCH".into());
            }
            joint.update(rev);
        }

        let need = self.f + 1;
        for (k, w_row) in &self.check_f_gf128 {
            for i in 0..check_count {
                let mut acc = 0u128;
                for p in 0..need {
                    acc ^= gf2_128_mul(w_row[p], parsed_checks[p][i]);
                }
                if acc != parsed_checks[*k][i] {
                    return Err(format!("DZK_GF128_DEGREE_F_RS_CHECK_FAILED_AT_PARTY_{k}"));
                }
            }
        }
        let mut opened_checks = Vec::with_capacity(check_count);
        for i in 0..check_count {
            let mut acc = 0u128;
            for p in 0..need {
                acc ^= gf2_128_mul(self.rec_f_gf128[p], parsed_checks[p][i]);
            }
            opened_checks.push(acc);
        }
        parsed_checks.iter_mut().for_each(|r| r.zeroize());

        let crng = ChaCha20Rng::from_seed(joint.finalize().into());
        Ok((h_f, opened_checks, crng))
    }

    pub async fn authenticate_and_open_bits_with_spdz_mac_and_piggyback_async<FSign>(
        &mut self,
        session_id: [u8; 32],
        context_tag: u64,
        packed_bits: &PackedShareBits,
        corrupt_local_check: bool,
        build_piggyback: FSign,
    ) -> Result<(Vec<u8>, Vec<Vec<u8>>), String>
    where
        FSign: FnOnce(&[u8]) -> Result<Vec<u8>, String>,
    {
        let k_len = packed_bits.bit_len;
        if k_len == 0 {
            let empty_pb = build_piggyback(&[])?;
            let pb_rows = if empty_pb.is_empty() {
                vec![Vec::new(); self.roster.len()]
            } else {
                self.broadcast_vec_async(&empty_pb).await?
            };
            return Ok((Vec::new(), pb_rows));
        }

        let mut ctx_buf = [0u8; 72];
        ctx_buf[..32].copy_from_slice(&session_id);
        ctx_buf[32..40].copy_from_slice(&context_tag.to_be_bytes());
        ctx_buf[40..72].copy_from_slice(&self.prss_commit_echo);

        // `R2-TS-07`: Drop fully consumed `DN07` pregen buffers before allocating BGIN19 folding
        // state, gated on `dn07_gf16_avail == 0` so core and non-core parties stay in lockstep.
        if self.dn07_gf16_avail == 0 {
            self.dn07_gf16_r_f.clear();
            self.dn07_gf16_r_f.shrink_to_fit();
            self.dn07_gf16_r_2f.clear();
            self.dn07_gf16_r_2f.shrink_to_fit();
            self.dn07_gf16_cursor = 0;
        }

        let mut tape = core::mem::take(&mut self.mul_tape);
        let has_tape = !tape.is_empty();
        const R1_GROUPS: usize = 128 / BGIN19_FAN_IN_R1; // 8

        // Post-multiplication pre-committed reveal for `PHASE12-DZK-COIN` with consistent echo
        // check (`R2-TS-01`, `R2-TS-04`): every multiplied wire is fixed before any seed reveals!
        self.dzk_coin0_revealed = None;
        let mut coin_p12 = if let Some(mut my_seed0) = self.dzk_coin0_seed.take() {
            let reveals = self.broadcast_vec_async(&my_seed0).await?;
            my_seed0.zeroize();
            self.verify_broadcast_echo_async(b"PHASE12-DZK-COIN0", &reveals)
                .await?;
            let mut joint = Sha3_256::new();
            joint.update(b"RTA-DZK-COIN-OUT-V4|");
            joint.update(b"PHASE12-DZK-COIN");
            joint.update(&ctx_buf);
            for (p_idx, rev) in reveals.iter().enumerate() {
                if rev.len() != 32 {
                    return Err("INVALID_DZK_COIN0_REVEAL_LEN".into());
                }
                let mut ch = Sha3_256::new();
                ch.update(b"RTA-DZK-PRECOM0-V4|");
                ch.update(self.roster[p_idx].to_be_bytes());
                ch.update(rev);
                let actual_com: [u8; 32] = ch.finalize().into();
                if actual_com != self.dzk_coin0_coms[p_idx] {
                    return Err("DZK_COIN_COMMITMENT_MISMATCH".into());
                }
                joint.update(rev);
            }
            ChaCha20Rng::from_seed(joint.finalize().into())
        } else {
            self.sample_commit_and_open_coin_async(b"PHASE12-DZK-COIN", &ctx_buf)
                .await?
        };

        let alpha_p1_step = coin_p12.random::<u128>() | 1;
        let tau = coin_p12.random::<u128>() | 2;

        let (r_mask_f, _) = self.sample_prss_double_gf128(1);
        let mut deg_acc = if self.is_core() { r_mask_f[0] } else { 0u128 };
        let tables = subfield_and_bgin();
        let gp16 = &tables.gamma16_pows;
        let tau_qt = build_gf128_quarter_table(tau);
        let mut deg_plane_acc = [0u128; SHAMIR_SUBFIELD_PLANES];
        let mut cur_alpha_p1 = alpha_p1_step;

        if self.is_core() {
            for sh in self
                .extra_base_sharings
                .iter()
                .chain(core::iter::once(packed_bits))
            {
                let w_cnt = sh.bit_len.div_ceil(128);
                for w in 0..w_cnt {
                    let vmask = if w + 1 == w_cnt {
                        tail_mask(sh.bit_len)
                    } else {
                        u128::MAX
                    };
                    for j in 0..SHAMIR_SUBFIELD_PLANES {
                        let pj = sh.planes[w][j] & vmask;
                        if pj != 0 {
                            let eval_j = eval_u128_with_quarter_table(pj, &tau_qt);
                            deg_plane_acc[j] ^= gf2_128_mul(cur_alpha_p1, eval_j);
                        }
                    }
                    cur_alpha_p1 = gf2_128_mul(cur_alpha_p1, alpha_p1_step);
                }
            }
        }
        self.extra_base_sharings.clear();

        // ====================================================================
        // Phase 2: Subfield-Lifted Reverse-Monomial Karatsuba `BGIN19` + Beaver Sacrifice
        // ====================================================================
        if !has_tape {
            if self.is_core() {
                for j in 0..SHAMIR_SUBFIELD_PLANES {
                    deg_acc ^= gf2_128_mul(gp16[j], deg_plane_acc[j]);
                }
                if corrupt_local_check {
                    deg_acc ^= 1;
                }
            }
            let _ = self.open_degree_f_gf128_count_async(1, &[deg_acc]).await?;
        } else {
            let total_words: usize = tape.iter().map(|b| b.lhs.bit_len.div_ceil(128)).sum();
            let num_word_blocks = total_words.div_ceil(BGIN19_R0_WORDS);
            let num_r1_blocks = num_word_blocks * R1_GROUPS;
            let mut sac_len = num_r1_blocks;
            while sac_len > BGIN19_MAX_DIRECT_SACRIFICE {
                sac_len = sac_len.div_ceil(BGIN19_FAN_IN_LATE);
            }
            let (ab_f, _) = self.sample_prss_double_gf128(2 * sac_len);

            let block_alphas: Vec<u128> = (0..num_word_blocks)
                .map(|_| coin_p12.random::<u128>() | 1)
                .collect();

            // Round 0 (`BBCG+19` over `GF(2^4) ⊂ GF(2^128)`, `BGIN19_R0_WORDS = 16` words -> `15`
            // quotient coefficients + `1` Beaver-sacrifice inner-product mask `mc_2f` = `16` u128s):
            let mut h_2f_r0_and_mc = [0u128; BGIN19_R0_QUOT_COEFFS + 1];
            let mut z_u_acc = [0u128; BGIN19_R0_WORDS];
            let mut target_f = 0u128;

            if self.is_core() {
                let mut h_2f_planes = [[0u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_QUOT_COEFFS];
                let mut z_u_planes = [[0u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_WORDS];
                let mut blk_x = [[0u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_WORDS];
                let mut blk_y = [[0u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_WORDS];
                let mut blk_z = [[0u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_WORDS];
                let mut blk_all_sq = true;
                let mut slot = 0usize;
                let mut blk_idx = 0usize;

                let mut flush_r0 = |bx: &[[u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_WORDS],
                                    by: &[[u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_WORDS],
                                    bz: &[[u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_WORDS],
                                    all_sq: bool,
                                    alpha_b: u128,
                                    deg_p: &mut [u128; SHAMIR_SUBFIELD_PLANES],
                                    cur_a_p1: &mut u128| {
                    for u in 0..BGIN19_R0_WORDS {
                        let ap1 = *cur_a_p1;
                        *cur_a_p1 = gf2_128_mul(ap1, alpha_p1_step);
                        for j in 0..SHAMIR_SUBFIELD_PLANES {
                            let zj = bz[u][j];
                            if zj != 0 {
                                let z_eval = eval_u128_with_quarter_table(zj, &tau_qt);
                                z_u_planes[u][j] ^= gf2_128_mul(alpha_b, z_eval);
                                deg_p[j] ^= gf2_128_mul(ap1, z_eval);
                            }
                        }
                    }
                    if all_sq {
                        let pa = interp_gf16_16_upper8(bx);
                        for half in 0..8usize {
                            let hk = gf16_sq_bitsliced(&pa[8 + half]);
                            let k = 2 * half;
                            for j in 0..SHAMIR_SUBFIELD_PLANES {
                                let pj = hk[j];
                                if pj != 0 {
                                    h_2f_planes[k][j] ^= gf2_128_mul(
                                        alpha_b,
                                        eval_u128_with_quarter_table(pj, &tau_qt),
                                    );
                                }
                            }
                        }
                    } else {
                        let pa = interp_gf16_16(bx);
                        let qb = interp_gf16_16(by);
                        let prod = karatsuba_gf16_16(&pa, &qb);
                        for k in 0..BGIN19_R0_QUOT_COEFFS {
                            let hk = &prod[BGIN19_R0_WORDS + k];
                            for j in 0..SHAMIR_SUBFIELD_PLANES {
                                let pj = hk[j];
                                if pj != 0 {
                                    h_2f_planes[k][j] ^= gf2_128_mul(
                                        alpha_b,
                                        eval_u128_with_quarter_table(pj, &tau_qt),
                                    );
                                }
                            }
                        }
                    }
                };

                for batch in &tape {
                    let w_cnt = batch.lhs.bit_len.div_ceil(128);
                    for w in 0..w_cnt {
                        let vmask = if w + 1 == w_cnt {
                            tail_mask(batch.lhs.bit_len)
                        } else {
                            u128::MAX
                        };
                        let lx = core::array::from_fn(|j| batch.lhs.planes[w][j] & vmask);
                        blk_x[slot] = lx;
                        if batch.is_squaring {
                            blk_y[slot] = lx;
                            blk_z[slot] = lx;
                        } else {
                            blk_y[slot] = core::array::from_fn(|j| batch.rhs.planes[w][j] & vmask);
                            blk_z[slot] = core::array::from_fn(|j| batch.out.planes[w][j] & vmask);
                            blk_all_sq = false;
                        }
                        slot += 1;
                        if slot == BGIN19_R0_WORDS {
                            flush_r0(
                                &blk_x,
                                &blk_y,
                                &blk_z,
                                blk_all_sq,
                                block_alphas[blk_idx],
                                &mut deg_plane_acc,
                                &mut cur_alpha_p1,
                            );
                            blk_idx += 1;
                            slot = 0;
                            blk_all_sq = true;
                        }
                    }
                }
                if slot > 0 {
                    for u in slot..BGIN19_R0_WORDS {
                        blk_x[u] = [0u128; SHAMIR_SUBFIELD_PLANES];
                        blk_y[u] = [0u128; SHAMIR_SUBFIELD_PLANES];
                        blk_z[u] = [0u128; SHAMIR_SUBFIELD_PLANES];
                    }
                    flush_r0(
                        &blk_x,
                        &blk_y,
                        &blk_z,
                        blk_all_sq,
                        block_alphas[blk_idx],
                        &mut deg_plane_acc,
                        &mut cur_alpha_p1,
                    );
                }
                for j in 0..SHAMIR_SUBFIELD_PLANES {
                    deg_acc ^= gf2_128_mul(gp16[j], deg_plane_acc[j]);
                    for u in 0..BGIN19_R0_WORDS {
                        z_u_acc[u] ^= gf2_128_mul(gp16[j], z_u_planes[u][j]);
                    }
                    for k in 0..BGIN19_R0_QUOT_COEFFS {
                        h_2f_r0_and_mc[k] ^= gf2_128_mul(gp16[j], h_2f_planes[k][j]);
                    }
                }
                let mut sum_ab = 0u128;
                for i in 0..sac_len {
                    sum_ab ^= gf2_128_mul(ab_f[2 * i], ab_f[2 * i + 1]);
                }
                h_2f_r0_and_mc[BGIN19_R0_QUOT_COEFFS] = sum_ab;
                if corrupt_local_check {
                    deg_acc ^= 1;
                }
                blk_x.zeroize();
                blk_y.zeroize();
                blk_z.zeroize();
            }
            // `R2-TS-07`: Round 1 only reads `lhs`/`rhs`; free `batch.out` planes immediately after Round 0.
            for batch in &mut tape {
                batch.out.planes.clear();
                batch.out.planes.shrink_to_fit();
            }

            let (h_f_r0_and_mc, _checks_r0, mut crng_r0) = self
                .bgin19_degree_reduce_and_sample_rng_async(
                    b"PHASE2-BGIN-R0",
                    &ctx_buf,
                    &h_2f_r0_and_mc,
                    BGIN19_R0_QUOT_COEFFS + 1,
                    1,
                    |_| vec![deg_acc],
                )
                .await?;
            let c_prime_f = if self.is_core() {
                h_f_r0_and_mc[BGIN19_R0_QUOT_COEFFS]
            } else {
                0u128
            };
            let h_f_r0 = if self.is_core() {
                &h_f_r0_and_mc[..BGIN19_R0_QUOT_COEFFS]
            } else {
                &[]
            };
            let r0 = loop {
                let cand = crng_r0.random::<u128>();
                let c2 = gf2_128_mul(cand, cand);
                let c4 = gf2_128_mul(c2, c2);
                let c8 = gf2_128_mul(c4, c4);
                let c16 = gf2_128_mul(c8, c8);
                if (c16 ^ cand) != 0 {
                    break cand;
                }
            };

            // Round 1 (`13,438` 16-word blocks -> `8` byte-pair tables `lag_pair_tbl` (`32 KiB` L1D), `FAN_IN_R1 = 16`):
            let phi_u4 = &tables.phi_u4;
            let lag_r0 = gf128_lagrange_weights_at(phi_u4, r0);
            let mut tau_pows = [0u128; 128];
            tau_pows[0] = 1;
            for l in 1..128 {
                tau_pows[l] = gf2_128_mul(tau_pows[l - 1], tau);
            }

            const R0_PAIRS: usize = BGIN19_R0_WORDS / 2; // 8
            let mut lag_pair_tbl = [[0u128; 256]; R0_PAIRS];
            if self.is_core() {
                let mut z_at_r0 = 0u128;
                for u in 0..BGIN19_R0_WORDS {
                    z_at_r0 ^= gf2_128_mul(lag_r0[u], z_u_acc[u]);
                }
                let mut h_at_r0 = 0u128;
                let mut r0_pow = 1u128;
                for k in 0..BGIN19_R0_QUOT_COEFFS {
                    h_at_r0 ^= gf2_128_mul(h_f_r0[k], r0_pow);
                    r0_pow = gf2_128_mul(r0_pow, r0);
                }
                let r0_2 = gf2_128_mul(r0, r0);
                let r0_4 = gf2_128_mul(r0_2, r0_2);
                let r0_8 = gf2_128_mul(r0_4, r0_4);
                let v_r0 = gf2_128_mul(r0_8, r0_8) ^ r0;
                target_f = z_at_r0 ^ gf2_128_mul(v_r0, h_at_r0);

                for pair in 0..R0_PAIRS {
                    let w0 = lag_r0[2 * pair];
                    let w1 = lag_r0[2 * pair + 1];
                    for nib0 in 0..16usize {
                        let t0 = gf2_128_mul(w0, phi_u4[nib0]);
                        for nib1 in 0..16usize {
                            lag_pair_tbl[pair][nib0 | (nib1 << 4)] =
                                t0 ^ gf2_128_mul(w1, phi_u4[nib1]);
                        }
                    }
                }
            }

            let mut h_2f_r1 = [0u128; BGIN19_COEFFS_R1];
            let mut px_flat = Zeroizing::new(Vec::with_capacity(if self.is_core() {
                num_word_blocks * 128
            } else {
                0
            }));
            let mut qy_flat = Zeroizing::new(Vec::with_capacity(if self.is_core() {
                num_word_blocks * 128
            } else {
                0
            }));
            let mut sq_flags: Vec<bool> =
                Vec::with_capacity(if self.is_core() { num_word_blocks } else { 0 });

            let eval_block_16_at_r0 =
                |blk16: &[[u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_WORDS],
                 dst: &mut [u128; 128],
                 tmp_b: &mut [u8; 128]| {
                    dst.fill(0);
                    for pair in 0..R0_PAIRS {
                        let b0 = &blk16[2 * pair];
                        let b1 = &blk16[2 * pair + 1];
                        if (b0[0] | b0[1] | b0[2] | b0[3] | b1[0] | b1[1] | b1[2] | b1[3]) == 0 {
                            continue;
                        }
                        let joined8: [u128; 8] =
                            [b0[0], b0[1], b0[2], b0[3], b1[0], b1[1], b1[2], b1[3]];
                        unpack_bitsliced_word_to_bytes(&joined8, u128::MAX, tmp_b);
                        let tbl_p = &lag_pair_tbl[pair];
                        for l in 0..128 {
                            dst[l] ^= tbl_p[tmp_b[l] as usize];
                        }
                    }
                };

            if self.is_core() {
                let mut blk_x = [[0u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_WORDS];
                let mut blk_y = [[0u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_WORDS];
                let mut px = [0u128; 128];
                let mut qy = [0u128; 128];
                let mut blk_all_sq = true;
                let mut tmp_b = [0u8; 128];
                let mut slot = 0usize;
                let mut blk_idx = 0usize;

                let mut accum_r1 = |px_in: &[u128; 128], qy_in: &[u128; 128], alpha_b: u128| {
                    let mut blk_poly = [0u128; BGIN19_COEFFS_R1];
                    for g in 0..R1_GROUPS {
                        let base = g * BGIN19_FAN_IN_R1;
                        let a8: [u128; BGIN19_FAN_IN_R1] = core::array::from_fn(|u| {
                            let p = px_in[base + u];
                            if p != 0 {
                                gf2_128_mul(p, tau_pows[base + u])
                            } else {
                                0
                            }
                        });
                        let b8_rev: [u128; BGIN19_FAN_IN_R1] =
                            core::array::from_fn(|u| qy_in[base + BGIN19_FAN_IN_R1 - 1 - u]);
                        let prod = karatsuba_gf128_8(&a8, &b8_rev);
                        for d in 0..BGIN19_COEFFS_R1 {
                            blk_poly[d] ^= prod[d];
                        }
                    }
                    for d in 0..BGIN19_COEFFS_R1 {
                        if blk_poly[d] != 0 {
                            h_2f_r1[d] ^= gf2_128_mul(alpha_b, blk_poly[d]);
                        }
                    }
                };

                for batch in tape {
                    let w_cnt = batch.lhs.bit_len.div_ceil(128);
                    for w in 0..w_cnt {
                        let vmask = if w + 1 == w_cnt {
                            tail_mask(batch.lhs.bit_len)
                        } else {
                            u128::MAX
                        };
                        let lx = core::array::from_fn(|j| batch.lhs.planes[w][j] & vmask);
                        blk_x[slot] = lx;
                        if batch.is_squaring {
                            blk_y[slot] = lx;
                        } else {
                            blk_y[slot] = core::array::from_fn(|j| batch.rhs.planes[w][j] & vmask);
                            blk_all_sq = false;
                        }
                        slot += 1;
                        if slot == BGIN19_R0_WORDS {
                            eval_block_16_at_r0(&blk_x, &mut px, &mut tmp_b);
                            px_flat.extend_from_slice(&px);
                            sq_flags.push(blk_all_sq);
                            if blk_all_sq {
                                accum_r1(&px, &px, block_alphas[blk_idx]);
                            } else {
                                eval_block_16_at_r0(&blk_y, &mut qy, &mut tmp_b);
                                qy_flat.extend_from_slice(&qy);
                                accum_r1(&px, &qy, block_alphas[blk_idx]);
                            }
                            blk_idx += 1;
                            slot = 0;
                            blk_all_sq = true;
                        }
                    }
                }
                if slot > 0 {
                    for u in slot..BGIN19_R0_WORDS {
                        blk_x[u] = [0u128; SHAMIR_SUBFIELD_PLANES];
                        blk_y[u] = [0u128; SHAMIR_SUBFIELD_PLANES];
                    }
                    eval_block_16_at_r0(&blk_x, &mut px, &mut tmp_b);
                    px_flat.extend_from_slice(&px);
                    sq_flags.push(blk_all_sq);
                    if blk_all_sq {
                        accum_r1(&px, &px, block_alphas[blk_idx]);
                    } else {
                        eval_block_16_at_r0(&blk_y, &mut qy, &mut tmp_b);
                        qy_flat.extend_from_slice(&qy);
                        accum_r1(&px, &qy, block_alphas[blk_idx]);
                    }
                }
                blk_x.zeroize();
                blk_y.zeroize();
                px.zeroize();
                qy.zeroize();
                tmp_b.zeroize();
            } else {
                drop(tape);
            }

            let mut r1_ctx = [0u8; 76];
            r1_ctx[..72].copy_from_slice(&ctx_buf);
            r1_ctx[72..76].copy_from_slice(&1u32.to_be_bytes());
            let (h_f_r1, checks_r1, mut crng_r1) = self
                .bgin19_degree_reduce_and_sample_rng_async(
                    b"PHASE2-BGIN-RN",
                    &r1_ctx,
                    &h_2f_r1,
                    BGIN19_COEFFS_R1,
                    1,
                    |hf| vec![target_f ^ hf[BGIN19_FAN_IN_R1 - 1]],
                )
                .await?;
            if checks_r1[0] != 0 {
                return Err("DZK_BGIN19_ROUND_1_SUM_CHECK_FAILED".into());
            }
            let r1 = crng_r1.random::<u128>() | 1;
            let mut r_sac = loop {
                let cand = crng_r1.random::<u128>();
                if cand != 0 {
                    break cand;
                }
            };

            let mut r1_pows = [0u128; BGIN19_COEFFS_R1];
            r1_pows[0] = 1;
            for d in 1..BGIN19_COEFFS_R1 {
                r1_pows[d] = gf2_128_mul(r1_pows[d - 1], r1);
            }
            let tau_r1: [u128; 128] = core::array::from_fn(|l| {
                gf2_128_mul(tau_pows[l], r1_pows[l & (BGIN19_FAN_IN_R1 - 1)])
            });

            let mut vec_a = Zeroizing::new(Vec::with_capacity(if self.is_core() {
                num_r1_blocks
            } else {
                0
            }));
            let mut vec_b = Zeroizing::new(Vec::with_capacity(if self.is_core() {
                num_r1_blocks
            } else {
                0
            }));

            if self.is_core() {
                target_f = 0u128;
                for d in 0..BGIN19_COEFFS_R1 {
                    target_f ^= gf2_128_mul(h_f_r1[d], r1_pows[d]);
                }
                let mut push_folded_r1 = |px_in: &[u128], qy_in: &[u128], alpha_b: u128| {
                    for g in 0..R1_GROUPS {
                        let base = g * BGIN19_FAN_IN_R1;
                        let mut fa_unscaled = 0u128;
                        let mut fb = 0u128;
                        for u in 0..BGIN19_FAN_IN_R1 {
                            let p = px_in[base + u];
                            if p != 0 {
                                fa_unscaled ^= gf2_128_mul(p, tau_r1[base + u]);
                            }
                            let q = qy_in[base + u];
                            if q != 0 {
                                fb ^= gf2_128_mul(q, r1_pows[BGIN19_FAN_IN_R1 - 1 - u]);
                            }
                        }
                        vec_a.push(gf2_128_mul(alpha_b, fa_unscaled));
                        vec_b.push(fb);
                    }
                };

                let mut qy_off = 0usize;
                for (blk_idx, &is_sq) in sq_flags.iter().enumerate() {
                    let px_slice = &px_flat[blk_idx * 128..(blk_idx + 1) * 128];
                    if is_sq {
                        push_folded_r1(px_slice, px_slice, block_alphas[blk_idx]);
                    } else {
                        let qy_slice = &qy_flat[qy_off..qy_off + 128];
                        qy_off += 128;
                        push_folded_r1(px_slice, qy_slice, block_alphas[blk_idx]);
                    }
                }
                drop(px_flat);
                drop(qy_flat);
                drop(sq_flags);
            }

            // Subsequent `BGIN19` rounds (`FAN_IN_LATE = 256` -> stops at `cur_len <= 256` for
            // direct Vectorized Beaver Sacrifice, saving `4` RTTs!):
            let mut cur_len = num_r1_blocks;
            let mut round_idx = 2u32;
            while cur_len > BGIN19_MAX_DIRECT_SACRIFICE {
                let fan_in = BGIN19_FAN_IN_LATE;
                let n_coeffs = 2 * fan_in - 1; // 511
                let next_len = cur_len.div_ceil(fan_in);
                let mut h_2f = vec![0u128; n_coeffs];
                if self.is_core() {
                    for blk in 0..next_len {
                        let base = blk * BGIN19_FAN_IN_LATE;
                        let mut ba = [0u128; BGIN19_FAN_IN_LATE];
                        let mut bb_rev = [0u128; BGIN19_FAN_IN_LATE];
                        for u in 0..BGIN19_FAN_IN_LATE {
                            if base + u < cur_len {
                                ba[u] = vec_a[base + u];
                                bb_rev[BGIN19_FAN_IN_LATE - 1 - u] = vec_b[base + u];
                            }
                        }
                        let prod = karatsuba_gf128_64(&ba, &bb_rev);
                        for d in 0..n_coeffs {
                            h_2f[d] ^= prod[d];
                        }
                    }
                }

                let mut r_ctx = [0u8; 76];
                r_ctx[..72].copy_from_slice(&ctx_buf);
                r_ctx[72..76].copy_from_slice(&round_idx.to_be_bytes());
                let (h_f, checks_rn, mut crng_rn) = self
                    .bgin19_degree_reduce_and_sample_rng_async(
                        b"PHASE2-BGIN-RN",
                        &r_ctx,
                        &h_2f,
                        n_coeffs,
                        1,
                        |hf| vec![target_f ^ hf[fan_in - 1]],
                    )
                    .await?;
                if checks_rn[0] != 0 {
                    return Err(format!("DZK_BGIN19_ROUND_{round_idx}_SUM_CHECK_FAILED"));
                }
                let r_chal = crng_rn.random::<u128>() | 1;
                r_sac = loop {
                    let cand = crng_rn.random::<u128>();
                    if cand != 0 {
                        break cand;
                    }
                };

                let mut rn_pows = vec![0u128; n_coeffs];
                rn_pows[0] = 1;
                for d in 1..n_coeffs {
                    rn_pows[d] = gf2_128_mul(rn_pows[d - 1], r_chal);
                }

                if self.is_core() {
                    target_f = 0u128;
                    for d in 0..n_coeffs {
                        target_f ^= gf2_128_mul(h_f[d], rn_pows[d]);
                    }
                    let mut next_a = Zeroizing::new(vec![0u128; next_len]);
                    let mut next_b = Zeroizing::new(vec![0u128; next_len]);
                    for blk in 0..next_len {
                        let base = blk * fan_in;
                        for u in 0..fan_in {
                            if base + u < cur_len {
                                next_a[blk] ^= gf2_128_mul(vec_a[base + u], rn_pows[u]);
                                next_b[blk] ^=
                                    gf2_128_mul(vec_b[base + u], rn_pows[fan_in - 1 - u]);
                            }
                        }
                    }
                    vec_a = next_a;
                    vec_b = next_b;
                }
                cur_len = next_len;
                round_idx += 1;
            }

            // Vectorized `L = cur_len <= 256` Beaver Sacrifice (`2` RTTs; `c_prime_f` piggybacked on
            // `PHASE12-DZK-COIN`, `r_sac in GF(2^128)*` drawn from final commit-and-open coin):
            debug_assert_eq!(cur_len, sac_len);
            let mut uv_sh = Zeroizing::new(vec![0u128; if self.is_core() { 2 * cur_len } else { 0 }]);
            if self.is_core() {
                for i in 0..cur_len {
                    uv_sh[2 * i] = gf2_128_mul(r_sac, vec_a[i]) ^ ab_f[2 * i];
                    uv_sh[2 * i + 1] = vec_b[i] ^ ab_f[2 * i + 1];
                }
            }
            let uv_open = self
                .open_degree_f_gf128_count_async(2 * cur_len, &uv_sh)
                .await?;

            let sac_sh = if self.is_core() {
                let mut acc = gf2_128_mul(r_sac, target_f) ^ c_prime_f;
                for i in 0..cur_len {
                    let u_pub = uv_open[2 * i];
                    let v_pub = uv_open[2 * i + 1];
                    acc ^= gf2_128_mul(v_pub, ab_f[2 * i])
                        ^ gf2_128_mul(u_pub, ab_f[2 * i + 1])
                        ^ gf2_128_mul(u_pub, v_pub);
                }
                acc
            } else {
                0u128
            };
            let sac_open = self.open_degree_f_gf128_count_async(1, &[sac_sh]).await?;
            if sac_open[0] != 0 {
                return Err("DZK_PRE_OPEN_MULTIPLICATION_SACRIFICE_FAILED".into());
            }
        }

        // ====================================================================
        // Phase 3: Verified Degree-`f` Opening of `packed_bits` (ONLY after Phases 1–2 pass!)
        // ====================================================================
        let out_bits = self.rs_open_boolean_packed_bits_async(packed_bits).await?;
        rta_ct::open_slice(&out_bits);
        let my_pb = build_piggyback(&out_bits)?;
        let pb_rows = if my_pb.is_empty() {
            vec![Vec::new(); self.roster.len()]
        } else {
            self.broadcast_vec_async(&my_pb).await?
        };
        Ok((out_bits, pb_rows))
    }
}

impl<'a, FExchange> MaliciousBitslicedMpcEngine<'a, FExchange>
where
    FExchange:
        FnMut(u8, BTreeMap<NodeId, Vec<u8>>) -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>,
{
    pub fn authenticate_and_open_bits_with_spdz_mac(
        &mut self,
        session_id: [u8; 32],
        context_tag: u64,
        packed_bits: &PackedShareBits,
        corrupt_local_check: bool,
    ) -> Result<Vec<u8>, String> {
        poll_ready_mpc_future(self.authenticate_and_open_bits_with_spdz_mac_async(
            session_id,
            context_tag,
            packed_bits,
            corrupt_local_check,
        ))
    }

    pub fn authenticate_and_open_bits_with_spdz_mac_and_piggyback<FSign>(
        &mut self,
        session_id: [u8; 32],
        context_tag: u64,
        packed_bits: &PackedShareBits,
        corrupt_local_check: bool,
        build_piggyback: FSign,
    ) -> Result<(Vec<u8>, Vec<Vec<u8>>), String>
    where
        FSign: FnOnce(&[u8]) -> Result<Vec<u8>, String>,
    {
        poll_ready_mpc_future(
            self.authenticate_and_open_bits_with_spdz_mac_and_piggyback_async(
                session_id,
                context_tag,
                packed_bits,
                corrupt_local_check,
                build_piggyback,
            ),
        )
    }
}
