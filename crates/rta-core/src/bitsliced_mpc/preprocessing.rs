use super::*;

impl<'a, FExchange: BitslicedMpcExchange> MaliciousBitslicedMpcEngine<'a, FExchange> {
    /// Distributes `DN07` `GF(2^128)` PRSS subset seeds across all size-`(f + 1)` subsets of
    /// `0..2f+1` and verifies unanimous SHA3-256 subset-seed commitments (`TS-01`).
    pub(super) async fn init_committed_dn07_gf128_prss_seeds_async(&mut self) -> Result<(), String> {
        let outbound = self.prepare_committed_dn07_gf128_prss_outbound();
        let phase = self.next_phase();
        let inbound = self.exchange_fn.exchange_round(phase, outbound).await?;
        self.finalize_committed_dn07_gf128_prss_inbound(&inbound)
    }

    pub(super) fn prepare_committed_dn07_gf128_prss_outbound(&mut self) -> BTreeMap<NodeId, Vec<u8>> {
        let m_core = self.m_core;
        let all_subsets = enumerate_k_subsets(m_core, self.f + 1);
        let mut outbound: BTreeMap<NodeId, Vec<u8>> =
            self.roster.iter().map(|&id| (id, Vec::new())).collect();
        let mut my_commits: Vec<(u16, [u8; 32])> = Vec::new();

        if self.my_idx < m_core {
            for (s_idx, &mask) in all_subsets.iter().enumerate() {
                let leader = mask.trailing_zeros() as usize;
                if leader != self.my_idx {
                    continue;
                }
                let root_seed: [u8; 32] = self.rng.random();
                let mut h = Sha3_256::new();
                h.update(b"RTA-DN07-PRSS-SEED-COM-V4|");
                h.update((s_idx as u16).to_be_bytes());
                h.update(root_seed);
                let com: [u8; 32] = h.finalize().into();
                my_commits.push((s_idx as u16, com));

                for p_idx in 0..m_core {
                    if (mask & (1u32 << p_idx)) != 0 {
                        let buf = outbound.get_mut(&self.roster[p_idx]).unwrap();
                        buf.extend_from_slice(&(s_idx as u16).to_le_bytes());
                        buf.extend_from_slice(&root_seed);
                    }
                }
            }
        }

        let my_coin0_seed: [u8; 32] = self.rng.random();
        self.dzk_coin0_seed = Some(my_coin0_seed);
        let mut ch0 = Sha3_256::new();
        ch0.update(b"RTA-DZK-PRECOM0-V4|");
        ch0.update(self.my_id.to_be_bytes());
        ch0.update(my_coin0_seed);
        let my_coin0_com: [u8; 32] = ch0.finalize().into();

        let mut com_hdr = Vec::with_capacity(32 + 4 + my_commits.len() * 34);
        com_hdr.extend_from_slice(&my_coin0_com);
        // Even at f=7 there are only C(15,8)=6435 subsets. Keep the
        // four-byte header and use its high octet to identify the stream.
        com_hdr.extend_from_slice(&(my_commits.len() as u32).to_le_bytes()[..3]);
        com_hdr.push(prss::SUITE);
        for &(s_idx, com) in &my_commits {
            com_hdr.extend_from_slice(&s_idx.to_le_bytes());
            com_hdr.extend_from_slice(&com);
        }
        for &tid in self.roster.iter() {
            let mut full = Vec::with_capacity(com_hdr.len() + outbound[&tid].len() + 16);
            full.extend_from_slice(&com_hdr);
            full.extend_from_slice(&outbound[&tid]);
            outbound.insert(tid, full);
        }
        outbound
    }

    pub(super) fn finalize_committed_dn07_gf128_prss_inbound(
        &mut self,
        inbound: &BTreeMap<NodeId, Zeroizing<Vec<u8>>>,
    ) -> Result<(), String> {
        let m_core = self.m_core;
        let all_subsets = enumerate_k_subsets(m_core, self.f + 1);

        let mut com_by_subset = vec![None::<[u8; 32]>; all_subsets.len()];
        let mut seed_by_subset: BTreeMap<usize, Zeroizing<[u8; 32]>> = BTreeMap::new();
        self.dzk_coin0_coms.clear();
        self.dzk_coin0_coms.reserve(self.roster.len());

        for (p_idx, &peer_id) in self.roster.iter().enumerate() {
            let full_pkt = &inbound[&peer_id];
            if full_pkt.len() < 36 {
                return Err("TRUNCATED_PRSS_BOOTSTRAP_HEADER".into());
            }
            let coin0_com: [u8; 32] = full_pkt[0..32].try_into().unwrap();
            self.dzk_coin0_coms.push(coin0_com);
            let pkt = &full_pkt[32..];
            if pkt[3] != prss::SUITE {
                return Err("INCOMPATIBLE_PRSS_SUITE".into());
            }
            let num_coms = u32::from_le_bytes([pkt[0], pkt[1], pkt[2], 0]) as usize;
            if num_coms > all_subsets.len() {
                return Err("INVALID_DN07_PRSS_BOOTSTRAP_LEN".into());
            }
            let com_end = 4 + num_coms * 34;
            if pkt.len() < com_end || (pkt.len() - com_end) % 34 != 0 {
                return Err("INVALID_DN07_PRSS_BOOTSTRAP_LEN".into());
            }
            if p_idx >= m_core && (num_coms != 0 || pkt.len() != 4) {
                return Err("UNEXPECTED_NON_CORE_PRSS_PAYLOAD".into());
            }
            for rec in pkt[4..com_end].chunks_exact(34) {
                let s_idx = u16::from_le_bytes(rec[0..2].try_into().unwrap()) as usize;
                if s_idx >= all_subsets.len()
                    || (all_subsets[s_idx].trailing_zeros() as usize) != p_idx
                    || com_by_subset[s_idx].is_some()
                {
                    return Err("INVALID_PRSS_COMMITMENT_AUTHORITY".into());
                }
                let com: [u8; 32] = rec[2..34].try_into().unwrap();
                com_by_subset[s_idx] = Some(com);
            }
            for rec in pkt[com_end..].chunks_exact(34) {
                let s_idx = u16::from_le_bytes(rec[0..2].try_into().unwrap()) as usize;
                if s_idx >= all_subsets.len() {
                    return Err("PRSS_SUBSET_INDEX_OUT_OF_RANGE".into());
                }
                let mask = all_subsets[s_idx];
                if (mask.trailing_zeros() as usize) != p_idx
                    || self.my_idx >= m_core
                    || (mask & (1u32 << self.my_idx)) == 0
                {
                    return Err("PRSS_SUBSET_SEED_AUTHORITY_VIOLATION".into());
                }
                let mut seed = Zeroizing::new([0u8; 32]);
                seed.copy_from_slice(&rec[2..34]);
                seed_by_subset.insert(s_idx, seed);
            }
        }

        let mut all_com_hasher = Sha3_256::new();
        all_com_hasher.update(b"RTA-DN07-PRSS-COM-ECHO-V4|");
        all_com_hasher.update([prss::SUITE]);
        for (s_idx, opt) in com_by_subset.iter().enumerate() {
            let com = opt.ok_or_else(|| format!("MISSING_PRSS_SUBSET_COMMITMENT_{s_idx}"))?;
            all_com_hasher.update(com);
        }
        for coin_com in &self.dzk_coin0_coms {
            all_com_hasher.update(coin_com);
        }
        let my_echo: [u8; 32] = all_com_hasher.finalize().into();
        self.prss_commit_echo = my_echo;

        if self.my_idx < m_core {
            let xi_16 = self.core_xs_gf16[self.my_idx];
            let xi_128 = self.core_xs_gf128[self.my_idx];
            for (s_idx, &mask) in all_subsets.iter().enumerate() {
                if (mask & (1u32 << self.my_idx)) == 0 {
                    continue;
                }
                let root_seed = seed_by_subset
                    .remove(&s_idx)
                    .ok_or("MISSING_EXPECTED_DN07_PRSS_SEED")?;
                let mut h = Sha3_256::new();
                h.update(b"RTA-DN07-PRSS-SEED-COM-V4|");
                h.update((s_idx as u16).to_be_bytes());
                h.update(&*root_seed);
                let actual_com: [u8; 32] = h.finalize().into();
                if Some(actual_com) != com_by_subset[s_idx] {
                    return Err("DN07_PRSS_SEED_COMMITMENT_MISMATCH".into());
                }

                let mut psi_16 = 1u8;
                for j in 0..m_core {
                    if (mask & (1u32 << j)) == 0 {
                        let xj = self.core_xs_gf16[j];
                        psi_16 = gf16_mul(psi_16, gf16_mul(xi_16 ^ xj, gf16_inv(xj)));
                    }
                }
                let psi_128 = phi_gf16_to_gf128(psi_16);
                let mut psi_2f_extra_gf128 = Vec::with_capacity(self.f);
                let mut cur_128 = psi_128;
                for _ in 1..=self.f {
                    cur_128 = gf2_128_mul(cur_128, xi_128);
                    psi_2f_extra_gf128.push(cur_128);
                }

                let mut sh = Sha3_256::new();
                sh.update(b"RTA-DN07-SUBSTREAM-GF128-V4|");
                sh.update((s_idx as u16).to_be_bytes());
                sh.update(&*root_seed);
                let rng_gf128 = PrssStream::from_seed(sh.finalize().into());

                self.prss_subsets_gf128.push(LocalDn07Gf128Subset {
                    psi_f_gf128: psi_128,
                    psi_2f_extra_gf128,
                    rng_gf128,
                });
            }
        }
        Ok(())
    }

    /// Generates `>= min_words` correlated `GF(2^4)` double-sharings `([R]_f, [R]_{2f})` via
    /// `DN07` Vandermonde randomness extraction (`64 B`/word, single-RTT seed+eval fusion when unchunked).
    async fn refill_dn07_gf16_pool_async(&mut self, min_words: usize) -> Result<(), String> {
        let _ = self
            .refill_dn07_gf16_pool_with_piggyback_async(min_words, None)
            .await?;
        Ok(())
    }

    pub(super) async fn refill_dn07_gf16_pool_with_piggyback_async(
        &mut self,
        min_words: usize,
        mut piggyback_out: Option<BTreeMap<NodeId, Vec<u8>>>,
    ) -> Result<Option<BTreeMap<NodeId, Zeroizing<Vec<u8>>>>, String> {
        let is_core = self.is_core();
        let m_core = self.m_core;
        let f = self.f;
        let batch_out = f + 1;
        let deal_chunk = min_words.div_ceil(batch_out).max(1);
        let produced = deal_chunk * batch_out;
        let fuse_single_rtt = deal_chunk <= self.max_words_per_round;
        let mut piggyback_in = if !fuse_single_rtt {
            if let Some(pb_out) = piggyback_out.take() {
                let phase_pb = self.next_phase();
                Some(self.exchange_fn.exchange_round(phase_pb, pb_out).await?)
            } else {
                None
            }
        } else {
            None
        };

        let split_peers = |d: usize| -> (Vec<usize>, Vec<usize>) {
            let mut basis_f = Vec::with_capacity(f);
            let mut rest_f = Vec::with_capacity(f);
            for p in 0..m_core {
                if p == d {
                    continue;
                }
                if basis_f.len() < f {
                    basis_f.push(p);
                } else {
                    rest_f.push(p);
                }
            }
            (basis_f, rest_f)
        };

        let mut out_seeds: BTreeMap<NodeId, Vec<u8>> =
            self.roster.iter().map(|&id| (id, Vec::new())).collect();
        let mut my_self_df: Vec<[u128; SHAMIR_SUBFIELD_PLANES]> = Vec::new();
        let mut my_self_d2f: Vec<[u128; SHAMIR_SUBFIELD_PLANES]> = Vec::new();
        let mut my_rest_df_bytes: BTreeMap<usize, Vec<u8>> = BTreeMap::new();

        if is_core {
            let d = self.my_idx;
            let (basis_f, rest_f) = split_peers(d);

            let mut sec_rng = PrssStream::from_seed(self.rng.random());
            let mut secrets = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; deal_chunk];
            sec_rng.fill_gf16_planes(&mut secrets);

            let mut xs_f = Vec::with_capacity(f + 1);
            xs_f.push(0u8);
            let mut basis_f_evals: Vec<Vec<[u128; SHAMIR_SUBFIELD_PLANES]>> = Vec::with_capacity(f);
            let mut seeds_f_for_peer: BTreeMap<usize, [u8; 32]> = BTreeMap::new();
            for &bp in &basis_f {
                xs_f.push(self.core_xs_gf16[bp]);
                let sf: [u8; 32] = self.rng.random();
                seeds_f_for_peer.insert(bp, sf);
                let mut prng = PrssStream::from_seed(sf);
                let mut ev = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; deal_chunk];
                prng.fill_gf16_planes(&mut ev);
                basis_f_evals.push(ev);
            }

            let mut targets_f = Vec::with_capacity(1 + rest_f.len());
            targets_f.push(d);
            targets_f.extend_from_slice(&rest_f);
            let weights_by_t: Vec<Vec<u8>> = targets_f
                .iter()
                .map(|&tp| gf16_lagrange_weights_at(&xs_f, self.core_xs_gf16[tp]))
                .collect();
            let mut tp_evals: Vec<Vec<[u128; SHAMIR_SUBFIELD_PLANES]>> = (0..targets_f.len())
                .map(|_| vec![[0u128; SHAMIR_SUBFIELD_PLANES]; deal_chunk])
                .collect();
            for w in 0..deal_chunk {
                let s0 = &secrets[w];
                let sums0 = gf256_nibble_sums(s0[0], s0[1], s0[2], s0[3]);
                for (t_idx, wt) in weights_by_t.iter().enumerate() {
                    let m = &GF16_SCALE_MASKS[(wt[0] & 0x0F) as usize];
                    tp_evals[t_idx][w] = [
                        sums0[m[0] as usize],
                        sums0[m[1] as usize],
                        sums0[m[2] as usize],
                        sums0[m[3] as usize],
                    ];
                }
            }
            for (b_idx, bev) in basis_f_evals.iter().enumerate() {
                for w in 0..deal_chunk {
                    let bw = &bev[w];
                    let sums = gf256_nibble_sums(bw[0], bw[1], bw[2], bw[3]);
                    for (t_idx, wt) in weights_by_t.iter().enumerate() {
                        let m = &GF16_SCALE_MASKS[(wt[1 + b_idx] & 0x0F) as usize];
                        let dst = &mut tp_evals[t_idx][w];
                        dst[0] ^= sums[m[0] as usize];
                        dst[1] ^= sums[m[1] as usize];
                        dst[2] ^= sums[m[2] as usize];
                        dst[3] ^= sums[m[3] as usize];
                    }
                }
            }
            for (t_idx, &tp) in targets_f.iter().enumerate() {
                let mut tp_ev = core::mem::take(&mut tp_evals[t_idx]);
                if tp == d {
                    my_self_df = tp_ev;
                } else {
                    let mut raw = Vec::with_capacity(deal_chunk * WORD_WIRE_BYTES);
                    extend_le_bytes_from_planes(&mut raw, &tp_ev);
                    tp_ev.zeroize();
                    my_rest_df_bytes.insert(tp, raw);
                }
            }
            basis_f_evals.iter_mut().for_each(|v| v.zeroize());

            let mut xs_2f = Vec::with_capacity(m_core);
            xs_2f.push(0u8);
            for p in 0..m_core {
                if p != d {
                    xs_2f.push(self.core_xs_gf16[p]);
                }
            }
            let w_2f = gf16_lagrange_weights_at(&xs_2f, self.core_xs_gf16[d]);
            my_self_d2f = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; deal_chunk];
            gf16_scale_acc_slice(&mut my_self_d2f, &secrets, w_2f[0]);
            let mut peer_slot = 0usize;
            let mut tmp_2f = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; deal_chunk];
            for p in 0..m_core {
                if p == d {
                    continue;
                }
                let s2f: [u8; 32] = self.rng.random();
                let mut prng = PrssStream::from_seed(s2f);
                prng.fill_gf16_planes(&mut tmp_2f);
                let wp = w_2f[1 + peer_slot];
                peer_slot += 1;
                gf16_scale_acc_slice(&mut my_self_d2f, &tmp_2f, wp);
                let pkt = out_seeds.get_mut(&self.roster[p]).unwrap();
                if let Some(sf) = seeds_f_for_peer.get(&p) {
                    pkt.extend_from_slice(sf);
                    pkt.extend_from_slice(&s2f);
                } else {
                    pkt.extend_from_slice(&s2f);
                    if fuse_single_rtt {
                        pkt.extend_from_slice(&my_rest_df_bytes[&p]);
                    }
                }
            }
            tmp_2f.zeroize();
            secrets.zeroize();
        }

        if let Some(mut pb_out) = piggyback_out {
            for &tid in self.roster.iter() {
                let mut pb = pb_out.remove(&tid).unwrap_or_default();
                let seed_part = out_seeds.remove(&tid).unwrap_or_default();
                let mut combined = Vec::with_capacity(4 + pb.len() + seed_part.len());
                combined.extend_from_slice(&(pb.len() as u32).to_le_bytes());
                combined.extend_from_slice(&pb);
                combined.extend_from_slice(&seed_part);
                pb.zeroize();
                out_seeds.insert(tid, combined);
            }
            let phase_s = self.next_phase();
            let raw_in = self.exchange_fn.exchange_round(phase_s, out_seeds).await?;
            let mut pb_map = BTreeMap::new();
            let mut seed_map = BTreeMap::new();
            for (&pid, full) in &raw_in {
                if full.len() < 4 {
                    return Err("TRUNCATED_FUSED_POOL_PIGGYBACK_HDR".into());
                }
                let pb_len = u32::from_le_bytes(full[0..4].try_into().unwrap()) as usize;
                if full.len() < 4 + pb_len {
                    return Err("TRUNCATED_FUSED_POOL_PIGGYBACK_BODY".into());
                }
                pb_map.insert(pid, Zeroizing::new(full[4..4 + pb_len].to_vec()));
                seed_map.insert(pid, Zeroizing::new(full[4 + pb_len..].to_vec()));
            }
            piggyback_in = Some(pb_map);
            let in_seeds = seed_map;
            self.finish_refill_dn07_gf16_pool_async(
                deal_chunk,
                produced,
                fuse_single_rtt,
                my_self_df,
                my_self_d2f,
                my_rest_df_bytes,
                &in_seeds,
            )
            .await?;
            return Ok(piggyback_in);
        }

        let phase_s = self.next_phase();
        let in_seeds = self.exchange_fn.exchange_round(phase_s, out_seeds).await?;
        self.finish_refill_dn07_gf16_pool_async(
            deal_chunk,
            produced,
            fuse_single_rtt,
            my_self_df,
            my_self_d2f,
            my_rest_df_bytes,
            &in_seeds,
        )
        .await?;
        Ok(piggyback_in)
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_refill_dn07_gf16_pool_async(
        &mut self,
        deal_chunk: usize,
        produced: usize,
        fuse_single_rtt: bool,
        mut my_self_df: Vec<[u128; SHAMIR_SUBFIELD_PLANES]>,
        mut my_self_d2f: Vec<[u128; SHAMIR_SUBFIELD_PLANES]>,
        my_rest_df_bytes: BTreeMap<usize, Vec<u8>>,
        in_seeds: &BTreeMap<NodeId, Zeroizing<Vec<u8>>>,
    ) -> Result<(), String> {
        let is_core = self.is_core();
        let m_core = self.m_core;
        let f = self.f;
        let batch_out = f + 1;
        let split_peers = |d: usize| -> (Vec<usize>, Vec<usize>) {
            let mut basis_f = Vec::with_capacity(f);
            let mut rest_f = Vec::with_capacity(f);
            for p in 0..m_core {
                if p == d {
                    continue;
                }
                if basis_f.len() < f {
                    basis_f.push(p);
                } else {
                    rest_f.push(p);
                }
            }
            (basis_f, rest_f)
        };

        let mut df_by_dealer: Vec<Vec<[u128; SHAMIR_SUBFIELD_PLANES]>> =
            (0..m_core).map(|_| Vec::new()).collect();
        let mut d2f_by_dealer: Vec<Vec<[u128; SHAMIR_SUBFIELD_PLANES]>> =
            (0..m_core).map(|_| Vec::new()).collect();
        let mut need_df_from = vec![false; m_core];

        if is_core {
            for d in 0..m_core {
                if d == self.my_idx {
                    df_by_dealer[d] = core::mem::take(&mut my_self_df);
                    d2f_by_dealer[d] = core::mem::take(&mut my_self_d2f);
                    continue;
                }
                let (basis_f, _) = split_peers(d);
                let pkt = &in_seeds[&self.roster[d]];
                if basis_f.contains(&self.my_idx) {
                    if pkt.len() != 64 {
                        return Err("INVALID_DN07_POOL_BASIS_SEED_LEN".into());
                    }
                    let sf: [u8; 32] = pkt[0..32].try_into().unwrap();
                    let s2f: [u8; 32] = pkt[32..64].try_into().unwrap();
                    let mut ev_f = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; deal_chunk];
                    PrssStream::from_seed(sf).fill_gf16_planes(&mut ev_f);
                    df_by_dealer[d] = ev_f;

                    let mut ev_2f = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; deal_chunk];
                    PrssStream::from_seed(s2f).fill_gf16_planes(&mut ev_2f);
                    d2f_by_dealer[d] = ev_2f;
                } else {
                    let expected_len = if fuse_single_rtt {
                        32 + deal_chunk * WORD_WIRE_BYTES
                    } else {
                        32
                    };
                    if pkt.len() != expected_len {
                        return Err("INVALID_DN07_POOL_REST_SEED_LEN".into());
                    }
                    let s2f: [u8; 32] = pkt[0..32].try_into().unwrap();
                    let mut ev_2f = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; deal_chunk];
                    PrssStream::from_seed(s2f).fill_gf16_planes(&mut ev_2f);
                    d2f_by_dealer[d] = ev_2f;

                    if fuse_single_rtt {
                        df_by_dealer[d] = planes_vec_from_le_bytes(&pkt[32..]);
                    } else {
                        df_by_dealer[d] = Vec::with_capacity(deal_chunk);
                        need_df_from[d] = true;
                    }
                }
            }
        }

        if !fuse_single_rtt {
            let mut word_off = 0usize;
            while word_off < deal_chunk {
                let chunk_w = (deal_chunk - word_off).min(self.max_words_per_round);
                let byte_s = word_off * WORD_WIRE_BYTES;
                let byte_e = (word_off + chunk_w) * WORD_WIRE_BYTES;

                let mut out_eval: BTreeMap<NodeId, Vec<u8>> =
                    self.roster.iter().map(|&id| (id, Vec::new())).collect();
                if is_core {
                    for (&tp, full_bytes) in &my_rest_df_bytes {
                        out_eval.insert(self.roster[tp], full_bytes[byte_s..byte_e].to_vec());
                    }
                }
                let phase_e = self.next_phase();
                let in_eval = self.exchange_fn.exchange_round(phase_e, out_eval).await?;

                if is_core {
                    for d in 0..m_core {
                        if !need_df_from[d] {
                            continue;
                        }
                        let pkt = &in_eval[&self.roster[d]];
                        if pkt.len() != chunk_w * WORD_WIRE_BYTES {
                            return Err("INVALID_DN07_POOL_EVAL_CHUNK_LEN".into());
                        }
                        for rec in pkt.chunks_exact(WORD_WIRE_BYTES) {
                            let mut pl = [0u128; SHAMIR_SUBFIELD_PLANES];
                            for j in 0..SHAMIR_SUBFIELD_PLANES {
                                pl[j] = u128::from_le_bytes(
                                    rec[j * 16..(j + 1) * 16].try_into().unwrap(),
                                );
                            }
                            df_by_dealer[d].push(pl);
                        }
                    }
                }
                word_off += chunk_w;
            }
        }
        for (_, mut b) in my_rest_df_bytes {
            b.zeroize();
        }

        if is_core {
            let rem = self.dn07_gf16_r_f.len().saturating_sub(self.dn07_gf16_cursor);
            let mut next_rf = Vec::with_capacity(rem + produced);
            let mut next_r2f = Vec::with_capacity(rem + produced);
            if rem > 0 {
                next_rf.extend_from_slice(&self.dn07_gf16_r_f[self.dn07_gf16_cursor..]);
                next_r2f.extend_from_slice(&self.dn07_gf16_r_2f[self.dn07_gf16_cursor..]);
            }
            let base_off = next_rf.len();
            next_rf.resize(base_off + produced, [0u128; SHAMIR_SUBFIELD_PLANES]);
            next_r2f.resize(base_off + produced, [0u128; SHAMIR_SUBFIELD_PLANES]);

            const VAND_TILE: usize = 512;
            for tile_s in (0..deal_chunk).step_by(VAND_TILE) {
                let tile_len = (deal_chunk - tile_s).min(VAND_TILE);
                for d in 0..m_core {
                    let src_f = &df_by_dealer[d][tile_s..tile_s + tile_len];
                    let src_2f = &d2f_by_dealer[d][tile_s..tile_s + tile_len];
                    for rel_w in 0..tile_len {
                        let af = &src_f[rel_w];
                        let a2f = &src_2f[rel_w];
                        let sums_f = gf256_nibble_sums(af[0], af[1], af[2], af[3]);
                        let sums_2f = gf256_nibble_sums(a2f[0], a2f[1], a2f[2], a2f[3]);
                        for c in 0..batch_out {
                            let idx = base_off + c * deal_chunk + tile_s + rel_w;
                            let m = &GF16_SCALE_MASKS[(self.vandermonde_gf16[c][d] & 0x0F) as usize];
                            let (m0, m1, m2, m3) =
                                (m[0] as usize, m[1] as usize, m[2] as usize, m[3] as usize);
                            next_rf[idx][0] ^= sums_f[m0];
                            next_rf[idx][1] ^= sums_f[m1];
                            next_rf[idx][2] ^= sums_f[m2];
                            next_rf[idx][3] ^= sums_f[m3];
                            next_r2f[idx][0] ^= sums_2f[m0];
                            next_r2f[idx][1] ^= sums_2f[m1];
                            next_r2f[idx][2] ^= sums_2f[m2];
                            next_r2f[idx][3] ^= sums_2f[m3];
                        }
                    }
                }
            }
            df_by_dealer.iter_mut().for_each(|v| v.zeroize());
            d2f_by_dealer.iter_mut().for_each(|v| v.zeroize());
            self.dn07_gf16_r_f.zeroize();
            self.dn07_gf16_r_2f.zeroize();
            self.dn07_gf16_r_f = next_rf;
            self.dn07_gf16_r_2f = next_r2f;
            self.dn07_gf16_cursor = 0;
        }
        self.dn07_gf16_avail += produced;
        Ok(())
    }

    /// Ensures at least `min_gates` correlated `GF(2^4)` `DN07` double-sharings are pre-buffered
    /// in a single bulk 1-RTT refill so subsequent circuit evaluation incurs zero mid-circuit refills.
    pub async fn ensure_gate_capacity_async(&mut self, min_gates: usize) -> Result<(), String> {
        let min_words = min_gates.div_ceil(128);
        if self.dn07_gf16_avail < min_words {
            let need = min_words - self.dn07_gf16_avail;
            self.refill_dn07_gf16_pool_async(need).await?;
        }
        Ok(())
    }

    pub(super) async fn take_dn07_double_gf16_async(
        &mut self,
        words: usize,
    ) -> Result<
        (
            Vec<[u128; SHAMIR_SUBFIELD_PLANES]>,
            Vec<[u128; SHAMIR_SUBFIELD_PLANES]>,
        ),
        String,
    > {
        if words == 0 {
            return Ok((Vec::new(), Vec::new()));
        }
        if self.dn07_gf16_avail < words {
            let need = (words - self.dn07_gf16_avail).max(1_024);
            self.refill_dn07_gf16_pool_async(need).await?;
        }
        self.dn07_gf16_avail -= words;
        if !self.is_core() {
            return Ok((Vec::new(), Vec::new()));
        }
        let s = self.dn07_gf16_cursor;
        let e = s + words;
        let rf = self.dn07_gf16_r_f[s..e].to_vec();
        let r2f = self.dn07_gf16_r_2f[s..e].to_vec();
        self.dn07_gf16_r_f[s..e]
            .iter_mut()
            .for_each(Zeroize::zeroize);
        self.dn07_gf16_r_2f[s..e]
            .iter_mut()
            .for_each(Zeroize::zeroize);
        self.dn07_gf16_cursor = e;
        Ok((rf, r2f))
    }

    /// Samples `count` correlated degree-`f` and degree-`2f` PRSS masks `([R]_f, [R]_{2f})` over
    /// `GF(2^128)` with **zero communication**.
    pub(super) fn sample_prss_double_gf128(&mut self, count: usize) -> (Vec<u128>, Vec<u128>) {
        if !self.is_core() || count == 0 {
            return (Vec::new(), Vec::new());
        }
        let mut r_f = vec![0u128; count];
        let mut r_2f = vec![0u128; count];
        for sub in &mut self.prss_subsets_gf128 {
            for idx in 0..count {
                let v0 = sub.rng_gf128.next_u128();
                let term0 = gf2_128_mul(v0, sub.psi_f_gf128);
                r_f[idx] ^= term0;
                r_2f[idx] ^= term0;
                for &c_extra in &sub.psi_2f_extra_gf128 {
                    let vd = sub.rng_gf128.next_u128();
                    r_2f[idx] ^= gf2_128_mul(vd, c_extra);
                }
            }
        }
        (r_f, r_2f)
    }
}

impl<'a, FExchange> MaliciousBitslicedMpcEngine<'a, FExchange>
where
    FExchange:
        FnMut(u8, BTreeMap<NodeId, Vec<u8>>) -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>,
{
    pub fn ensure_gate_capacity(&mut self, min_gates: usize) -> Result<(), String> {
        poll_ready_mpc_future(self.ensure_gate_capacity_async(min_gates))
    }
}
