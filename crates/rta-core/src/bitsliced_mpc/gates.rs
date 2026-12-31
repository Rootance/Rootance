use super::*;

impl<'a, FExchange: BitslicedMpcExchange> MaliciousBitslicedMpcEngine<'a, FExchange> {
    pub async fn and_batch_packed_async(
        &mut self,
        lhs: &PackedShareBits,
        rhs: &PackedShareBits,
    ) -> Result<PackedShareBits, String> {
        Ok(self.and_batch_packed_with_bcast_async(lhs, rhs, &[]).await?.0)
    }

    /// 1-RTT All-to-All `DN07` 128-way bit-sliced multiplication over `GF(2^8)` across `2f + 1`
    /// core parties, recorded onto `self.mul_tape` + `self.base_sharings` for Pre-Open `BGIN19`
    /// `dZK` verification (`TS-01`).
    pub async fn and_batch_packed_with_bcast_async(
        &mut self,
        lhs: &PackedShareBits,
        rhs: &PackedShareBits,
        extra_bcast: &[u8],
    ) -> Result<(PackedShareBits, Vec<Vec<u8>>), String> {
        self.and_batch_packed_with_bcast_inner_async(lhs, rhs, extra_bcast, None)
            .await
    }

    pub(super) async fn and_batch_packed_with_core_bcast_async(
        &mut self,
        lhs: &PackedShareBits,
        rhs: &PackedShareBits,
        core_extra_bcast: &[u8],
        core_extra_len: usize,
    ) -> Result<(PackedShareBits, Vec<Vec<u8>>), String> {
        self.and_batch_packed_with_bcast_inner_async(
            lhs,
            rhs,
            core_extra_bcast,
            Some(core_extra_len),
        )
        .await
    }

    async fn and_batch_packed_with_bcast_inner_async(
        &mut self,
        lhs: &PackedShareBits,
        rhs: &PackedShareBits,
        extra_bcast: &[u8],
        core_only_extra_len: Option<usize>,
    ) -> Result<(PackedShareBits, Vec<Vec<u8>>), String> {
        assert_eq!(lhs.bit_len, rhs.bit_len);
        let bit_len = lhs.bit_len;
        if bit_len == 0 {
            let b = if let Some(core_len) = core_only_extra_len {
                if core_len == 0 {
                    Vec::new()
                } else {
                    self.broadcast_core_to_all_async(core_len, extra_bcast).await?
                }
            } else if extra_bcast.is_empty() {
                Vec::new()
            } else {
                self.broadcast_vec_async(extra_bcast).await?
            };
            return Ok((PackedShareBits::default(), b));
        }

        let is_core = self.is_core();
        let total_words = bit_len.div_ceil(128);
        let (r_f_all, r_2f_all) = self.take_dn07_double_gf16_async(total_words).await?;

        let mut out_planes = Vec::with_capacity(if is_core { total_words } else { 0 });
        let mut extra_rows = Vec::new();
        let mut sent_extra = false;

        let mut word_start = 0usize;
        while word_start < total_words {
            let chunk_words = (total_words - word_start).min(self.max_words_per_round);
            let word_end = word_start + chunk_words;

            let has_extra = match core_only_extra_len {
                Some(cl) => cl > 0,
                None => !extra_bcast.is_empty(),
            };
            let attach_extra = !sent_extra && has_extra;
            let extra_slice = if attach_extra { extra_bcast } else { &[] };
            sent_extra = true;

            if chunk_words >= MULTI_KING_MIN_WORDS && self.m_core >= 5 {
                let m_core = self.m_core;
                let base_k = chunk_words / m_core;
                let rem_k = chunk_words % m_core;
                let king_range = |k: usize| -> (usize, usize) {
                    let s = k * base_k + k.min(rem_k);
                    let len = base_k + usize::from(k < rem_k);
                    (s, s + len)
                };

                let mut my_m2f_planes = Vec::with_capacity(if is_core { chunk_words } else { 0 });
                if is_core {
                    for w in word_start..word_end {
                        let mut prod = gf16_mul_bitsliced(&lhs.planes[w], &rhs.planes[w]);
                        gf16_xor_in_place(&mut prod, &r_2f_all[w]);
                        my_m2f_planes.push(prod);
                    }
                }

                let mut out_r1: BTreeMap<NodeId, Vec<u8>> = BTreeMap::new();
                for (p_idx, &tid) in self.roster.iter().enumerate() {
                    if is_core && p_idx < m_core {
                        let (ks, ke) = king_range(p_idx);
                        let mut pkt = Vec::with_capacity(
                            (ke - ks) * WORD_WIRE_BYTES + extra_slice.len() + 16,
                        );
                        extend_le_bytes_from_planes(&mut pkt, &my_m2f_planes[ks..ke]);
                        pkt.extend_from_slice(extra_slice);
                        out_r1.insert(tid, pkt);
                    } else {
                        let mut pkt = Vec::with_capacity(extra_slice.len() + 16);
                        pkt.extend_from_slice(extra_slice);
                        out_r1.insert(tid, pkt);
                    }
                }
                my_m2f_planes.zeroize();

                let phase1 = self.next_phase();
                let in_r1 = self.exchange_fn.exchange_round(phase1, out_r1).await?;

                if attach_extra {
                    extra_rows.reserve(self.roster.len());
                    for (p_idx, &pid) in self.roster.iter().enumerate() {
                        let pkt = &in_r1[&pid];
                        let m_len = if is_core && p_idx < m_core {
                            let (ks, ke) = king_range(self.my_idx);
                            (ke - ks) * WORD_WIRE_BYTES
                        } else {
                            0
                        };
                        let exp_extra = match core_only_extra_len {
                            Some(cl) => {
                                if p_idx < m_core {
                                    cl
                                } else {
                                    0
                                }
                            }
                            None => extra_slice.len(),
                        };
                        if pkt.len() != m_len + exp_extra {
                            return Err("INVALID_DN07_MULTIKING_R1_EXTRA_LEN".into());
                        }
                        if core_only_extra_len.is_none() || p_idx < m_core {
                            extra_rows.push(pkt[m_len..].to_vec());
                        }
                    }
                }

                let mut my_king_bytes = Vec::new();
                if is_core {
                    let (ks, ke) = king_range(self.my_idx);
                    let k_len = ke - ks;
                    let mut m0_stripe = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; k_len];
                    for p_idx in 0..m_core {
                        let pkt_full = &in_r1[&self.roster[p_idx]];
                        let expected_m = k_len * WORD_WIRE_BYTES;
                        if !attach_extra && pkt_full.len() != expected_m {
                            return Err("INVALID_DN07_MULTIKING_R1_LEN".into());
                        }
                        let w_p = self.rec_2f_gf16[p_idx];
                        if w_p == 0 {
                            continue;
                        }
                        let pkt = &pkt_full[..expected_m];
                        if w_p == 1 {
                            for (w, chunk) in pkt.chunks_exact(WORD_WIRE_BYTES).enumerate() {
                                for j in 0..SHAMIR_SUBFIELD_PLANES {
                                    m0_stripe[w][j] ^= u128::from_le_bytes(
                                        chunk[j * 16..(j + 1) * 16].try_into().unwrap(),
                                    );
                                }
                            }
                        } else {
                            let m = &GF16_SCALE_MASKS[w_p as usize];
                            let (m0, m1, m2, m3) =
                                (m[0] as usize, m[1] as usize, m[2] as usize, m[3] as usize);
                            for (w, chunk) in pkt.chunks_exact(WORD_WIRE_BYTES).enumerate() {
                                let p0 = u128::from_le_bytes(chunk[0..16].try_into().unwrap());
                                let p1 = u128::from_le_bytes(chunk[16..32].try_into().unwrap());
                                let p2 = u128::from_le_bytes(chunk[32..48].try_into().unwrap());
                                let p3 = u128::from_le_bytes(chunk[48..64].try_into().unwrap());
                                let sums = gf256_nibble_sums(p0, p1, p2, p3);
                                m0_stripe[w][0] ^= sums[m0];
                                m0_stripe[w][1] ^= sums[m1];
                                m0_stripe[w][2] ^= sums[m2];
                                m0_stripe[w][3] ^= sums[m3];
                            }
                        }
                    }
                    my_king_bytes.reserve(k_len * WORD_WIRE_BYTES);
                    extend_le_bytes_from_planes(&mut my_king_bytes, &m0_stripe);
                    m0_stripe.zeroize();
                }
                drop(in_r1);

                let mut out_r2: BTreeMap<NodeId, Vec<u8>> = BTreeMap::new();
                for (p_idx, &tid) in self.roster.iter().enumerate() {
                    if is_core && p_idx < m_core {
                        let mut v = Vec::with_capacity(my_king_bytes.len() + 16);
                        v.extend_from_slice(&my_king_bytes);
                        out_r2.insert(tid, v);
                    } else {
                        out_r2.insert(tid, Vec::with_capacity(16));
                    }
                }
                my_king_bytes.zeroize();

                let phase2 = self.next_phase();
                let in_r2 = self.exchange_fn.exchange_round(phase2, out_r2).await?;

                if is_core {
                    let mut rel_w = 0usize;
                    for k in 0..m_core {
                        let (ks, ke) = king_range(k);
                        let k_len = ke - ks;
                        let pkt = &in_r2[&self.roster[k]];
                        if pkt.len() != k_len * WORD_WIRE_BYTES {
                            return Err("INVALID_DN07_MULTIKING_R2_LEN".into());
                        }
                        for chunk in pkt.chunks_exact(WORD_WIRE_BYTES) {
                            let mut z_pl = r_f_all[word_start + rel_w];
                            for j in 0..SHAMIR_SUBFIELD_PLANES {
                                z_pl[j] ^= u128::from_le_bytes(
                                    chunk[j * 16..(j + 1) * 16].try_into().unwrap(),
                                );
                            }
                            if let Some(corrupt_mask) = self.test_corrupt_gate_mask {
                                z_pl[0] ^= corrupt_mask;
                            }
                            out_planes.push(z_pl);
                            rel_w += 1;
                        }
                    }
                }
            } else {
                let mut my_m2f_bytes =
                    Vec::with_capacity(if is_core { chunk_words * WORD_WIRE_BYTES } else { 0 });
                if is_core {
                    let mut m2f_planes = Vec::with_capacity(chunk_words);
                    for w in word_start..word_end {
                        let mut prod = gf16_mul_bitsliced(&lhs.planes[w], &rhs.planes[w]);
                        gf16_xor_in_place(&mut prod, &r_2f_all[w]);
                        m2f_planes.push(prod);
                    }
                    extend_le_bytes_from_planes(&mut my_m2f_bytes, &m2f_planes);
                    m2f_planes.zeroize();
                }

                let mut out_round: BTreeMap<NodeId, Vec<u8>> = BTreeMap::new();
                for (p_idx, &tid) in self.roster.iter().enumerate() {
                    if is_core && p_idx < self.m_core {
                        let mut pkt =
                            Vec::with_capacity(my_m2f_bytes.len() + extra_slice.len() + 16);
                        pkt.extend_from_slice(&my_m2f_bytes);
                        pkt.extend_from_slice(extra_slice);
                        out_round.insert(tid, pkt);
                    } else {
                        let mut pkt = Vec::with_capacity(extra_slice.len() + 16);
                        pkt.extend_from_slice(extra_slice);
                        out_round.insert(tid, pkt);
                    }
                }
                my_m2f_bytes.zeroize();

                let phase = self.next_phase();
                let in_round = self.exchange_fn.exchange_round(phase, out_round).await?;

                if attach_extra {
                    extra_rows.reserve(self.roster.len());
                    for (p_idx, &pid) in self.roster.iter().enumerate() {
                        let pkt = &in_round[&pid];
                        let m_len = if is_core && p_idx < self.m_core {
                            chunk_words * WORD_WIRE_BYTES
                        } else {
                            0
                        };
                        let exp_extra = match core_only_extra_len {
                            Some(cl) => {
                                if p_idx < self.m_core {
                                    cl
                                } else {
                                    0
                                }
                            }
                            None => extra_slice.len(),
                        };
                        if pkt.len() != m_len + exp_extra {
                            return Err("INVALID_DN07_ALL_TO_ALL_PACKET_LEN".into());
                        }
                        if core_only_extra_len.is_none() || p_idx < self.m_core {
                            extra_rows.push(pkt[m_len..].to_vec());
                        }
                    }
                } else if is_core {
                    for p_idx in 0..self.m_core {
                        if in_round[&self.roster[p_idx]].len() != chunk_words * WORD_WIRE_BYTES {
                            return Err("INVALID_DN07_ALL_TO_ALL_INBOUND_LEN".into());
                        }
                    }
                }

                if is_core {
                    let mut m0_planes = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; chunk_words];
                    for p_idx in 0..self.m_core {
                        let w_p = self.rec_2f_gf16[p_idx];
                        if w_p == 0 {
                            continue;
                        }
                        let pkt = &in_round[&self.roster[p_idx]][..chunk_words * WORD_WIRE_BYTES];
                        if w_p == 1 {
                            for (w, chunk) in pkt.chunks_exact(WORD_WIRE_BYTES).enumerate() {
                                for j in 0..SHAMIR_SUBFIELD_PLANES {
                                    m0_planes[w][j] ^= u128::from_le_bytes(
                                        chunk[j * 16..(j + 1) * 16].try_into().unwrap(),
                                    );
                                }
                            }
                        } else {
                            let m = &GF16_SCALE_MASKS[w_p as usize];
                            let (m0, m1, m2, m3) =
                                (m[0] as usize, m[1] as usize, m[2] as usize, m[3] as usize);
                            for (w, chunk) in pkt.chunks_exact(WORD_WIRE_BYTES).enumerate() {
                                let p0 = u128::from_le_bytes(chunk[0..16].try_into().unwrap());
                                let p1 = u128::from_le_bytes(chunk[16..32].try_into().unwrap());
                                let p2 = u128::from_le_bytes(chunk[32..48].try_into().unwrap());
                                let p3 = u128::from_le_bytes(chunk[48..64].try_into().unwrap());
                                let sums = gf256_nibble_sums(p0, p1, p2, p3);
                                m0_planes[w][0] ^= sums[m0];
                                m0_planes[w][1] ^= sums[m1];
                                m0_planes[w][2] ^= sums[m2];
                                m0_planes[w][3] ^= sums[m3];
                            }
                        }
                    }
                    for (rel_w, m0_pl) in m0_planes.into_iter().enumerate() {
                        let mut z_pl = r_f_all[word_start + rel_w];
                        gf16_xor_in_place(&mut z_pl, &m0_pl);
                        if let Some(corrupt_mask) = self.test_corrupt_gate_mask {
                            z_pl[0] ^= corrupt_mask;
                        }
                        out_planes.push(z_pl);
                    }
                }
            }
            word_start = word_end;
        }

        let mut res = PackedShareBits {
            planes: out_planes,
            bit_len,
        };
        res.mask_tail();

        self.mul_tape.push(RecordedMulWordBatch {
            lhs: lhs.clone(),
            rhs: rhs.clone(),
            out: res.clone(),
            is_squaring: false,
        });

        Ok((res, extra_rows))
    }

    #[inline]
    pub fn xor_packed(lhs: &PackedShareBits, rhs: &PackedShareBits) -> PackedShareBits {
        assert_eq!(lhs.bit_len, rhs.bit_len);
        let planes = lhs
            .planes
            .iter()
            .zip(rhs.planes.iter())
            .map(|(a, b)| core::array::from_fn(|j| a[j] ^ b[j]))
            .collect();
        PackedShareBits {
            planes,
            bit_len: lhs.bit_len,
        }
    }

    /// Negates Boolean degree-`f` Shamir shares (`P(X) -> P(X) ^ 1` adds `1` to plane `0` on ALL core parties!).
    #[inline]
    pub fn not_packed(&self, bits: &PackedShareBits) -> PackedShareBits {
        if !self.is_core() || bits.planes.is_empty() {
            return bits.clone();
        }
        let mut out = bits.clone();
        for pl in &mut out.planes {
            pl[0] = !pl[0];
        }
        out.mask_tail();
        out
    }

    /// Adds public Boolean constant words (`P(X) -> P(X) ^ pub` on plane `0` of ALL core parties).
    #[inline]
    pub fn xor_public_packed(&self, bits: &PackedShareBits, pub_words: &[u128]) -> PackedShareBits {
        if !self.is_core() || bits.planes.is_empty() {
            return bits.clone();
        }
        let mut out = bits.clone();
        for (pl, &p) in out.planes.iter_mut().zip(pub_words.iter()) {
            pl[0] ^= p;
        }
        out.mask_tail();
        out
    }

    /// Multiplies degree-`f` Shamir shares by public `{0, 1}` mask words across all 8 `GF(2^8)` planes.
    #[inline]
    pub fn and_public_packed(&self, bits: &PackedShareBits, pub_words: &[u128]) -> PackedShareBits {
        if !self.is_core() || bits.planes.is_empty() {
            return PackedShareBits::zeros(bits.bit_len, false);
        }
        let planes = bits
            .planes
            .iter()
            .zip(pub_words.iter())
            .map(|(pl, &p)| core::array::from_fn(|j| pl[j] & p))
            .collect();
        PackedShareBits {
            planes,
            bit_len: bits.bit_len,
        }
    }

    /// PRSS-compressed degree-`f` `GF(2^4)` Shamir dealing of Boolean bit-planes across all
    /// `m_core = 2f + 1` parties, automatically recording every dealt wire for Pre-Open `dZK`
    /// degree-`<= f` AND Booleanity (`U^2 == U`) verification (`TS-01`).
    pub async fn deal_core_bit_planes_async(
        &mut self,
        my_planes: Option<&[PackedShareBits]>,
        num_planes: usize,
        bit_len: usize,
    ) -> Result<Vec<Vec<PackedShareBits>>, String> {
        Ok(self
            .deal_core_bit_planes_with_piggyback_async(my_planes, num_planes, bit_len, None)
            .await?
            .0)
    }

    pub async fn deal_core_bit_planes_with_piggyback_async(
        &mut self,
        my_planes: Option<&[PackedShareBits]>,
        num_planes: usize,
        bit_len: usize,
        mut piggyback_out: Option<BTreeMap<NodeId, Vec<u8>>>,
    ) -> Result<
        (
            Vec<Vec<PackedShareBits>>,
            Option<BTreeMap<NodeId, Zeroizing<Vec<u8>>>>,
        ),
        String,
    > {
        let k = self.num_dealers;
        let is_dealer = self.my_idx < k;
        let is_core = self.is_core();
        let words = bit_len.div_ceil(128);
        let total_deal_words = num_planes * words;

        if bit_len == 0 || num_planes == 0 {
            let pb_in = if let Some(pb_out) = piggyback_out.take() {
                let ph = self.next_phase();
                Some(self.exchange_fn.exchange_round(ph, pb_out).await?)
            } else {
                None
            };
            return Ok((
                (0..k)
                    .map(|_| vec![PackedShareBits::default(); num_planes])
                    .collect(),
                pb_in,
            ));
        }

        // For each dealer `d in 0..k`, basis points are `(0, secret)` plus the first `f` core
        // peers `basis_peers(d) ⊂ (0..m_core) \ {d}` (who receive a 32-byte PRSS seed = `0` wire
        // bytes/gate!); dealer `d` interpolates its own share and the remaining `f` non-basis core
        // peers' shares (`128 B` per 128 wires, chunked `<= MAX_WORDS_PER_MPC_ROUND`).
        let basis_peers_of = |d: usize, m_core: usize, f: usize| -> (Vec<usize>, Vec<usize>) {
            let mut basis = Vec::with_capacity(f);
            let mut rest = Vec::with_capacity(f);
            for p in 0..m_core {
                if p == d {
                    continue;
                }
                if basis.len() < f {
                    basis.push(p);
                } else {
                    rest.push(p);
                }
            }
            (basis, rest)
        };

        let fuse_single_rtt = total_deal_words <= self.max_words_per_round;
        let mut out_seeds: BTreeMap<NodeId, Vec<u8>> =
            self.roster.iter().map(|&id| (id, Vec::new())).collect();
        let mut my_flat_secret: Vec<[u128; SHAMIR_SUBFIELD_PLANES]> = Vec::new();
        let mut my_self_flat: Vec<[u128; SHAMIR_SUBFIELD_PLANES]> = Vec::new();
        let mut my_rest_flats: BTreeMap<usize, Vec<u8>> = BTreeMap::new();

        if is_dealer {
            let src = my_planes.ok_or("CORE_DEALER_MISSING_OWN_PLANES")?;
            assert_eq!(src.len(), num_planes);
            my_flat_secret.reserve(total_deal_words);
            for pl in src {
                assert_eq!(pl.bit_len, bit_len);
                my_flat_secret.extend_from_slice(&pl.planes);
            }

            let (basis_peers, rest_peers) = basis_peers_of(self.my_idx, self.m_core, self.f);
            let mut basis_xs = Vec::with_capacity(self.f + 1);
            basis_xs.push(0u8);
            for &bp in &basis_peers {
                basis_xs.push(self.core_xs_gf16[bp]);
            }

            let mut basis_evals: Vec<Vec<[u128; SHAMIR_SUBFIELD_PLANES]>> =
                Vec::with_capacity(self.f);
            for &bp in &basis_peers {
                let seed: [u8; 32] = self.rng.random();
                out_seeds
                    .get_mut(&self.roster[bp])
                    .unwrap()
                    .extend_from_slice(&seed);
                let mut prng = PrssStream::from_seed(seed);
                let mut eval_vec = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; total_deal_words];
                prng.fill_gf16_planes(&mut eval_vec);
                basis_evals.push(eval_vec);
            }

            let mut targets = Vec::with_capacity(1 + rest_peers.len());
            targets.push(self.my_idx);
            targets.extend_from_slice(&rest_peers);
            let weights_by_t: Vec<Vec<u8>> = targets
                .iter()
                .map(|&tp| gf16_lagrange_weights_at(&basis_xs, self.core_xs_gf16[tp]))
                .collect();
            let mut tp_evals: Vec<Vec<[u128; SHAMIR_SUBFIELD_PLANES]>> = (0..targets.len())
                .map(|_| vec![[0u128; SHAMIR_SUBFIELD_PLANES]; total_deal_words])
                .collect();
            for w in 0..total_deal_words {
                let s0 = &my_flat_secret[w];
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
            for (r_idx, b_vec) in basis_evals.iter().enumerate() {
                for w in 0..total_deal_words {
                    let bw = &b_vec[w];
                    let sums = gf256_nibble_sums(bw[0], bw[1], bw[2], bw[3]);
                    for (t_idx, wt) in weights_by_t.iter().enumerate() {
                        let m = &GF16_SCALE_MASKS[(wt[1 + r_idx] & 0x0F) as usize];
                        let dst = &mut tp_evals[t_idx][w];
                        dst[0] ^= sums[m[0] as usize];
                        dst[1] ^= sums[m[1] as usize];
                        dst[2] ^= sums[m[2] as usize];
                        dst[3] ^= sums[m[3] as usize];
                    }
                }
            }
            for (t_idx, &tp) in targets.iter().enumerate() {
                let mut tp_eval = core::mem::take(&mut tp_evals[t_idx]);
                if tp == self.my_idx {
                    my_self_flat = tp_eval;
                } else {
                    let mut bytes = Vec::with_capacity(total_deal_words * WORD_WIRE_BYTES);
                    extend_le_bytes_from_planes(&mut bytes, &tp_eval);
                    tp_eval.zeroize();
                    if fuse_single_rtt {
                        out_seeds
                            .get_mut(&self.roster[tp])
                            .unwrap()
                            .extend_from_slice(&bytes);
                        bytes.zeroize();
                    } else {
                        my_rest_flats.insert(tp, bytes);
                    }
                }
            }
            my_flat_secret.zeroize();
            basis_evals.iter_mut().for_each(|v| v.zeroize());
        }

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
        let in_seeds = if let Some(mut pb_out) = piggyback_out {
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
                    return Err("TRUNCATED_FUSED_BIT_DEAL_PIGGYBACK_HDR".into());
                }
                let pb_len = u32::from_le_bytes(full[0..4].try_into().unwrap()) as usize;
                if full.len() < 4 + pb_len {
                    return Err("TRUNCATED_FUSED_BIT_DEAL_PIGGYBACK_BODY".into());
                }
                pb_map.insert(pid, Zeroizing::new(full[4..4 + pb_len].to_vec()));
                seed_map.insert(pid, Zeroizing::new(full[4 + pb_len..].to_vec()));
            }
            piggyback_in = Some(pb_map);
            seed_map
        } else {
            let phase_s = self.next_phase();
            self.exchange_fn.exchange_round(phase_s, out_seeds).await?
        };

        let mut dealer_flat_shares: Vec<Vec<[u128; SHAMIR_SUBFIELD_PLANES]>> =
            (0..k).map(|_| Vec::new()).collect();
        let mut need_eval_from_dealer = vec![false; k];

        if is_core {
            for d in 0..k {
                if d == self.my_idx {
                    dealer_flat_shares[d] = core::mem::take(&mut my_self_flat);
                    continue;
                }
                let (basis_peers, _) = basis_peers_of(d, self.m_core, self.f);
                if basis_peers.contains(&self.my_idx) {
                    let pkt = &in_seeds[&self.roster[d]];
                    if pkt.len() != 32 {
                        return Err("INVALID_GF16_BIT_DEAL_SEED_LEN".into());
                    }
                    let seed: [u8; 32] = pkt.as_slice().try_into().unwrap();
                    let mut prng = PrssStream::from_seed(seed);
                    let mut eval_vec = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; total_deal_words];
                    prng.fill_gf16_planes(&mut eval_vec);
                    dealer_flat_shares[d] = eval_vec;
                } else if fuse_single_rtt {
                    let pkt = &in_seeds[&self.roster[d]];
                    if pkt.len() != total_deal_words * WORD_WIRE_BYTES {
                        return Err("INVALID_GF16_BIT_DEAL_FUSED_EVAL_LEN".into());
                    }
                    dealer_flat_shares[d] = planes_vec_from_le_bytes(pkt);
                } else {
                    if !in_seeds[&self.roster[d]].is_empty() {
                        return Err("UNEXPECTED_SEED_FOR_NON_BASIS_PEER".into());
                    }
                    dealer_flat_shares[d] = Vec::with_capacity(total_deal_words);
                    need_eval_from_dealer[d] = true;
                }
            }
        }

        if !fuse_single_rtt {
            let mut word_off = 0usize;
            while word_off < total_deal_words {
                let chunk_w = (total_deal_words - word_off).min(self.max_words_per_round);
                let byte_s = word_off * WORD_WIRE_BYTES;
                let byte_e = (word_off + chunk_w) * WORD_WIRE_BYTES;

                let mut out_eval: BTreeMap<NodeId, Vec<u8>> =
                    self.roster.iter().map(|&id| (id, Vec::new())).collect();
                if is_dealer {
                    for (&tp, full_bytes) in &my_rest_flats {
                        out_eval.insert(self.roster[tp], full_bytes[byte_s..byte_e].to_vec());
                    }
                }
                let phase_e = self.next_phase();
                let in_eval = self.exchange_fn.exchange_round(phase_e, out_eval).await?;

                if is_core {
                    for d in 0..k {
                        if !need_eval_from_dealer[d] {
                            continue;
                        }
                        let pkt = &in_eval[&self.roster[d]];
                        if pkt.len() != chunk_w * WORD_WIRE_BYTES {
                            return Err("INVALID_GF16_BIT_DEAL_EVAL_CHUNK_LEN".into());
                        }
                        for rec in pkt.chunks_exact(WORD_WIRE_BYTES) {
                            let mut pl = [0u128; SHAMIR_SUBFIELD_PLANES];
                            for j in 0..SHAMIR_SUBFIELD_PLANES {
                                pl[j] = u128::from_le_bytes(
                                    rec[j * 16..(j + 1) * 16].try_into().unwrap(),
                                );
                            }
                            dealer_flat_shares[d].push(pl);
                        }
                    }
                }
                word_off += chunk_w;
            }
        }
        for (_, mut b) in my_rest_flats {
            b.zeroize();
        }

        // Unpack `[k][num_planes]` and register EVERY dealt plane on Boolean `mul_tape` (`U^2 == U`)!
        let mut out_dealers = Vec::with_capacity(k);
        for d in 0..k {
            let mut planes_d = Vec::with_capacity(num_planes);
            for p_idx in 0..num_planes {
                let mut pb = if is_core {
                    let start = p_idx * words;
                    PackedShareBits {
                        planes: dealer_flat_shares[d][start..start + words].to_vec(),
                        bit_len,
                    }
                } else {
                    PackedShareBits::zeros(bit_len, false)
                };
                pb.mask_tail();
                self.mul_tape.push(RecordedMulWordBatch {
                    lhs: pb.clone(),
                    rhs: PackedShareBits::default(),
                    out: PackedShareBits::default(),
                    is_squaring: true,
                });
                planes_d.push(pb);
            }
            dealer_flat_shares[d].zeroize();
            out_dealers.push(planes_d);
        }
        Ok((out_dealers, piggyback_in))
    }

    pub async fn deal_online_23bit_masks_async(
        &mut self,
        mask_wires: usize,
    ) -> Result<(Zeroizing<Vec<u32>>, Vec<Vec<PackedShareBits>>), String> {
        let (my_m_u32, _fq_sum, dealt) = self
            .deal_online_23bit_masks_with_fq_shares_async(mask_wires, false)
            .await?;
        Ok((my_m_u32, dealt))
    }

    /// Deals 23-bit random masks `M_d in [0, Q)^mask_wires` from `k = f + 1` dealers as verified
    /// Boolean bit-planes `[M_d^(0..22)]_f` AND optionally deals degree-`f` `F_Q` Shamir shares
    /// `[M_d]_{F_Q}` (used both for zero-`z`-leakage dispute attribution and `deal_fq_shares_to_bit_planes`).
    pub async fn deal_online_23bit_masks_with_fq_shares_async(
        &mut self,
        mask_wires: usize,
        deal_fq_shares: bool,
    ) -> Result<(Zeroizing<Vec<u32>>, Zeroizing<Vec<i32>>, Vec<Vec<PackedShareBits>>), String> {
        let is_dealer = self.my_idx < self.num_dealers;
        let mut my_m_u32 = Zeroizing::new(vec![0u32; mask_wires]);
        let my_planes = if is_dealer {
            for v in my_m_u32.iter_mut() {
                *v = self.rng.random_range(0..(Q as u32));
            }
            let planes: Vec<PackedShareBits> = (0..23)
                .map(|b| {
                    PackedShareBits::from_local_bits(mask_wires, true, |i| {
                        ((my_m_u32[i] >> b) & 1) != 0
                    })
                })
                .collect();
            Some(planes)
        } else {
            None
        };
        let dealt = self
            .deal_core_bit_planes_async(my_planes.as_deref(), 23, mask_wires)
            .await?;

        let mut fq_sum = Zeroizing::new(vec![0i32; if deal_fq_shares { mask_wires } else { 0 }]);
        if deal_fq_shares && mask_wires > 0 {
            let my_fq_sh = if is_dealer {
                let secret_i32: Zeroizing<Vec<i32>> =
                    Zeroizing::new(my_m_u32.iter().map(|&v| v as i32).collect());
                Some(self.fq_ctx.share_vec(&secret_i32, self.f, &mut self.rng))
            } else {
                None
            };
            const FQ_CHUNK: usize = 60_000; // 180 KiB < 256 KiB
            let mut off = 0usize;
            while off < mask_wires {
                let clen = (mask_wires - off).min(FQ_CHUNK);
                let mut out_fq: BTreeMap<NodeId, Vec<u8>> =
                    self.roster.iter().map(|&id| (id, Vec::new())).collect();
                if let Some(ref sh) = my_fq_sh {
                    for (p_idx, &tid) in self.roster.iter().enumerate() {
                        let buf = out_fq.get_mut(&tid).unwrap();
                        buf.reserve(3 * clen);
                        for &v in &sh[p_idx][off..off + clen] {
                            buf.extend_from_slice(&(v as u32).to_le_bytes()[..3]);
                        }
                    }
                }
                let phase = self.next_phase();
                let in_fq = self.exchange_fn.exchange_round(phase, out_fq).await?;
                for d in 0..self.num_dealers {
                    let pkt = &in_fq[&self.roster[d]];
                    if pkt.len() != 3 * clen {
                        return Err("INVALID_ONLINE_MASK_FQ_DEAL_LEN".into());
                    }
                    for (i, chunk) in pkt.chunks_exact(3).enumerate() {
                        let v = (chunk[0] as i32)
                            | ((chunk[1] as i32) << 8)
                            | ((chunk[2] as i32) << 16);
                        if v >= Q {
                            return Err("NON_CANONICAL_ONLINE_MASK_FQ_SHARE".into());
                        }
                        fq_sum[off + i] = barrett_mod_q_u64(fq_sum[off + i] as u64 + v as u64);
                    }
                }
                off += clen;
            }
        }

        Ok((my_m_u32, fq_sum, dealt))
    }

    /// Deals per-dealer degree-`f` `F_Q` Shamir shares `[M_{z, d}]_f` (`num_dealers * z_wires`
    /// elements) so zero-`z`-leakage Dispute Mode can verify `blind_z_i` in `F_{q^6}` without
    /// opening `M_{z, d}` (`TS-02`).
    pub async fn deal_per_dealer_mz_fq_shares_async(
        &mut self,
        my_m_u32: &[u32],
        z_wires: usize,
    ) -> Result<Zeroizing<Vec<i32>>, String> {
        let my_mz_fq_sh = if self.my_idx < self.num_dealers {
            let mz_sec: Zeroizing<Vec<i32>> =
                Zeroizing::new(my_m_u32[..z_wires].iter().map(|&v| v as i32).collect());
            Some(self.fq_ctx.share_vec(&mz_sec, self.f, &mut self.rng))
        } else {
            None
        };
        const FQ_CHUNK: usize = 60_000;
        let mut dealer_mz = Zeroizing::new(vec![0i32; self.num_dealers * z_wires]);
        let mut off = 0usize;
        while off < z_wires {
            let clen = (z_wires - off).min(FQ_CHUNK);
            let mut out_mz: BTreeMap<NodeId, Vec<u8>> =
                self.roster.iter().map(|&id| (id, Vec::new())).collect();
            if let Some(ref sh) = my_mz_fq_sh {
                for (p_idx, &tid) in self.roster.iter().enumerate() {
                    let buf = out_mz.get_mut(&tid).unwrap();
                    buf.reserve(3 * clen);
                    for &v in &sh[p_idx][off..off + clen] {
                        buf.extend_from_slice(&(v as u32).to_le_bytes()[..3]);
                    }
                }
            }
            let phase = self.next_phase();
            let in_mz = self.exchange_fn.exchange_round(phase, out_mz).await?;
            for d in 0..self.num_dealers {
                let pkt = &in_mz[&self.roster[d]];
                if pkt.len() != 3 * clen {
                    return Err("INVALID_DEALER_MZ_FQ_SHARE_LEN".into());
                }
                for (i, chunk) in pkt.chunks_exact(3).enumerate() {
                    let v = (chunk[0] as i32)
                        | ((chunk[1] as i32) << 8)
                        | ((chunk[2] as i32) << 16);
                    if v >= Q {
                        return Err("NON_CANONICAL_DEALER_MZ_FQ_SHARE".into());
                    }
                    dealer_mz[d * z_wires + off + i] = v;
                }
            }
            off += clen;
        }
        Ok(dealer_mz)
    }

    /// Converts existing degree-`<= f` `F_Q` Shamir shares `my_fq_shares` (`in [0, Q)^n`) into
    /// verified 24-bit `GF(2^8)` Boolean bit-planes (`TS-03` bridge for `rta_mpc::active::signing`).
    pub async fn deal_fq_shares_to_bit_planes_async(
        &mut self,
        my_fq_shares: &[i32],
    ) -> Result<Vec<PackedShareBits>, String> {
        let n = my_fq_shares.len();
        let (_my_m, m_fq_sum, dealer_23bit) = self
            .deal_online_23bit_masks_with_fq_shares_async(n, true)
            .await?;

        let mut delta_u32 = Vec::with_capacity(n);
        const OPEN_CHUNK: usize = 60_000;
        let mut off = 0usize;
        while off < n {
            let clen = (n - off).min(OPEN_CHUNK);
            let mut my_diff = Vec::with_capacity(3 * clen);
            for i in off..(off + clen) {
                let d = mod_q(my_fq_shares[i] as i64 - m_fq_sum[i] as i64) as u32;
                my_diff.extend_from_slice(&d.to_le_bytes()[..3]);
            }
            let rows = self.broadcast_vec_async(&my_diff).await?;
            my_diff.zeroize();
            let mut shares_d = Vec::with_capacity(self.roster.len());
            for r in &rows {
                let mut v_row = Vec::with_capacity(clen);
                for chunk in r.chunks_exact(3) {
                    let v = (chunk[0] as i32)
                        | ((chunk[1] as i32) << 8)
                        | ((chunk[2] as i32) << 16);
                    if v >= Q {
                        return Err("NON_CANONICAL_A2B_DELTA_SHARE".into());
                    }
                    v_row.push(v);
                }
                shares_d.push(v_row);
            }
            let opened = self.fq_ctx.open_degree_d(&shares_d)?;
            for v in opened {
                delta_u32.push(mod_q(v as i64) as u32);
            }
            off += clen;
        }
        self.reconstruct_masked_mod_q_bits_async(dealer_23bit, &delta_u32)
            .await
    }
}

impl<'a, FExchange> MaliciousBitslicedMpcEngine<'a, FExchange>
where
    FExchange:
        FnMut(u8, BTreeMap<NodeId, Vec<u8>>) -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>,
{
    pub fn and_batch_packed(
        &mut self,
        lhs: &PackedShareBits,
        rhs: &PackedShareBits,
    ) -> Result<PackedShareBits, String> {
        poll_ready_mpc_future(self.and_batch_packed_async(lhs, rhs))
    }

    pub fn and_batch_packed_with_bcast(
        &mut self,
        lhs: &PackedShareBits,
        rhs: &PackedShareBits,
        extra_bcast: &[u8],
    ) -> Result<(PackedShareBits, Vec<Vec<u8>>), String> {
        poll_ready_mpc_future(self.and_batch_packed_with_bcast_async(lhs, rhs, extra_bcast))
    }

    pub fn deal_core_bit_planes(
        &mut self,
        my_planes: Option<&[PackedShareBits]>,
        num_planes: usize,
        bit_len: usize,
    ) -> Result<Vec<Vec<PackedShareBits>>, String> {
        poll_ready_mpc_future(self.deal_core_bit_planes_async(my_planes, num_planes, bit_len))
    }

    pub fn deal_core_bit_planes_with_piggyback(
        &mut self,
        my_planes: Option<&[PackedShareBits]>,
        num_planes: usize,
        bit_len: usize,
        piggyback_out: Option<BTreeMap<NodeId, Vec<u8>>>,
    ) -> Result<
        (
            Vec<Vec<PackedShareBits>>,
            Option<BTreeMap<NodeId, Zeroizing<Vec<u8>>>>,
        ),
        String,
    > {
        poll_ready_mpc_future(self.deal_core_bit_planes_with_piggyback_async(
            my_planes,
            num_planes,
            bit_len,
            piggyback_out,
        ))
    }

    pub fn deal_online_23bit_masks(
        &mut self,
        mask_wires: usize,
    ) -> Result<(Zeroizing<Vec<u32>>, Vec<Vec<PackedShareBits>>), String> {
        poll_ready_mpc_future(self.deal_online_23bit_masks_async(mask_wires))
    }

    pub fn deal_online_23bit_masks_with_fq_shares(
        &mut self,
        mask_wires: usize,
        deal_fq_shares: bool,
    ) -> Result<(Zeroizing<Vec<u32>>, Zeroizing<Vec<i32>>, Vec<Vec<PackedShareBits>>), String> {
        poll_ready_mpc_future(
            self.deal_online_23bit_masks_with_fq_shares_async(mask_wires, deal_fq_shares),
        )
    }

    pub fn deal_per_dealer_mz_fq_shares(
        &mut self,
        my_m_u32: &[u32],
        z_wires: usize,
    ) -> Result<Zeroizing<Vec<i32>>, String> {
        poll_ready_mpc_future(self.deal_per_dealer_mz_fq_shares_async(my_m_u32, z_wires))
    }

    pub fn deal_fq_shares_to_bit_planes(
        &mut self,
        my_fq_shares: &[i32],
    ) -> Result<Vec<PackedShareBits>, String> {
        poll_ready_mpc_future(self.deal_fq_shares_to_bit_planes_async(my_fq_shares))
    }
}
