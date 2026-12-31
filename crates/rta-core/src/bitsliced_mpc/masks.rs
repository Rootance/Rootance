use super::*;

impl<'a, FExchange: BitslicedMpcExchange> MaliciousBitslicedMpcEngine<'a, FExchange> {
    pub async fn sample_offline_20bit_y_and_w_masks_async(
        &mut self,
        y_count: usize,
        w_count: usize,
        target_y_degree: usize,
    ) -> Result<
        (
            Zeroizing<Vec<i32>>,
            Zeroizing<Vec<i32>>,
            Zeroizing<Vec<i32>>,
            Vec<PackedShareBits>,
        ),
        String,
    > {
        let k = self.num_dealers;
        let is_dealer = self.my_idx < k;
        let is_core = self.is_core();
        let m = self.roster.len();
        let carry_bits = 3 * y_count;
        let fq_dn_triples = (k - 1) * carry_bits;
        let fq_batch_out = (m - self.f).max(1);
        let fq_deal_chunk = fq_dn_triples.div_ceil(fq_batch_out);
        let fq_produced = fq_deal_chunk * fq_batch_out;
        let need_lift = target_y_degree > self.f;
        let range_20 = (2 * GAMMA1) as u32;
        let total_wires = y_count + w_count;

        let mut out_pkts: Vec<Vec<u8>> = (0..m).map(|_| Vec::new()).collect();
        let mut fast_deal_rng = PrssStream::from_seed(self.rng.random());

        let mut dn_raw = Zeroizing::new(vec![0i32; fq_deal_chunk]);
        fast_deal_rng.fill_mod_q(&mut dn_raw);
        let my_self_dn_2f =
            self.fq_ctx
                .deal_prss_encode(self.my_idx, &dn_raw, 2 * self.f, &mut self.rng, &mut out_pkts)?;

        let mut my_joint_planes: Option<Vec<PackedShareBits>> = None;
        let mut my_self_lift: Option<Vec<i32>> = None;

        let my_self_cat_f = if is_dealer {
            debug_assert_eq!(range_20, 1u32 << 20);
            let cat_len = fq_deal_chunk + y_count + w_count + carry_bits;
            let mut cat_f = Zeroizing::new(Vec::with_capacity(cat_len));
            cat_f.extend_from_slice(&dn_raw);
            drop(dn_raw);

            let mut ry_u32 = Zeroizing::new(vec![0u32; y_count]);
            for chunk_idx in (0..y_count).step_by(6) {
                let r128 = fast_deal_rng.next_u128();
                let take = (y_count - chunk_idx).min(6);
                for k_off in 0..take {
                    let v = ((r128 >> (20 * k_off)) & 0xF_FFFF) as u32;
                    ry_u32[chunk_idx + k_off] = v;
                    cat_f.push(v as i32);
                }
            }

            let mw_off = cat_f.len();
            cat_f.resize(mw_off + w_count, 0);
            fast_deal_rng.fill_mod_q(&mut cat_f[mw_off..mw_off + w_count]);
            let mw_u32: Zeroizing<Vec<u32>> =
                Zeroizing::new(cat_f[mw_off..mw_off + w_count].iter().map(|&v| v as u32).collect());

            let uc_words_len = carry_bits.div_ceil(128);
            let mut uc_words = Zeroizing::new(vec![0u128; uc_words_len]);
            fast_deal_rng.fill_u128(&mut uc_words);
            for bit_idx in 0..carry_bits {
                cat_f.push(((uc_words[bit_idx >> 7] >> (bit_idx & 127)) & 1) as i32);
            }

            let self_cat = self.fq_ctx.deal_prss_encode(
                self.my_idx,
                &cat_f,
                self.f,
                &mut self.rng,
                &mut out_pkts,
            )?;
            drop(cat_f);

            if need_lift {
                let zeros = vec![0i32; y_count];
                my_self_lift = Some(self.fq_ctx.deal_prss_encode(
                    self.my_idx,
                    &zeros,
                    target_y_degree,
                    &mut self.rng,
                    &mut out_pkts,
                )?);
            }

            assert!(
                carry_bits <= 2 * total_wires,
                "carry_bits ({carry_bits}) exceeds 2 * total_wires ({})",
                2 * total_wires
            );
            let wlen = total_wires.div_ceil(128);
            let mut planes: Vec<PackedShareBits> = (0..25)
                .map(|_| PackedShareBits {
                    planes: vec![[0u128; SHAMIR_SUBFIELD_PLANES]; wlen],
                    bit_len: total_wires,
                })
                .collect();
            for idx in 0..y_count {
                let mut v = ry_u32[idx];
                let w_i = idx >> 7;
                let bit = 1u128 << (idx & 127);
                while v != 0 {
                    let b = v.trailing_zeros() as usize;
                    planes[b].planes[w_i][0] |= bit;
                    v &= v - 1;
                }
            }
            for w_rel in 0..w_count {
                let idx = y_count + w_rel;
                let mut v = mw_u32[w_rel];
                let w_i = idx >> 7;
                let bit = 1u128 << (idx & 127);
                while v != 0 {
                    let b = v.trailing_zeros() as usize;
                    planes[b].planes[w_i][0] |= bit;
                    v &= v - 1;
                }
            }
            for idx in 0..total_wires {
                let w_i = idx >> 7;
                let bit = 1u128 << (idx & 127);
                if idx < carry_bits && ((uc_words[idx >> 7] >> (idx & 127)) & 1) != 0 {
                    planes[23].planes[w_i][0] |= bit;
                }
                let idx2 = total_wires + idx;
                if idx2 < carry_bits && ((uc_words[idx2 >> 7] >> (idx2 & 127)) & 1) != 0 {
                    planes[24].planes[w_i][0] |= bit;
                }
            }
            my_joint_planes = Some(planes);
            self_cat
        } else {
            let self_cat = self.fq_ctx.deal_prss_encode(
                self.my_idx,
                &dn_raw,
                self.f,
                &mut self.rng,
                &mut out_pkts,
            )?;
            drop(dn_raw);
            self_cat
        };

        let out_deal: BTreeMap<NodeId, Vec<u8>> = self
            .roster
            .iter()
            .copied()
            .zip(out_pkts)
            .collect();
        let (mut joint_ops, in_deal_opt) = self
            .deal_core_bit_planes_with_piggyback_async(
                my_joint_planes.as_deref(),
                25,
                total_wires,
                Some(out_deal),
            )
            .await?;
        let in_deal = in_deal_opt.expect("piggyback inbound present");

        let read_u24_vec = |src: &[u8], off: &mut usize, len: usize| -> Result<Vec<i32>, String> {
            let end = *off + 3 * len;
            if end > src.len() {
                return Err("TRUNCATED_U24_FQ_DEAL_SLICE".into());
            }
            let mut out = Vec::with_capacity(len);
            for chunk in src[*off..end].chunks_exact(3) {
                let v = (chunk[0] as i32) | ((chunk[1] as i32) << 8) | ((chunk[2] as i32) << 16);
                if v >= Q {
                    return Err("NON_CANONICAL_U24_FQ_SHARE".into());
                }
                out.push(v);
            }
            *off = end;
            Ok(out)
        };

        let mut my_self_cat_opt = Some(my_self_cat_f);
        let mut my_self_dn2f_opt = Some(my_self_dn_2f);
        let mut df_by_party: Vec<Vec<i32>> = Vec::with_capacity(m);
        let mut d2f_by_party: Vec<Vec<i32>> = Vec::with_capacity(m);
        let mut ry_fq_sum = Zeroizing::new(vec![0i32; y_count]);
        let mut rw_fq_sum = Zeroizing::new(vec![0i32; w_count]);
        let mut z_lift_sum = Zeroizing::new(vec![0i32; y_count]);
        let mut uc_fq_streams: Vec<Zeroizing<Vec<i32>>> = Vec::with_capacity(k);

        for (p_idx, &pid) in self.roster.iter().enumerate() {
            let pkt = &in_deal[&pid];
            let mut off = 0usize;
            let d2f = self.fq_ctx.deal_prss_decode(
                p_idx,
                self.my_idx,
                fq_deal_chunk,
                2 * self.f,
                if p_idx == self.my_idx {
                    my_self_dn2f_opt.take()
                } else {
                    None
                },
                pkt,
                &mut off,
            )?;
            let cat_len_p = if p_idx < k {
                fq_deal_chunk + y_count + w_count + carry_bits
            } else {
                fq_deal_chunk
            };
            let cat_p = self.fq_ctx.deal_prss_decode(
                p_idx,
                self.my_idx,
                cat_len_p,
                self.f,
                if p_idx == self.my_idx {
                    my_self_cat_opt.take()
                } else {
                    None
                },
                pkt,
                &mut off,
            )?;
            if p_idx < k {
                let o1 = fq_deal_chunk;
                let o2 = o1 + y_count;
                let o3 = o2 + w_count;
                for (d, &s) in ry_fq_sum.iter_mut().zip(cat_p[o1..o2].iter()) {
                    *d = barrett_mod_q_u64(*d as u64 + s as u64);
                }
                for (d, &s) in rw_fq_sum.iter_mut().zip(cat_p[o2..o3].iter()) {
                    *d = barrett_mod_q_u64(*d as u64 + s as u64);
                }
                uc_fq_streams.push(Zeroizing::new(cat_p[o3..].to_vec()));
                if need_lift {
                    let lf = self.fq_ctx.deal_prss_decode(
                        p_idx,
                        self.my_idx,
                        y_count,
                        target_y_degree,
                        if p_idx == self.my_idx {
                            my_self_lift.take()
                        } else {
                            None
                        },
                        pkt,
                        &mut off,
                    )?;
                    for (d, &s) in z_lift_sum.iter_mut().zip(lf.iter()) {
                        *d = barrett_mod_q_u64(*d as u64 + s as u64);
                    }
                }
                df_by_party.push(cat_p[..o1].to_vec());
            } else {
                df_by_party.push(cat_p);
            }
            d2f_by_party.push(d2f);
            if off != pkt.len() {
                return Err("TRAILING_BYTES_IN_OFFLINE_FQ_DEAL".into());
            }
        }
        drop(in_deal);

        let mut dn_fq_f = Zeroizing::new(vec![0i32; fq_produced]);
        let mut dn_fq_2f = Zeroizing::new(vec![0i32; fq_produced]);
        let mut acc_f_buf = Zeroizing::new(vec![0u64; fq_deal_chunk]);
        let mut acc_2f_buf = Zeroizing::new(vec![0u64; fq_deal_chunk]);
        for col in 0..fq_batch_out {
            acc_f_buf.fill(0);
            acc_2f_buf.fill(0);
            for p in 0..m {
                let src_f = &df_by_party[p];
                let src_2f = &d2f_by_party[p];
                if col == 0 {
                    for i in 0..fq_deal_chunk {
                        acc_f_buf[i] += src_f[i] as u64;
                        acc_2f_buf[i] += src_2f[i] as u64;
                    }
                } else {
                    let c = pow_mod_q((p + 1) as u64, col);
                    for i in 0..fq_deal_chunk {
                        acc_f_buf[i] += c * (src_f[i] as u64);
                        acc_2f_buf[i] += c * (src_2f[i] as u64);
                    }
                }
            }
            let base = col * fq_deal_chunk;
            for i in 0..fq_deal_chunk {
                dn_fq_f[base + i] = barrett_mod_q_u64(acc_f_buf[i]);
                dn_fq_2f[base + i] = barrett_mod_q_u64(acc_2f_buf[i]);
            }
        }
        drop(acc_f_buf);
        drop(acc_2f_buf);
        df_by_party.iter_mut().for_each(|v| v.zeroize());
        d2f_by_party.iter_mut().for_each(|v| v.zeroize());

        let mut uc_xor_share = PackedShareBits::zeros(carry_bits, is_core);
        for d_planes in &mut joint_ops {
            let p24 = d_planes.pop().unwrap();
            let p23 = d_planes.pop().unwrap();
            let uc_d = if carry_bits <= total_wires {
                p23.slice(0, carry_bits)
            } else {
                let p24_rem = p24.slice(0, carry_bits - total_wires);
                PackedShareBits::concat(&[&p23, &p24_rem], is_core)
            };
            uc_xor_share = Self::xor_packed(&uc_xor_share, &uc_d);
        }

        let mut dn_fq_cursor = 0usize;
        let prep_fq_bcast = |streams: &[Zeroizing<Vec<i32>>], cursor: usize| -> (usize, Vec<u8>) {
            if streams.len() <= 1 {
                return (0, Vec::new());
            }
            let fq_pairs = streams.len() / 2;
            let fq_muls = fq_pairs * carry_bits;
            let mut bcast = Vec::with_capacity(3 * fq_muls);
            for p in 0..fq_pairs {
                let a = &streams[2 * p];
                let b = &streams[2 * p + 1];
                let r2f = &dn_fq_2f[cursor + p * carry_bits..cursor + (p + 1) * carry_bits];
                for i in 0..carry_bits {
                    let prod =
                        barrett_mod_q_u64((a[i] as u64) * (b[i] as u64) + (r2f[i] as u64)) as u32;
                    bcast.extend_from_slice(&prod.to_le_bytes()[..3]);
                }
            }
            (fq_muls, bcast)
        };
        let finish_fq_bcast = |fq_ctx: &FqShamirContext,
                               streams: &mut Vec<Zeroizing<Vec<i32>>>,
                               cursor: &mut usize,
                               fq_muls: usize,
                               rows: &[Vec<u8>]|
         -> Result<(), String> {
            if fq_muls == 0 {
                return Ok(());
            }
            let fq_pairs = fq_muls / carry_bits;
            let fq_rows: Vec<Vec<i32>> = rows
                .iter()
                .map(|r| {
                    let mut off = 0usize;
                    read_u24_vec(r, &mut off, fq_muls)
                })
                .collect::<Result<_, _>>()?;
            let opened_fq = fq_ctx.open_degree_2d(&fq_rows)?;
            let mut next_streams = Vec::with_capacity(fq_pairs + (streams.len() % 2));
            for p in 0..fq_pairs {
                let a = &streams[2 * p];
                let b = &streams[2 * p + 1];
                let rf = &dn_fq_f[*cursor + p * carry_bits..*cursor + (p + 1) * carry_bits];
                let om = &opened_fq[p * carry_bits..(p + 1) * carry_bits];
                let mut folded = Zeroizing::new(Vec::with_capacity(carry_bits));
                for i in 0..carry_bits {
                    let ab = mod_q(om[i] as i64 - rf[i] as i64);
                    folded.push(mod_q((a[i] as i64) + (b[i] as i64) - 2 * (ab as i64)));
                }
                next_streams.push(folded);
            }
            if streams.len() % 2 == 1 {
                next_streams.push(streams.pop().unwrap());
            }
            *streams = next_streams;
            *cursor += fq_muls;
            Ok(())
        };

        while joint_ops.len() > 2 {
            let triples = joint_ops.len() / 3;
            let mut ac_vec = Vec::with_capacity(triples * 25);
            let mut bc_vec = Vec::with_capacity(triples * 25);
            for t in 0..triples {
                let a = &joint_ops[3 * t];
                let b = &joint_ops[3 * t + 1];
                let c = &joint_ops[3 * t + 2];
                let w_t = a.len().max(b.len()).max(c.len()).min(26);
                for bit in 0..w_t {
                    if bit + 1 >= 26 {
                        continue;
                    }
                    match (a.get(bit), b.get(bit), c.get(bit)) {
                        (Some(sa), Some(sb), Some(sc)) => {
                            ac_vec.push(Self::xor_packed(sa, sc));
                            bc_vec.push(Self::xor_packed(sb, sc));
                        }
                        (Some(sx), Some(sy), None)
                        | (Some(sx), None, Some(sy))
                        | (None, Some(sx), Some(sy)) => {
                            ac_vec.push(sx.clone());
                            bc_vec.push(sy.clone());
                        }
                        _ => {}
                    }
                }
            }
            let lhs_refs: Vec<&PackedShareBits> = ac_vec.iter().collect();
            let rhs_refs: Vec<&PackedShareBits> = bc_vec.iter().collect();
            let (fq_muls, fq_bcast) = prep_fq_bcast(&uc_fq_streams, dn_fq_cursor);
            let (flat_prod, fq_rows_raw) = self
                .and_batch_packed_with_bcast_async(
                    &PackedShareBits::concat(&lhs_refs, is_core),
                    &PackedShareBits::concat(&rhs_refs, is_core),
                    &fq_bcast,
                )
                .await?;
            finish_fq_bcast(
                &self.fq_ctx,
                &mut uc_fq_streams,
                &mut dn_fq_cursor,
                fq_muls,
                &fq_rows_raw,
            )?;

            let mut next_ops = Vec::new();
            let mut prod_cursor = 0usize;
            for t in 0..triples {
                let a = &joint_ops[3 * t];
                let b = &joint_ops[3 * t + 1];
                let c = &joint_ops[3 * t + 2];
                let w_t = a.len().max(b.len()).max(c.len()).min(26);
                let mut sum_vec = Vec::with_capacity(w_t);
                let mut carry_vec = vec![PackedShareBits::zeros(total_wires, is_core); 1];
                let mut max_carry_bit = 0usize;
                for bit in 0..w_t {
                    match (a.get(bit), b.get(bit), c.get(bit)) {
                        (Some(sa), Some(sb), Some(sc)) => {
                            let ab = Self::xor_packed(sa, sb);
                            sum_vec.push(Self::xor_packed(&ab, sc));
                            if bit + 1 < 26 {
                                let prod = flat_prod.slice(prod_cursor * total_wires, total_wires);
                                prod_cursor += 1;
                                if carry_vec.len() <= bit + 1 {
                                    carry_vec.resize(
                                        bit + 2,
                                        PackedShareBits::zeros(total_wires, is_core),
                                    );
                                }
                                carry_vec[bit + 1] = Self::xor_packed(sc, &prod);
                                max_carry_bit = bit + 1;
                            }
                        }
                        (Some(sx), Some(sy), None)
                        | (Some(sx), None, Some(sy))
                        | (None, Some(sx), Some(sy)) => {
                            sum_vec.push(Self::xor_packed(sx, sy));
                            if bit + 1 < 26 {
                                let prod = flat_prod.slice(prod_cursor * total_wires, total_wires);
                                prod_cursor += 1;
                                if carry_vec.len() <= bit + 1 {
                                    carry_vec.resize(
                                        bit + 2,
                                        PackedShareBits::zeros(total_wires, is_core),
                                    );
                                }
                                carry_vec[bit + 1] = prod;
                                max_carry_bit = bit + 1;
                            }
                        }
                        (Some(sx), None, None)
                        | (None, Some(sx), None)
                        | (None, None, Some(sx)) => {
                            sum_vec.push(sx.clone());
                        }
                        (None, None, None) => {
                            sum_vec.push(PackedShareBits::zeros(total_wires, is_core));
                        }
                    }
                }
                debug_assert!(max_carry_bit < 26);
                next_ops.push(sum_vec);
                next_ops.push(carry_vec);
            }
            debug_assert_eq!(prod_cursor, ac_vec.len());
            for rem in (3 * triples)..joint_ops.len() {
                next_ops.push(joint_ops[rem].clone());
            }
            joint_ops = next_ops;
        }

        let joint_sum_26 = if joint_ops.len() == 2 {
            let mut a_bits = joint_ops.remove(0);
            let mut b_bits = joint_ops.remove(0);
            while a_bits.len() < 25 {
                a_bits.push(PackedShareBits::zeros(total_wires, is_core));
            }
            while b_bits.len() < 25 {
                b_bits.push(PackedShareBits::zeros(total_wires, is_core));
            }
            let w_sk = a_bits.len().max(b_bits.len()).min(25);
            let mut p_init = Vec::with_capacity(w_sk);
            let mut a_refs = Vec::with_capacity(w_sk);
            let mut b_refs = Vec::with_capacity(w_sk);
            for i in 0..w_sk {
                p_init.push(Self::xor_packed(&a_bits[i], &b_bits[i]));
                a_refs.push(&a_bits[i]);
                b_refs.push(&b_bits[i]);
            }
            let (fq_muls, fq_bcast) = prep_fq_bcast(&uc_fq_streams, dn_fq_cursor);
            let (flat_g, fq_rows_raw) = self
                .and_batch_packed_with_bcast_async(
                    &PackedShareBits::concat(&a_refs, is_core),
                    &PackedShareBits::concat(&b_refs, is_core),
                    &fq_bcast,
                )
                .await?;
            finish_fq_bcast(
                &self.fq_ctx,
                &mut uc_fq_streams,
                &mut dn_fq_cursor,
                fq_muls,
                &fq_rows_raw,
            )?;
            let g: Vec<PackedShareBits> = (0..w_sk)
                .map(|i| flat_g.slice(i * total_wires, total_wires))
                .collect();
            self.sklansky_finish_prefix_sum_async(&p_init, g).await?
        } else {
            let mut single = joint_ops.pop().unwrap();
            while single.len() < 26 {
                single.push(PackedShareBits::zeros(total_wires, is_core));
            }
            single
        };

        while uc_fq_streams.len() > 1 {
            let (fq_muls, fq_bcast) = prep_fq_bcast(&uc_fq_streams, dn_fq_cursor);
            let rows = self.broadcast_vec_async(&fq_bcast).await?;
            finish_fq_bcast(
                &self.fq_ctx,
                &mut uc_fq_streams,
                &mut dn_fq_cursor,
                fq_muls,
                &rows,
            )?;
        }
        let uc_fq_final = uc_fq_streams.pop().unwrap();

        let s_w_bits_26: Vec<PackedShareBits> = (0..26)
            .map(|b| joint_sum_26[b].slice(y_count, w_count))
            .collect();

        // `e = y_carry ^ uc` is unconditionally one-time-pad masked by honest dealers' uniform
        // `uc_{d*} ~ U({0, 1}^{3 * y_count})`; fuse its degree-`f` RS-checked opening into the
        // 1-RTT `[h0, h0, h1] & [h1, h2, h2]` Mersenne pre-fold on `s_w_bits_26[23..=25]` (`-1` RTT),
        // keeping `base_sharings` + `mul_tape` armed for the unified Pre-Open `dZK` gate (`TS-01`)!
        let c0 = joint_sum_26[20].slice(0, y_count);
        let c1 = joint_sum_26[21].slice(0, y_count);
        let c2 = joint_sum_26[22].slice(0, y_count);
        let y_carry_packed = PackedShareBits::concat(&[&c0, &c1, &c2], is_core);
        let e_share_packed = Self::xor_packed(&y_carry_packed, &uc_xor_share);
        let e_words = e_share_packed.bit_len.div_ceil(128);
        let (e_open_bits, sw_h_pairs) = if e_words <= self.max_words_per_round && w_count > 0 {
            self.extra_base_sharings.push(e_share_packed.clone());
            let my_e_bytes = if is_core {
                PackedShareBits {
                    planes: e_share_packed.planes.clone(),
                    bit_len: e_words * 128,
                }
                .to_bytes()
            } else {
                Vec::new()
            };
            let expected_core_len = e_words * WORD_WIRE_BYTES;
            let h0 = &s_w_bits_26[23];
            let h1 = &s_w_bits_26[24];
            let h2 = &s_w_bits_26[25];
            let (hp, core_rows_vec) = self
                .and_batch_packed_with_core_bcast_async(
                    &PackedShareBits::concat(&[h0, h0, h1], is_core),
                    &PackedShareBits::concat(&[h1, h2, h2], is_core),
                    &my_e_bytes,
                    expected_core_len,
                )
                .await?;
            let core_rows: Vec<&[u8]> = core_rows_vec.iter().map(|v| v.as_slice()).collect();
            let e_bits =
                self.decode_rs_boolean_core_rows(&core_rows, e_words, e_share_packed.bit_len)?;
            (e_bits, Some((w_count, hp)))
        } else {
            (
                self.open_one_time_padded_bits_deferred_dzk_async(&e_share_packed)
                    .await?,
                None,
            )
        };
        self.cached_sw_h_pairs = sw_h_pairs;

        let shift_neg = mod_q(-(GAMMA1 - 1) as i64) as i64;
        let two20 = 1i64 << 20;
        let mut y_deg_f = Zeroizing::new(Vec::with_capacity(y_count));
        let mut y_deg_target = Zeroizing::new(Vec::with_capacity(y_count));
        for i in 0..y_count {
            let mut c_acc = 0i64;
            for b in 0..3 {
                let idx = b * y_count + i;
                let e = e_open_bits[idx] as i64;
                let u = uc_fq_final[idx] as i64;
                let cb = mod_q(e + u - 2 * e * u) as i64;
                c_acc += cb << b;
            }
            let yf = mod_q((ry_fq_sum[i] as i64) - two20 * c_acc + shift_neg);
            let yt = if need_lift {
                mod_q(yf as i64 + z_lift_sum[i] as i64)
            } else {
                yf
            };
            y_deg_f.push(yf);
            y_deg_target.push(yt);
        }

        Ok((y_deg_f, y_deg_target, rw_fq_sum, s_w_bits_26))
    }

    pub async fn reconstruct_sum_high_bits_mod_q_async(
        &mut self,
        s_w_bits_26: &[PackedShareBits],
        max_wrap_k: usize,
        delta_mod_q: &[u32],
    ) -> Result<[PackedShareBits; 4], String> {
        self.reconstruct_sum_high_bits_mod_q_inner_async(
            s_w_bits_26,
            max_wrap_k,
            delta_mod_q.len(),
            &[],
            false,
            |_, _| Ok(delta_mod_q.to_vec()),
        )
        .await
    }

    pub async fn reconstruct_sum_high_bits_mod_q_with_delta_bcast_async<FDecode>(
        &mut self,
        s_w_bits_26: &[PackedShareBits],
        max_wrap_k: usize,
        n: usize,
        extra_bcast: &[u8],
        decode_delta_fn: FDecode,
    ) -> Result<[PackedShareBits; 4], String>
    where
        FDecode: FnOnce(&FqShamirContext, Vec<Vec<u8>>) -> Result<Vec<u32>, String>,
    {
        self.reconstruct_sum_high_bits_mod_q_inner_async(
            s_w_bits_26,
            max_wrap_k,
            n,
            extra_bcast,
            true,
            decode_delta_fn,
        )
        .await
    }

    async fn reconstruct_sum_high_bits_mod_q_inner_async<FDecode>(
        &mut self,
        s_w_bits_26: &[PackedShareBits],
        max_wrap_k: usize,
        n: usize,
        extra_bcast: &[u8],
        piggyback_final_dzk_coin0: bool,
        decode_delta_fn: FDecode,
    ) -> Result<[PackedShareBits; 4], String>
    where
        FDecode: FnOnce(&FqShamirContext, Vec<Vec<u8>>) -> Result<Vec<u32>, String>,
    {
        assert_eq!(s_w_bits_26.len(), 26);
        assert!((2..=8).contains(&max_wrap_k));
        let is_core = self.is_core();
        let wlen = n.div_ceil(128);
        let q_u64 = Q as u64;
        let g2_m1 = (GAMMA2 - 1) as u64;

        let h0 = &s_w_bits_26[23];
        let h1 = &s_w_bits_26[24];
        let h2 = &s_w_bits_26[25];
        let pre_h_pairs = match self.cached_sw_h_pairs.take() {
            Some((cached_n, hp)) if piggyback_final_dzk_coin0 && cached_n == n => Some(hp),
            _ => None,
        };
        let (h_pairs, early_extra_rows) = if let Some(hp) = pre_h_pairs {
            (hp, None)
        } else {
            let (hp, rows) = self
                .and_batch_packed_with_bcast_async(
                    &PackedShareBits::concat(&[h0, h0, h1], is_core),
                    &PackedShareBits::concat(&[h1, h2, h2], is_core),
                    extra_bcast,
                )
                .await?;
            (hp, Some(rows))
        };

        let h01 = h_pairs.slice(0, n);
        let h02 = h_pairs.slice(n, n);
        let h12 = h_pairs.slice(2 * n, n);
        let h012 = if max_wrap_k >= 8 {
            Some(self.and_batch_packed_async(&h01, h2).await?)
        } else {
            None
        };
        let h0_x_h1 = Self::xor_packed(h0, h1);
        let xor_all = Self::xor_packed(&h0_x_h1, h2);
        let pairs_all = Self::xor_packed(&Self::xor_packed(&h01, &h02), &h12);
        let nonzero_deg2 = Self::xor_packed(&xor_all, &pairs_all);
        let nonzero = if let Some(ref t3) = h012 {
            Self::xor_packed(&nonzero_deg2, t3)
        } else {
            nonzero_deg2
        };
        let m2 = Self::xor_packed(&xor_all, &h01);
        let m13 = Self::xor_packed(&nonzero, h0);
        let m14 = Self::xor_packed(&m13, h1);
        let m15_deg2 = Self::xor_packed(&h02, &h12);
        let m15 = if let Some(ref t3) = h012 {
            Self::xor_packed(&m15_deg2, t3)
        } else {
            m15_deg2
        };

        let m_bits_16: [PackedShareBits; 16] = [
            h0.clone(),
            h0_x_h1,
            m2,
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero,
            m13,
            m14,
            m15,
        ];

        // Algebraic CSA carry decomposition `carry(A, B, C) = (A & B) ^ (A & C) ^ (B & C)` for
        // public `C = pub_delta_planes[bit]`: `(A & B)` is independent of `C`, letting us piggyback
        // `extra_bcast` (`\Delta_w` + Poseidon2 commitments) onto `ab_prod` (`-1` RTT, `0` clones)!
        let sw_lhs_refs: Vec<&PackedShareBits> = s_w_bits_26[..16].iter().collect();
        let m_rhs_refs: Vec<&PackedShareBits> = m_bits_16.iter().collect();
        let (ab_prod, delta_mod_q) = if let Some(rows) = early_extra_rows {
            let dm = decode_delta_fn(&self.fq_ctx, rows)?;
            let prod = self
                .and_batch_packed_async(
                    &PackedShareBits::concat(&sw_lhs_refs, is_core),
                    &PackedShareBits::concat(&m_rhs_refs, is_core),
                )
                .await?;
            (prod, dm)
        } else {
            let (prod, rows) = self
                .and_batch_packed_with_bcast_async(
                    &PackedShareBits::concat(&sw_lhs_refs, is_core),
                    &PackedShareBits::concat(&m_rhs_refs, is_core),
                    extra_bcast,
                )
                .await?;
            let dm = decode_delta_fn(&self.fq_ctx, rows)?;
            (prod, dm)
        };
        assert_eq!(delta_mod_q.len(), n);

        let mut pub_delta_planes = vec![vec![0u128; wlen]; 23];
        for (i, &d) in delta_mod_q.iter().enumerate() {
            let bit = 1u128 << (i & 127);
            for b in 0..23 {
                if ((d >> b) & 1) != 0 {
                    pub_delta_planes[b][i >> 7] |= bit;
                }
            }
        }

        let mut sum_a = vec![PackedShareBits::zeros(n, is_core); 24];
        let mut carry_b = vec![PackedShareBits::zeros(n, is_core); 24];
        for bit in 0..23 {
            if bit < 16 {
                let ab_xor = Self::xor_packed(&s_w_bits_26[bit], &m_bits_16[bit]);
                sum_a[bit] = self.xor_public_packed(&ab_xor, &pub_delta_planes[bit]);
                let ab_and = ab_prod.slice(bit * n, n);
                let ab_c = self.and_public_packed(&ab_xor, &pub_delta_planes[bit]);
                carry_b[bit + 1] = Self::xor_packed(&ab_and, &ab_c);
            } else {
                sum_a[bit] = self.xor_public_packed(&s_w_bits_26[bit], &pub_delta_planes[bit]);
                carry_b[bit + 1] = self.and_public_packed(&s_w_bits_26[bit], &pub_delta_planes[bit]);
            }
        }
        let z_25 = self.kogge_stone_add_async(&sum_a, &carry_b).await?;

        // Fuse 5-round `lt_2q = (z_25 >= Q, z_25 >= 2Q)` tree with 5-round 3-way public-constant
        // Sklansky addition `u^{(0,1,2)} = z_25[..24] + (k0, k1, k2)` (`0` initial `flat_g` gates
        // because `k0, k1, k2` are public constants, collapsing `12` sequential RTTs -> `6` RTTs!):
        let mask_24 = (1u64 << 24) - 1;
        let k0_u32 = (g2_m1 & mask_24) as u32;
        let k1_u32 = (((1u64 << 25) + g2_m1 - q_u64) & mask_24) as u32;
        let k2_u32 = (((1u64 << 25) + g2_m1 - 2 * q_u64) & mask_24) as u32;

        let n2 = 2 * n;
        let n3 = 3 * n;
        let wlen2 = n2.div_ceil(128);
        let wlen3 = n3.div_ceil(128);
        let add_q = ((1u64 << 25) - q_u64) as u32;
        let add_2q = ((1u64 << 25) - 2 * q_u64) as u32;

        let mut segs: Vec<(PackedShareBits, PackedShareBits)> = Vec::with_capacity(25);
        for i in 0..25 {
            let par_zi = PackedShareBits::concat(&[&z_25[i], &z_25[i]], is_core);
            let mut add_words = vec![0u128; wlen2];
            if ((add_q >> i) & 1) != 0 {
                for j in 0..n {
                    add_words[j >> 7] |= 1u128 << (j & 127);
                }
            }
            if ((add_2q >> i) & 1) != 0 {
                for j in n..n2 {
                    add_words[j >> 7] |= 1u128 << (j & 127);
                }
            }
            let p_i = self.xor_public_packed(&par_zi, &add_words);
            let g_i = self.and_public_packed(&par_zi, &add_words);
            segs.push((g_i, p_i));
        }

        const W_SK: usize = 23;
        let mut p_init_sk = Vec::with_capacity(24);
        let mut g_sk = Vec::with_capacity(W_SK);
        for i in 0..24 {
            let z3_i = PackedShareBits::concat(&[&z_25[i], &z_25[i], &z_25[i]], is_core);
            let mut k3_words = vec![0u128; wlen3];
            if ((k0_u32 >> i) & 1) != 0 {
                for j in 0..n {
                    k3_words[j >> 7] |= 1u128 << (j & 127);
                }
            }
            if ((k1_u32 >> i) & 1) != 0 {
                for j in n..n2 {
                    k3_words[j >> 7] |= 1u128 << (j & 127);
                }
            }
            if ((k2_u32 >> i) & 1) != 0 {
                for j in n2..n3 {
                    k3_words[j >> 7] |= 1u128 << (j & 127);
                }
            }
            p_init_sk.push(self.xor_public_packed(&z3_i, &k3_words));
            if i < W_SK {
                g_sk.push(self.and_public_packed(&z3_i, &k3_words));
            }
        }
        let mut p_sk = p_init_sk[..W_SK].to_vec();

        let mut step_sk = 1usize;
        while segs.len() > 1 || step_sk < W_SK {
            let pairs = segs.len() / 2;
            let lt_ops = if segs.len() > 1 {
                pairs + pairs.saturating_sub(1)
            } else {
                0
            };
            let mut g_ops = Vec::new();
            let mut p_ops = Vec::new();
            if step_sk < W_SK {
                for i in 0..W_SK {
                    if (i & step_sk) != 0 {
                        let src = (i & !(step_sk - 1)) - 1;
                        let reaches_zero = (i & !(2 * step_sk - 1)) == 0;
                        g_ops.push((i, src));
                        if !reaches_zero {
                            p_ops.push((i, src));
                        }
                    }
                }
            }
            let sk_ops = g_ops.len() + p_ops.len();
            let mut lhs_refs = Vec::with_capacity(lt_ops + sk_ops);
            let mut rhs_refs = Vec::with_capacity(lt_ops + sk_ops);
            if segs.len() > 1 {
                for k in 0..pairs {
                    lhs_refs.push(&segs[2 * k + 1].1);
                    rhs_refs.push(&segs[2 * k].0);
                }
                for k in 1..pairs {
                    lhs_refs.push(&segs[2 * k + 1].1);
                    rhs_refs.push(&segs[2 * k].1);
                }
            }
            for &(i, src) in &g_ops {
                lhs_refs.push(&p_sk[i]);
                rhs_refs.push(&g_sk[src]);
            }
            for &(i, src) in &p_ops {
                lhs_refs.push(&p_sk[i]);
                rhs_refs.push(&p_sk[src]);
            }
            let prod = self
                .and_batch_packed_async(
                    &PackedShareBits::concat(&lhs_refs, is_core),
                    &PackedShareBits::concat(&rhs_refs, is_core),
                )
                .await?;

            if segs.len() > 1 {
                let mut next_segs = Vec::with_capacity(pairs + (segs.len() % 2));
                for k in 0..pairs {
                    let pg = prod.slice(k * n2, n2);
                    let new_g = Self::xor_packed(&segs[2 * k + 1].0, &pg);
                    let new_p = if k == 0 {
                        PackedShareBits::default()
                    } else {
                        prod.slice((pairs + k - 1) * n2, n2)
                    };
                    next_segs.push((new_g, new_p));
                }
                if segs.len() % 2 == 1 {
                    next_segs.push(segs.pop().unwrap());
                }
                segs = next_segs;
            }
            if step_sk < W_SK {
                let mut off = lt_ops * n2;
                for &(i, _) in &g_ops {
                    let pg = prod.slice(off, n3);
                    g_sk[i] = Self::xor_packed(&g_sk[i], &pg);
                    off += n3;
                }
                for &(i, _) in &p_ops {
                    p_sk[i] = prod.slice(off, n3);
                    off += n3;
                }
                step_sk <<= 1;
            }
        }

        let ge_1 = segs[0].0.slice(0, n);
        let ge_2 = segs[0].0.slice(n, n);
        let e1 = Self::xor_packed(&ge_1, &ge_2);
        let e2 = ge_2;

        let mut u0_hi = Vec::with_capacity(15);
        let mut d01_vec = Vec::with_capacity(15);
        let mut d02_vec = Vec::with_capacity(15);
        for b in 0..15 {
            let u3_b = Self::xor_packed(&p_init_sk[9 + b], &g_sk[8 + b]);
            let u0 = u3_b.slice(0, n);
            let u1 = u3_b.slice(n, n);
            let u2 = u3_b.slice(n2, n);
            d01_vec.push(Self::xor_packed(&u0, &u1));
            d02_vec.push(Self::xor_packed(&u0, &u2));
            u0_hi.push(u0);
        }
        let mut mux_lhs = Vec::with_capacity(30);
        let mut mux_rhs = Vec::with_capacity(30);
        for b in 0..15 {
            mux_lhs.push(&d01_vec[b]);
            mux_rhs.push(&e1);
        }
        for b in 0..15 {
            mux_lhs.push(&d02_vec[b]);
            mux_rhs.push(&e2);
        }
        let mux_prod = self
            .and_batch_packed_async(
                &PackedShareBits::concat(&mux_lhs, is_core),
                &PackedShareBits::concat(&mux_rhs, is_core),
            )
            .await?;
        let u_hi: Vec<PackedShareBits> = (0..15)
            .map(|b| {
                let t1 = mux_prod.slice(b * n, n);
                let t2 = mux_prod.slice((15 + b) * n, n);
                Self::xor_packed(&Self::xor_packed(&u0_hi[b], &t1), &t2)
            })
            .collect();

        let zero_p = PackedShareBits::zeros(n, is_core);
        let mut p_init = Vec::with_capacity(10);
        let mut a_parts = Vec::with_capacity(11);
        let mut b_parts = Vec::with_capacity(11);
        for bit in 0..10 {
            let hb = if bit < 5 { &u_hi[10 + bit] } else { &zero_p };
            if bit == 0 {
                let xh = Self::xor_packed(&u_hi[0], hb);
                p_init.push(self.not_packed(&xh));
                a_parts.push(self.not_packed(&u_hi[0]));
                b_parts.push(self.not_packed(hb));
            } else {
                p_init.push(Self::xor_packed(&u_hi[bit], hb));
                a_parts.push(u_hi[bit].clone());
                b_parts.push(hb.clone());
            }
        }
        a_parts.push(u_hi[10].clone());
        b_parts.push(u_hi[11].clone());
        let a_refs: Vec<&PackedShareBits> = a_parts.iter().collect();
        let b_refs: Vec<&PackedShareBits> = b_parts.iter().collect();
        let flat_g0 = self
            .and_batch_packed_async(
                &PackedShareBits::concat(&a_refs, is_core),
                &PackedShareBits::concat(&b_refs, is_core),
            )
            .await?;
        let mut g: Vec<PackedShareBits> = (0..10)
            .map(|bit| {
                let s = flat_g0.slice(bit * n, n);
                if bit == 0 {
                    self.not_packed(&s)
                } else {
                    s
                }
            })
            .collect();
        let h01 = flat_g0.slice(10 * n, n);
        let mut p = p_init;
        let mut h012 = PackedShareBits::zeros(n, is_core);

        let mut step = 1usize;
        while step < 10 {
            let mut g_ops = Vec::new();
            let mut p_ops = Vec::new();
            for i in 0..10 {
                if (i & step) != 0 {
                    let src = (i & !(step - 1)) - 1;
                    let reaches_zero = (i & !(2 * step - 1)) == 0;
                    g_ops.push((i, src));
                    if !reaches_zero {
                        p_ops.push((i, src));
                    }
                }
            }
            let extra = usize::from(step == 1);
            let mut lhs_refs = Vec::with_capacity(g_ops.len() + p_ops.len() + extra);
            let mut rhs_refs = Vec::with_capacity(g_ops.len() + p_ops.len() + extra);
            for &(i, src) in &g_ops {
                lhs_refs.push(&p[i]);
                rhs_refs.push(&g[src]);
            }
            for &(i, src) in &p_ops {
                lhs_refs.push(&p[i]);
                rhs_refs.push(&p[src]);
            }
            if step == 1 {
                lhs_refs.push(&h01);
                rhs_refs.push(&u_hi[12]);
            }
            let prod = self
                .and_batch_packed_async(
                    &PackedShareBits::concat(&lhs_refs, is_core),
                    &PackedShareBits::concat(&rhs_refs, is_core),
                )
                .await?;
            let mut off = 0usize;
            for &(i, _) in &g_ops {
                let pg = prod.slice(off, n);
                g[i] = Self::xor_packed(&g[i], &pg);
                off += n;
            }
            for &(i, _) in &p_ops {
                p[i] = prod.slice(off, n);
                off += n;
            }
            if step == 1 {
                h012 = prod.slice(off, n);
            }
            step <<= 1;
        }
        let carry = &g[9];

        // `R2-TS-01`: NEVER reveal `dzk_coin0_seed` during `c_prod`! A rushing malicious party
        // (or multi-king Round 2) could otherwise learn the BGIN19 challenge before fixing its
        // final `c_prod` shares and solve for a null-space additive error corrupting `w1`.
        // `dzk_coin0_seed` is revealed strictly AFTER `c_prod` finishes inside
        // `authenticate_and_open_bits_with_spdz_mac_and_piggyback`.
        let _ = piggyback_final_dzk_coin0;
        let c_prod = self
            .and_batch_packed_async(
                &PackedShareBits::concat(&[&u_hi[10], &h01, &h012], is_core),
                &PackedShareBits::concat(&[carry, carry, carry], is_core),
            )
            .await?;

        Ok([
            Self::xor_packed(&u_hi[10], carry),
            Self::xor_packed(&u_hi[11], &c_prod.slice(0, n)),
            Self::xor_packed(&u_hi[12], &c_prod.slice(n, n)),
            Self::xor_packed(&u_hi[13], &c_prod.slice(2 * n, n)),
        ])
    }
}

impl<'a, FExchange> MaliciousBitslicedMpcEngine<'a, FExchange>
where
    FExchange:
        FnMut(u8, BTreeMap<NodeId, Vec<u8>>) -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>,
{
    pub fn sample_offline_20bit_y_and_w_masks(
        &mut self,
        y_count: usize,
        w_count: usize,
        target_y_degree: usize,
    ) -> Result<
        (
            Zeroizing<Vec<i32>>,
            Zeroizing<Vec<i32>>,
            Zeroizing<Vec<i32>>,
            Vec<PackedShareBits>,
        ),
        String,
    > {
        poll_ready_mpc_future(
            self.sample_offline_20bit_y_and_w_masks_async(y_count, w_count, target_y_degree),
        )
    }

    pub fn reconstruct_sum_high_bits_mod_q(
        &mut self,
        s_w_bits_26: &[PackedShareBits],
        max_wrap_k: usize,
        delta_mod_q: &[u32],
    ) -> Result<[PackedShareBits; 4], String> {
        poll_ready_mpc_future(
            self.reconstruct_sum_high_bits_mod_q_async(s_w_bits_26, max_wrap_k, delta_mod_q),
        )
    }

    pub fn reconstruct_sum_high_bits_mod_q_with_delta_bcast<FDecode>(
        &mut self,
        s_w_bits_26: &[PackedShareBits],
        max_wrap_k: usize,
        n: usize,
        extra_bcast: &[u8],
        decode_delta_fn: FDecode,
    ) -> Result<[PackedShareBits; 4], String>
    where
        FDecode: FnOnce(&FqShamirContext, Vec<Vec<u8>>) -> Result<Vec<u32>, String>,
    {
        poll_ready_mpc_future(self.reconstruct_sum_high_bits_mod_q_with_delta_bcast_async(
            s_w_bits_26,
            max_wrap_k,
            n,
            extra_bcast,
            decode_delta_fn,
        ))
    }
}
