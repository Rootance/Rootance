use super::*;

impl<'a, FExchange: BitslicedMpcExchange> MaliciousBitslicedMpcEngine<'a, FExchange> {
    pub async fn kogge_stone_add_async(
        &mut self,
        a_bits: &[PackedShareBits],
        b_bits: &[PackedShareBits],
    ) -> Result<Vec<PackedShareBits>, String> {
        let w = a_bits.len();
        assert_eq!(w, b_bits.len());
        let n = a_bits[0].bit_len;
        let is_core = self.is_core();
        let mut p_init = Vec::with_capacity(w);
        let mut a_refs: Vec<&PackedShareBits> = Vec::with_capacity(w);
        let mut b_refs: Vec<&PackedShareBits> = Vec::with_capacity(w);
        for i in 0..w {
            p_init.push(Self::xor_packed(&a_bits[i], &b_bits[i]));
            a_refs.push(&a_bits[i]);
            b_refs.push(&b_bits[i]);
        }
        let flat_g = self
            .and_batch_packed_async(
                &PackedShareBits::concat(&a_refs, is_core),
                &PackedShareBits::concat(&b_refs, is_core),
            )
            .await?;
        let g: Vec<PackedShareBits> = (0..w).map(|i| flat_g.slice(i * n, n)).collect();
        self.sklansky_finish_prefix_sum_async(&p_init, g).await
    }

    pub(super) async fn sklansky_finish_prefix_sum_async(
        &mut self,
        p_init: &[PackedShareBits],
        mut g: Vec<PackedShareBits>,
    ) -> Result<Vec<PackedShareBits>, String> {
        let w = p_init.len();
        let n = p_init[0].bit_len;
        let is_core = self.is_core();
        let mut p = p_init.to_vec();
        let mut step = 1usize;
        while step < w {
            let mut g_ops = Vec::new();
            let mut p_ops = Vec::new();
            for i in 0..w {
                if (i & step) != 0 {
                    let src = (i & !(step - 1)) - 1;
                    let reaches_zero = (i & !(2 * step - 1)) == 0;
                    g_ops.push((i, src));
                    if !reaches_zero {
                        p_ops.push((i, src));
                    }
                }
            }
            let total_ops = g_ops.len() + p_ops.len();
            let mut lhs_refs = Vec::with_capacity(total_ops);
            let mut rhs_refs = Vec::with_capacity(total_ops);
            for &(i, src) in &g_ops {
                lhs_refs.push(&p[i]);
                rhs_refs.push(&g[src]);
            }
            for &(i, src) in &p_ops {
                lhs_refs.push(&p[i]);
                rhs_refs.push(&p[src]);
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
            step <<= 1;
        }
        let mut sum = Vec::with_capacity(w + 1);
        sum.push(p_init[0].clone());
        for i in 1..w {
            sum.push(Self::xor_packed(&p_init[i], &g[i - 1]));
        }
        sum.push(g[w - 1].clone());
        Ok(sum)
    }

    pub async fn kogge_stone_lt_public_async(
        &mut self,
        x_bits: &[PackedShareBits],
        bounds: &[u32],
    ) -> Result<PackedShareBits, String> {
        let w = x_bits.len();
        let n = x_bits[0].bit_len;
        assert_eq!(n, bounds.len());
        let is_core = self.is_core();
        let wlen = n.div_ceil(128);
        let limit_2w = 1u64 << w;

        let mut segs: Vec<(PackedShareBits, PackedShareBits)> = Vec::with_capacity(w);
        for i in 0..w {
            let mut add_words = vec![0u128; wlen];
            for (j, &b) in bounds.iter().enumerate() {
                if b > 0 && (b as u64) < limit_2w {
                    let add = (limit_2w - (b as u64)) as u32;
                    if ((add >> i) & 1) != 0 {
                        add_words[j >> 7] |= 1u128 << (j & 127);
                    }
                }
            }
            let p_i = self.xor_public_packed(&x_bits[i], &add_words);
            let g_i = self.and_public_packed(&x_bits[i], &add_words);
            segs.push((g_i, p_i));
        }

        while segs.len() > 1 {
            let pairs = segs.len() / 2;
            let total_ops = pairs + pairs.saturating_sub(1);
            let mut lhs_refs = Vec::with_capacity(total_ops);
            let mut rhs_refs = Vec::with_capacity(total_ops);
            for k in 0..pairs {
                lhs_refs.push(&segs[2 * k + 1].1);
                rhs_refs.push(&segs[2 * k].0);
            }
            for k in 1..pairs {
                lhs_refs.push(&segs[2 * k + 1].1);
                rhs_refs.push(&segs[2 * k].1);
            }
            let prod = self
                .and_batch_packed_async(
                    &PackedShareBits::concat(&lhs_refs, is_core),
                    &PackedShareBits::concat(&rhs_refs, is_core),
                )
                .await?;
            let mut next_segs = Vec::with_capacity(pairs + (segs.len() % 2));
            for k in 0..pairs {
                let pg = prod.slice(k * n, n);
                let new_g = Self::xor_packed(&segs[2 * k + 1].0, &pg);
                let new_p = if k == 0 {
                    PackedShareBits::default()
                } else {
                    prod.slice((pairs + k - 1) * n, n)
                };
                next_segs.push((new_g, new_p));
            }
            if segs.len() % 2 == 1 {
                next_segs.push(segs.pop().unwrap());
            }
            segs = next_segs;
        }

        let carry = &segs[0].0;
        let mut keep_mask = vec![0u128; wlen];
        let mut flip_or_one_mask = vec![0u128; wlen];
        for (j, &b) in bounds.iter().enumerate() {
            let bit = 1u128 << (j & 127);
            if b == 0 {
                // `0`
            } else if (b as u64) >= limit_2w {
                flip_or_one_mask[j >> 7] |= bit;
            } else {
                keep_mask[j >> 7] |= bit;
                flip_or_one_mask[j >> 7] |= bit;
            }
        }
        let kept = self.and_public_packed(carry, &keep_mask);
        Ok(self.xor_public_packed(&kept, &flip_or_one_mask))
    }

    pub async fn csa_sum_dealer_bits_async(
        &mut self,
        mut operands: Vec<Vec<PackedShareBits>>,
        out_width: usize,
    ) -> Result<Vec<PackedShareBits>, String> {
        let n = operands[0][0].bit_len;
        let is_core = self.is_core();
        for op in &mut operands {
            while op.len() < out_width {
                op.push(PackedShareBits::zeros(n, is_core));
            }
            op.truncate(out_width);
        }
        if operands.len() == 1 {
            return Ok(operands.pop().unwrap());
        }
        while operands.len() > 2 {
            let triples = operands.len() / 3;
            let mut ac_vec = Vec::with_capacity(triples * out_width);
            let mut bc_vec = Vec::with_capacity(triples * out_width);
            for t in 0..triples {
                let a = &operands[3 * t];
                let b = &operands[3 * t + 1];
                let c = &operands[3 * t + 2];
                for bit in 0..out_width {
                    ac_vec.push(Self::xor_packed(&a[bit], &c[bit]));
                    bc_vec.push(Self::xor_packed(&b[bit], &c[bit]));
                }
            }
            let lhs_refs: Vec<&PackedShareBits> = ac_vec.iter().collect();
            let rhs_refs: Vec<&PackedShareBits> = bc_vec.iter().collect();
            let flat_prod = self
                .and_batch_packed_async(
                    &PackedShareBits::concat(&lhs_refs, is_core),
                    &PackedShareBits::concat(&rhs_refs, is_core),
                )
                .await?;
            let mut next_ops = Vec::new();
            for t in 0..triples {
                let a = &operands[3 * t];
                let b = &operands[3 * t + 1];
                let c = &operands[3 * t + 2];
                let mut sum_vec = Vec::with_capacity(out_width);
                let mut carry_vec = vec![PackedShareBits::zeros(n, is_core); out_width];
                for bit in 0..out_width {
                    let ab = Self::xor_packed(&a[bit], &b[bit]);
                    sum_vec.push(Self::xor_packed(&ab, &c[bit]));
                    if bit + 1 < out_width {
                        let prod = flat_prod.slice((t * out_width + bit) * n, n);
                        carry_vec[bit + 1] = Self::xor_packed(&c[bit], &prod);
                    }
                }
                next_ops.push(sum_vec);
                next_ops.push(carry_vec);
            }
            for rem in (3 * triples)..operands.len() {
                next_ops.push(operands[rem].clone());
            }
            operands = next_ops;
        }
        let mut res = self.kogge_stone_add_async(&operands[0], &operands[1]).await?;
        res.truncate(out_width);
        Ok(res)
    }

    pub async fn reconstruct_masked_mod_q_bits_async(
        &mut self,
        dealer_23bit_shares: Vec<Vec<PackedShareBits>>,
        delta_mod_q: &[u32],
    ) -> Result<Vec<PackedShareBits>, String> {
        let k = dealer_23bit_shares.len();
        assert!((2..=8).contains(&k));
        let n = delta_mod_q.len();
        let is_core = self.is_core();
        let wlen = n.div_ceil(128);

        let mut s_26 = self.csa_sum_dealer_bits_async(dealer_23bit_shares, 26).await?;
        s_26.truncate(26);

        let h0 = &s_26[23];
        let h1 = &s_26[24];
        let h2 = &s_26[25];
        // For `k <= 8` (`H = h0 + 2*h1 + 4*h2 in {0..=7}`, supporting `f = 1..=7` / `t <= 15`,
        // `R2-TS-02` / `S02`), `8191 * H = (H << 13) - H`:
        // - When `k <= 7`, `H <= 6` so `h012 = h0 & h1 & h2 == 0` identically (0 extra gates).
        // - When `k == 8` (`f = 7, t = 15`), compute the single degree-3 term `h012 = h01 & h2`
        //   so `nonzero = h0 | h1 | h2` and `m15 = h2 & (h0 | h1)` remain exact for `H = 7`.
        let h_pairs = self
            .and_batch_packed_async(
                &PackedShareBits::concat(&[h0, h0, h1], is_core),
                &PackedShareBits::concat(&[h1, h2, h2], is_core),
            )
            .await?;
        let h01 = h_pairs.slice(0, n);
        let h02 = h_pairs.slice(n, n);
        let h12 = h_pairs.slice(2 * n, n);
        let h012 = if k >= 8 {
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

        let mut pub_delta_planes = vec![vec![0u128; wlen]; 23];
        for (i, &d) in delta_mod_q.iter().enumerate() {
            let bit = 1u128 << (i & 127);
            for b in 0..23 {
                if ((d >> b) & 1) != 0 {
                    pub_delta_planes[b][i >> 7] |= bit;
                }
            }
        }
        let mut csa_ac = Vec::with_capacity(16);
        let mut csa_bc = Vec::with_capacity(16);
        for bit in 0..16 {
            csa_ac.push(self.xor_public_packed(&s_26[bit], &pub_delta_planes[bit]));
            csa_bc.push(self.xor_public_packed(&m_bits_16[bit], &pub_delta_planes[bit]));
        }
        let csa_lhs_refs: Vec<&PackedShareBits> = csa_ac.iter().collect();
        let csa_rhs_refs: Vec<&PackedShareBits> = csa_bc.iter().collect();
        let csa_prod = self
            .and_batch_packed_async(
                &PackedShareBits::concat(&csa_lhs_refs, is_core),
                &PackedShareBits::concat(&csa_rhs_refs, is_core),
            )
            .await?;

        let mut sum_a = vec![PackedShareBits::zeros(n, is_core); 24];
        let mut carry_b = vec![PackedShareBits::zeros(n, is_core); 24];
        for bit in 0..23 {
            if bit < 16 {
                let ab = Self::xor_packed(&s_26[bit], &m_bits_16[bit]);
                sum_a[bit] = self.xor_public_packed(&ab, &pub_delta_planes[bit]);
                let prod = csa_prod.slice(bit * n, n);
                carry_b[bit + 1] = self.xor_public_packed(&prod, &pub_delta_planes[bit]);
            } else {
                sum_a[bit] = self.xor_public_packed(&s_26[bit], &pub_delta_planes[bit]);
                carry_b[bit + 1] = self.and_public_packed(&s_26[bit], &pub_delta_planes[bit]);
            }
        }
        let z_25 = self.kogge_stone_add_async(&sum_a, &carry_b).await?;

        let par_z: Vec<PackedShareBits> = (0..25)
            .map(|b| PackedShareBits::concat(&[&z_25[b], &z_25[b]], is_core))
            .collect();
        let mut bounds_2q = Vec::with_capacity(2 * n);
        bounds_2q.resize(n, Q as u32);
        bounds_2q.resize(2 * n, 2 * (Q as u32));
        let lt_2q = self.kogge_stone_lt_public_async(&par_z, &bounds_2q).await?;
        let ge_1 = self.not_packed(&lt_2q.slice(0, n));
        let ge_2 = self.not_packed(&lt_2q.slice(n, n));
        let e1 = Self::xor_packed(&ge_1, &ge_2);
        let e2 = ge_2;
        let e1_x_e2 = Self::xor_packed(&e1, &e2);

        let mask_24 = (1u64 << 24) - 1;
        let c1_u32 = (((1u64 << 25) - (Q as u64)) & mask_24) as u32;
        let c2_u32 = (((1u64 << 25) - 2 * (Q as u64)) & mask_24) as u32;
        let zero_plane = PackedShareBits::zeros(n, is_core);
        let mut c_planes = Vec::with_capacity(24);
        for b in 0..24 {
            let b1 = ((c1_u32 >> b) & 1) != 0;
            let b2 = ((c2_u32 >> b) & 1) != 0;
            c_planes.push(match (b1, b2) {
                (false, false) => zero_plane.clone(),
                (true, false) => e1.clone(),
                (false, true) => e2.clone(),
                (true, true) => e1_x_e2.clone(),
            });
        }
        let mut out_24 = self.kogge_stone_add_async(&z_25[..24], &c_planes).await?;
        out_24.truncate(24);
        Ok(out_24)
    }

    pub async fn secret_shared_modular_interval_lt_async(
        &mut self,
        r_bits_24: &[PackedShareBits],
        deltas: &[u32],
        bounds: &[u32],
    ) -> Result<PackedShareBits, String> {
        let n = deltas.len();
        assert_eq!(n, bounds.len());
        let is_core = self.is_core();
        let wlen = n.div_ceil(128);
        let q_u32 = Q as u32;

        let mut lo_bounds = Vec::with_capacity(n);
        let mut hi_bounds = Vec::with_capacity(n);
        let mut reg0_mask = vec![0u128; wlen];
        let mut reg1_mask = vec![0u128; wlen];
        let mut reg2_mask = vec![0u128; wlen];

        for (i, (&d, &b)) in deltas.iter().zip(bounds.iter()).enumerate() {
            let bit = 1u128 << (i & 127);
            if d == 0 {
                reg0_mask[i >> 7] |= bit;
                lo_bounds.push(0);
                hi_bounds.push(b);
            } else if d < b {
                reg1_mask[i >> 7] |= bit;
                lo_bounds.push(q_u32 - d);
                hi_bounds.push(b - d);
            } else {
                reg2_mask[i >> 7] |= bit;
                lo_bounds.push(q_u32 - d);
                hi_bounds.push(q_u32 + b - d);
            }
        }

        let par_r: Vec<PackedShareBits> = (0..24)
            .map(|b| PackedShareBits::concat(&[&r_bits_24[b], &r_bits_24[b]], is_core))
            .collect();
        let mut par_bounds = Vec::with_capacity(2 * n);
        par_bounds.extend_from_slice(&lo_bounds);
        par_bounds.extend_from_slice(&hi_bounds);
        let lt_both = self.kogge_stone_lt_public_async(&par_r, &par_bounds).await?;
        let lt_lo = lt_both.slice(0, n);
        let lt_hi = lt_both.slice(n, n);

        let n_lt_hi = self.not_packed(&lt_hi);
        let n_lt_lo = self.not_packed(&lt_lo);
        let lhs = Self::xor_packed(
            &self.and_public_packed(&n_lt_hi, &reg1_mask),
            &self.and_public_packed(&n_lt_lo, &reg2_mask),
        );
        let rhs = Self::xor_packed(
            &self.and_public_packed(&lt_lo, &reg1_mask),
            &self.and_public_packed(&lt_hi, &reg2_mask),
        );
        let prod = self.and_batch_packed_async(&lhs, &rhs).await?;
        let r12 = self.xor_public_packed(&prod, &reg1_mask);
        let r0 = self.and_public_packed(&lt_hi, &reg0_mask);
        Ok(Self::xor_packed(&r0, &r12))
    }

    fn tree_inputs(
        trees: &[PackedShareBits],
        lhs: &mut Vec<PackedShareBits>,
        rhs: &mut Vec<PackedShareBits>,
    ) {
        for tree in trees {
            let half = tree.bit_len / 2;
            if half > 0 {
                lhs.push(tree.slice(0, half));
                rhs.push(tree.slice(half, half));
            }
        }
    }

    fn tree_outputs(
        trees: &mut [PackedShareBits],
        products: &PackedShareBits,
        mut offset: usize,
        is_core: bool,
    ) {
        for tree in trees {
            let half = tree.bit_len / 2;
            if half == 0 {
                continue;
            }
            let reduced = products.slice(offset, half);
            offset += half;
            *tree = if tree.bit_len % 2 == 1 {
                let rem = tree.slice(2 * half, 1);
                PackedShareBits::concat(&[&reduced, &rem], is_core)
            } else {
                reduced
            };
        }
        debug_assert_eq!(offset, products.bit_len);
    }

    pub async fn and_reduce_tree_multi_async(
        &mut self,
        trees: &[PackedShareBits],
    ) -> Result<PackedShareBits, String> {
        let is_core = self.is_core();
        let mut cur: Vec<PackedShareBits> = trees.to_vec();
        while cur.iter().any(|t| t.bit_len > 1) {
            let mut lhs_parts = Vec::new();
            let mut rhs_parts = Vec::new();
            Self::tree_inputs(&cur, &mut lhs_parts, &mut rhs_parts);
            let lhs_refs: Vec<&PackedShareBits> = lhs_parts.iter().collect();
            let rhs_refs: Vec<&PackedShareBits> = rhs_parts.iter().collect();
            let prods = self
                .and_batch_packed_async(
                    &PackedShareBits::concat(&lhs_refs, is_core),
                    &PackedShareBits::concat(&rhs_refs, is_core),
                )
                .await?;
            Self::tree_outputs(&mut cur, &prods, 0, is_core);
        }
        let refs: Vec<&PackedShareBits> = cur.iter().collect();
        Ok(PackedShareBits::concat(&refs, is_core))
    }

    pub async fn popcount_le_public_multi_async(
        &mut self,
        slots: &[PackedShareBits],
        max_weight: u32,
    ) -> Result<PackedShareBits, String> {
        self.popcount_with_trees_async(slots, max_weight, &mut [])
            .await
    }

    /// The envelope and norm reductions are independent of the hint counter.
    /// Append their gates to each carry-save layer. All products are still
    /// recorded on the same multiplication tape before any result is opened.
    pub async fn signing_reductions_async(
        &mut self,
        mut trees: Vec<PackedShareBits>,
        slots: &[PackedShareBits],
        max_weight: u32,
    ) -> Result<(PackedShareBits, PackedShareBits), String> {
        if slots.is_empty()
            || trees.len() != 2 * slots.len()
            || slots.iter().any(|s| s.bit_len != K * 256)
            || trees
                .chunks_exact(2)
                .any(|pair| pair[0].bit_len != K * 256 || pair[1].bit_len != (L + K) * 256)
        {
            return Err("invalid signing reduction shape".into());
        }
        let hints = self
            .popcount_with_trees_async(slots, max_weight, &mut trees)
            .await?;
        Ok((self.and_reduce_tree_multi_async(&trees).await?, hints))
    }

    async fn popcount_with_trees_async(
        &mut self,
        slots: &[PackedShareBits],
        max_weight: u32,
        trees: &mut [PackedShareBits],
    ) -> Result<PackedShareBits, String> {
        let num_slots = slots.len();
        if num_slots == 0 {
            return Ok(PackedShareBits::default());
        }
        let m_bits = slots[0].bit_len;
        let is_core = self.is_core();
        const WIDTH: usize = 12;

        let mut cols: Vec<Vec<PackedShareBits>> = vec![Vec::new(); WIDTH];
        for wire in 0..m_bits {
            let wire_parts: Vec<PackedShareBits> = slots.iter().map(|s| s.slice(wire, 1)).collect();
            let wire_refs: Vec<&PackedShareBits> = wire_parts.iter().collect();
            cols[0].push(PackedShareBits::concat(&wire_refs, is_core));
        }

        // Phase 1: Depth-2 (7, 3) compressors while any column has >= 7 bits and `bit + 2 < WIDTH`.
        // Each 7-bit group uses the exact same 4 AND gates as four (3, 2) FAs, but halves depth
        // by evaluating FA1, FA2, FA3 in Round 1 and FA4 on `(a1, b1, c1)` in Round 2.
        while cols.iter().take(WIDTH - 2).any(|c| c.len() >= 7) {
            let mut lhs1 = Vec::new();
            let mut rhs1 = Vec::new();
            let mut fa3_inputs: Vec<(usize, PackedShareBits, PackedShareBits, PackedShareBits)> =
                Vec::new();
            for (bit, col) in cols.iter().enumerate() {
                if bit + 2 < WIDTH && col.len() >= 7 {
                    let sevens = col.len() / 7;
                    for g in 0..sevens {
                        let base = 7 * g;
                        let (x0, x1, x2) = (&col[base], &col[base + 1], &col[base + 2]);
                        let (x3, x4, x5) = (&col[base + 3], &col[base + 4], &col[base + 5]);
                        let x6 = &col[base + 6];
                        lhs1.push(Self::xor_packed(x0, x2));
                        rhs1.push(Self::xor_packed(x1, x2));
                        lhs1.push(Self::xor_packed(x3, x5));
                        rhs1.push(Self::xor_packed(x4, x5));
                        let a0 = Self::xor_packed(&Self::xor_packed(x0, x1), x2);
                        let b0 = Self::xor_packed(&Self::xor_packed(x3, x4), x5);
                        lhs1.push(Self::xor_packed(&a0, x6));
                        rhs1.push(Self::xor_packed(&b0, x6));
                        fa3_inputs.push((bit, a0, b0, x6.clone()));
                    }
                    let rem_start = 7 * sevens;
                    let rem = col.len() - rem_start;
                    let triples = rem / 3;
                    for t in 0..triples {
                        let base = rem_start + 3 * t;
                        lhs1.push(Self::xor_packed(&col[base], &col[base + 2]));
                        rhs1.push(Self::xor_packed(&col[base + 1], &col[base + 2]));
                    }
                    if rem % 3 == 2 {
                        let base = rem_start + 3 * triples;
                        lhs1.push(col[base].clone());
                        rhs1.push(col[base + 1].clone());
                    }
                } else if bit + 1 < WIDTH {
                    let triples = col.len() / 3;
                    for t in 0..triples {
                        lhs1.push(Self::xor_packed(&col[3 * t], &col[3 * t + 2]));
                        rhs1.push(Self::xor_packed(&col[3 * t + 1], &col[3 * t + 2]));
                    }
                    if col.len() % 3 == 2 {
                        lhs1.push(col[3 * triples].clone());
                        rhs1.push(col[3 * triples + 1].clone());
                    }
                }
            }
            Self::tree_inputs(trees, &mut lhs1, &mut rhs1);
            let lhs1_refs: Vec<&PackedShareBits> = lhs1.iter().collect();
            let rhs1_refs: Vec<&PackedShareBits> = rhs1.iter().collect();
            let prods1 = self
                .and_batch_packed_async(
                    &PackedShareBits::concat(&lhs1_refs, is_core),
                    &PackedShareBits::concat(&rhs1_refs, is_core),
                )
                .await?;

            let mut next_cols: Vec<Vec<PackedShareBits>> = vec![Vec::new(); WIDTH];
            let mut fa4_groups: Vec<(usize, PackedShareBits, PackedShareBits, PackedShareBits)> =
                Vec::with_capacity(fa3_inputs.len());
            let mut off1 = 0usize;
            let mut fa3_cursor = 0usize;
            for (bit, col) in cols.iter().enumerate() {
                if bit + 2 < WIDTH && col.len() >= 7 {
                    let sevens = col.len() / 7;
                    for g in 0..sevens {
                        let base = 7 * g;
                        let p1 = prods1.slice(off1, num_slots);
                        let p2 = prods1.slice(off1 + num_slots, num_slots);
                        let p3 = prods1.slice(off1 + 2 * num_slots, num_slots);
                        off1 += 3 * num_slots;
                        let (_, ref a0, ref b0, ref x6) = fa3_inputs[fa3_cursor];
                        fa3_cursor += 1;
                        next_cols[bit].push(Self::xor_packed(&Self::xor_packed(a0, b0), x6));
                        let a1 = Self::xor_packed(&col[base + 2], &p1);
                        let b1 = Self::xor_packed(&col[base + 5], &p2);
                        let c1 = Self::xor_packed(x6, &p3);
                        fa4_groups.push((bit, a1, b1, c1));
                    }
                    let rem_start = 7 * sevens;
                    let rem = col.len() - rem_start;
                    let triples = rem / 3;
                    for t in 0..triples {
                        let base = rem_start + 3 * t;
                        let ab = Self::xor_packed(&col[base], &col[base + 1]);
                        next_cols[bit].push(Self::xor_packed(&ab, &col[base + 2]));
                        let prod = prods1.slice(off1, num_slots);
                        off1 += num_slots;
                        next_cols[bit + 1].push(Self::xor_packed(&col[base + 2], &prod));
                    }
                    if rem % 3 == 2 {
                        let base = rem_start + 3 * triples;
                        next_cols[bit].push(Self::xor_packed(&col[base], &col[base + 1]));
                        next_cols[bit + 1].push(prods1.slice(off1, num_slots));
                        off1 += num_slots;
                    } else if rem % 3 == 1 {
                        next_cols[bit].push(col[rem_start + 3 * triples].clone());
                    }
                } else {
                    let triples = col.len() / 3;
                    for t in 0..triples {
                        let ab = Self::xor_packed(&col[3 * t], &col[3 * t + 1]);
                        next_cols[bit].push(Self::xor_packed(&ab, &col[3 * t + 2]));
                        if bit + 1 < WIDTH {
                            let prod = prods1.slice(off1, num_slots);
                            off1 += num_slots;
                            next_cols[bit + 1].push(Self::xor_packed(&col[3 * t + 2], &prod));
                        }
                    }
                    let rem = col.len() % 3;
                    if rem == 2 {
                        next_cols[bit].push(Self::xor_packed(&col[3 * triples], &col[3 * triples + 1]));
                        if bit + 1 < WIDTH {
                            next_cols[bit + 1].push(prods1.slice(off1, num_slots));
                            off1 += num_slots;
                        }
                    } else if rem == 1 {
                        next_cols[bit].push(col[3 * triples].clone());
                    }
                }
            }
            Self::tree_outputs(trees, &prods1, off1, is_core);

            // Round 2: finish FA4 `(a1, b1, c1) -> (s1 in bit+1, s2 in bit+2)` + tree layer.
            let mut lhs2 = Vec::with_capacity(fa4_groups.len() + trees.len());
            let mut rhs2 = Vec::with_capacity(fa4_groups.len() + trees.len());
            for (bit, a1, b1, c1) in &fa4_groups {
                next_cols[bit + 1].push(Self::xor_packed(&Self::xor_packed(a1, b1), c1));
                lhs2.push(Self::xor_packed(a1, c1));
                rhs2.push(Self::xor_packed(b1, c1));
            }
            Self::tree_inputs(trees, &mut lhs2, &mut rhs2);
            let lhs2_refs: Vec<&PackedShareBits> = lhs2.iter().collect();
            let rhs2_refs: Vec<&PackedShareBits> = rhs2.iter().collect();
            let prods2 = self
                .and_batch_packed_async(
                    &PackedShareBits::concat(&lhs2_refs, is_core),
                    &PackedShareBits::concat(&rhs2_refs, is_core),
                )
                .await?;
            let mut off2 = 0usize;
            for (bit, _, _, c1) in &fa4_groups {
                let p4 = prods2.slice(off2, num_slots);
                off2 += num_slots;
                next_cols[bit + 2].push(Self::xor_packed(c1, &p4));
            }
            Self::tree_outputs(trees, &prods2, off2, is_core);
            cols = next_cols;
        }

        // Phase 2: Standard 1-round (3, 2) CSA layers until every column has <= 2 bits.
        while cols.iter().any(|c| c.len() > 2) {
            let mut lhs_vec = Vec::new();
            let mut rhs_vec = Vec::new();
            for col in cols.iter().take(WIDTH - 1) {
                let triples = col.len() / 3;
                for t in 0..triples {
                    let a = &col[3 * t];
                    let b = &col[3 * t + 1];
                    let c = &col[3 * t + 2];
                    lhs_vec.push(Self::xor_packed(a, c));
                    rhs_vec.push(Self::xor_packed(b, c));
                }
                if col.len() % 3 == 2 {
                    lhs_vec.push(col[3 * triples].clone());
                    rhs_vec.push(col[3 * triples + 1].clone());
                }
            }
            Self::tree_inputs(trees, &mut lhs_vec, &mut rhs_vec);
            let lhs_refs: Vec<&PackedShareBits> = lhs_vec.iter().collect();
            let rhs_refs: Vec<&PackedShareBits> = rhs_vec.iter().collect();
            let prods = self
                .and_batch_packed_async(
                    &PackedShareBits::concat(&lhs_refs, is_core),
                    &PackedShareBits::concat(&rhs_refs, is_core),
                )
                .await?;

            let mut next_cols: Vec<Vec<PackedShareBits>> = vec![Vec::new(); WIDTH];
            let mut off = 0usize;
            for (bit, col) in cols.iter().enumerate() {
                let triples = col.len() / 3;
                for t in 0..triples {
                    let a = &col[3 * t];
                    let b = &col[3 * t + 1];
                    let c = &col[3 * t + 2];
                    let ab = Self::xor_packed(a, b);
                    next_cols[bit].push(Self::xor_packed(&ab, c));
                    if bit + 1 < WIDTH {
                        let prod = prods.slice(off, num_slots);
                        off += num_slots;
                        next_cols[bit + 1].push(Self::xor_packed(c, &prod));
                    }
                }
                let rem = col.len() % 3;
                if rem == 2 {
                    let a = &col[3 * triples];
                    let b = &col[3 * triples + 1];
                    next_cols[bit].push(Self::xor_packed(a, b));
                    if bit + 1 < WIDTH {
                        next_cols[bit + 1].push(prods.slice(off, num_slots));
                        off += num_slots;
                    }
                } else if rem == 1 {
                    next_cols[bit].push(col[3 * triples].clone());
                }
            }
            Self::tree_outputs(trees, &prods, off, is_core);
            cols = next_cols;
        }

        // Phase 3: Test `op_a + op_b < max_weight + 1` in 6 rounds instead of 9:
        // 1-round public-constant CSA `op_a + op_b + (2^WIDTH - bound)` followed by a carry-only
        // binary tree on bits `1..WIDTH` (`op_a + op_b + c_pub < 2 * 2^WIDTH`, so `c_top` and
        // `carry_out(sum + carry)` are mutually exclusive).
        let bound = max_weight.saturating_add(1);
        let zero_s = PackedShareBits::zeros(num_slots, is_core);
        if bound == 0 {
            return Ok(zero_s);
        }
        if bound >= (1u32 << WIDTH) {
            return Ok(self.not_packed(&zero_s));
        }
        let mut op_a = Vec::with_capacity(WIDTH);
        let mut op_b = Vec::with_capacity(WIDTH);
        for col in &cols {
            op_a.push(col.first().cloned().unwrap_or_else(|| zero_s.clone()));
            op_b.push(col.get(1).cloned().unwrap_or_else(|| zero_s.clone()));
        }
        let c_pub = (1u32 << WIDTH) - bound;
        let mut csa_lhs: Vec<PackedShareBits> = op_a.clone();
        let mut csa_rhs: Vec<PackedShareBits> = op_b.clone();
        Self::tree_inputs(trees, &mut csa_lhs, &mut csa_rhs);
        let csa_lhs_refs: Vec<&PackedShareBits> = csa_lhs.iter().collect();
        let csa_rhs_refs: Vec<&PackedShareBits> = csa_rhs.iter().collect();
        let ab_and_all = self
            .and_batch_packed_async(
                &PackedShareBits::concat(&csa_lhs_refs, is_core),
                &PackedShareBits::concat(&csa_rhs_refs, is_core),
            )
            .await?;
        Self::tree_outputs(trees, &ab_and_all, WIDTH * num_slots, is_core);

        let mut sum_bits = Vec::with_capacity(WIDTH);
        let mut carry_bits = Vec::with_capacity(WIDTH + 1);
        carry_bits.push(zero_s.clone());
        for k in 0..WIDTH {
            let ab_xor = Self::xor_packed(&op_a[k], &op_b[k]);
            let ab_and = ab_and_all.slice(k * num_slots, num_slots);
            if ((c_pub >> k) & 1) != 0 {
                sum_bits.push(self.not_packed(&ab_xor));
                carry_bits.push(Self::xor_packed(&ab_xor, &ab_and));
            } else {
                sum_bits.push(ab_xor);
                carry_bits.push(ab_and);
            }
        }
        // Bit 0 has `carry_bits[0] == 0`, so carry into bit 1 is 0; compute carry-out of bits `1..WIDTH`.
        let mut g_lhs: Vec<PackedShareBits> = sum_bits[1..].to_vec();
        let mut g_rhs: Vec<PackedShareBits> = carry_bits[1..WIDTH].to_vec();
        Self::tree_inputs(trees, &mut g_lhs, &mut g_rhs);
        let g_lhs_refs: Vec<&PackedShareBits> = g_lhs.iter().collect();
        let g_rhs_refs: Vec<&PackedShareBits> = g_rhs.iter().collect();
        let g_prods = self
            .and_batch_packed_async(
                &PackedShareBits::concat(&g_lhs_refs, is_core),
                &PackedShareBits::concat(&g_rhs_refs, is_core),
            )
            .await?;
        Self::tree_outputs(trees, &g_prods, (WIDTH - 1) * num_slots, is_core);

        let mut segs: Vec<(PackedShareBits, PackedShareBits)> = (1..WIDTH)
            .map(|k| {
                let g = g_prods.slice((k - 1) * num_slots, num_slots);
                let p = Self::xor_packed(&sum_bits[k], &carry_bits[k]);
                (g, p)
            })
            .collect();
        while segs.len() > 1 {
            let pairs = segs.len() / 2;
            let mut m_lhs: Vec<PackedShareBits> = Vec::with_capacity(2 * pairs + trees.len());
            let mut m_rhs: Vec<PackedShareBits> = Vec::with_capacity(2 * pairs + trees.len());
            for k in 0..pairs {
                m_lhs.push(segs[2 * k + 1].1.clone());
                m_rhs.push(segs[2 * k].0.clone());
            }
            for k in 1..pairs {
                m_lhs.push(segs[2 * k + 1].1.clone());
                m_rhs.push(segs[2 * k].1.clone());
            }
            Self::tree_inputs(trees, &mut m_lhs, &mut m_rhs);
            let m_lhs_refs: Vec<&PackedShareBits> = m_lhs.iter().collect();
            let m_rhs_refs: Vec<&PackedShareBits> = m_rhs.iter().collect();
            let m_prods = self
                .and_batch_packed_async(
                    &PackedShareBits::concat(&m_lhs_refs, is_core),
                    &PackedShareBits::concat(&m_rhs_refs, is_core),
                )
                .await?;
            let mut next_segs = Vec::with_capacity(pairs + (segs.len() % 2));
            for k in 0..pairs {
                let pg = m_prods.slice(k * num_slots, num_slots);
                let new_g = Self::xor_packed(&segs[2 * k + 1].0, &pg);
                let new_p = if k == 0 {
                    PackedShareBits::default()
                } else {
                    m_prods.slice((pairs + k - 1) * num_slots, num_slots)
                };
                next_segs.push((new_g, new_p));
            }
            if segs.len() % 2 == 1 {
                next_segs.push(segs.pop().unwrap());
            }
            Self::tree_outputs(trees, &m_prods, (2 * pairs - 1) * num_slots, is_core);
            segs = next_segs;
        }
        let ge_bound = Self::xor_packed(&carry_bits[WIDTH], &segs[0].0);
        Ok(self.not_packed(&ge_bound))
    }
}

impl<'a, FExchange> MaliciousBitslicedMpcEngine<'a, FExchange>
where
    FExchange:
        FnMut(u8, BTreeMap<NodeId, Vec<u8>>) -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>,
{
    pub fn kogge_stone_add(
        &mut self,
        a_bits: &[PackedShareBits],
        b_bits: &[PackedShareBits],
    ) -> Result<Vec<PackedShareBits>, String> {
        poll_ready_mpc_future(self.kogge_stone_add_async(a_bits, b_bits))
    }

    pub fn kogge_stone_lt_public(
        &mut self,
        x_bits: &[PackedShareBits],
        bounds: &[u32],
    ) -> Result<PackedShareBits, String> {
        poll_ready_mpc_future(self.kogge_stone_lt_public_async(x_bits, bounds))
    }

    pub fn csa_sum_dealer_bits(
        &mut self,
        operands: Vec<Vec<PackedShareBits>>,
        out_width: usize,
    ) -> Result<Vec<PackedShareBits>, String> {
        poll_ready_mpc_future(self.csa_sum_dealer_bits_async(operands, out_width))
    }

    pub fn reconstruct_masked_mod_q_bits(
        &mut self,
        dealer_23bit_shares: Vec<Vec<PackedShareBits>>,
        delta_mod_q: &[u32],
    ) -> Result<Vec<PackedShareBits>, String> {
        poll_ready_mpc_future(self.reconstruct_masked_mod_q_bits_async(dealer_23bit_shares, delta_mod_q))
    }

    pub fn secret_shared_modular_interval_lt(
        &mut self,
        r_bits_24: &[PackedShareBits],
        deltas: &[u32],
        bounds: &[u32],
    ) -> Result<PackedShareBits, String> {
        poll_ready_mpc_future(self.secret_shared_modular_interval_lt_async(r_bits_24, deltas, bounds))
    }

    pub fn and_reduce_tree_multi(
        &mut self,
        trees: &[PackedShareBits],
    ) -> Result<PackedShareBits, String> {
        poll_ready_mpc_future(self.and_reduce_tree_multi_async(trees))
    }

    pub fn popcount_le_public_multi(
        &mut self,
        slots: &[PackedShareBits],
        max_weight: u32,
    ) -> Result<PackedShareBits, String> {
        poll_ready_mpc_future(self.popcount_le_public_multi_async(slots, max_weight))
    }

    pub fn signing_reductions(
        &mut self,
        trees: Vec<PackedShareBits>,
        slots: &[PackedShareBits],
        max_weight: u32,
    ) -> Result<(PackedShareBits, PackedShareBits), String> {
        poll_ready_mpc_future(self.signing_reductions_async(trees, slots, max_weight))
    }
}
