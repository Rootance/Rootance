use super::*;

// ============================================================================
// Witness Trace Generator (`ZeroizingFlatMatrix<Val>`)
// ============================================================================

#[inline]
fn record_r15(hist: &[AtomicU32; RANGE15_SIZE], val: u32) {
    debug_assert!(
        (val as usize) < RANGE15_SIZE,
        "Range15 witness overflow: {val}"
    );
    hist[val as usize].fetch_add(1, Ordering::Relaxed);
}

#[allow(clippy::too_many_arguments)]
fn fill_fq5_row_reduction(
    row: &mut [Val],
    acc_in: Fq5Mp12,
    red_mode_idx: usize,
    step_mul: Fq5Mp12,
    full_lane_vals_and_weights: &[(u32, Fq5Mp12)],
    lo_lane_vals_and_weights: &[(u32, Fq5Mp12)],
    biases_u128: &[u128],
    hist: &[AtomicU32; RANGE15_SIZE],
) -> Result<Fq5Mp12, String> {
    // 1. Compute centered `P0, P1, P2, P3` for each limb `d in 0..5` identically to the circuit!
    let mut p0 = [0i64; 5];
    let mut p1 = [0i64; 5];
    let mut p2 = [0i64; 5];
    let mut p3 = [0i64; 5];

    for d in 0..5 {
        let b = biases_u128[d];
        p0[d] = (b & 2047) as i64;
        p1[d] = ((b >> 11) & 2047) as i64;
        p2[d] = ((b >> 22) & 4095) as i64;
        p3[d] = (b >> 34) as i64;
    }

    let add_prod_full = |u_lo: u32,
                         u_hi: u32,
                         c: u32,
                         scale: i64,
                         p0_d: &mut i64,
                         p1_d: &mut i64,
                         p2_d: &mut i64,
                         p3_d: &mut i64| {
        let [c0, c1, c2] = split_c_lo15(c);
        let [d1, d2, d3] = split_c_hi15(c);
        let uc = (u_lo as i64 - 16384) * scale;
        let uh = (u_hi as i64 - 16384) * scale;
        *p0_d += uc * c0;
        *p1_d += uc * c1 + uh * d1;
        *p2_d += uc * c2 + uh * d2;
        *p3_d += uh * d3;
    };

    // `acc_in * step_mul` in `F_Q[u]/(u^5 - 2)`:
    for i in 0..5 {
        let alo = acc_in.0[i] & 0x7FFF;
        let ahi = acc_in.0[i] >> 15;
        for j in 0..5 {
            let (d, sc) = if i + j < 5 {
                (i + j, 1i64)
            } else {
                (i + j - 5, 2i64)
            };
            add_prod_full(
                alo,
                ahi,
                step_mul.0[j],
                sc,
                &mut p0[d],
                &mut p1[d],
                &mut p2[d],
                &mut p3[d],
            );
        }
    }

    for &(val30, w) in full_lane_vals_and_weights {
        let ulo = val30 & 0x7FFF;
        let uhi = val30 >> 15;
        for d in 0..5 {
            add_prod_full(
                ulo,
                uhi,
                w.0[d],
                1,
                &mut p0[d],
                &mut p1[d],
                &mut p2[d],
                &mut p3[d],
            );
        }
    }

    for &(val15, w) in lo_lane_vals_and_weights {
        let uc = val15 as i64 - 16384;
        for d in 0..5 {
            let [c0, c1, c2] = split_c_lo15(w.0[d]);
            p0[d] += uc * c0;
            p1[d] += uc * c1;
            p2[d] += uc * c2;
        }
    }

    let q128 = Q_MP12 as i128;
    let mut acc_next = [0u32; 5];
    for d in 0..5 {
        let s_circ = (p0[d] as i128)
            + ((p1[d] as i128) << 11)
            + ((p2[d] as i128) << 22)
            + ((p3[d] as i128) << 34);
        if s_circ < 0 {
            return Err(format!("NEGATIVE_FQ5_CIRCUIT_SUM_MODE_{red_mode_idx}"));
        }
        let quot = (s_circ / q128) as u64;
        let rem = (s_circ % q128) as u32;
        acc_next[d] = rem;

        let q0 = (quot & 0x7FFF) as u32;
        let q1 = ((quot >> 15) & 0x7FFF) as u32;
        let q2 = (quot >> 30) as u32;
        if q2 > Q2_MAX_VAL {
            return Err(format!("FQ5_QUOT_HI_OVERFLOW: q2={q2} > {Q2_MAX_VAL}"));
        }
        let r0 = rem & 0x7FFF;
        let r1 = rem >> 15;

        let rhs0 = (q0 as i64) + (r0 as i64);
        let rhs1 = -128 * (q0 as i64) + 16 * (q1 as i64) + 16 * (r1 as i64);
        let rhs2 = 256 * (q0 as i64) - 2048 * (q1 as i64) + 256 * (q2 as i64);
        let rhs3 = 2048 * (q1 as i64) + (((1i64 << 26) - 16384) * (q2 as i64));

        debug_assert_eq!((p0[d] - rhs0) % 2048, 0);
        let k0 = (p0[d] - rhs0) / 2048;
        debug_assert_eq!((p1[d] + k0 - rhs1) % 2048, 0);
        let k1 = (p1[d] + k0 - rhs1) / 2048;
        debug_assert_eq!((p2[d] + k1 - rhs2) % 4096, 0);
        let k2 = (p2[d] + k1 - rhs2) / 4096;
        debug_assert_eq!(p3[d] + k2, rhs3);

        let k0_sh = k0 + CARRY_BIAS_01;
        let k1_sh = k1 + CARRY_BIAS_01;
        let k2_sh = k2 + CARRY_BIAS_2;
        if k0_sh < 0 || k1_sh < 0 || k2_sh < 0 {
            return Err("FQ5_CARRY_UNDERFLOW".into());
        }
        let k0_lo = (k0_sh as u64 & 0x7FFF) as u32;
        let k0_hi = (k0_sh as u64 >> 15) as u32;
        let k1_lo = (k1_sh as u64 & 0x7FFF) as u32;
        let k1_hi = (k1_sh as u64 >> 15) as u32;
        let k2_lo = (k2_sh as u64 & 0x7FFF) as u32;
        let k2_hi = (k2_sh as u64 >> 15) as u32;
        if k0_hi > K01_HI_MAX || k1_hi > K01_HI_MAX || k2_hi > K2_HI_MAX {
            return Err(format!(
                "FQ5_CARRY_HI_OVERFLOW: ({k0_hi}, {k1_hi}, {k2_hi})"
            ));
        }

        row[COL_Q_START + 3 * d] = Val::new(q0);
        row[COL_Q_START + 3 * d + 1] = Val::new(q1);
        row[COL_Q_START + 3 * d + 2] = Val::new(q2);
        row[COL_KHI_START + 3 * d] = Val::new(k0_hi);
        row[COL_KHI_START + 3 * d + 1] = Val::new(k1_hi);
        row[COL_KHI_START + 3 * d + 2] = Val::new(k2_hi);

        // Record exact 10 degree-1 + 3 `k_lo` `Range15` queries for limb `d`.
        record_r15(hist, q0);
        record_r15(hist, q1);
        record_r15(hist, q2);
        record_r15(hist, q2 + Q2_MAX_SHIFT);
        record_r15(hist, k0_hi);
        record_r15(hist, k0_hi + K01_HI_SHIFT);
        record_r15(hist, k1_hi);
        record_r15(hist, k1_hi + K01_HI_SHIFT);
        record_r15(hist, k2_hi);
        record_r15(hist, k2_hi + K2_HI_SHIFT);
        record_r15(hist, k0_lo);
        record_r15(hist, k1_lo);
        record_r15(hist, k2_lo);
    }
    Ok(Fq5Mp12(acc_next))
}

pub(super) fn generate_extract_traces(
    stmt: &VetKdExtractStatementV3<'_>,
    wit: &VetKdExtractWitnessV3<'_>,
    prep_in: &PreparedExtractInputs,
    quot_polys: &[[u32; 256]; VETKD_MP12_QUOT_POLYS],
) -> Result<(ZeroizingFlatMatrix<Val>, ZeroizingFlatMatrix<Val>), String> {
    // Validate witness coefficient ranges upfront.
    for poly in wit
        .pad_trit_polys
        .iter()
        .chain(wit.r_tpk_polys.iter())
        .chain(wit.e_u_polys.iter())
        .chain(wit.e_v_polys.iter())
    {
        if poly.iter().any(|&v| !(-1..=1).contains(&v)) {
            return Err("NON_TERNARY_WITNESS_COEFF".into());
        }
    }
    for poly in wit.y_share_polys.iter().chain(wit.perturb_polys.iter()) {
        if poly.iter().any(|&v| (v as u64) >= Q_MP12) {
            return Err("NON_CANONICAL_MP12_WITNESS_COEFF".into());
        }
    }

    let lwe_trits = pack_lwe_trit_polys_canonical(wit.r_tpk_polys, wit.e_u_polys, wit.e_v_polys);
    let mut lwe_trits_secret = lwe_trits;
    let mut y0_limbs = split_y0_limb_polys(wit.y_share_polys);

    let sched = build_row_schedule();
    let perm = default_koalabear_poseidon2_16();
    let hist: [AtomicU32; RANGE15_SIZE] = core::array::from_fn(|_| AtomicU32::new(0));

    let mut main_mat =
        ZeroizingFlatMatrix::new_zeroed(VETKD_EXTRACT_ROWS, VETKD_EXTRACT_TRACE_WIDTH);
    let mut p2_inputs: SecretVec<[Val; P2_WIDTH]> = SecretVec(Vec::with_capacity(3840));

    let mut sponge_state = [Val::ZERO; P2_WIDTH];
    let mut acc_cur = Fq5Mp12::ZERO;

    let hdrs = [
        encode_mp12_header_8(
            DOMAIN_MP12_TRAP_COM,
            (VETKD_MP12_PAD_POLYS * 256) as u32,
            stmt.epoch,
            2,
            stmt.node_id,
        )?,
        encode_mp12_header_8(
            DOMAIN_MP12_EXTRACT_AUX_COM,
            ((VETKD_MP12_LWE_TRIT_POLYS + VETKD_MP12_Y0_LIMB_POLYS) * 256) as u32,
            stmt.epoch,
            stmt.session_id,
            stmt.node_id,
        )?,
        encode_mp12_header_8(
            DOMAIN_MP12_PERTURB_COM,
            (VETKD_MP12_PERTURB_POLYS * 256) as u32,
            stmt.epoch,
            stmt.perturb_slot_id,
            stmt.node_id,
        )?,
        encode_mp12_header_8(
            DOMAIN_MP12_EXTRACT_AUX_COM,
            (VETKD_MP12_QUOT_POLYS * 256) as u32,
            stmt.epoch,
            stmt.session_id ^ 0x5155_4F54_5F56_3300,
            stmt.node_id,
        )?,
    ];
    let salts = [wit.salt_pad, wit.salt_aux0, wit.salt_perturb, wit.salt_quot];
    let expected_commits = [
        stmt.epoch_pad_commitment,
        stmt.session_aux_commitment,
        stmt.perturbation_commitment,
        stmt.quotient_commitment,
    ];

    // Sequential cursors across the 4 blocks:
    let mut cur_block = 0usize;
    let mut salt_half = 0usize;
    let mut trit_poly_cursor = 0usize;
    let mut trit_sub_row = 0usize;
    let mut y0_poly_cursor = 0usize;
    let mut y0_sub_row = 0usize;
    let mut p0_poly_cursor = 0usize;
    let mut p0_sub_row = 0usize;
    let mut p1_poly_cursor = 0usize;
    let mut p1_sub_row = 0usize;
    let mut quot_poly_cursor = 0usize;
    let mut quot_sub_row = 0usize;

    let rev48: [Fq5Mp12; 48] = core::array::from_fn(|m| prep_in.a_powers_48[47 - m]);
    let rev16: [Fq5Mp12; 16] = core::array::from_fn(|m| prep_in.a_powers_48[15 - m]);
    let rev8: [Fq5Mp12; 8] = core::array::from_fn(|m| prep_in.a_powers_48[7 - m]);

    for (r, &kind) in sched.iter().enumerate() {
        let row = &mut main_mat.as_mut_slice()
            [r * VETKD_EXTRACT_TRACE_WIDTH..(r + 1) * VETKD_EXTRACT_TRACE_WIDTH];

        // Write current sponge state and current `acc` at start of row `r`.
        row[COL_STATE_START..COL_STATE_START + P2_WIDTH].copy_from_slice(&sponge_state);
        for d in 0..5 {
            let lo = acc_cur.0[d] & 0x7FFF;
            let hi = acc_cur.0[d] >> 15;
            row[COL_ACC_START + 2 * d] = Val::new(lo);
            row[COL_ACC_START + 2 * d + 1] = Val::new(hi);
            record_r15(&hist, lo);
            record_r15(&hist, hi);
        }

        match kind {
            RowKind::Hdr(blk) => {
                cur_block = blk;
                salt_half = 0;
                row[COL_STATE_START..COL_STATE_START + P2_WIDTH].fill(Val::ZERO);
                let mut inp = [Val::ZERO; P2_WIDTH];
                inp[..P2_RATE].copy_from_slice(&hdrs[blk]);
                p2_inputs.0.push(inp);
                perm.permute_mut(&mut inp);
                sponge_state = inp;
            }
            RowKind::Data { dmode } => {
                match dmode {
                    DMODE_TRIT48 | DMODE_TRIT48_BR_G1 | DMODE_TRIT48_BR_G3 | DMODE_TRIT16 => {
                        let src_poly = if cur_block == 0 {
                            &wit.pad_trit_polys[trit_poly_cursor]
                        } else {
                            &lwe_trits_secret[trit_poly_cursor - VETKD_MP12_PAD_POLYS]
                        };
                        let count = if dmode == DMODE_TRIT16 { 16 } else { 48 };
                        let base = trit_sub_row * 48;
                        let mut u32_trits = [0u32; 48];
                        for j in 0..count {
                            let t = (src_poly[base + j] + 1) as u32;
                            u32_trits[j] = t;
                            row[COL_LANES_START + j] = Val::new(t);
                        }
                        for m in 0..P2_RATE {
                            let packed = u32_trits[6 * m]
                                + 3 * u32_trits[6 * m + 1]
                                + 9 * u32_trits[6 * m + 2]
                                + 27 * u32_trits[6 * m + 3]
                                + 81 * u32_trits[6 * m + 4]
                                + 243 * u32_trits[6 * m + 5];
                            sponge_state[m] += Val::new(packed);
                        }
                        p2_inputs.0.push(sponge_state);
                        perm.permute_mut(&mut sponge_state);

                        let sm = match dmode {
                            DMODE_TRIT48 => prep_in.step_muls[STEP_IDX_A48],
                            DMODE_TRIT48_BR_G1 => prep_in.step_muls[STEP_IDX_BG1],
                            DMODE_TRIT48_BR_G3 => prep_in.step_muls[STEP_IDX_BG3],
                            DMODE_TRIT16 => prep_in.step_muls[STEP_IDX_A16],
                            _ => unreachable!(),
                        };
                        let mut lw_pairs = Vec::with_capacity(count);
                        if dmode == DMODE_TRIT16 {
                            for j in 0..16 {
                                lw_pairs.push((u32_trits[j], rev16[j]));
                            }
                        } else {
                            for j in 0..48 {
                                lw_pairs.push((u32_trits[j], rev48[j]));
                            }
                        }
                        acc_cur = fill_fq5_row_reduction(
                            row,
                            acc_cur,
                            dmode,
                            sm,
                            &[],
                            &lw_pairs,
                            &prep_in.mode_biases_u128[dmode * 5..(dmode + 1) * 5],
                            &hist,
                        )?;

                        trit_sub_row += 1;
                        if trit_sub_row == 6 {
                            trit_sub_row = 0;
                            trit_poly_cursor += 1;
                        }
                    }
                    DMODE_Y0_16 => {
                        let poly = &y0_limbs[y0_poly_cursor];
                        let base = y0_sub_row * 16;
                        let mut lw_pairs = Vec::with_capacity(16);
                        for j in 0..16 {
                            let v = poly[base + j] as u32;
                            row[COL_LANES_START + j] = Val::new(v);
                            lw_pairs.push((v, rev16[j]));
                        }
                        for m in 0..P2_RATE {
                            let packed =
                                (poly[base + 2 * m] as u32) + ((poly[base + 2 * m + 1] as u32) << 15);
                            sponge_state[m] += Val::new(packed);
                        }
                        p2_inputs.0.push(sponge_state);
                        perm.permute_mut(&mut sponge_state);

                        acc_cur = fill_fq5_row_reduction(
                            row,
                            acc_cur,
                            dmode,
                            prep_in.step_muls[STEP_IDX_A16],
                            &[],
                            &lw_pairs,
                            &prep_in.mode_biases_u128[dmode * 5..(dmode + 1) * 5],
                            &hist,
                        )?;

                        y0_sub_row += 1;
                        if y0_sub_row == 16 {
                            y0_sub_row = 0;
                            y0_poly_cursor += 1;
                        }
                    }
                    DMODE_P0_8 => {
                        let poly = &wit.perturb_polys[p0_poly_cursor];
                        let base = p0_sub_row * 8;
                        let mut fw_pairs = Vec::with_capacity(8);
                        for m in 0..8 {
                            let v = poly[base + m];
                            row[COL_LANES_START + 2 * m] = Val::new(v & 0x7FFF);
                            row[COL_LANES_START + 2 * m + 1] = Val::new(v >> 15);
                            sponge_state[m] += Val::new(v);
                            fw_pairs.push((v, rev8[m]));
                        }
                        p2_inputs.0.push(sponge_state);
                        perm.permute_mut(&mut sponge_state);

                        acc_cur = fill_fq5_row_reduction(
                            row,
                            acc_cur,
                            dmode,
                            prep_in.step_muls[STEP_IDX_A8],
                            &fw_pairs,
                            &[],
                            &prep_in.mode_biases_u128[dmode * 5..(dmode + 1) * 5],
                            &hist,
                        )?;

                        p0_sub_row += 1;
                        if p0_sub_row == 32 {
                            p0_sub_row = 0;
                            p0_poly_cursor += 1;
                        }
                    }
                    dm if (DMODE_FUSED_8..DMODE_QUOT_8).contains(&dm) => {
                        let p_poly = &wit.perturb_polys[VETKD_M0_MP12 + p1_poly_cursor];
                        let y_poly = &wit.y_share_polys[VETKD_M0_MP12 + p1_poly_cursor];
                        let base = p1_sub_row * 8;
                        let mut fw_pairs = Vec::with_capacity(8);
                        let mut lw_pairs = Vec::with_capacity(16);
                        for m in 0..8 {
                            let pv = p_poly[base + m];
                            let yv = y_poly[base + m];
                            let ylo = yv & 0x7FFF;
                            let yhi = yv >> 15;
                            row[COL_LANES_START + 2 * m] = Val::new(pv & 0x7FFF);
                            row[COL_LANES_START + 2 * m + 1] = Val::new(pv >> 15);
                            row[COL_LANES_START + 16 + 2 * m] = Val::new(ylo);
                            row[COL_LANES_START + 16 + 2 * m + 1] = Val::new(yhi);
                            sponge_state[m] += Val::new(pv);
                            fw_pairs.push((pv, prep_in.w_fused_p[p1_poly_cursor].mul(rev8[m])));
                            lw_pairs.push((ylo, prep_in.w_fused_ylo.mul(rev8[m])));
                            lw_pairs.push((yhi, prep_in.w_fused_yhi.mul(rev8[m])));
                        }
                        p2_inputs.0.push(sponge_state);
                        perm.permute_mut(&mut sponge_state);

                        let sm = if dmode % 2 == 1 {
                            prep_in.step_muls[STEP_IDX_BFUSED]
                        } else {
                            prep_in.step_muls[STEP_IDX_A8]
                        };
                        acc_cur = fill_fq5_row_reduction(
                            row,
                            acc_cur,
                            dmode,
                            sm,
                            &fw_pairs,
                            &lw_pairs,
                            &prep_in.mode_biases_u128[dmode * 5..(dmode + 1) * 5],
                            &hist,
                        )?;

                        p1_sub_row += 1;
                        if p1_sub_row == 32 {
                            p1_sub_row = 0;
                            p1_poly_cursor += 1;
                        }
                    }
                    DMODE_QUOT_8 | DMODE_QUOT_8_BR => {
                        let q_poly = &quot_polys[quot_poly_cursor];
                        let base = quot_sub_row * 8;
                        let mut fw_pairs = Vec::with_capacity(8);
                        for m in 0..8 {
                            let qv = q_poly[base + m];
                            row[COL_LANES_START + 2 * m] = Val::new(qv & 0x7FFF);
                            row[COL_LANES_START + 2 * m + 1] = Val::new(qv >> 15);
                            sponge_state[m] += Val::new(qv);
                            fw_pairs.push((qv, rev8[m]));
                        }
                        p2_inputs.0.push(sponge_state);
                        perm.permute_mut(&mut sponge_state);

                        let sm = if dmode == DMODE_QUOT_8_BR {
                            prep_in.step_muls[STEP_IDX_BQUOT]
                        } else {
                            prep_in.step_muls[STEP_IDX_A8]
                        };
                        acc_cur = fill_fq5_row_reduction(
                            row,
                            acc_cur,
                            dmode,
                            sm,
                            &fw_pairs,
                            &[],
                            &prep_in.mode_biases_u128[dmode * 5..(dmode + 1) * 5],
                            &hist,
                        )?;

                        quot_sub_row += 1;
                        if quot_sub_row == 32 {
                            quot_sub_row = 0;
                            quot_poly_cursor += 1;
                        }
                    }
                    _ => unreachable!(),
                }
            }
            RowKind::Fold(g) => {
                let rmode = NUM_DATA_MODES + g;
                acc_cur = fill_fq5_row_reduction(
                    row,
                    acc_cur,
                    rmode,
                    prep_in.fold_muls[g],
                    &[],
                    &[],
                    &prep_in.mode_biases_u128[rmode * 5..(rmode + 1) * 5],
                    &hist,
                )?;
            }
            RowKind::Salt => {
                let salt_words = salt_bytes_to_u16_limbs(salts[cur_block]);
                let base = salt_half * P2_RATE;
                for m in 0..P2_RATE {
                    let raw16 = salt_words[base + m].as_canonical_u32();
                    row[COL_LANES_START + 2 * m] = Val::new(raw16 & 0x7FFF);
                    row[COL_LANES_START + 2 * m + 1] = Val::new(raw16 >> 15);
                    sponge_state[m] += Val::new(raw16);
                }
                p2_inputs.0.push(sponge_state);
                perm.permute_mut(&mut sponge_state);
                salt_half += 1;
            }
            RowKind::Digest(blk) => {
                let expected = bytes_to_digest(&expected_commits[blk])?;
                if sponge_state[..8] != expected {
                    return Err(format!("EXTRACT_COMMITMENT_MISMATCH_BLOCK_{blk}"));
                }
            }
            RowKind::Pad => {}
        }

        // Record unconditional `48` lane `Range15` queries on row `r`.
        for j in 0..48 {
            record_r15(&hist, row[COL_LANES_START + j].as_canonical_u32());
        }
    }

    // Zeroize temporary unpacked buffers.
    for p in lwe_trits_secret.iter_mut() {
        p.zeroize();
    }
    for p in y0_limbs.iter_mut() {
        p.zeroize();
    }
    wipe(&mut sponge_state);

    if acc_cur != prep_in.target_sum {
        return Err("VETKD_EXTRACT_ALGEBRAIC_RELATION_UNSATISFIED".into());
    }

    // Write `Range15` table multiplicities across `4,096` rows x `8` lanes.
    let vals_mut = main_mat.as_mut_slice();
    for r in 0..VETKD_EXTRACT_ROWS {
        let rbase = r * VETKD_EXTRACT_TRACE_WIDTH + COL_TABLE_MULTS_START;
        for t in 0..RANGE15_LANES {
            let m_count = hist[r * RANGE15_LANES + t].load(Ordering::Relaxed);
            vals_mut[rbase + t] = Val::new(m_count);
        }
    }

    debug_assert_eq!(p2_inputs.0.len(), 3868);
    let p2_mat = Poseidon2KoalaSubAir::generate_trace(&p2_inputs.0);
    debug_assert_eq!(p2_mat.height(), VETKD_EXTRACT_P2_ROWS);
    Ok((main_mat, p2_mat))
}
