//! Identity-independent & subset-independent vectorized preprocessing (`Stage 2`).
//!
//! Highlights:
//! 1. **2-Bit Quaternary One-Hot Decomposition (`one_hot_4`)**: Replaces 6-bit 64-entry one-hot
//!    tables (`62` muls/digit = `1,428,480` muls/order across 5 rounds) with 2-bit 4-entry one-hot
//!    tables (`1` mul per 2-bit digit = `3` muls per 6-bit digit = `69,120` muls/order in **1 single
//!    round**, a **`20.67x` multiplication reduction** and **`5.33x` table RAM reduction**).
//! 2. **Committee-Wide `(m, f)` Vectorized Batch Preprocessing (`prepare_batch_on_links`)**:
//!    Generates `B` slots simultaneously across any `m >= 2f + 1` active committee members (e.g. all
//!    `n = 13` members at degree `f = 4`), amortizing active verification across the entire batch.
//!    Because Shamir evaluation points `x_id = id` are global, **any** `t`-of-`n` online signer
//!    subset `S ⊆ prep_roster` can consume any prepared slot for any master key (`0` subset misses).
use super::*;

pub(super) type Words = Zeroizing<Vec<u32>>;
pub(super) type Blind = (Words, Words, Words, Words);
pub(super) struct Masks {
    pub m_bits: Words,
    pub s_bits: Words,
    pub m_arith: Words,
    pub s_arith: Words,
    pub s_hi: Words,
    pub rg_q12_share: Words,
}

/// Default vectorized batch width for background `SampleG` preprocessing (`8` subset-independent
/// orders per ceremony, keeping 13-worker localhost RSS modest on 16 GB hosts).
pub const DEFAULT_SAMPLE_G_BATCH_SIZE: usize = 8;

/// Deterministic per-slot digest derived from a completed batch preparation transcript digest.
/// Slot `0` preserves `batch_digest` directly so single-slot (`B = 1`) callers and fixtures
/// observe the exact transcript digest unchanged.
pub fn sample_g_batch_slot_digest(batch_digest: [u8; 32], slot_idx: usize) -> [u8; 32] {
    if slot_idx == 0 {
        return batch_digest;
    }
    let mut h = Sha3_256::new();
    h.update(b"QTN-SAMPLEG-BATCH-SLOT-V1|");
    h.update(batch_digest);
    h.update((slot_idx as u32).to_be_bytes());
    h.finalize().into()
}

/// Single-use volatile material usable by **any** `t`-signer subset `S ⊆ roster` at `degree_f`.
/// Dropping an interrupted operation wipes the unused entries.
pub struct PreparedSampleG {
    pub(super) epoch: u64,
    pub(super) node: NodeId,
    pub(super) degree_f: usize,
    pub(super) roster: Vec<NodeId>,
    pub(super) masks: Masks,
    pub(super) tables: Words,
    pub(super) double: (Words, Words),
    pub(super) blind: Blind,
    pub(super) digest: [u8; 32],
}
impl PreparedSampleG {
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

const DIGITS_W_2BIT: usize = 15 * NUM_W; // 23,040
const DIGITS_Y_2BIT: usize = 6 * NUM_Y; // 46,080
const DIGITS_2BIT: usize = DIGITS_W_2BIT + DIGITS_Y_2BIT; // 69,120
const BLINDS: usize = (3 * FOLD_FAN_IN + 1) * MP12_ACTIVE_CHECK_LANES;
/// Exact online multiplication gate budget per prepared order:
/// - `digit_borrows` (`strides [1, 2, 4, 8]`): `(48 + 42 + 30 + 5) * NUM_W = 125 * NUM_W`
/// - `masked_digits` (`wrap * correction`): `5 * NUM_W`
/// - `rounding_flags` (`strides [1, 2, 4]` `<` + `==`): `(12 + 7 + 2) * NUM_Y = 21 * NUM_Y`
/// - `rounded_y` (`wrap * eq`): `1 * NUM_Y`
const ONLINE_GATES: usize = 130 * NUM_W + 22 * NUM_Y;

#[inline]
fn indicator_2bit(table: &[u32], row: usize, public: u32) -> (u32, u32) {
    let i = (public & 3) as usize;
    let values = &table[row * 4..(row + 1) * 4];
    let mut greater = 0u32;
    for &v in &values[i + 1..] {
        greater = add_mp12(greater, v);
    }
    (values[i], greater)
}

fn canonicalize_prep_roster(ids: &[NodeId]) -> Result<Vec<NodeId>, String> {
    if ids.len() < 3 || ids.len() > crate::committee::MAX_COMMITTEE_MEMBERS {
        return Err("invalid preparation roster length".into());
    }
    let mut sorted = ids.to_vec();
    sorted.sort_unstable();
    if sorted[0] == 0 || sorted.windows(2).any(|w| w[0] == w[1]) {
        return Err("invalid preparation roster IDs".into());
    }
    Ok(sorted)
}

impl<F> Mp12ActiveMpcContext<F>
where
    F: FnMut(
        u16,
        Vec<u8>,
        BTreeMap<NodeId, Vec<u8>>,
    ) -> Result<(Vec<(NodeId, Vec<u8>)>, BTreeMap<NodeId, Vec<u8>>, [u8; 32]), String>,
{
    /// Single-slot wrapper around [`Self::prepare_sample_g_batch`].
    pub fn prepare_sample_g(self) -> Result<PreparedSampleG, String> {
        let mut out = self.prepare_sample_g_batch(1)?;
        out.pop().ok_or_else(|| "empty SampleG preparation batch".into())
    }

    /// Vectorized `B`-slot preprocessing across `self.signers` (`|signers| >= 2 * self.f + 1`).
    /// Preparation never reads an epoch trapdoor, a perturbation slot, or an identity.
    pub fn prepare_sample_g_batch(mut self, batch_size: usize) -> Result<Vec<PreparedSampleG>, String> {
        if batch_size == 0
            || batch_size > 32
            || self.session_id != 0
            || self.round != 0
            || self.signers.len() < self.basis_len
            || self.f == 0
        {
            return Err("invalid SampleG preparation context".into());
        }
        self.direct = true;
        self.scalar_limit = MAX_VETKD_MPC_PACKET_SCALARS;

        let masks_vec = self.generate_masks_batch(batch_size, DIGITS_2BIT)?;

        // 1-round 2-bit quaternary one-hot expansion across all `batch_size * DIGITS_2BIT` digits:
        // Given `(b0, b1)` and `p = b0 * b1`, the 4 one-hot indicators for `{0, 1, 2, 3}` are:
        // `e1 = b0 - p`, `e2 = b1 - p`, `e3 = p`, `e0 = 1 - e1 - e2 - e3`.
        let total_digits = batch_size * DIGITS_2BIT;
        let mut lhs_b0 = Words::new(Vec::with_capacity(total_digits));
        let mut rhs_b1 = Words::new(Vec::with_capacity(total_digits));
        for m in &masks_vec {
            for row in 0..DIGITS_W_2BIT {
                let j = row / NUM_W;
                let i = row % NUM_W;
                lhs_b0.push(m.m_bits[(2 * j) * NUM_W + i]);
                rhs_b1.push(m.m_bits[(2 * j + 1) * NUM_W + i]);
            }
            for row_y in 0..DIGITS_Y_2BIT {
                let j = row_y / NUM_Y;
                let i = row_y % NUM_Y;
                lhs_b0.push(m.s_bits[(2 * j) * NUM_Y + i]);
                rhs_b1.push(m.s_bits[(2 * j + 1) * NUM_Y + i]);
            }
        }
        let prods = self.mul_batch(&lhs_b0, &rhs_b1, true)?;
        let mut tables_vec = Vec::with_capacity(batch_size);
        for slot_idx in 0..batch_size {
            let base = slot_idx * DIGITS_2BIT;
            let mut tbl = Words::new(Vec::with_capacity(4 * DIGITS_2BIT));
            for d in 0..DIGITS_2BIT {
                let b0 = lhs_b0[base + d];
                let b1 = rhs_b1[base + d];
                let p = prods[base + d];
                let e1 = sub_mp12(b0, p);
                let e2 = sub_mp12(b1, p);
                let e3 = p;
                let e0 = sub_mp12(1, add_mp12(add_mp12(e1, e2), e3));
                tbl.extend([e0, e1, e2, e3]);
            }
            tables_vec.push(tbl);
        }
        drop(lhs_b0);
        drop(rhs_b1);
        drop(prods);

        // Amortized active verification across all `batch_size` slots in a single check!
        self.verify_mul_tape_active()?;

        // Preallocate all online double-random masks + blinding triples across the batch:
        self.preallocated_double_random =
            self.gen_double_random(batch_size * (ONLINE_GATES + BLINDS))?;
        let blinds_vec = self.blinding_triples_batch(batch_size)?;
        let (all_rf, all_r2f) = std::mem::take(&mut self.preallocated_double_random);
        if all_rf.len() < batch_size * ONLINE_GATES || all_r2f.len() < batch_size * ONLINE_GATES {
            return Err("SampleG batch double-random shortfall".into());
        }

        let batch_digest = self.last_transcript;
        let mut out = Vec::with_capacity(batch_size);
        for (slot_idx, ((masks, tables), blind)) in masks_vec
            .into_iter()
            .zip(tables_vec)
            .zip(blinds_vec)
            .enumerate()
        {
            let start = slot_idx * ONLINE_GATES;
            let end = start + ONLINE_GATES;
            let double = (
                Words::new(all_rf[start..end].to_vec()),
                Words::new(all_r2f[start..end].to_vec()),
            );
            out.push(PreparedSampleG {
                epoch: self.epoch,
                node: self.my_id,
                degree_f: self.f,
                roster: self.signers.clone(),
                masks,
                tables,
                double,
                blind,
                digest: sample_g_batch_slot_digest(batch_digest, slot_idx),
            });
        }
        Ok(out)
    }

    pub(super) fn blinding_triples(&mut self) -> Result<Blind, String> {
        let mut v = self.blinding_triples_batch(1)?;
        v.pop().ok_or_else(|| "empty blinding triples".into())
    }

    fn blinding_triples_batch(&mut self, batch_size: usize) -> Result<Vec<Blind>, String> {
        let per_slot = MP12_ACTIVE_CHECK_LANES * FOLD_FAN_IN;
        let total = batch_size * per_slot;
        let x = self.gen_random_f(total)?;
        let y = self.gen_random_f(total)?;
        let z = self.mul_batch(&x, &y, false)?;
        let degrees = self.gen_random_f(batch_size * MP12_ACTIVE_CHECK_LANES)?;
        let mut out = Vec::with_capacity(batch_size);
        for s in 0..batch_size {
            let off = s * per_slot;
            let d_off = s * MP12_ACTIVE_CHECK_LANES;
            out.push((
                Words::new(x[off..off + per_slot].to_vec()),
                Words::new(y[off..off + per_slot].to_vec()),
                Words::new(z[off..off + per_slot].to_vec()),
                Words::new(degrees[d_off..d_off + MP12_ACTIVE_CHECK_LANES].to_vec()),
            ));
        }
        Ok(out)
    }

    /// Parallel prefix comparison of `c` (`15` 2-bit leaves) with `m` and of `c + Q` (`12` 2-bit leaves)
    /// with `m`, extracting borrows at 6-bit boundaries (`widths 6, 12, 18, 24` and `30`).
    pub(super) fn digit_borrows(
        &mut self,
        c: &[u32],
        tables: &[u32],
    ) -> Result<Vec<Words>, String> {
        let n = c.len();
        let mut lt = Vec::with_capacity(27);
        let mut eq = Vec::with_capacity(27);
        for (offset, len) in [(0, 15), (Q_MP12, 12)] {
            for j in 0..len {
                let mut e = Words::new(Vec::with_capacity(n));
                let mut l = Words::new(Vec::with_capacity(n));
                for (i, &a) in c.iter().enumerate() {
                    let (flag, greater) =
                        indicator_2bit(tables, j * n + i, (a + offset) >> (2 * j));
                    e.push(flag);
                    l.push(greater);
                }
                eq.push(e);
                lt.push(l);
            }
        }
        for stride in [1, 2, 4, 8] {
            let mut ops = Vec::new();
            if stride == 8 {
                // Final stride only needs `<` at the required 6-bit boundaries `>= 8`!
                for &j in &[8usize, 11, 14] {
                    ops.push((j, false));
                }
                for &j in &[8usize, 11] {
                    ops.push((15 + j, false));
                }
            } else {
                for (base, len) in [(0, 15), (15, 12)] {
                    for j in stride..len {
                        ops.push((base + j, false));
                        if j >= 2 * stride {
                            ops.push((base + j, true));
                        }
                    }
                }
            }
            let mut x = Words::new(Vec::with_capacity(n * ops.len()));
            let mut y = Words::new(Vec::with_capacity(n * ops.len()));
            for &(j, propagate) in &ops {
                x.extend_from_slice(&eq[j]);
                y.extend_from_slice(if propagate {
                    &eq[j - stride]
                } else {
                    &lt[j - stride]
                });
            }
            let prod = self.mul_batch(&x, &y, true)?;
            for ((j, propagate), row) in ops.into_iter().zip(prod.chunks_exact(n)) {
                if propagate {
                    eq[j].copy_from_slice(row);
                } else {
                    for (dst, &v) in lt[j].iter_mut().zip(row) {
                        *dst = add_mp12(*dst, v);
                    }
                }
            }
        }
        let take_slot = |v: &mut [Words], idx: usize| std::mem::take(&mut v[idx]);
        Ok(vec![
            take_slot(&mut lt, 2),
            take_slot(&mut lt, 5),
            take_slot(&mut lt, 8),
            take_slot(&mut lt, 11),
            take_slot(&mut lt, 15 + 2),
            take_slot(&mut lt, 15 + 5),
            take_slot(&mut lt, 15 + 8),
            take_slot(&mut lt, 15 + 11),
            take_slot(&mut lt, 14),
        ])
    }

    /// Evaluates `[ (d mod 4096) < (s mod 4096) ]` and `[ ((d + 1) mod 4096) == (s mod 4096) ]`
    /// simultaneously in 3 direct prefix rounds over the `6` precomputed 2-bit tables of `s_lo`.
    pub(super) fn rounding_flags(
        &mut self,
        d: &[u32],
        tables: &[u32],
    ) -> Result<Vec<Words>, String> {
        let n = d.len();
        let s_table = &tables[DIGITS_W_2BIT * 4..];
        let mut eq_d = Vec::with_capacity(6);
        let mut lt_d = Vec::with_capacity(6);
        let mut eq_n = Vec::with_capacity(6);
        for j in 0..6 {
            let mut ed = Words::new(Vec::with_capacity(n));
            let mut ld = Words::new(Vec::with_capacity(n));
            let mut en = Words::new(Vec::with_capacity(n));
            for (i, &v) in d.iter().enumerate() {
                let (fd, gd) = indicator_2bit(s_table, j * n + i, v >> (2 * j));
                let (fnx, _) = indicator_2bit(s_table, j * n + i, (v + 1) >> (2 * j));
                ed.push(fd);
                ld.push(gd);
                en.push(fnx);
            }
            eq_d.push(ed);
            lt_d.push(ld);
            eq_n.push(en);
        }

        for stride in [1usize, 2, 4] {
            let mut ops = Vec::new();
            if stride == 4 {
                ops.push((5usize, false));
            } else {
                for j in stride..6 {
                    ops.push((j, false));
                    if j >= 2 * stride {
                        ops.push((j, true));
                    }
                }
            }
            let eq_pairs = match stride {
                1 => 3usize, // (0,1), (2,3), (4,5) -> 3
                2 => 1usize, // (0,1) -> [e0123, e45]
                _ => 1usize, // (0,1) -> [e012345]
            };
            let mut x = Words::new(Vec::with_capacity(n * (ops.len() + eq_pairs)));
            let mut y = Words::new(Vec::with_capacity(n * (ops.len() + eq_pairs)));
            for &(j, propagate) in &ops {
                x.extend_from_slice(&eq_d[j]);
                y.extend_from_slice(if propagate {
                    &eq_d[j - stride]
                } else {
                    &lt_d[j - stride]
                });
            }
            for p in 0..eq_pairs {
                x.extend_from_slice(&eq_n[2 * p]);
                y.extend_from_slice(&eq_n[2 * p + 1]);
            }
            let prod = self.mul_batch(&x, &y, true)?;
            let mut chunks = prod.chunks_exact(n);
            for (j, propagate) in ops {
                let row = chunks.next().unwrap();
                if propagate {
                    eq_d[j].copy_from_slice(row);
                } else {
                    for (dst, &v) in lt_d[j].iter_mut().zip(row) {
                        *dst = add_mp12(*dst, v);
                    }
                }
            }
            let mut next_eq_n = Vec::with_capacity(eq_n.len().div_ceil(2));
            for _ in 0..eq_pairs {
                next_eq_n.push(Words::new(chunks.next().unwrap().to_vec()));
            }
            if stride == 2 {
                next_eq_n.push(eq_n.pop().unwrap());
            }
            eq_n = next_eq_n;
        }
        let lt_final = std::mem::take(&mut lt_d[5]);
        let eq_final = eq_n.pop().unwrap();
        Ok(vec![lt_final, eq_final])
    }
}

/// Prepare one volatile set over authenticated, confidential ordered links.
pub fn prepare_on_links(
    node: NodeId,
    epoch: u64,
    ids: &[NodeId],
    pair_seeds: BTreeMap<NodeId, [u8; 32]>,
    previous: [u8; 32],
    exchange: impl FnMut(
        u16,
        [u8; 32],
        Vec<(NodeId, Zeroizing<Vec<u8>>)>,
    ) -> Result<Vec<(NodeId, Zeroizing<Vec<u8>>)>, String>,
) -> Result<PreparedSampleG, String> {
    let mut batch =
        prepare_batch_on_links(node, epoch, ids, ids.len(), 1, pair_seeds, previous, exchange)?;
    batch
        .pop()
        .ok_or_else(|| "empty SampleG preparation".into())
}

/// Vectorized `batch_size`-slot subset-independent preparation across `ids` (`threshold <= ids.len() <= 64`)
/// at polynomial degree `f = (threshold - 1) / 2`. Any `threshold`-member subset of `ids` can consume
/// any returned [`PreparedSampleG`] slot.
#[allow(clippy::too_many_arguments)]
pub fn prepare_batch_on_links(
    node: NodeId,
    epoch: u64,
    ids: &[NodeId],
    threshold: usize,
    batch_size: usize,
    pair_seeds: BTreeMap<NodeId, [u8; 32]>,
    mut previous: [u8; 32],
    mut exchange: impl FnMut(
        u16,
        [u8; 32],
        Vec<(NodeId, Zeroizing<Vec<u8>>)>,
    ) -> Result<Vec<(NodeId, Zeroizing<Vec<u8>>)>, String>,
) -> Result<Vec<PreparedSampleG>, String> {
    if threshold < 3
        || threshold > crate::pq_vetkd::MAX_VETKD_THRESHOLD
        || ids.len() < threshold
        || canonicalize_prep_roster(ids)? != ids
    {
        return Err("invalid preparation roster or threshold".into());
    }
    let f = (threshold - 1) / 2;
    let initial = previous;
    let mut ctx = Mp12ActiveMpcContext::new(
        node,
        epoch,
        0,
        0,
        ids.to_vec(),
        f,
        pair_seeds,
        os_seeded_rng(),
        |round, public, mut private| {
            let mut packets = Vec::with_capacity(ids.len());
            for &id in ids {
                let mut part = Zeroizing::new(private.remove(&id).unwrap_or_default());
                let mut body = Zeroizing::new(Vec::with_capacity(4 + public.len() + part.len()));
                body.extend_from_slice(&(public.len() as u32).to_be_bytes());
                body.extend_from_slice(&public);
                body.extend_from_slice(&part);
                part.zeroize();
                packets.push((id, body));
            }
            let replies = exchange(round, previous, packets)?;
            if !replies.iter().map(|r| r.0).eq(ids.iter().copied()) {
                return Err("wrong SampleG preparation participants".into());
            }
            let mut h = Sha3_256::new();
            h.update(b"QTN-MP12-PREPARE-BROADCAST|");
            h.update(previous);
            h.update(round.to_be_bytes());
            let mut rows = Vec::with_capacity(ids.len());
            let mut sealed = BTreeMap::new();
            for (sender, body) in replies {
                let len = u32::from_be_bytes(
                    body.get(..4)
                        .ok_or("short preprocessing frame")?
                        .try_into()
                        .unwrap(),
                ) as usize;
                let row = body
                    .get(4..)
                    .and_then(|b| b.get(..len))
                    .ok_or("invalid preprocessing length")?;
                h.update(sender.to_be_bytes());
                h.update((len as u32).to_be_bytes());
                h.update(row);
                rows.push((sender, row.to_vec()));
                if body.len() > len + 4 {
                    sealed.insert(sender, body[4 + len..].to_vec());
                }
            }
            previous = h.finalize().into();
            Ok((rows, sealed, previous))
        },
    )?;
    ctx.last_transcript = initial;
    ctx.prepare_sample_g_batch(batch_size)
}
