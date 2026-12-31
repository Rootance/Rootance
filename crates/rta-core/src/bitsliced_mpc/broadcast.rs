use super::*;

impl<'a, FExchange: BitslicedMpcExchange> MaliciousBitslicedMpcEngine<'a, FExchange> {
    pub async fn broadcast_vec_async(&mut self, my_bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        let make_tagged_vec = |slice: &[u8]| -> Vec<u8> {
            let mut v = Vec::with_capacity(slice.len() + 16);
            v.extend_from_slice(slice);
            v
        };
        let max_bcast_chunk = self.max_bcast_bytes();
        if my_bytes.len() <= max_bcast_chunk {
            let out: BTreeMap<NodeId, Vec<u8>> = self
                .roster
                .iter()
                .map(|&id| (id, make_tagged_vec(my_bytes)))
                .collect();
            let phase = self.next_phase();
            let in_map = self.exchange_fn.exchange_round(phase, out).await?;
            let mut ordered = Vec::with_capacity(self.roster.len());
            for &id in self.roster.iter() {
                let b = in_map.get(&id).ok_or("MISSING_PEER_BROADCAST")?;
                if b.len() != my_bytes.len() {
                    return Err("MISMATCHED_BROADCAST_WIRE_LEN".into());
                }
                ordered.push(b.to_vec());
            }
            return Ok(ordered);
        }
        let mut ordered: Vec<Vec<u8>> = (0..self.roster.len())
            .map(|_| Vec::with_capacity(my_bytes.len()))
            .collect();
        for chunk in my_bytes.chunks(max_bcast_chunk) {
            let out: BTreeMap<NodeId, Vec<u8>> = self
                .roster
                .iter()
                .map(|&id| (id, chunk.to_vec()))
                .collect();
            let phase = self.next_phase();
            let in_map = self.exchange_fn.exchange_round(phase, out).await?;
            for (idx, &id) in self.roster.iter().enumerate() {
                let b = in_map.get(&id).ok_or("MISSING_PEER_BROADCAST")?;
                if b.len() != chunk.len() {
                    return Err("MISMATCHED_BROADCAST_WIRE_LEN".into());
                }
                ordered[idx].extend_from_slice(b);
            }
        }
        Ok(ordered)
    }

    /// Broadcasts `my_core_bytes` from core parties `0..m_core` (empty slice from non-core parties)
    /// to ALL `roster` members.
    pub(super) async fn broadcast_core_to_all_async(
        &mut self,
        core_byte_len: usize,
        my_core_bytes: &[u8],
    ) -> Result<Vec<Vec<u8>>, String> {
        let max_bcast_chunk = self.max_bcast_bytes();
        if core_byte_len <= max_bcast_chunk {
            let payload = if self.is_core() {
                debug_assert_eq!(my_core_bytes.len(), core_byte_len);
                my_core_bytes
            } else {
                &[]
            };
            let out: BTreeMap<NodeId, Vec<u8>> = self
                .roster
                .iter()
                .map(|&id| {
                    let mut v = Vec::with_capacity(payload.len() + 16);
                    v.extend_from_slice(payload);
                    (id, v)
                })
                .collect();
            let phase = self.next_phase();
            let in_map = self.exchange_fn.exchange_round(phase, out).await?;
            let mut core_rows = Vec::with_capacity(self.m_core);
            for (p_idx, &id) in self.roster.iter().enumerate() {
                let b = in_map.get(&id).ok_or("MISSING_CORE_BROADCAST")?;
                let expected = if p_idx < self.m_core { core_byte_len } else { 0 };
                if b.len() != expected {
                    return Err("MISMATCHED_CORE_BROADCAST_LEN".into());
                }
                if p_idx < self.m_core {
                    core_rows.push(b.to_vec());
                }
            }
            return Ok(core_rows);
        }
        let mut core_rows: Vec<Vec<u8>> = (0..self.m_core)
            .map(|_| Vec::with_capacity(core_byte_len))
            .collect();
        let mut off = 0usize;
        while off < core_byte_len {
            let clen = (core_byte_len - off).min(max_bcast_chunk);
            let payload = if self.is_core() {
                &my_core_bytes[off..off + clen]
            } else {
                &[]
            };
            let out: BTreeMap<NodeId, Vec<u8>> = self
                .roster
                .iter()
                .map(|&id| {
                    let mut v = Vec::with_capacity(payload.len() + 16);
                    v.extend_from_slice(payload);
                    (id, v)
                })
                .collect();
            let phase = self.next_phase();
            let in_map = self.exchange_fn.exchange_round(phase, out).await?;
            for (p_idx, &id) in self.roster.iter().enumerate() {
                let b = in_map.get(&id).ok_or("MISSING_CORE_BROADCAST")?;
                let expected = if p_idx < self.m_core { clen } else { 0 };
                if b.len() != expected {
                    return Err("MISMATCHED_CORE_BROADCAST_LEN".into());
                }
                if p_idx < self.m_core {
                    core_rows[p_idx].extend_from_slice(b);
                }
            }
            off += clen;
        }
        Ok(core_rows)
    }

    /// 1-round consistent echo verification (`R2-TS-04`): every participant hashes the exact
    /// ordered rows it received from the preceding broadcast and broadcasts that 32-byte digest.
    /// If any malicious sender equivocated different payloads to different honest participants,
    /// their echo digests disagree and all honest parties abort consistently.
    pub(super) async fn verify_broadcast_echo_async(
        &mut self,
        domain_tag: &[u8],
        rows: &[Vec<u8>],
    ) -> Result<(), String> {
        let mut h = Sha3_256::new();
        h.update(b"RTA-MPC-BCAST-ECHO-V4|");
        h.update(domain_tag);
        h.update((rows.len() as u32).to_be_bytes());
        for (idx, row) in rows.iter().enumerate() {
            h.update((idx as u32).to_be_bytes());
            h.update((row.len() as u64).to_be_bytes());
            h.update(row);
        }
        let my_digest: [u8; 32] = h.finalize().into();
        let echoes = self.broadcast_vec_async(&my_digest).await?;
        if echoes.iter().any(|e| e.as_slice() != my_digest.as_slice()) {
            return Err("MPC_ECHO_EQUIVOCATION_DETECTED".into());
        }
        Ok(())
    }

    /// 2-round commit-and-reveal public coin with echo-consistency check across all `roster`
    /// members (`0` rushing bias, `R2-TS-04`).
    pub(super) async fn sample_commit_and_open_coin_async(
        &mut self,
        domain_tag: &[u8],
        context: &[u8],
    ) -> Result<ChaCha20Rng, String> {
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
        let commits = self.broadcast_vec_async(&my_com).await?;
        self.verify_broadcast_echo_async(domain_tag, &commits).await?;
        let reveals = self.broadcast_vec_async(&my_seed).await?;
        self.verify_broadcast_echo_async(domain_tag, &reveals).await?;

        let mut joint = Sha3_256::new();
        joint.update(b"RTA-DZK-COIN-OUT-V4|");
        joint.update(domain_tag);
        joint.update(context);
        for (p_idx, rev) in reveals.iter().enumerate() {
            let expected = commit_of(self.roster[p_idx], rev);
            if expected.as_slice() != commits[p_idx].as_slice() {
                return Err("DZK_COIN_COMMITMENT_MISMATCH".into());
            }
            joint.update(rev);
        }
        Ok(ChaCha20Rng::from_seed(joint.finalize().into()))
    }

    pub(super) async fn open_degree_f_gf128_count_async(
        &mut self,
        count: usize,
        my_shares: &[u128],
    ) -> Result<Vec<u128>, String> {
        let mut my_bytes = Vec::with_capacity(if self.is_core() { 16 * count } else { 0 });
        if self.is_core() {
            for &v in my_shares {
                my_bytes.extend_from_slice(&v.to_le_bytes());
            }
        }
        let rows = self.broadcast_core_to_all_async(16 * count, &my_bytes).await?;
        my_bytes.zeroize();
        self.verify_broadcast_echo_async(b"OPEN-DEG-F-GF128", &rows).await?;

        let mut parsed = vec![vec![0u128; count]; self.m_core];
        for (p, r) in rows.iter().enumerate() {
            for (i, chunk) in r.chunks_exact(16).enumerate() {
                parsed[p][i] = u128::from_le_bytes(chunk.try_into().unwrap());
            }
        }

        let need = self.f + 1;
        for (k, w_row) in &self.check_f_gf128 {
            for i in 0..count {
                let mut acc = 0u128;
                for p in 0..need {
                    acc ^= gf2_128_mul(w_row[p], parsed[p][i]);
                }
                if acc != parsed[*k][i] {
                    return Err(format!("DZK_GF128_DEGREE_F_RS_CHECK_FAILED_AT_PARTY_{k}"));
                }
            }
        }
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let mut acc = 0u128;
            for p in 0..need {
                acc ^= gf2_128_mul(self.rec_f_gf128[p], parsed[p][i]);
            }
            out.push(acc);
        }
        parsed.iter_mut().for_each(|r| r.zeroize());
        Ok(out)
    }
}

impl<'a, FExchange> MaliciousBitslicedMpcEngine<'a, FExchange>
where
    FExchange:
        FnMut(u8, BTreeMap<NodeId, Vec<u8>>) -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>,
{
    pub fn broadcast_vec(&mut self, my_bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        poll_ready_mpc_future(self.broadcast_vec_async(my_bytes))
    }

    #[cfg(test)]
    pub(super) fn verify_broadcast_echo(
        &mut self,
        domain_tag: &[u8],
        rows: &[Vec<u8>],
    ) -> Result<(), String> {
        poll_ready_mpc_future(self.verify_broadcast_echo_async(domain_tag, rows))
    }
}
