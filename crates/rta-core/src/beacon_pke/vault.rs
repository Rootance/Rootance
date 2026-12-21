use super::*;

/// Persisted form of a [`BeaconMemberBatchVault`]: per-round packed `S || E` (`8,832 B`) and
/// share-tree proofs for the rounds not yet revealed. Callers encrypt it at rest.
#[derive(Cbor)]
struct BeaconMemberBatchVaultRepr {
    #[cbor(key = 1)]
    node_id: NodeId,
    #[cbor(key = 2)]
    batch_id: u64,
    #[cbor(key = 3)]
    start_round: u64,
    #[cbor(key = 4)]
    end_round: u64,
    #[cbor(key = 5)]
    share_root: ByteArray<32>,
    #[cbor(key = 6)]
    rounds: Vec<u64>,
    #[cbor(key = 7)]
    shares: Vec<ByteBuf>,
    #[cbor(key = 8)]
    proofs: Vec<BeaconMerkleProof>,
}

impl Drop for BeaconMemberBatchVaultRepr {
    fn drop(&mut self) {
        for b in self.shares.iter_mut() {
            b.as_mut_slice().zeroize();
        }
    }
}

impl Drop for BeaconMemberBatchVault {
    fn drop(&mut self) {
        for v in self.s_shares.values_mut() {
            for p in v.iter_mut() {
                p.zeroize();
            }
        }
        for v in self.e_shares.values_mut() {
            for p in v.iter_mut() {
                p.zeroize();
            }
        }
    }
}

impl BeaconMemberBatchVault {
    /// Root of this member's per-round share commitments (`manifest.member_share_roots[node_id]`).
    pub fn share_root(&self) -> [u8; 32] {
        self.share_root
    }

    /// Rounds whose shares are still held (not yet revealed or discarded).
    pub fn remaining_rounds(&self) -> impl Iterator<Item = u64> + '_ {
        self.s_shares.keys().copied()
    }

    /// Sums the shares every dealer sent to `node_id` (one `count * 8,832 B` buffer per dealer, in
    /// any order) into `(S_{r,i}, E_{r,i})` and commits to each round's share.
    pub fn aggregate(
        params: &BeaconBatchParams,
        node_id: NodeId,
        dealt: &[&[u8]],
    ) -> Result<Self, String> {
        let end_round = params.validate()?;
        if !params.members.contains(&node_id) {
            return Err("BEACON_MEMBER_NOT_IN_BATCH".into());
        }
        if dealt.len() != params.members.len() {
            return Err("BEACON_DEALINGS_INCOMPLETE".into());
        }
        let count = params.count as usize;
        let share_len = 2 * BEACON_PKE_VEC_PACKED_BYTES;
        let bound = dealt
            .first()
            .is_some_and(|d| d.len() == count * (share_len + BEACON_BIND_BYTES));
        let pad_len = if bound { BEACON_BIND_BYTES } else { 0 };
        if dealt
            .iter()
            .any(|d| d.len() != count * (share_len + pad_len))
        {
            return Err("INVALID_BEACON_DEALING_LEN".into());
        }
        let mut s_shares = BTreeMap::new();
        let mut e_shares = BTreeMap::new();
        let mut binding_pads = BTreeMap::new();
        let mut leaves = Vec::with_capacity(count);
        for off in 0..count {
            let round = params.start_round + off as u64;
            let mut s_sum = [Poly::ZERO; BEACON_PKE_K];
            let mut e_sum = [Poly::ZERO; BEACON_PKE_K];
            for d in dealt {
                let chunk = &d[off * share_len..(off + 1) * share_len];
                let mut s = unpack_vec_23(&chunk[..BEACON_PKE_VEC_PACKED_BYTES])?;
                let mut e = unpack_vec_23(&chunk[BEACON_PKE_VEC_PACKED_BYTES..])?;
                for k in 0..BEACON_PKE_K {
                    s_sum[k] = s_sum[k].add(&s[k]);
                    e_sum[k] = e_sum[k].add(&e[k]);
                    s[k].zeroize();
                    e[k].zeroize();
                }
            }
            let s_packed = zeroize::Zeroizing::new(pack_vec_23(&s_sum));
            let e_raw = zeroize::Zeroizing::new(pack_vec_23(&e_sum));
            let mut pad = zeroize::Zeroizing::new(vec![0u8; pad_len]);
            for d in dealt {
                let pos = count * share_len + off * pad_len;
                for (dst, src) in pad
                    .chunks_exact_mut(4)
                    .zip(d[pos..pos + pad_len].chunks_exact(4))
                {
                    let x = mod_q(i64::from(binding_word(dst)?) + i64::from(binding_word(src)?));
                    dst.copy_from_slice(&x.to_be_bytes());
                }
            }
            let mut e_packed = zeroize::Zeroizing::new(Vec::with_capacity(e_raw.len() + pad_len));
            e_packed.extend_from_slice(&e_raw);
            e_packed.extend_from_slice(&pad);
            binding_pads.insert(round, pad);
            let commitment =
                share_commitment(params.batch_id, round, node_id, &s_packed, &e_packed);
            leaves.push(merkle_leaf_hash(SHARE_TREE_DOMAIN, round, &commitment));
            s_shares.insert(round, s_sum);
            e_shares.insert(round, e_sum);
        }
        let (share_root, proofs) = build_merkle_tree(SHARE_TREE_DOMAIN, &leaves);
        let share_pk_proofs = proofs
            .into_iter()
            .enumerate()
            .map(|(i, p)| (params.start_round + i as u64, p))
            .collect();
        Ok(Self {
            node_id,
            batch_id: params.batch_id,
            start_round: params.start_round,
            end_round,
            share_root,
            s_shares,
            e_shares,
            binding_pads,
            share_pk_proofs,
        })
    }

    /// Canonical CBOR of the remaining shares (zeroized on drop; encrypt it at rest).
    pub fn to_bytes(&self) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
        let mut repr = BeaconMemberBatchVaultRepr {
            node_id: self.node_id,
            batch_id: self.batch_id,
            start_round: self.start_round,
            end_round: self.end_round,
            share_root: ByteArray::new(self.share_root),
            rounds: Vec::with_capacity(self.s_shares.len()),
            shares: Vec::with_capacity(self.s_shares.len()),
            proofs: Vec::with_capacity(self.s_shares.len()),
        };
        for (&round, s) in &self.s_shares {
            let e = self.e_shares.get(&round).ok_or("BEACON_VAULT_INCONSISTENT")?;
            let proof = self
                .share_pk_proofs
                .get(&round)
                .ok_or("BEACON_VAULT_INCONSISTENT")?;
            let s_packed = zeroize::Zeroizing::new(pack_vec_23(s));
            let e_packed = zeroize::Zeroizing::new(pack_vec_23(e));
            let pad = &self.binding_pads[&round];
            let mut buf = Vec::with_capacity(s_packed.len() + e_packed.len() + pad.len());
            buf.extend_from_slice(&s_packed);
            buf.extend_from_slice(&e_packed);
            buf.extend_from_slice(pad);
            repr.rounds.push(round);
            repr.shares.push(ByteBuf::from(buf));
            repr.proofs.push(proof.clone());
        }
        cbor2::to_canonical_vec(&repr)
            .map(zeroize::Zeroizing::new)
            .map_err(|e| format!("BEACON_VAULT_CBOR: {e}"))
    }

    /// Restores a vault from [`Self::to_bytes`], re-checking every share against `share_root`.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, String> {
        let repr: BeaconMemberBatchVaultRepr =
            cbor2::from_slice(raw).map_err(|e| format!("BEACON_VAULT_CBOR: {e}"))?;
        let count = repr.end_round.saturating_sub(repr.start_round);
        if repr.node_id == 0
            || repr.start_round == 0
            || count == 0
            || count > BEACON_PKE_MAX_BATCH_ROUNDS
            || repr.rounds.len() != repr.shares.len()
            || repr.rounds.len() != repr.proofs.len()
            || repr.rounds.windows(2).any(|w| w[0] >= w[1])
        {
            return Err("BEACON_VAULT_CORRUPT".into());
        }
        let mut s_shares = BTreeMap::new();
        let mut e_shares = BTreeMap::new();
        let mut binding_pads = BTreeMap::new();
        let mut share_pk_proofs = BTreeMap::new();
        for ((&round, buf), proof) in repr.rounds.iter().zip(&repr.shares).zip(&repr.proofs) {
            if round < repr.start_round
                || round >= repr.end_round
                || (buf.len() != PAIR_BYTES && buf.len() != PAIR_BYTES + BEACON_BIND_BYTES)
            {
                return Err("BEACON_VAULT_CORRUPT".into());
            }
            let (s_packed, e_packed) = buf.split_at(BEACON_PKE_VEC_PACKED_BYTES);
            let leaf = merkle_leaf_hash(
                SHARE_TREE_DOMAIN,
                round,
                &share_commitment(repr.batch_id, round, repr.node_id, s_packed, e_packed),
            );
            if !verify_merkle_proof(
                SHARE_TREE_DOMAIN,
                &repr.share_root,
                count,
                (round - repr.start_round) as u32,
                &leaf,
                proof,
            ) {
                return Err(format!("BEACON_VAULT_SHARE_COMMITMENT_MISMATCH: round {round}"));
            }
            s_shares.insert(round, unpack_vec_23(s_packed)?);
            e_shares.insert(
                round,
                unpack_vec_23(&e_packed[..BEACON_PKE_VEC_PACKED_BYTES])?,
            );
            binding_pads.insert(round, zeroize::Zeroizing::new(buf[PAIR_BYTES..].to_vec()));
            share_pk_proofs.insert(round, proof.clone());
        }
        Ok(Self {
            node_id: repr.node_id,
            batch_id: repr.batch_id,
            start_round: repr.start_round,
            end_round: repr.end_round,
            share_root: *repr.share_root,
            s_shares,
            e_shares,
            binding_pads,
            share_pk_proofs,
        })
    }

    pub fn reveal_round(
        &self,
        chain_id: &str,
        round: u64,
        auth_sk_seed: &[u8; 32],
    ) -> Result<BeaconRevealShare, String> {
        let s = self
            .s_shares
            .get(&round)
            .ok_or_else(|| format!("BEACON_SHARE_MISSING_ROUND: {round}"))?;
        let e = self
            .e_shares
            .get(&round)
            .ok_or_else(|| format!("BEACON_SHARE_MISSING_ROUND: {round}"))?;
        let proof = self
            .share_pk_proofs
            .get(&round)
            .ok_or_else(|| format!("BEACON_SHARE_PROOF_MISSING: {round}"))?
            .clone();
        let mut share = BeaconRevealShare {
            batch_id: self.batch_id,
            round,
            node_id: self.node_id,
            s_share_packed: ByteBuf::from(pack_vec_23(s)),
            e_share_packed: ByteBuf::from(pack_vec_23(e)),
            binding_pad: ByteBuf::from(self.binding_pads[&round].to_vec()),
            share_pk_proof: proof,
            auth_sig: ByteBuf::new(),
        };
        let digest = share.signing_digest(chain_id);
        let (_, sk) = ml_dsa_65::KG::keygen_from_seed(auth_sk_seed);
        let sig = sk
            .try_sign(&digest, b"QTN-BEACON-PKE-REVEAL-SIG-V1")
            .map_err(|_| "BEACON_REVEAL_SIGN_FAILED".to_string())?;
        share.auth_sig = ByteBuf::from(sig.to_vec());
        Ok(share)
    }

    pub fn discard_round(&mut self, round: u64) {
        self.binding_pads.remove(&round);
        if let Some(mut v) = self.s_shares.remove(&round) {
            for p in v.iter_mut() {
                p.zeroize();
            }
        }
        if let Some(mut v) = self.e_shares.remove(&round) {
            for p in v.iter_mut() {
                p.zeroize();
            }
        }
        self.share_pk_proofs.remove(&round);
    }

    /// Exports each held round as packed `(s_packed, e_packed, share_pk_proof)` (`2 * 4,416 B` +
    /// depth-`<=7` Merkle path) for per-round sharded encrypted storage (`Opt-2`).
    pub fn export_packed_rounds(
        &self,
    ) -> Result<Vec<(u64, zeroize::Zeroizing<Vec<u8>>, BeaconMerkleProof)>, String> {
        let mut out = Vec::with_capacity(self.s_shares.len());
        for (&round, s) in &self.s_shares {
            let e = self
                .e_shares
                .get(&round)
                .ok_or("BEACON_VAULT_INCONSISTENT")?;
            let proof = self
                .share_pk_proofs
                .get(&round)
                .ok_or("BEACON_VAULT_INCONSISTENT")?
                .clone();
            let sp = zeroize::Zeroizing::new(pack_vec_23(s));
            let ep = zeroize::Zeroizing::new(pack_vec_23(e));
            let pad = &self.binding_pads[&round];
            let mut buf =
                zeroize::Zeroizing::new(Vec::with_capacity(sp.len() + ep.len() + pad.len()));
            buf.extend_from_slice(&sp);
            buf.extend_from_slice(&ep);
            buf.extend_from_slice(pad);
            out.push((round, buf, proof));
        }
        Ok(out)
    }
}
