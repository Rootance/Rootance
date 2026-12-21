use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WirePoly(pub Vec<i32>);

impl From<&Poly> for WirePoly {
    fn from(p: &Poly) -> Self {
        Self(p.0.to_vec())
    }
}

impl WirePoly {
    pub fn try_to_poly(&self) -> Result<Poly, String> {
        if self.0.len() != 256 {
            return Err(format!(
                "invalid WirePoly length: expected 256, got {}",
                self.0.len()
            ));
        }
        if !self.0.iter().all(|&c| (0..Q).contains(&c)) {
            return Err("non-canonical WirePoly coeff outside [0, Q)".into());
        }
        let arr: [i32; 256] = self.0.as_slice().try_into().unwrap();
        Ok(Poly(arr))
    }
}

fn wire_arr_to_poly<const N: usize>(arr: &[WirePoly; N]) -> Result<[Poly; N], String> {
    let mut tmp = Vec::with_capacity(N);
    for wp in arr {
        tmp.push(wp.try_to_poly()?);
    }
    Ok(core::array::from_fn(|i| tmp[i]))
}

#[derive(Clone, Cbor)]
pub struct WireNonceShare {
    #[cbor(key = 1)]
    pub bundle_id: u64,
    #[cbor(key = 2)]
    pub y_shares: Vec<[WirePoly; L]>,
    #[cbor(key = 3)]
    pub y_salts: Vec<ByteArray<32>>,
}

impl From<&ReplicaNonceBundleShare> for WireNonceShare {
    fn from(s: &ReplicaNonceBundleShare) -> Self {
        Self {
            bundle_id: s.bundle_id,
            y_shares: s
                .y_shares
                .iter()
                .map(|arr| core::array::from_fn(|i| WirePoly::from(&arr[i])))
                .collect(),
            y_salts: s.y_salts.iter().copied().map(ByteArray::new).collect(),
        }
    }
}

impl WireNonceShare {
    pub fn try_into_native(self) -> Result<ReplicaNonceBundleShare, String> {
        if self.y_shares.is_empty() || self.y_shares.len() != self.y_salts.len() {
            return Err("mismatched or empty y_shares / y_salts length".into());
        }
        let mut y_shares = Vec::with_capacity(self.y_shares.len());
        for arr in &self.y_shares {
            y_shares.push(wire_arr_to_poly(arr)?);
        }
        let y_salts = self.y_salts.into_iter().map(ByteArray::into_array).collect();
        Ok(ReplicaNonceBundleShare {
            bundle_id: self.bundle_id,
            y_shares,
            y_salts,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct WirePublicBundle {
    #[cbor(key = 1)]
    pub bundle_id: u64,
    #[cbor(key = 2)]
    pub bundle_width: usize,
    #[cbor(key = 3)]
    pub slots_w1_encoded: Vec<ByteBuf>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nonce_poseidon_commitments: Vec<BTreeMap<NodeId, ByteArray<32>>>,
}

impl From<&PreSignatureBundlePublic> for WirePublicBundle {
    fn from(b: &PreSignatureBundlePublic) -> Self {
        Self {
            bundle_id: b.bundle_id,
            bundle_width: b.bundle_width,
            slots_w1_encoded: b
                .slots_w1_encoded
                .iter()
                .map(|a| ByteBuf::from(a.to_vec()))
                .collect(),
            nonce_poseidon_commitments: b
                .nonce_poseidon_commitments
                .iter()
                .map(|m| m.iter().map(|(&id, &c)| (id, ByteArray::new(c))).collect())
                .collect(),
        }
    }
}

impl WirePublicBundle {
    pub fn try_into_native(self) -> Result<PreSignatureBundlePublic, String> {
        if self.bundle_width == 0 || self.slots_w1_encoded.len() != self.bundle_width {
            return Err("WirePublicBundle bundle_width mismatch".into());
        }
        let mut slots_w1_encoded = Vec::with_capacity(self.bundle_width);
        let mut slots_w1_polys = Vec::with_capacity(self.bundle_width);
        for w in &self.slots_w1_encoded {
            let arr: [u8; W1_BYTES] = w
                .as_slice()
                .try_into()
                .map_err(|_| "invalid w1 slot length (expected 768 B)".to_string())?;
            slots_w1_polys.push(w1_decode(&arr));
            slots_w1_encoded.push(arr);
        }
        if !self.nonce_poseidon_commitments.is_empty()
            && self.nonce_poseidon_commitments.len() != self.bundle_width
        {
            return Err("WirePublicBundle nonce_poseidon_commitments length mismatch".into());
        }
        let nonce_poseidon_commitments = self
            .nonce_poseidon_commitments
            .into_iter()
            .map(|m| m.into_iter().map(|(id, c)| (id, c.into_array())).collect())
            .collect();
        Ok(PreSignatureBundlePublic {
            bundle_id: self.bundle_id,
            bundle_width: self.bundle_width,
            slots_w1_encoded,
            slots_w1_polys,
            nonce_poseidon_commitments,
        })
    }
}

fn sig_share_cose_aad(
    node_id: NodeId,
    bundle_id: u64,
    signer_set: &[NodeId],
    tbs_der: &[u8],
) -> Vec<u8> {
    let set_hash = signer_set_digest(signer_set);
    let tbs_hash: [u8; 32] = Sha3_256::digest(tbs_der).into();
    let mut aad = Vec::with_capacity(17 + 4 + 8 + 32 + 32);
    aad.extend_from_slice(b"QTN-SIG-SHARE-V1|");
    aad.extend_from_slice(&node_id.to_be_bytes());
    aad.extend_from_slice(&bundle_id.to_be_bytes());
    aad.extend_from_slice(&set_hash);
    aad.extend_from_slice(&tbs_hash);
    aad
}

fn slot_mask_cose_aad(
    node_id: NodeId,
    bundle_id: u64,
    slot_idx: usize,
    signer_set: &[NodeId],
) -> Vec<u8> {
    let set_hash = signer_set_digest(signer_set);
    let mut aad = Vec::with_capacity(17 + 4 + 8 + 8 + 32);
    aad.extend_from_slice(b"QTN-SLOT-MASK-V1|");
    aad.extend_from_slice(&node_id.to_be_bytes());
    aad.extend_from_slice(&bundle_id.to_be_bytes());
    aad.extend_from_slice(&(slot_idx as u64).to_be_bytes());
    aad.extend_from_slice(&set_hash);
    aad
}

/// Domain-separated SHA3-256 digest of one pre-signature slot's public `w1` encoding, as signed
/// into [`WireSigShareBundle::slots_w1_digest`] and checked by on-chain `OpenSigningDispute`.
pub fn slot_w1_digest(w1_encoded: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-SLOT-W1-DIGEST-V1|");
    h.update(w1_encoded);
    h.finalize().into()
}

/// Domain-separated SHA3-256 digest of one pre-signature slot's **offline** nonce-commitment
/// manifest `(bundle_id, slot_idx, w1_digest, sorted (node_id -> Y_i^(b,s)))`.
///
/// Every replica in the signing quorum computes and signs this digest from the offline nonce
/// preprocessing transcript (before `tbs_der` / challenge `c` is known). Requiring all `t`
/// signers' `WireSigShareBundle`s in `OpenSigningDispute` to agree on this digest prevents both:
/// - framing an honest signer by swapping `w1` or `Y_i`, AND
/// - a malicious signer who performs Pedersen-compensated tampering (`z_i' = y_i + c' s_i + delta`)
///   from choosing a forged online commitment `Y_i* = Poseidon2(y_i + delta)` to self-exonerate.
pub fn slot_nonce_manifest_digest(
    bundle_id: u64,
    slot_idx: u32,
    w1_encoded: &[u8],
    nonce_commitments: &BTreeMap<NodeId, ByteArray<32>>,
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-SLOT-NONCE-MANIFEST-V1|");
    h.update(bundle_id.to_be_bytes());
    h.update(slot_idx.to_be_bytes());
    h.update(slot_w1_digest(w1_encoded));
    h.update((nonce_commitments.len() as u64).to_be_bytes());
    for (&node_id, comm) in nonce_commitments {
        h.update(node_id.to_be_bytes());
        h.update(**comm);
    }
    h.finalize().into()
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct WireSigShareBundle {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub bundle_id: u64,
    #[cbor(key = 3)]
    pub masked_z_shares: Vec<[WirePoly; L]>,
    /// Mandatory RFC 9052 / RFC 9964 `COSE_Sign1` (`ML-DSA-65`) replica signature over
    /// [`Self::canonical_digest`] with external AAD binding `(node_id, bundle_id, signer_set, tbs)`.
    #[cbor(key = 5)]
    pub replica_cose_sign1: ByteBuf,
    /// [`slot_w1_digest`] of every slot's public `w1` this replica answered, so an on-chain
    /// `OpenSigningDispute` cannot substitute another challenge `c` for the signed shares.
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slots_w1_digest: Vec<ByteArray<32>>,
    /// This replica's own per-slot Poseidon2 nonce commitments `Y_i^(b,s)` (empty when the nonce
    /// preprocessor publishes none); `OpenSigningDispute` accepts only these commitments.
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slots_nonce_commitment: Vec<ByteArray<32>>,
    /// Per-slot [`slot_nonce_manifest_digest`] binding the **entire quorum's** offline nonce
    /// commitment map `{node_id -> Y_i^(b,s)}` + `w1_digest` (empty when no offline Poseidon2
    /// commitments were published). Cross-signed by every honest signer in `signer_set`, blocking
    /// online `Y_i* = Poseidon2(y_i + delta)` self-exoneration by a malicious signer.
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slots_nonce_manifest_digest: Vec<ByteArray<32>>,
}

impl WireSigShareBundle {
    /// Deterministic SHA3-256 digest of `(node_id, bundle_id, masked_z_shares,
    /// slots_w1_digest, slots_nonce_commitment, slots_nonce_manifest_digest)`.
    pub fn canonical_digest(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"QTN-WIRE-SIG-SHARE-DIGEST-V3|");
        h.update(self.node_id.to_be_bytes());
        h.update(self.bundle_id.to_be_bytes());
        h.update((self.masked_z_shares.len() as u64).to_be_bytes());
        for slot in &self.masked_z_shares {
            for poly in slot {
                h.update((poly.0.len() as u32).to_be_bytes());
                for &c in &poly.0 {
                    h.update(c.to_be_bytes());
                }
            }
        }
        h.update((self.slots_w1_digest.len() as u64).to_be_bytes());
        for d in &self.slots_w1_digest {
            h.update(**d);
        }
        h.update((self.slots_nonce_commitment.len() as u64).to_be_bytes());
        for c in &self.slots_nonce_commitment {
            h.update(**c);
        }
        h.update((self.slots_nonce_manifest_digest.len() as u64).to_be_bytes());
        for m in &self.slots_nonce_manifest_digest {
            h.update(**m);
        }
        h.finalize().into()
    }

    /// Encodes `b` and signs its canonical digest with the replica's `ML-DSA-65` identity key.
    pub fn from_signed(
        b: &ThresholdSigShareBundle,
        signer_set: &[NodeId],
        tbs_der: &[u8],
        slots_w1_encoded: &[[u8; W1_BYTES]],
        slots_nonce_commitment: &[[u8; 32]],
        slots_nonce_manifest_digest: &[[u8; 32]],
        replica_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
    ) -> Result<Self, String> {
        let mut wire = Self {
            node_id: b.node_id,
            bundle_id: b.bundle_id,
            masked_z_shares: b
                .masked_z_shares
                .iter()
                .map(|arr| core::array::from_fn(|i| WirePoly::from(&arr[i])))
                .collect(),
            replica_cose_sign1: ByteBuf::new(),
            slots_w1_digest: slots_w1_encoded
                .iter()
                .map(|w1| ByteArray::new(slot_w1_digest(w1)))
                .collect(),
            slots_nonce_commitment: slots_nonce_commitment
                .iter()
                .map(|c| ByteArray::new(*c))
                .collect(),
            slots_nonce_manifest_digest: slots_nonce_manifest_digest
                .iter()
                .map(|m| ByteArray::new(*m))
                .collect(),
        };
        let digest = wire.canonical_digest();
        let aad = sig_share_cose_aad(b.node_id, b.bundle_id, signer_set, tbs_der);
        let kid = format!("qtn-replica-{}", b.node_id);
        let signer = MlDsa65CoseSigner {
            kid: kid.as_bytes(),
            ctx: THRESHOLD_SIG_SHARE_COSE_CTX,
            sk_bytes: replica_sk_bytes,
        };
        let mut msg = Sign1Message::new(Some(digest.to_vec()));
        let sig_bytes = msg
            .sign_and_encode(&signer, Some(&aad))
            .map_err(|e| format!("replica sig-share COSE_Sign1 encode failed: {}", e))?;
        wire.replica_cose_sign1 = ByteBuf::from(sig_bytes);
        Ok(wire)
    }

    /// Verifies the replica's `COSE_Sign1` signature against `replica_pk_bytes` and context bindings.
    pub fn verify_signature(
        &self,
        expected_id: NodeId,
        expected_bundle_id: u64,
        signer_set: &[NodeId],
        tbs_der: &[u8],
        replica_pk_bytes: &[u8; PK_BYTES],
    ) -> Result<(), String> {
        if self.node_id != expected_id {
            return Err(format!(
                "REPLICA_SIG_SHARE_AUTH_REJECTED: node_id {} != expected {}",
                self.node_id, expected_id
            ));
        }
        if self.bundle_id != expected_bundle_id {
            return Err(format!(
                "REPLICA_SIG_SHARE_AUTH_REJECTED: bundle_id {} != expected {}",
                self.bundle_id, expected_bundle_id
            ));
        }
        if self.replica_cose_sign1.is_empty() {
            return Err(format!(
                "REPLICA_SIG_SHARE_AUTH_REJECTED: missing COSE_Sign1 signature from replica #{}",
                expected_id
            ));
        }
        let aad = sig_share_cose_aad(expected_id, expected_bundle_id, signer_set, tbs_der);
        let verifier = MlDsa65CoseVerifier {
            ctx: THRESHOLD_SIG_SHARE_COSE_CTX,
            pk_bytes: replica_pk_bytes,
        };
        let verified =
            Sign1Message::verify_and_decode(&verifier, &self.replica_cose_sign1, Some(&aad))
                .map_err(|e| {
                    format!(
                        "REPLICA_SIG_SHARE_AUTH_REJECTED: replica #{} COSE_Sign1 invalid: {}",
                        expected_id, e
                    )
                })?;
        let payload = verified.payload.ok_or_else(|| {
            "REPLICA_SIG_SHARE_AUTH_REJECTED: missing COSE_Sign1 digest payload".to_string()
        })?;
        let expected_digest = self.canonical_digest();
        if payload.as_slice() != expected_digest.as_slice() {
            return Err(format!(
                "REPLICA_SIG_SHARE_AUTH_REJECTED: replica #{} share digest mismatch",
                expected_id
            ));
        }
        Ok(())
    }

    /// Verifies the replica's `COSE_Sign1` signature and converts into a native [`ThresholdSigShareBundle`].
    pub fn verify_and_into_native(
        self,
        expected_id: NodeId,
        expected_bundle_id: u64,
        signer_set: &[NodeId],
        tbs_der: &[u8],
        replica_pk_bytes: &[u8; PK_BYTES],
    ) -> Result<ThresholdSigShareBundle, String> {
        self.verify_signature(
            expected_id,
            expected_bundle_id,
            signer_set,
            tbs_der,
            replica_pk_bytes,
        )?;
        self.try_into_native()
    }

    pub fn try_into_native(self) -> Result<ThresholdSigShareBundle, String> {
        let mut masked_z_shares = Vec::with_capacity(self.masked_z_shares.len());
        for arr in &self.masked_z_shares {
            masked_z_shares.push(wire_arr_to_poly(arr)?);
        }
        Ok(ThresholdSigShareBundle {
            node_id: self.node_id,
            bundle_id: self.bundle_id,
            masked_z_shares,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct WireSlotMaskOpening {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub bundle_id: u64,
    #[cbor(key = 3)]
    pub slot_idx: usize,
    #[cbor(key = 4)]
    pub mask_z: [WirePoly; L],
    /// Mandatory RFC 9052 / RFC 9964 `COSE_Sign1` (`ML-DSA-65`) replica signature over
    /// [`Self::canonical_digest`] with external AAD binding `(node_id, bundle_id, slot_idx, signer_set)`.
    #[cbor(key = 6)]
    pub replica_cose_sign1: ByteBuf,
}

impl WireSlotMaskOpening {
    /// Deterministic SHA3-256 digest of `(node_id, bundle_id, slot_idx, mask_z)`.
    pub fn canonical_digest(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"QTN-WIRE-SLOT-MASK-DIGEST-V3|");
        h.update(self.node_id.to_be_bytes());
        h.update(self.bundle_id.to_be_bytes());
        h.update((self.slot_idx as u64).to_be_bytes());
        for poly in &self.mask_z {
            h.update((poly.0.len() as u32).to_be_bytes());
            for &c in &poly.0 {
                h.update(c.to_be_bytes());
            }
        }
        h.finalize().into()
    }

    /// Encodes `opening` and signs its canonical digest with the replica's `ML-DSA-65` identity key.
    pub fn from_signed(
        opening: &SlotMaskOpening,
        signer_set: &[NodeId],
        replica_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
    ) -> Result<Self, String> {
        let mut wire = Self {
            node_id: opening.node_id,
            bundle_id: opening.bundle_id,
            slot_idx: opening.slot_idx,
            mask_z: core::array::from_fn(|i| WirePoly::from(&opening.mask_z[i])),
            replica_cose_sign1: ByteBuf::new(),
        };
        let digest = wire.canonical_digest();
        let aad = slot_mask_cose_aad(
            opening.node_id,
            opening.bundle_id,
            opening.slot_idx,
            signer_set,
        );
        let kid = format!("qtn-replica-{}", opening.node_id);
        let signer = MlDsa65CoseSigner {
            kid: kid.as_bytes(),
            ctx: DISPUTED_SLOT_MASK_COSE_CTX,
            sk_bytes: replica_sk_bytes,
        };
        let mut msg = Sign1Message::new(Some(digest.to_vec()));
        let sig_bytes = msg
            .sign_and_encode(&signer, Some(&aad))
            .map_err(|e| format!("replica slot-mask COSE_Sign1 encode failed: {}", e))?;
        wire.replica_cose_sign1 = ByteBuf::from(sig_bytes);
        Ok(wire)
    }

    /// Verifies the replica's `COSE_Sign1` signature and converts into a native [`SlotMaskOpening`].
    pub fn verify_and_into_native(
        self,
        expected_id: NodeId,
        expected_bundle_id: u64,
        expected_slot_idx: usize,
        signer_set: &[NodeId],
        replica_pk_bytes: &[u8; PK_BYTES],
    ) -> Result<SlotMaskOpening, String> {
        if self.node_id != expected_id
            || self.bundle_id != expected_bundle_id
            || self.slot_idx != expected_slot_idx
        {
            return Err("REPLICA_SLOT_MASK_AUTH_REJECTED: opening header mismatch".into());
        }
        if self.replica_cose_sign1.is_empty() {
            return Err(format!(
                "REPLICA_SLOT_MASK_AUTH_REJECTED: missing COSE_Sign1 signature from replica #{}",
                expected_id
            ));
        }
        let aad = slot_mask_cose_aad(expected_id, expected_bundle_id, expected_slot_idx, signer_set);
        let verifier = MlDsa65CoseVerifier {
            ctx: DISPUTED_SLOT_MASK_COSE_CTX,
            pk_bytes: replica_pk_bytes,
        };
        let verified =
            Sign1Message::verify_and_decode(&verifier, &self.replica_cose_sign1, Some(&aad))
                .map_err(|e| {
                    format!(
                        "REPLICA_SLOT_MASK_AUTH_REJECTED: replica #{} COSE_Sign1 invalid: {}",
                        expected_id, e
                    )
                })?;
        let payload = verified.payload.ok_or_else(|| {
            "REPLICA_SLOT_MASK_AUTH_REJECTED: missing COSE_Sign1 digest payload".to_string()
        })?;
        let expected_digest = self.canonical_digest();
        if payload.as_slice() != expected_digest.as_slice() {
            return Err(format!(
                "REPLICA_SLOT_MASK_AUTH_REJECTED: replica #{} mask digest mismatch",
                expected_id
            ));
        }
        self.try_into_native()
    }

    pub fn try_into_native(self) -> Result<SlotMaskOpening, String> {
        Ok(SlotMaskOpening {
            node_id: self.node_id,
            bundle_id: self.bundle_id,
            slot_idx: self.slot_idx,
            mask_z: wire_arr_to_poly(&self.mask_z)?,
        })
    }
}

fn pairwise_mask_cose_aad(
    node_id: NodeId,
    bundle_id: u64,
    slot_idx: u32,
    signer_set: &[NodeId],
) -> Vec<u8> {
    let set_hash = signer_set_digest(signer_set);
    let mut aad = Vec::with_capacity(21 + 4 + 8 + 4 + 32);
    aad.extend_from_slice(b"QTN-PAIRWISE-MASK-V1|");
    aad.extend_from_slice(&node_id.to_be_bytes());
    aad.extend_from_slice(&bundle_id.to_be_bytes());
    aad.extend_from_slice(&slot_idx.to_be_bytes());
    aad.extend_from_slice(&set_hash);
    aad
}

/// Non-repudiable `COSE_Sign1`-signed per-peer pairwise mask opening for a single disputed
/// `(bundle_id, slot_idx)`.
///
/// Reveals ONLY the single-slot pairwise terms `m_{i,j}^{(b,s)}` (`peer_id -> [Poly; L]`) —
/// NEVER long-term pairwise PRF seeds. Allows peers to cross-check `m_{i,j} + m_{j,i} == 0`
/// and escalate any discrepancy to an unambiguous on-chain `PairwiseMaskForgery` fraud proof.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct WirePairwiseMaskOpening {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub bundle_id: u64,
    #[cbor(key = 3)]
    pub slot_idx: u32,
    /// Per-peer pairwise `z` mask terms (`peer_id -> [WirePoly; L]`, for every `peer != node_id`).
    #[cbor(key = 4)]
    pub pairwise_z: BTreeMap<NodeId, [WirePoly; L]>,
    /// Mandatory RFC 9052 / RFC 9964 `COSE_Sign1` (`ML-DSA-65`) replica signature.
    #[cbor(key = 5)]
    pub replica_cose_sign1: ByteBuf,
}

impl WirePairwiseMaskOpening {
    /// Deterministic SHA3-256 digest of `(node_id, bundle_id, slot_idx, pairwise_z)`.
    pub fn canonical_digest(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"QTN-WIRE-PAIRWISE-MASK-DIGEST-V1|");
        h.update(self.node_id.to_be_bytes());
        h.update(self.bundle_id.to_be_bytes());
        h.update(self.slot_idx.to_be_bytes());
        h.update((self.pairwise_z.len() as u64).to_be_bytes());
        for (peer_id, vec) in &self.pairwise_z {
            h.update(peer_id.to_be_bytes());
            for poly in vec {
                h.update((poly.0.len() as u32).to_be_bytes());
                for &c in &poly.0 {
                    h.update(c.to_be_bytes());
                }
            }
        }
        h.finalize().into()
    }

    /// Builds and `COSE_Sign1`-signs `node_id`'s per-peer mask opening for `(bundle_id, slot_idx)`.
    pub fn from_signed(
        node_id: NodeId,
        bundle_id: u64,
        slot_idx: u32,
        signer_set: &[NodeId],
        pairwise_z_native: &BTreeMap<NodeId, [Poly; L]>,
        replica_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
    ) -> Result<Self, String> {
        let pairwise_z = pairwise_z_native
            .iter()
            .map(|(&peer, arr)| (peer, core::array::from_fn(|i| WirePoly::from(&arr[i]))))
            .collect();
        let mut wire = Self {
            node_id,
            bundle_id,
            slot_idx,
            pairwise_z,
            replica_cose_sign1: ByteBuf::new(),
        };
        let digest = wire.canonical_digest();
        let aad = pairwise_mask_cose_aad(node_id, bundle_id, slot_idx, signer_set);
        let kid = format!("qtn-replica-{}", node_id);
        let signer = MlDsa65CoseSigner {
            kid: kid.as_bytes(),
            ctx: PAIRWISE_SLOT_MASK_COSE_CTX,
            sk_bytes: replica_sk_bytes,
        };
        let mut msg = Sign1Message::new(Some(digest.to_vec()));
        let sig_bytes = msg
            .sign_and_encode(&signer, Some(&aad))
            .map_err(|e| format!("replica pairwise-mask COSE_Sign1 encode failed: {}", e))?;
        wire.replica_cose_sign1 = ByteBuf::from(sig_bytes);
        Ok(wire)
    }

    /// Verifies the `COSE_Sign1` signature and checks that `pairwise_z` contains canonical
    /// polynomials for every `peer != expected_id` in `signer_set`.
    pub fn verify_signature(
        &self,
        expected_id: NodeId,
        expected_bundle_id: u64,
        expected_slot_idx: u32,
        signer_set: &[NodeId],
        replica_pk_bytes: &[u8; PK_BYTES],
    ) -> Result<(), String> {
        if self.node_id != expected_id
            || self.bundle_id != expected_bundle_id
            || self.slot_idx != expected_slot_idx
        {
            return Err("REPLICA_PAIRWISE_MASK_AUTH_REJECTED: header mismatch".into());
        }
        if self.replica_cose_sign1.is_empty() {
            return Err(format!(
                "REPLICA_PAIRWISE_MASK_AUTH_REJECTED: missing COSE_Sign1 signature from replica #{}",
                expected_id
            ));
        }
        let expected_peers: BTreeSet<NodeId> = signer_set
            .iter()
            .copied()
            .filter(|&id| id != expected_id)
            .collect();
        if self.pairwise_z.len() != expected_peers.len() {
            return Err(format!(
                "REPLICA_PAIRWISE_MASK_AUTH_REJECTED: expected {} peer masks, got {}",
                expected_peers.len(),
                self.pairwise_z.len()
            ));
        }
        for peer in &expected_peers {
            let Some(vec) = self.pairwise_z.get(peer) else {
                return Err(format!(
                    "REPLICA_PAIRWISE_MASK_AUTH_REJECTED: missing peer #{} mask",
                    peer
                ));
            };
            let _ = wire_arr_to_poly(vec)?;
        }
        let aad =
            pairwise_mask_cose_aad(expected_id, expected_bundle_id, expected_slot_idx, signer_set);
        let verifier = MlDsa65CoseVerifier {
            ctx: PAIRWISE_SLOT_MASK_COSE_CTX,
            pk_bytes: replica_pk_bytes,
        };
        let verified =
            Sign1Message::verify_and_decode(&verifier, &self.replica_cose_sign1, Some(&aad))
                .map_err(|e| {
                    format!(
                        "REPLICA_PAIRWISE_MASK_AUTH_REJECTED: replica #{} COSE_Sign1 invalid: {}",
                        expected_id, e
                    )
                })?;
        let payload = verified.payload.ok_or_else(|| {
            "REPLICA_PAIRWISE_MASK_AUTH_REJECTED: missing COSE_Sign1 digest payload".to_string()
        })?;
        let expected_digest = self.canonical_digest();
        if payload.as_slice() != expected_digest.as_slice() {
            return Err(format!(
                "REPLICA_PAIRWISE_MASK_AUTH_REJECTED: replica #{} digest mismatch",
                expected_id
            ));
        }
        Ok(())
    }

    /// Sums all per-peer `pairwise_z` vectors mod `q` into `node_id`'s total slot mask `mask_z`.
    pub fn sum_mask_z(&self) -> Result<[Poly; L], String> {
        let mut acc = [Poly::ZERO; L];
        for vec in self.pairwise_z.values() {
            let native = wire_arr_to_poly(vec)?;
            for i in 0..L {
                acc[i] = acc[i].add(&native[i]);
            }
        }
        Ok(acc)
    }

    /// Extracts one peer's native pairwise `z` mask polynomial vector.
    pub fn peer_mask_z(&self, peer_id: NodeId) -> Result<[Poly; L], String> {
        let vec = self
            .pairwise_z
            .get(&peer_id)
            .ok_or_else(|| format!("missing pairwise mask for peer #{}", peer_id))?;
        wire_arr_to_poly(vec)
    }
}
