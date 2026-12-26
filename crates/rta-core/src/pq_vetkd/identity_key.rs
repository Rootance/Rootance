use super::*;

/// Packs `sk_signed ∈ R^{42}` (`|coeff| <= VETKD_BETA_SK = 480,000`) into exact 20-bit
/// offset-binary form (`u = (coeff + VETKD_BETA_SK) as u32 ∈ [0, 960,000] < 2^20`, `26,880 B`).
pub fn pack_sk_signed_20bit(
    sk_signed: &[[i32; MP12_N]; VETKD_SK_POLYS_MP12],
) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(VETKD_PACKED_SK_20BIT_BYTES);
    let mut bit_buf = 0u64;
    let mut bit_len = 0u32;
    for poly in sk_signed.iter() {
        for &coeff in poly.iter() {
            if coeff < -VETKD_BETA_SK || coeff > VETKD_BETA_SK {
                return Err("VETKD_SK_NORM_EXCEEDED".into());
            }
            let u = (coeff + VETKD_BETA_SK) as u64;
            bit_buf |= (u & 0x0F_FFFF) << bit_len;
            bit_len += 20;
            while bit_len >= 8 {
                out.push((bit_buf & 0xFF) as u8);
                bit_buf >>= 8;
                bit_len -= 8;
            }
        }
    }
    debug_assert_eq!(bit_len, 0);
    debug_assert_eq!(out.len(), VETKD_PACKED_SK_20BIT_BYTES);
    Ok(out)
}

pub fn pack_sk_signed_22bit(
    sk_signed: &[[i32; MP12_N]; VETKD_SK_POLYS_MP12],
) -> Result<Vec<u8>, String> {
    pack_sk_signed_20bit(sk_signed)
}

/// Unpacks a `26,880`-byte 20-bit offset-binary buffer into `sk_signed ∈ R^{42}`, enforcing
/// `|coeff| <= VETKD_BETA_SK`.
pub fn unpack_sk_signed_20bit(
    packed: &[u8],
) -> Result<Box<[[i32; MP12_N]; VETKD_SK_POLYS_MP12]>, String> {
    if packed.len() != VETKD_PACKED_SK_20BIT_BYTES {
        return Err(format!(
            "INVALID_PACKED_SK_20BIT_LEN: expected {VETKD_PACKED_SK_20BIT_BYTES}, got {}",
            packed.len()
        ));
    }
    let mut sk_signed: Box<[[i32; MP12_N]; VETKD_SK_POLYS_MP12]> = box_array([0i32; MP12_N]);
    let mut bit_buf = 0u64;
    let mut bit_len = 0u32;
    let mut byte_idx = 0usize;
    let max_u = (2 * VETKD_BETA_SK) as u32;
    for k in 0..VETKD_SK_POLYS_MP12 {
        for m in 0..MP12_N {
            while bit_len < 20 {
                bit_buf |= (packed[byte_idx] as u64) << bit_len;
                bit_len += 8;
                byte_idx += 1;
            }
            let u = (bit_buf & 0x0F_FFFF) as u32;
            bit_buf >>= 20;
            bit_len -= 20;
            if u > max_u {
                sk_signed.zeroize();
                return Err("VETKD_PACKED_SK_20BIT_COEFF_OUT_OF_RANGE".into());
            }
            sk_signed[k][m] = (u as i32) - VETKD_BETA_SK;
        }
    }
    Ok(sk_signed)
}

pub fn unpack_sk_signed_22bit(
    packed: &[u8],
) -> Result<Box<[[i32; MP12_N]; VETKD_SK_POLYS_MP12]>, String> {
    unpack_sk_signed_20bit(packed)
}

/// Compact 20-bit wire envelope (`~26.3 KiB`) for publicly archived identity private keys
/// (`PublicTimelockKeyRecord` in `NS_BEACON` and HTTP `GET /chain/timelock/utc/{secs}`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PackedVetKdIdentityKeyV3 {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub mpk_digest: ByteArray<32>,
    #[cbor(key = 3)]
    pub canister_scope: String,
    #[cbor(key = 4)]
    pub identity: String,
    #[cbor(key = 5)]
    pub sk_packed_22bit: ByteBuf,
}

impl PackedVetKdIdentityKeyV3 {
    pub fn from_derived_key(sk: &VetKdDerivedIdentityKeyV3) -> Result<Self, String> {
        let id_str = core::str::from_utf8(&sk.sub_identity)
            .map_err(|_| "VETKD_IDENTITY_NOT_UTF8".to_string())?;
        let mut sk_signed = sk.reconstruct_sk_signed();
        let packed_res = pack_sk_signed_20bit(&sk_signed);
        for p in sk_signed.iter_mut() {
            p.zeroize();
        }
        Ok(Self {
            version: 5,
            mpk_digest: ByteArray::new(sk.mpk_digest),
            canister_scope: sk.canister_scope.clone(),
            identity: id_str.to_string(),
            sk_packed_22bit: ByteBuf::from(packed_res?),
        })
    }

    pub fn into_verified_key(
        &self,
        mpk: &VetKdIbeMasterPublicKeyV3,
    ) -> Result<VetKdDerivedIdentityKeyV3, String> {
        if self.version != 5 || self.mpk_digest != mpk.mpk_digest {
            return Err("PACKED_SK_ID_MPK_DIGEST_OR_VERSION_MISMATCH".into());
        }
        let sk_signed = unpack_sk_signed_20bit(&self.sk_packed_22bit)?;
        build_derived_identity_key(mpk, &self.canister_scope, &self.identity, sk_signed)
    }
}

impl VetKdDerivedIdentityKeyV3 {
    /// Reconstructs centered time-domain `sk_signed ∈ R^{42}` on demand from `sk_ntt_mont_centered` (`VK-10`).
    pub fn reconstruct_sk_signed(&self) -> Box<[[i32; MP12_N]; VETKD_SK_POLYS_MP12]> {
        let mut out: Box<[[i32; MP12_N]; VETKD_SK_POLYS_MP12]> = box_array([0i32; MP12_N]);
        let mut ntt_buf = [0u32; MP12_N];
        for k in 0..VETKD_SK_POLYS_MP12 {
            for s in 0..MP12_N {
                ntt_buf[s] =
                    canon_signed_2q_mp12(mont_reduce_signed_mp12(self.sk_ntt_mont_centered[k][s] as i64));
            }
            inv_ntt256_in_place(&mut ntt_buf);
            for m in 0..MP12_N {
                out[k][m] = center_mp12(ntt_buf[m]);
            }
        }
        ntt_buf.zeroize();
        out
    }

    /// Canonical SHA3-256 digest of this verified identity private key (`sk_id ∈ R^{42}`).
    pub fn canonical_sk_digest(&self) -> Result<[u8; 32], String> {
        Ok(self.sk_digest)
    }

    /// Serializes this verified identity key into the compact 20-bit CBOR format (`version = 5`,
    /// `~26.3 KiB`), compatible with [`Self::from_cbor_bytes`].
    pub fn to_compact_cbor_bytes(&self) -> Result<Vec<u8>, String> {
        self.to_compact_wire_bytes(crate::wire_codec::WireFormat::Cbor)
    }

    /// Serializes this verified identity key into the compact 20-bit representation (`version = 5`)
    /// encoded in `format` (`application/json` or `application/cbor`).
    pub fn to_compact_wire_bytes(
        &self,
        format: crate::wire_codec::WireFormat,
    ) -> Result<Vec<u8>, String> {
        let packed = PackedVetKdIdentityKeyV3::from_derived_key(self)?;
        format
            .encode_pretty(&packed)
            .map_err(|e| format!("ENCODE_COMPACT_SK_ID_WIRE_FAILED: {e}"))
    }

    /// Serializes this verified offline identity key (`sk_id ∈ R^{42}`) to canonical RFC 8949 CBOR
    /// (`~40.4 KiB` bit-packed `960 B`/poly) for local `0600` persistence and infinite offline reuse.
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, String> {
        self.to_wire_bytes(crate::wire_codec::WireFormat::Cbor)
    }

    /// Serializes this verified offline identity key (`sk_id ∈ R^{42}`) in `format` (`Json` or `Cbor`).
    pub fn to_wire_bytes(&self, format: crate::wire_codec::WireFormat) -> Result<Vec<u8>, String> {
        #[derive(Cbor)]
        struct SkIdWire<'a> {
            #[cbor(key = 1)]
            version: u8,
            #[cbor(key = 2)]
            mpk_digest: ByteArray<32>,
            #[cbor(key = 3)]
            canister_scope: &'a str,
            #[cbor(key = 4)]
            identity: &'a str,
            #[cbor(key = 5)]
            sk_packed: ByteBuf,
        }
        impl Drop for SkIdWire<'_> {
            fn drop(&mut self) {
                self.sk_packed.as_mut().zeroize();
            }
        }
        let id_str = core::str::from_utf8(&self.sub_identity)
            .map_err(|_| "VETKD_IDENTITY_NOT_UTF8".to_string())?;
        let mut sk_signed = self.reconstruct_sk_signed();
        let mut polys = Vec::with_capacity(VETKD_SK_POLYS_MP12);
        for k in 0..VETKD_SK_POLYS_MP12 {
            let mut p = PolyMp12::ZERO;
            for m in 0..MP12_N {
                p.0[m] = signed_to_mp12(sk_signed[k][m] as i64);
            }
            sk_signed[k].zeroize();
            polys.push(p);
        }
        let mut packed = Zeroizing::new(pack_poly_slice_mp12_30(&polys));
        for p in &mut polys {
            p.0.zeroize();
        }
        let wire = SkIdWire {
            version: 3,
            mpk_digest: ByteArray::new(self.mpk_digest),
            canister_scope: &self.canister_scope,
            identity: id_str,
            sk_packed: ByteBuf::from(core::mem::take(&mut *packed)),
        };
        format
            .encode_pretty(&wire)
            .map_err(|e| format!("ENCODE_SK_ID_WIRE_FAILED: {e}"))
    }

    /// Loads and re-verifies `[A_0 | B] * sk_id ≡ H_id (mod Q_MP12)` + `||sk_id||_∞ <= VETKD_BETA_SK`
    /// + `||sk_id||_2^2 <= VETKD_MAX_SK_L2_SQ` from canonical RFC 8949 CBOR bytes (`version = 3`
    /// 30-bit or `version = 5` compact 20-bit [`PackedVetKdIdentityKeyV3`]).
    pub fn from_cbor_bytes(
        mpk: &VetKdIbeMasterPublicKeyV3,
        bytes: &[u8],
    ) -> Result<Self, String> {
        Self::from_wire_bytes(mpk, crate::wire_codec::WireFormat::Cbor, bytes)
    }

    /// Loads and algebraically re-verifies `sk_id` from `format` (`Json` or `Cbor`), supporting
    /// both `version = 3` (30-bit) and `version = 5` (compact 20-bit [`PackedVetKdIdentityKeyV3`]).
    pub fn from_wire_bytes(
        mpk: &VetKdIbeMasterPublicKeyV3,
        format: crate::wire_codec::WireFormat,
        bytes: &[u8],
    ) -> Result<Self, String> {
        #[derive(Cbor)]
        struct SkIdWire {
            #[cbor(key = 1)]
            version: u8,
            #[cbor(key = 2)]
            mpk_digest: ByteArray<32>,
            #[cbor(key = 3)]
            canister_scope: String,
            #[cbor(key = 4)]
            identity: String,
            #[cbor(key = 5)]
            #[serde(alias = "sk_packed_22bit")]
            sk_packed: ByteBuf,
        }
        impl Drop for SkIdWire {
            fn drop(&mut self) {
                self.sk_packed.as_mut().zeroize();
            }
        }
        let w: SkIdWire = format
            .decode(bytes)
            .map_err(|e| format!("DECODE_SK_ID_WIRE_FAILED: {e}"))?;
        if w.mpk_digest != mpk.mpk_digest {
            return Err("SK_ID_MPK_DIGEST_OR_VERSION_MISMATCH".into());
        }
        let sk_signed = match w.version {
            3 => {
                let mut polys = unpack_poly_vec_mp12_30(&w.sk_packed, VETKD_SK_POLYS_MP12)?;
                let mut signed: Box<[[i32; MP12_N]; VETKD_SK_POLYS_MP12]> =
                    box_array([0i32; MP12_N]);
                for k in 0..VETKD_SK_POLYS_MP12 {
                    for m in 0..MP12_N {
                        signed[k][m] = center_mp12(polys[k].0[m]);
                    }
                    polys[k].0.zeroize();
                }
                signed
            }
            5 => unpack_sk_signed_20bit(&w.sk_packed)?,
            _ => return Err("SK_ID_MPK_DIGEST_OR_VERSION_MISMATCH".into()),
        };
        build_derived_identity_key(mpk, &w.canister_scope, &w.identity, sk_signed)
    }
}

/// Offline sender helper scoped directly to a [`VetKdIdentityScope`] (`AccountPrivate`,
/// `VerifiedDomain`, or `TimeLock`) + `sub_identity` (`0` STARK, `0` Gas, `0` RPC).
pub fn vetkd_ibe_encrypt_scoped<R: Rng>(
    mpk: &VetKdIbeMasterPublicKeyV3,
    scope: &VetKdIdentityScope,
    sub_identity: &str,
    plaintext: &[u8],
    rng: &mut R,
) -> VetKdIbeCiphertextV3 {
    try_vetkd_ibe_encrypt_scoped(
        mpk,
        crate::chain_kernel::DEFAULT_CHAIN_ID,
        scope,
        sub_identity,
        plaintext,
        rng,
    )
    .expect("valid default-chain scoped vetKD encryption input")
}

pub fn try_vetkd_ibe_encrypt_scoped<R: Rng>(
    mpk: &VetKdIbeMasterPublicKeyV3,
    chain_id: &str,
    scope: &VetKdIdentityScope,
    suffix: &str,
    plaintext: &[u8],
    rng: &mut R,
) -> Result<VetKdIbeCiphertextV3, String> {
    let (scope, identity) = scope.extraction_input(chain_id, suffix)?;
    try_vetkd_ibe_encrypt(mpk, &scope, identity, plaintext, rng)
}

/// Client-side key recovery helper scoped directly to a [`VetKdIdentityScope`] + `sub_identity`.
pub fn client_recover_scoped_identity_key(
    mpk: &VetKdIbeMasterPublicKeyV3,
    tsk: &PqTransportSecretKey,
    scope: &VetKdIdentityScope,
    sub_identity: &str,
    agg: &AggregatedEncryptedVetKdShare,
) -> Result<VetKdDerivedIdentityKeyV3, String> {
    client_recover_scoped_identity_key_for_chain(
        mpk,
        tsk,
        crate::chain_kernel::DEFAULT_CHAIN_ID,
        scope,
        sub_identity,
        agg,
    )
}

pub fn client_recover_scoped_identity_key_for_chain(
    mpk: &VetKdIbeMasterPublicKeyV3,
    tsk: &PqTransportSecretKey,
    chain_id: &str,
    scope: &VetKdIdentityScope,
    suffix: &str,
    agg: &AggregatedEncryptedVetKdShare,
) -> Result<VetKdDerivedIdentityKeyV3, String> {
    let (scope, identity) = scope.extraction_input(chain_id, suffix)?;
    client_recover_and_verify_identity_key(mpk, tsk, &scope, identity, agg)
}

#[test]
fn scoped_extraction_inputs_match_gateway() {
    let s = VetKdIdentityScope::TimeLockUnixSec {
        unlock_unix_secs: 42,
    };
    assert_eq!(
        s.extraction_input("custom", "").unwrap(),
        ("chain:custom|timelock-utc:42".into(), "public")
    );
    assert!(s.extraction_input("custom", &"a".repeat(128)).is_ok());
    assert!(s.extraction_input("custom", &"a".repeat(129)).is_err());
    assert!(s.extraction_input("custom", "a b").is_err());
    assert!(s.extraction_input("a|b", "ok").is_err());
}

/// One-shot convenience helper: recovers and algebraically verifies `sk_id` from `agg`, then
/// decrypts `ciphertext` locally via [`vetkd_ibe_decrypt`].
pub fn client_decrypt_with_vetkd_share(
    mpk: &VetKdIbeMasterPublicKeyV3,
    tsk: &PqTransportSecretKey,
    ciphertext: &VetKdIbeCiphertextV3,
    agg: &AggregatedEncryptedVetKdShare,
) -> Result<Vec<u8>, String> {
    let sk_id = client_recover_and_verify_identity_key(
        mpk,
        tsk,
        &ciphertext.canister_scope,
        &ciphertext.identity,
        agg,
    )?;
    vetkd_ibe_decrypt(mpk, &sk_id, ciphertext)
}

/// Forward-secret post-extraction symmetric key ratchet (`VK-12`, `ZeroizeOnDrop`).
///
/// Allows an application to derive a one-way symmetric session ratchet from [`VetKdDerivedIdentityKeyV3`]
/// (or an epoch-scoped identity such as `"inbox/2026-W50"`), immediately drop/zeroize the `48 KiB`
/// lattice key, and irreversibly erase each per-message key on advance so state compromise at step `k`
/// cannot recover keys or plaintexts from steps `< k`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VetKdRatchetSession {
    chain_key: [u8; 32],
    step: u64,
}

impl VetKdRatchetSession {
    pub fn from_derived_identity_key(
        sk_id: &VetKdDerivedIdentityKeyV3,
        session_context: &[u8],
    ) -> Self {
        let mut h = Sha3_256::new();
        h.update(b"QTN-VETKD-RATCHET-INIT-V4|");
        h.update(&sk_id.mpk_digest);
        h.update(&sk_id.scope_digest);
        h.update(&sk_id.fo_reject_seed);
        h.update((session_context.len() as u64).to_be_bytes());
        h.update(session_context);
        Self {
            chain_key: h.finalize(),
            step: 0,
        }
    }

    pub fn current_step(&self) -> u64 {
        self.step
    }

    fn peek_next_key(&self) -> (u64, Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
        let cur_step = self.step;
        let mut h = Shake256::default();
        h.update(b"QTN-VETKD-RATCHET-STEP-V4|");
        h.update(&self.chain_key);
        h.update(&cur_step.to_be_bytes());
        let mut xof = h.finalize_xof();
        let mut next_chain = Zeroizing::new([0u8; 32]);
        let mut msg_key = Zeroizing::new([0u8; 32]);
        xof.read(&mut *next_chain);
        xof.read(&mut *msg_key);
        (cur_step, next_chain, msg_key)
    }

    /// Advances the ratchet by one irreversible step, overwriting `chain_key` in place and returning
    /// `(step_index, zeroizing_message_key)`.
    pub fn advance_key(&mut self) -> (u64, Zeroizing<[u8; 32]>) {
        let (cur_step, next_chain, msg_key) = self.peek_next_key();
        self.chain_key.zeroize();
        self.chain_key = *next_chain;
        self.step = cur_step.saturating_add(1);
        (cur_step, msg_key)
    }

    pub fn seal_next(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<(u64, Vec<u8>), String> {
        let (step, msg_key) = self.advance_key();
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&step.to_le_bytes());
        let mut out = plaintext.to_vec();
        let cipher = ChaCha20Poly1305::new((&*msg_key).into());
        let tag = cipher
            .encrypt_inout_detached((&nonce).into(), aad, out.as_mut_slice().into())
            .map_err(|_| "VETKD_RATCHET_ENCRYPT_FAILED".to_string())?;
        out.extend_from_slice(&tag);
        Ok((step, out))
    }

    /// Authenticates and decrypts the next ratchet frame atomically (`V12`): `chain_key` and `step`
    /// advance ONLY after AEAD authentication succeeds, preventing single-packet desync DoS.
    pub fn open_next(&mut self, expected_step: u64, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, String> {
        if expected_step != self.step || sealed.len() < 16 {
            return Err("VETKD_RATCHET_STEP_OR_LEN_MISMATCH".into());
        }
        let (step, next_chain, msg_key) = self.peek_next_key();
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&step.to_le_bytes());
        let ct_len = sealed.len() - 16;
        let mut buf = sealed[..ct_len].to_vec();
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&sealed[ct_len..]);
        let cipher = ChaCha20Poly1305::new((&*msg_key).into());
        if cipher
            .decrypt_inout_detached((&nonce).into(), aad, buf.as_mut_slice().into(), (&tag).into())
            .is_err()
        {
            buf.zeroize();
            return Err("VETKD_RATCHET_AUTH_FAILED".into());
        }
        self.chain_key.zeroize();
        self.chain_key = *next_chain;
        self.step = step.saturating_add(1);
        Ok(buf)
    }
}

// ============================================================================
// Unit Tests (`W3A.1` + `W3A.3` Verification Gates)
// ============================================================================
