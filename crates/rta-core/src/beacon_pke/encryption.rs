use super::*;

fn derive_fo_coins(
    chain_id: &str,
    batch_id: u64,
    round: u64,
    pk_digest: &[u8; 32],
    seed_m: &[u8; 32],
) -> ([u8; 32], [u8; 32], [u8; 12]) {
    let mut h0 = sha2::Sha512::new();
    sha2::Digest::update(&mut h0, b"RTA-BEACON-PKE-FO-V1|");
    sha2::Digest::update(&mut h0, (chain_id.len() as u32).to_be_bytes());
    sha2::Digest::update(&mut h0, chain_id.as_bytes());
    sha2::Digest::update(&mut h0, batch_id.to_be_bytes());
    sha2::Digest::update(&mut h0, round.to_be_bytes());
    sha2::Digest::update(&mut h0, pk_digest);
    sha2::Digest::update(&mut h0, seed_m);
    let mut out: [u8; 64] = h0.finalize().into();
    let mut r_coins = [0u8; 32];
    let mut k_aead = [0u8; 32];
    r_coins.copy_from_slice(&out[..32]);
    k_aead.copy_from_slice(&out[32..64]);
    out.zeroize();

    let mut h1 = sha2::Sha256::new();
    sha2::Digest::update(&mut h1, b"RTA-BEACON-PKE-IV-V1|");
    sha2::Digest::update(&mut h1, r_coins);
    let mut iv: [u8; 32] = h1.finalize().into();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv[..12]);
    iv.zeroize();
    (r_coins, k_aead, nonce)
}

fn build_aad(chain_id: &str, batch_id: u64, round: u64, pk_digest: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(24 + chain_id.len() + 16 + 32);
    aad.extend_from_slice(b"RTA-BEACON-PKE-AAD-V1|");
    aad.push(BEACON_PKE_CT_VERSION);
    aad.extend_from_slice(&(chain_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(chain_id.as_bytes());
    aad.extend_from_slice(&batch_id.to_be_bytes());
    aad.extend_from_slice(&round.to_be_bytes());
    aad.extend_from_slice(pk_digest);
    aad
}

fn pack_deterministic_kem(
    a_hat: &[[NttPoly; BEACON_PKE_K]; BEACON_PKE_K],
    pk_hat: &[NttPoly; BEACON_PKE_K],
    seed_m: &[u8; 32],
    r_coins: &[u8; 32],
) -> Vec<u8> {
    let mut h = Shake256::default();
    shake::Update::update(&mut h, b"RTA-BEACON-PKE-CBD4-V1|");
    shake::Update::update(&mut h, r_coins);
    let mut xof = h.finalize_xof();

    let mut r_polys: [Poly; BEACON_PKE_K] = core::array::from_fn(|_| sample_cbd4_poly(&mut xof));
    let mut e1_polys: [Poly; BEACON_PKE_K] = core::array::from_fn(|_| sample_cbd4_poly(&mut xof));
    let mut e2_poly = sample_cbd4_poly(&mut xof);
    let mut r_hat: [NttPoly; BEACON_PKE_K] = core::array::from_fn(|i| r_polys[i].ntt());

    let u = mat_mul_at_plus_e(a_hat, &r_hat, &e1_polys);
    let v_raw = inner_prod_ntt(pk_hat, &r_hat).add(&e2_poly);
    let half_q = (BEACON_PKE_Q + 1) / 2;

    let mut kem = vec![0u8; BEACON_PKE_CT_KEM_BYTES];
    for i in 0..BEACON_PKE_K {
        pack_poly_23(
            &u[i],
            &mut kem[i * BEACON_PKE_POLY_PACKED_BYTES..(i + 1) * BEACON_PKE_POLY_PACKED_BYTES],
        );
    }
    for bit_idx in 0..BEACON_PKE_N {
        let bit = ((seed_m[bit_idx >> 3] >> (bit_idx & 7)) & 1) as i32;
        let coeff = mod_q(v_raw.0[bit_idx] as i64 + (half_q * bit) as i64);
        kem[BEACON_PKE_VEC_PACKED_BYTES + bit_idx] = compress_8_q(coeff);
    }

    for p in r_polys.iter_mut() {
        p.zeroize();
    }
    for p in e1_polys.iter_mut() {
        p.zeroize();
    }
    e2_poly.zeroize();
    for p in r_hat.iter_mut() {
        p.zeroize();
    }
    kem
}

/// Pure offline FO IND-CCA2 encryption of a 32-byte L1 validator `StrongBeacon` seed under `pk_r`.
pub fn beacon_pke_encrypt<R: rand::Rng>(
    chain_id: &str,
    pk: &BeaconRoundPublicKey,
    validator_seed: &[u8; 32],
    rng: &mut R,
) -> Result<BeaconPkeCiphertext, String> {
    let pk_polys = unpack_vec_23(&pk.pk_packed)?;
    let pk_hat: [NttPoly; BEACON_PKE_K] = core::array::from_fn(|i| pk_polys[i].ntt());
    let a_hat = expand_beacon_a_ntt(chain_id, pk.batch_id);
    let pk_digest = pk.digest();

    let mut seed_m = [0u8; 32];
    rng.fill(&mut seed_m);
    let (mut r_coins, mut k_aead, nonce) =
        derive_fo_coins(chain_id, pk.batch_id, pk.round, &pk_digest, &seed_m);
    let kem_packed = pack_deterministic_kem(&a_hat, &pk_hat, &seed_m, &r_coins);
    let aad = build_aad(chain_id, pk.batch_id, pk.round, &pk_digest);

    let mut buf = *validator_seed;
    let cipher = ChaCha20Poly1305::new((&k_aead).into());
    let tag = cipher
        .encrypt_inout_detached((&nonce).into(), &aad, buf.as_mut_slice().into())
        .map_err(|_| "BEACON_PKE_AEAD_ENCRYPT_FAILED".to_string());
    seed_m.zeroize();
    r_coins.zeroize();
    k_aead.zeroize();
    let tag = tag?;

    Ok(BeaconPkeCiphertext {
        version: BEACON_PKE_CT_VERSION,
        batch_id: pk.batch_id,
        round: pk.round,
        pk_digest: ByteArray::new(pk_digest),
        kem_packed: ByteBuf::from(kem_packed),
        encrypted_seed: ByteArray::new(buf),
        aead_tag: ByteArray::new(tag.into()),
    })
}

/// Precomputed per-round NTT decryptor avoiding redundant `A_hat` lookups, `pk_packed` unpacking,
/// and `pk_hat` / `s_hat` NTTs when settling multiple validator seeds in parallel.
pub struct PreparedBeaconRoundDecryptor {
    chain_id: String,
    batch_id: u64,
    round: u64,
    pk_digest: [u8; 32],
    a_hat: Arc<Box<[[NttPoly; BEACON_PKE_K]; BEACON_PKE_K]>>,
    pk_hat: [NttPoly; BEACON_PKE_K],
    s_hat: [NttPoly; BEACON_PKE_K],
    aad: Vec<u8>,
}

impl Drop for PreparedBeaconRoundDecryptor {
    fn drop(&mut self) {
        for p in self.s_hat.iter_mut() {
            p.zeroize();
        }
    }
}

impl PreparedBeaconRoundDecryptor {
    pub fn new(
        chain_id: &str,
        pk: &BeaconRoundPublicKey,
        sk: &BeaconRoundSecretKey,
    ) -> Result<Self, String> {
        if sk.batch_id != pk.batch_id || sk.round != pk.round {
            return Err("BEACON_PKE_SK_ROUND_MISMATCH".into());
        }
        let pk_digest = pk.digest();
        let pk_polys = unpack_vec_23(&pk.pk_packed)?;
        let pk_hat: [NttPoly; BEACON_PKE_K] = core::array::from_fn(|i| pk_polys[i].ntt());
        let s_hat: [NttPoly; BEACON_PKE_K] = core::array::from_fn(|i| {
            Poly(core::array::from_fn(|m| mod_q(sk.s_signed[i][m] as i64))).ntt()
        });
        let a_hat = expand_beacon_a_ntt(chain_id, pk.batch_id);
        let aad = build_aad(chain_id, pk.batch_id, pk.round, &pk_digest);
        Ok(Self {
            chain_id: chain_id.to_string(),
            batch_id: pk.batch_id,
            round: pk.round,
            pk_digest,
            a_hat,
            pk_hat,
            s_hat,
            aad,
        })
    }

    pub fn decrypt(&self, ct: &BeaconPkeCiphertext) -> Result<[u8; 32], String> {
        ct.validate_structure(self.batch_id, self.round)?;
        if !ct_eq_bytes(&*ct.pk_digest, &self.pk_digest) {
            return Err("BEACON_PKE_PK_DIGEST_MISMATCH".into());
        }
        let u_polys = unpack_vec_23(&ct.kem_packed[..BEACON_PKE_VEC_PACKED_BYTES])?;
        let u_hat: [NttPoly; BEACON_PKE_K] = core::array::from_fn(|i| u_polys[i].ntt());

        let inner = inner_prod_ntt(&u_hat, &self.s_hat);
        let cv_raw = &ct.kem_packed[BEACON_PKE_VEC_PACKED_BYTES..];
        let mut seed_m = [0u8; 32];
        let q_quarter = BEACON_PKE_Q / 4;
        for bit_idx in 0..BEACON_PKE_N {
            let diff = mod_q(decompress_8_q(cv_raw[bit_idx]) as i64 - inner.0[bit_idx] as i64);
            let centered_abs = center_mod(diff).abs();
            let bit = (centered_abs > q_quarter) as u8;
            seed_m[bit_idx >> 3] |= bit << (bit_idx & 7);
        }

        let (mut r_coins, mut k_aead, nonce) = derive_fo_coins(
            &self.chain_id,
            self.batch_id,
            self.round,
            &self.pk_digest,
            &seed_m,
        );
        let expected_kem = pack_deterministic_kem(&self.a_hat, &self.pk_hat, &seed_m, &r_coins);
        let kem_ok = ct_eq_bytes(&expected_kem, &ct.kem_packed);

        let mut plain = *ct.encrypted_seed;
        let cipher = ChaCha20Poly1305::new((&k_aead).into());
        let aead_ok = cipher
            .decrypt_inout_detached(
                (&nonce).into(),
                &self.aad,
                plain.as_mut_slice().into(),
                (&*ct.aead_tag).into(),
            )
            .is_ok();

        seed_m.zeroize();
        r_coins.zeroize();
        k_aead.zeroize();

        if !kem_ok || !aead_ok {
            plain.zeroize();
            return Err("BEACON_PKE_DECRYPT_AUTH_FAILED".into());
        }
        Ok(plain)
    }
}

/// Constant-time FO IND-CCA2 decryption of a validator's encrypted `StrongBeacon` seed once
/// `(s_r, e_r)` is publicly reconstructed on L1.
pub fn beacon_pke_decrypt(
    chain_id: &str,
    pk: &BeaconRoundPublicKey,
    sk: &BeaconRoundSecretKey,
    ct: &BeaconPkeCiphertext,
) -> Result<[u8; 32], String> {
    PreparedBeaconRoundDecryptor::new(chain_id, pk, sk)?.decrypt(ct)
}

// ============================================================================
// Dealerless Linear Threshold Batch Keygen, Reveal Verification & Reconstruction
// ============================================================================
