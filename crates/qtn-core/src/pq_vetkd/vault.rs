use super::*;

#[derive(Cbor)]
struct PersistedReplicaVetKdVaultV3 {
    #[cbor(key = 1)]
    r_trap_packed: ByteBuf,
    #[cbor(key = 2)]
    s_pad_bytes: ByteBuf,
    #[cbor(key = 3)]
    e_pad_bytes: ByteBuf,
    #[cbor(key = 4)]
    salt_pad: ByteArray<32>,
    #[cbor(key = 5)]
    public_anchor: VetKdMemberPublicAnchorV3,
    #[cbor(key = 6)]
    pool_slots: Vec<PersistedPerturbSlotV3>,
    #[cbor(key = 7)]
    rho_a: ByteArray<32>,
    #[cbor(key = 8)]
    lr_q2_packed: ByteBuf,
    #[cbor(key = 9)]
    detached: bool,
    // Shared rho_a cannot distinguish independent keys. Older single-key
    // payloads remain readable in their original legacy vault only.
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    master_key_id: Option<ByteArray<32>>,
}

impl Drop for PersistedReplicaVetKdVaultV3 {
    fn drop(&mut self) {
        self.r_trap_packed.as_mut().zeroize();
        self.lr_q2_packed.as_mut().zeroize();
        self.s_pad_bytes.as_mut().zeroize();
        self.e_pad_bytes.as_mut().zeroize();
        (*self.salt_pad).zeroize();
    }
}

pub const MAX_VETKD_VAULT_BYTES: usize = 32 * 1024 * 1024;

/// Reads the public owner field of an already authenticated replica vault header.
/// Earlier single-master headers may omit this field.
pub fn vetkd_vault_master_id(raw: &[u8]) -> Result<Option<[u8; 32]>, String> {
    #[derive(Cbor)]
    struct Owner {
        #[cbor(key = 10)]
        #[serde(default)]
        master_key_id: Option<ByteArray<32>>,
    }
    if raw.len() > MAX_VETKD_VAULT_BYTES {
        return Err("vetKD vault header too large".into());
    }
    let owner: Owner =
        cbor2::from_slice(raw).map_err(|e| format!("invalid vetKD vault header: {e}"))?;
    Ok(owner.master_key_id.map(|id| *id))
}

#[derive(Cbor)]
struct PersistedPerturbSlotV3 {
    #[cbor(key = 1)]
    slot_id: u64,
    #[cbor(key = 2)]
    perturb_packed: ByteBuf,
    #[cbor(key = 3)]
    salt_perturb: ByteArray<32>,
    #[cbor(key = 4)]
    perturbation_commitment: ByteArray<32>,
    #[cbor(key = 5)]
    v_off_packed: ByteBuf,
    #[cbor(key = 6)]
    b_mask_packed: ByteBuf,
    #[cbor(key = 7)]
    v_off_share_packed: ByteBuf,
}

impl Drop for PersistedPerturbSlotV3 {
    fn drop(&mut self) {
        self.perturb_packed.as_mut().zeroize();
        self.b_mask_packed.as_mut().zeroize();
        self.v_off_share_packed.as_mut().zeroize();
        (*self.salt_perturb).zeroize();
    }
}

fn encode_persisted_slot_v3(slot: &Mp12ReplicaPerturbationSlot) -> PersistedPerturbSlotV3 {
    let mut p_vec: Vec<PolyMp12> = slot.perturb_polys.iter().map(|&a| PolyMp12(a)).collect();
    let mut perturb_packed = Zeroizing::new(pack_poly_slice_mp12_30(&p_vec));
    for p in &mut p_vec {
        p.0.zeroize();
    }
    let mut b_vec: Vec<PolyMp12> = slot.b_mask_polys.iter().map(|&a| PolyMp12(a)).collect();
    let mut b_mask_packed = Zeroizing::new(pack_poly_slice_mp12_30(&b_vec));
    for p in &mut b_vec {
        p.0.zeroize();
    }
    PersistedPerturbSlotV3 {
        slot_id: slot.slot_id,
        perturb_packed: ByteBuf::from(core::mem::take(&mut *perturb_packed)),
        salt_perturb: ByteArray::new(slot.salt_perturb),
        perturbation_commitment: ByteArray::new(slot.perturbation_commitment),
        v_off_packed: ByteBuf::from(slot.v_off_packed.clone()),
        b_mask_packed: ByteBuf::from(core::mem::take(&mut *b_mask_packed)),
        v_off_share_packed: ByteBuf::from(slot.v_off_share_packed.clone()),
    }
}

fn decode_and_verify_persisted_slot_v3(
    epoch: u64,
    node_id: NodeId,
    anchor: &VetKdMemberPublicAnchorV3,
    sl: &PersistedPerturbSlotV3,
) -> Result<Mp12ReplicaPerturbationSlot, String> {
    let mut p_vec = unpack_poly_vec_mp12_30(&sl.perturb_packed, VETKD_MP12_PERTURB_POLYS)?;
    let mut b_vec = unpack_poly_vec_mp12_30(&sl.b_mask_packed, VETKD_M1_MP12)?;
    let _ = unpack_poly_vec_mp12_30(&sl.v_off_share_packed, VETKD_K_MP12)?;
    let mut perturb_polys: Box<[[u32; MP12_N]; VETKD_MP12_PERTURB_POLYS]> =
        box_array([0u32; MP12_N]);
    let mut b_mask_polys: Box<[[u32; MP12_N]; VETKD_M1_MP12]> = box_array([0u32; MP12_N]);
    let mut flat = Zeroizing::new(Vec::with_capacity(VETKD_MP12_PERTURB_POLYS * MP12_N));
    for (i, p) in p_vec.iter_mut().enumerate() {
        perturb_polys[i] = p.0;
        flat.extend_from_slice(&p.0);
        p.0.zeroize();
    }
    for (i, p) in b_vec.iter_mut().enumerate() {
        b_mask_polys[i] = p.0;
        p.0.zeroize();
    }
    let com = match compute_mp12_perturbation_commitment(
        epoch,
        sl.slot_id,
        node_id,
        &flat,
        &sl.salt_perturb,
    ) {
        Ok(c) => c,
        Err(e) => {
            perturb_polys.zeroize();
            b_mask_polys.zeroize();
            return Err(e);
        }
    };
    let Some(anchor_com) = anchor.perturb_commitments.get(&sl.slot_id) else {
        perturb_polys.zeroize();
        b_mask_polys.zeroize();
        return Err("VETKD_VAULT_SLOT_MISSING_FROM_ANCHOR".into());
    };
    let Some(anchor_voff) = anchor.pool_v_off_packed.get(&sl.slot_id) else {
        perturb_polys.zeroize();
        b_mask_polys.zeroize();
        return Err("VETKD_VAULT_VOFF_MISSING_FROM_ANCHOR".into());
    };
    let voff_matches = if anchor_voff.len() == 32 {
        let pos = anchor
            .perturb_commitments
            .keys()
            .position(|&id| id == sl.slot_id)
            .ok_or("unknown slot")?;
        anchor.leaf(pos, sl.slot_id, &sl.v_off_packed)?.as_slice() == anchor_voff.as_slice()
    } else {
        sl.v_off_packed.as_slice() == anchor_voff.as_slice()
    };
    if !ct_eq_bytes(&com, &*sl.perturbation_commitment)
        || !ct_eq_bytes(&com, &**anchor_com)
        || !voff_matches
    {
        perturb_polys.zeroize();
        b_mask_polys.zeroize();
        return Err("VETKD_VAULT_PERTURB_OPENING_MISMATCH".into());
    }
    Ok(Mp12ReplicaPerturbationSlot {
        slot_id: sl.slot_id,
        perturb_polys,
        b_mask_polys,
        v_off_share_packed: sl.v_off_share_packed.to_vec(),
        salt_perturb: *sl.salt_perturb,
        perturbation_commitment: *sl.perturbation_commitment,
        v_off_packed: sl.v_off_packed.to_vec(),
    })
}

impl ReplicaVetKdShare {
    /// Returns the number of unconsumed user perturbation slots remaining across RAM and disk spill (`VK-03`).
    pub fn available_perturbation_slots(&self) -> usize {
        let rt = self.runtime_slots.lock().unwrap();
        let mut ids: BTreeSet<u64> = self
            .perturbation_pool
            .keys()
            .copied()
            .chain(rt.spilled_slots.keys().copied())
            .chain(rt.detached_slots.iter().copied())
            .filter(|&sid| {
                sid != VETKD_RESHARE_SELFTEST_SLOT_ID
                    && !rt.consumed_slots.contains_key(&sid)
                    && !rt.reserved_slots.contains_key(&sid)
            })
            .collect();
        let count = ids.len();
        ids.clear();
        count
    }

    /// Attaches an encrypted/0600 local spill directory and evicts excess slots above `MAX_IN_RAM_PERTURB_SLOTS` (`VK-03`).
    pub fn attach_perturbation_spill_dir(
        &mut self,
        dir: impl Into<std::path::PathBuf>,
    ) -> Result<usize, String> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("CREATE_VETKD_SPILL_DIR_FAILED: {e}"))?;
        {
            let mut rt = self.runtime_slots.lock().unwrap();
            rt.spill_dir = Some(dir);
        }
        self.spill_excess_perturbation_slots()
    }

    pub fn spill_excess_perturbation_slots(&mut self) -> Result<usize, String> {
        let mut rt = self.runtime_slots.lock().unwrap();
        let Some(dir) = rt.spill_dir.clone() else {
            return Ok(0);
        };
        let mut user_sids: Vec<u64> = self
            .perturbation_pool
            .keys()
            .copied()
            .filter(|&sid| sid != VETKD_RESHARE_SELFTEST_SLOT_ID)
            .collect();
        if user_sids.len() <= MAX_IN_RAM_PERTURB_SLOTS {
            return Ok(0);
        }
        let to_spill: Vec<u64> = user_sids.drain(MAX_IN_RAM_PERTURB_SLOTS..).collect();
        let mut spilled_count = 0usize;
        for sid in to_spill {
            let Some(slot) = self.perturbation_pool.remove(&sid) else {
                continue;
            };
            let persisted = encode_persisted_slot_v3(&slot);
            let bytes = Zeroizing::new(
                cbor2::to_canonical_vec(&persisted)
                    .map_err(|e| format!("ENCODE_SPILL_SLOT_FAILED: {e}"))?,
            );
            let path = dir.join(format!(
                "vetkd-n{}-e{}-slot-{}.cbor",
                self.node_id, self.epoch, sid
            ));
            #[cfg(unix)]
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .mode(0o600)
                    .open(&path)
                    .map_err(|e| format!("WRITE_SPILL_SLOT_FAILED: {e}"))?;
                f.write_all(&bytes)
                    .and_then(|_| f.sync_all())
                    .map_err(|e| format!("SYNC_SPILL_SLOT_FAILED: {e}"))?;
            }
            #[cfg(not(unix))]
            {
                std::fs::write(&path, &*bytes)
                    .map_err(|e| format!("WRITE_SPILL_SLOT_FAILED: {e}"))?;
            }
            rt.spilled_slots.insert(sid, path);
            spilled_count += 1;
        }
        Ok(spilled_count)
    }

    pub fn has_available_slot(&self, slot_id: u64) -> bool {
        if slot_id == VETKD_RESHARE_SELFTEST_SLOT_ID {
            return false;
        }
        let rt = self.runtime_slots.lock().unwrap();
        if rt.reserved_slots.contains_key(&slot_id) || rt.consumed_slots.contains_key(&slot_id) {
            return false;
        }
        self.perturbation_pool.contains_key(&slot_id)
            || rt.spilled_slots.contains_key(&slot_id)
            || rt.detached_slots.contains(&slot_id)
    }

    pub(crate) fn load_slot_clone_pub(
        &self,
        slot_id: u64,
    ) -> Result<Mp12ReplicaPerturbationSlot, String> {
        self.load_slot_clone(slot_id)
    }

    /// Single-use slot discipline for oblivious `SampleG`: a perturbation slot already bound to a
    /// share for one session (`consumed_slots`) must never start `SampleG` for another session.
    /// Re-running the same session is harmless, because the share step binds the exact
    /// `delta_z` digest and rejects any different one.
    pub(crate) fn ensure_slot_unconsumed_for_session(
        &self,
        slot_id: u64,
        session_id: u64,
    ) -> Result<(), String> {
        let rt = self.runtime_slots.lock().unwrap();
        if rt
            .reserved_slots
            .get(&slot_id)
            .is_some_and(|&s| s != session_id)
        {
            return Err("VETKD_SLOT_RESERVED".into());
        }
        match rt.consumed_slots.get(&slot_id) {
            Some(&(bound_sid, _)) if bound_sid != session_id => Err(format!(
                "VETKD_PERTURB_SLOT_ALREADY_CONSUMED: slot_id={slot_id}"
            )),
            _ => Ok(()),
        }
    }

    /// Lightweight clone holding only `(node_id, epoch, mpk, prf_book)` for oblivious `SampleG`
    /// round encryption/decryption (zero cloning of trapdoor `R` or perturbation pool).
    pub(crate) fn clone_lightweight_for_sample_g(&self) -> Self {
        Self {
            node_id: self.node_id,
            epoch: self.epoch,
            mpk: self.mpk.clone(),
            r_trap_share: box_array([[0u32; MP12_N]; VETKD_M1_MP12]),
            lr_q2_share: None,
            r_trap_ntt: Default::default(),
            s_pad: box_array([[0i8; MP12_N]; VETKD_K_TPK]),
            e_pad: box_array([[0i8; MP12_N]; VETKD_M1_MP12]),
            salt_pad: [0u8; 32],
            public_anchor: VetKdMemberPublicAnchorV3 {
                yr_packed: ByteBuf::new(),
                zr_packed: ByteBuf::new(),
                epoch_pad_commitment: ByteArray::new([0u8; 32]),
                perturb_commitments: BTreeMap::new(),
                pool_v_off_packed: BTreeMap::new(),
            },
            perturbation_pool: BTreeMap::new(),
            prf_book: self.prf_book.clone(),
            runtime_slots: std::sync::Mutex::new(ReplicaSlotRuntime::default()),
        }
    }

    pub(super) fn load_slot_clone(&self, slot_id: u64) -> Result<Mp12ReplicaPerturbationSlot, String> {
        if let Some(slot) = self.perturbation_pool.get(&slot_id) {
            return Ok(slot.clone());
        }
        let mut rt = self.runtime_slots.lock().unwrap();
        if let Some(slot) = rt.loaded_spill_cache.get(&slot_id) {
            return Ok(slot.clone());
        }
        let Some(path) = rt.spilled_slots.get(&slot_id).cloned() else {
            return Err(format!(
                "VETKD_PERTURBATION_POOL_EXHAUSTED: slot_id={slot_id} unavailable"
            ));
        };
        let raw = Zeroizing::new(
            std::fs::read(&path).map_err(|e| format!("READ_SPILL_SLOT_FAILED: {e}"))?,
        );
        let persisted: PersistedPerturbSlotV3 =
            cbor2::from_slice(&raw).map_err(|e| format!("DECODE_SPILL_SLOT_FAILED: {e}"))?;
        let slot = decode_and_verify_persisted_slot_v3(
            self.epoch,
            self.node_id,
            &self.public_anchor,
            &persisted,
        )?;
        if rt.loaded_spill_cache.len() >= MAX_IN_RAM_PERTURB_SLOTS {
            if let Some(evict) = rt.loaded_spill_cache.keys().next().copied() {
                rt.loaded_spill_cache.remove(&evict);
            }
        }
        rt.loaded_spill_cache.insert(slot_id, slot.clone());
        Ok(slot)
    }
}

/// Appends `add_slots` fresh masked perturbation slots to an existing committee's replicas (`VK-03`),
/// automatically spilling excess slots to disk if a spill directory is attached.
#[cfg(any(test, feature = "dev-single-host"))]
pub fn replenish_vetkd_perturbation_pool_dev<R: Rng>(
    reps: &mut BTreeMap<NodeId, ReplicaVetKdShare>,
    add_slots: usize,
    rng: &mut R,
) -> Result<Vec<u64>, String> {
    if add_slots == 0 {
        return Ok(Vec::new());
    }
    let Some((_, first)) = reps.iter().next() else {
        return Err("EMPTY_VETKD_REPLICA_MAP".into());
    };
    let mpk = first.mpk.clone();
    let epoch = first.epoch;
    let threshold = mpk.threshold;
    let member_ids: Vec<NodeId> = reps.keys().copied().collect();
    if member_ids.len() < threshold {
        return Err("INSUFFICIENT_REPLICAS_FOR_POOL_REPLENISH".into());
    }
    let next_slot_id = first
        .public_anchor
        .perturb_commitments
        .keys()
        .copied()
        .filter(|&sid| sid != VETKD_RESHARE_SELFTEST_SLOT_ID)
        .max()
        .map_or(0, |m| m + 1);

    // Reconstruct short signed `R` in single-host dev/test mode to calibrate Schur covariance:
    let check_ids = &member_ids[..threshold];
    let check_lams = lagrange_mp12_at_zero(check_ids)?;
    let mut r_signed: Box<[[[i32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]> =
        box_array([[0i32; MP12_N]; VETKD_M1_MP12]);
    for l in 0..VETKD_M0_MP12 {
        for n in 0..VETKD_M1_MP12 {
            for m in 0..MP12_N {
                let mut sum = 0u32;
                for &cid in check_ids {
                    sum = add_mp12(
                        sum,
                        mul_fast_mp12(check_lams[&cid], reps[&cid].r_trap_share[l][n][m]),
                    );
                }
                r_signed[l][n][m] = center_mp12(sum);
            }
        }
    }
    let cached = get_cached_mpk_ntt(&mpk)?;
    let lr_q20 = compute_schur_factor_lr_q20_for_draws(&r_signed, 1);
    let mut r_ntt: Box<[[NttPolyMp12; VETKD_M1_MP12]; VETKD_M0_MP12]> = box_array_from_fn(|l| {
        core::array::from_fn(|n| {
            PolyMp12(core::array::from_fn(|m| signed_to_mp12(r_signed[l][n][m] as i64))).ntt()
        })
    });

    let mut added_ids = Vec::with_capacity(add_slots);
    for offset in 0..add_slots {
        let slot_id = next_slot_id + (offset as u64);
        let (mut slot_map, _) = generate_masked_perturbation_slot_for_members(
            epoch,
            slot_id,
            threshold,
            &member_ids,
            &cached,
            &r_signed,
            &r_ntt,
            &lr_q20,
            rng,
        )?;
        for (&id, rep) in reps.iter_mut() {
            let sl = slot_map.remove(&id).unwrap();
            rep.public_anchor
                .perturb_commitments
                .insert(slot_id, ByteArray::new(sl.perturbation_commitment));
            rep.public_anchor
                .pool_v_off_packed
                .insert(slot_id, ByteBuf::from(sl.v_off_packed.clone()));
            rep.perturbation_pool.insert(slot_id, sl);
        }
        added_ids.push(slot_id);
    }
    r_signed.zeroize();
    r_ntt.zeroize();
    for rep in reps.values_mut() {
        let _ = rep.spill_excess_perturbation_slots()?;
    }
    Ok(added_ids)
}

/// Serializes a Module-MP12 [`ReplicaVetKdShare`] directly into a zeroizing canonical RFC 8949
/// CBOR binary payload for `SignerVaultData::vetkd_mp12_payload` (vault format v23, `Z04`/`Z07`).
pub fn replica_vetkd_share_to_vault_bytes(rep: &ReplicaVetKdShare) -> Zeroizing<Vec<u8>> {
    try_replica_vetkd_share_to_vault_bytes(rep).expect("recoverable vetKD vault")
}

pub fn try_replica_vetkd_share_to_vault_bytes(
    rep: &ReplicaVetKdShare,
) -> Result<Zeroizing<Vec<u8>>, String> {
    encode_replica_vault(rep, false)
}

/// Encode only the epoch material and the public anchor. Private openings are
/// written to their own authenticated records before publishing this header.
pub fn vetkd_epoch_header(rep: &ReplicaVetKdShare) -> Result<Zeroizing<Vec<u8>>, String> {
    encode_replica_vault(rep, true)
}

fn encode_replica_vault(
    rep: &ReplicaVetKdShare,
    detached: bool,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut r_polys = Vec::with_capacity(VETKD_M0_MP12 * VETKD_M1_MP12);
    for l in 0..VETKD_M0_MP12 {
        for n in 0..VETKD_M1_MP12 {
            r_polys.push(PolyMp12(rep.r_trap_share[l][n]));
        }
    }
    let mut r_trap_packed = Zeroizing::new(pack_poly_slice_mp12_30(&r_polys));
    for p in &mut r_polys {
        p.0.zeroize();
    }

    let mut s_pad_raw =
        Zeroizing::new(Vec::with_capacity(VETKD_BIND_ROWS_MP12 * VETKD_K_TPK * MP12_N));
    for r in 0..VETKD_BIND_ROWS_MP12 {
        for p in 0..VETKD_K_TPK {
            for &t in &rep.s_pad[r][p] {
                s_pad_raw.push((t + 1) as u8);
            }
        }
    }
    let mut e_pad_raw =
        Zeroizing::new(Vec::with_capacity(VETKD_BIND_ROWS_MP12 * VETKD_M1_MP12 * MP12_N));
    for r in 0..VETKD_BIND_ROWS_MP12 {
        for n in 0..VETKD_M1_MP12 {
            for &t in &rep.e_pad[r][n] {
                e_pad_raw.push((t + 1) as u8);
            }
        }
    }

    let mut all_sids = BTreeSet::new();
    if !detached {
        all_sids.extend(rep.perturbation_pool.keys().copied());
        all_sids.extend(
            rep.runtime_slots
                .lock()
                .unwrap()
                .spilled_slots
                .keys()
                .copied(),
        );
    }
    let mut pool_slots = Vec::with_capacity(all_sids.len());
    for sid in all_sids {
        let slot = rep.load_slot_clone(sid)?;
        pool_slots.push(encode_persisted_slot_v3(&slot));
    }

    let mut lr_q2_packed = ByteBuf::new();
    if let Some(lr) = &rep.lr_q2_share {
        let mut polys: Vec<_> = lr.iter().flatten().copied().map(PolyMp12).collect();
        lr_q2_packed = ByteBuf::from(pack_poly_slice_mp12_30(&polys));
        for poly in &mut polys {
            poly.0.zeroize();
        }
    }
    let public_anchor = if detached {
        let a = &rep.public_anchor;
        if a.pool_v_off_packed.len() != a.perturb_commitments.len() {
            return Err("invalid public slot count".into());
        }
        let mut leaves = BTreeMap::new();
        for (pos, &id) in a.perturb_commitments.keys().enumerate() {
            let opening = a.pool_v_off_packed.get(&id).ok_or("missing public slot")?;
            leaves.insert(id, ByteBuf::from(a.leaf(pos, id, opening)?.to_vec()));
        }
        VetKdMemberPublicAnchorV3 {
            yr_packed: a.yr_packed.clone(),
            zr_packed: a.zr_packed.clone(),
            epoch_pad_commitment: a.epoch_pad_commitment,
            perturb_commitments: a.perturb_commitments.clone(),
            pool_v_off_packed: leaves,
        }
    } else {
        rep.public_anchor.clone()
    };
    let persisted = PersistedReplicaVetKdVaultV3 {
        lr_q2_packed,
        detached,
        r_trap_packed: ByteBuf::from(core::mem::take(&mut *r_trap_packed)),
        s_pad_bytes: ByteBuf::from(core::mem::take(&mut *s_pad_raw)),
        e_pad_bytes: ByteBuf::from(core::mem::take(&mut *e_pad_raw)),
        salt_pad: ByteArray::new(rep.salt_pad),
        public_anchor,
        pool_slots,
        rho_a: rep.mpk.rho_a,
        master_key_id: Some(ByteArray::new(rep.mpk.master_key_id()?)),
    };
    let bytes = Zeroizing::new(cbor2::to_canonical_vec(&persisted).map_err(|e| e.to_string())?);
    if bytes.len() > MAX_VETKD_VAULT_BYTES {
        return Err("INVALID_VETKD_VAULT_BYTE_LEN".into());
    }
    Ok(bytes)
}

#[allow(clippy::type_complexity)]
fn decode_and_verify_vetkd_vault_openings(
    node_id: NodeId,
    epoch: u64,
    raw_cbor: &[u8],
    expected_mpk: Option<&VetKdIbeMasterPublicKeyV3>,
) -> Result<
    (
        Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]>,
        Box<[[[i8; MP12_N]; VETKD_K_TPK]; VETKD_BIND_ROWS_MP12]>,
        Box<[[[i8; MP12_N]; VETKD_M1_MP12]; VETKD_BIND_ROWS_MP12]>,
        [u8; 32],
        VetKdMemberPublicAnchorV3,
        BTreeMap<u64, Mp12ReplicaPerturbationSlot>,
        [u8; 32],
        Option<SecretMatrix<SchurShare>>,
        SecretMatrix<TrapNtt>,
    ),
    String,
> {
    if raw_cbor.is_empty() || raw_cbor.len() > MAX_VETKD_VAULT_BYTES {
        return Err("INVALID_VETKD_VAULT_BYTE_LEN".into());
    }
    let persisted: PersistedReplicaVetKdVaultV3 = cbor2::from_slice(raw_cbor)
        .map_err(|e| format!("VETKD_VAULT_CBOR_DECODE_FAILED: {e}"))?;
    if let Some(mpk) = expected_mpk {
        let key_id = mpk.master_key_id()?;
        if persisted.master_key_id.is_some_and(|k| *k != key_id) {
            return Err("VETKD_VAULT_MASTER_KEY_MISMATCH".into());
        }
        if !ct_eq_bytes(&*persisted.rho_a, &*mpk.rho_a) {
            return Err("VETKD_VAULT_RHO_A_MISMATCH".into());
        }
    }

    let lr_q2_share = if persisted.lr_q2_packed.is_empty() {
        None
    } else {
        let mut rows =
            unpack_poly_vec_mp12_30(&persisted.lr_q2_packed, VETKD_M0_MP12 * VETKD_M0_MP12)?;
        let factor = box_array_from_fn(|i| core::array::from_fn(|j| rows[i * VETKD_M0_MP12 + j].0));
        for row in &mut rows {
            row.0.zeroize();
        }
        Some(SecretMatrix(factor))
    };
    let mut r_vec =
        unpack_poly_vec_mp12_30(&persisted.r_trap_packed, VETKD_M0_MP12 * VETKD_M1_MP12)?;
    let mut r_trap_share: Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]> =
        box_array([[0u32; MP12_N]; VETKD_M1_MP12]);
    for l in 0..VETKD_M0_MP12 {
        for n in 0..VETKD_M1_MP12 {
            r_trap_share[l][n] = r_vec[l * VETKD_M1_MP12 + n].0;
            r_vec[l * VETKD_M1_MP12 + n].0.zeroize();
        }
    }
    if persisted.s_pad_bytes.len() != VETKD_BIND_ROWS_MP12 * VETKD_K_TPK * MP12_N
        || persisted.e_pad_bytes.len() != VETKD_BIND_ROWS_MP12 * VETKD_M1_MP12 * MP12_N
    {
        r_trap_share.zeroize();
        return Err("INVALID_VETKD_VAULT_PAD_LEN".into());
    }
    let mut s_pad: Box<[[[i8; MP12_N]; VETKD_K_TPK]; VETKD_BIND_ROWS_MP12]> =
        box_array([[0i8; MP12_N]; VETKD_K_TPK]);
    for r in 0..VETKD_BIND_ROWS_MP12 {
        for p in 0..VETKD_K_TPK {
            let base = (r * VETKD_K_TPK + p) * MP12_N;
            for m in 0..MP12_N {
                let v = persisted.s_pad_bytes[base + m];
                if v > 2 {
                    r_trap_share.zeroize();
                    s_pad.zeroize();
                    return Err("NON_TERNARY_SPAD_IN_VAULT".into());
                }
                s_pad[r][p][m] = (v as i8) - 1;
            }
        }
    }
    let mut e_pad: Box<[[[i8; MP12_N]; VETKD_M1_MP12]; VETKD_BIND_ROWS_MP12]> =
        box_array([[0i8; MP12_N]; VETKD_M1_MP12]);
    for r in 0..VETKD_BIND_ROWS_MP12 {
        for n in 0..VETKD_M1_MP12 {
            let base = (r * VETKD_M1_MP12 + n) * MP12_N;
            for m in 0..MP12_N {
                let v = persisted.e_pad_bytes[base + m];
                if v > 2 {
                    r_trap_share.zeroize();
                    s_pad.zeroize();
                    e_pad.zeroize();
                    return Err("NON_TERNARY_EPAD_IN_VAULT".into());
                }
                e_pad[r][n][m] = (v as i8) - 1;
            }
        }
    }

    // 1. Verify `epoch_pad_commitment` against `(s_pad, e_pad, salt_pad)` (`V14`).
    let mut pad_trits = pack_pad_trit_polys_canonical(&s_pad, &e_pad);
    let pad_com_res =
        compute_mp12_ternary_pad_commitment(epoch, node_id, &pad_trits, &persisted.salt_pad);
    for p in pad_trits.iter_mut() {
        p.zeroize();
    }
    let expected_pad_com = match pad_com_res {
        Ok(c) => c,
        Err(e) => {
            r_trap_share.zeroize();
            s_pad.zeroize();
            e_pad.zeroize();
            return Err(e);
        }
    };
    if !ct_eq_bytes(&expected_pad_com, &*persisted.public_anchor.epoch_pad_commitment) {
        r_trap_share.zeroize();
        s_pad.zeroize();
        e_pad.zeroize();
        return Err("VETKD_VAULT_PAD_COMMITMENT_MISMATCH".into());
    }

    // 2. Verify `Y_R^{(i)} == A_0 * R^{(i)}` and `Z_R^{(i)} == A_bind * R^{(i)} + S_pad * A_pad + E_pad` (`V14`).
    let pub_mats = expand_mp12_public_matrices(&persisted.rho_a);
    let mut r_i_ntt: Box<[[NttPolyMp12; VETKD_M1_MP12]; VETKD_M0_MP12]> =
        box_array_from_fn(|l| core::array::from_fn(|n| PolyMp12(r_trap_share[l][n]).ntt()));
    let mut yr_vec = Vec::with_capacity(VETKD_K_MP12 * VETKD_M1_MP12);
    for row in 0..VETKD_K_MP12 {
        for col in 0..VETKD_M1_MP12 {
            let mut acc = NttPolyMp12::ZERO;
            for l in 0..VETKD_M0_MP12 {
                acc.add_assign(&pub_mats.a0_ntt[row][l].pointwise_mul(&r_i_ntt[l][col]));
            }
            yr_vec.push(acc.inv_ntt());
        }
    }
    let yr_recomputed = pack_poly_slice_mp12_30(&yr_vec);
    if yr_recomputed.as_slice() != persisted.public_anchor.yr_packed.as_slice() {
        r_i_ntt.zeroize();
        r_trap_share.zeroize();
        s_pad.zeroize();
        e_pad.zeroize();
        return Err("VETKD_VAULT_YR_ANCHOR_MISMATCH".into());
    }

    let a_bind_ntt: Box<[[NttPolyMp12; VETKD_M0_MP12]; VETKD_BIND_ROWS_MP12]> =
        box_array_from_fn(|r| core::array::from_fn(|c| PolyMp12(pub_mats.a_bind[r][c]).ntt()));
    let a_pad_ntt: Box<[[NttPolyMp12; VETKD_M1_MP12]; VETKD_K_TPK]> =
        box_array_from_fn(|r| core::array::from_fn(|c| PolyMp12(pub_mats.a_pad[r][c]).ntt()));
    let mut s_pad_ntt: [[NttPolyMp12; VETKD_K_TPK]; VETKD_BIND_ROWS_MP12] =
        core::array::from_fn(|r| {
            core::array::from_fn(|p| {
                PolyMp12(core::array::from_fn(|m| signed_to_mp12(s_pad[r][p][m] as i64))).ntt()
            })
        });
    let mut zr_vec = Vec::with_capacity(VETKD_BIND_ROWS_MP12 * VETKD_M1_MP12);
    for row in 0..VETKD_BIND_ROWS_MP12 {
        for col in 0..VETKD_M1_MP12 {
            let mut acc = NttPolyMp12::ZERO;
            for l in 0..VETKD_M0_MP12 {
                acc.add_assign(&a_bind_ntt[row][l].pointwise_mul(&r_i_ntt[l][col]));
            }
            for p in 0..VETKD_K_TPK {
                acc.add_assign(&s_pad_ntt[row][p].pointwise_mul(&a_pad_ntt[p][col]));
            }
            let e_poly =
                PolyMp12(core::array::from_fn(|m| signed_to_mp12(e_pad[row][col][m] as i64)));
            zr_vec.push(acc.inv_ntt().add(&e_poly));
        }
    }
    let trap_ntt = SecretMatrix(r_i_ntt);
    s_pad_ntt.zeroize();
    let zr_recomputed = pack_poly_slice_mp12_30(&zr_vec);
    if zr_recomputed.as_slice() != persisted.public_anchor.zr_packed.as_slice() {
        r_trap_share.zeroize();
        s_pad.zeroize();
        e_pad.zeroize();
        return Err("VETKD_VAULT_ZR_ANCHOR_MISMATCH".into());
    }

    // 3. Verify every perturbation slot opening, rejecting duplicates or missing/extra anchor slots (`V14`).
    if persisted.public_anchor.pool_v_off_packed.values().any(|v| {
        v.len()
            != if persisted.detached {
                32
            } else {
                VETKD_SLOT_PUBLIC_BYTES
            }
    }) || (persisted.detached && !persisted.pool_slots.is_empty())
        || (!persisted.detached
            && (persisted.pool_slots.is_empty()
                || persisted.pool_slots.len() != persisted.public_anchor.perturb_commitments.len()
                || persisted.pool_slots.len() != persisted.public_anchor.pool_v_off_packed.len()))
    {
        r_trap_share.zeroize();
        s_pad.zeroize();
        e_pad.zeroize();
        return Err("VETKD_VAULT_POOL_SLOTS_COUNT_MISMATCH".into());
    }
    let mut perturbation_pool = BTreeMap::new();
    for sl in &persisted.pool_slots {
        if perturbation_pool.contains_key(&sl.slot_id) {
            r_trap_share.zeroize();
            s_pad.zeroize();
            e_pad.zeroize();
            return Err("DUPLICATE_VETKD_PERTURB_SLOT_IN_VAULT".into());
        }
        let decoded_slot = match decode_and_verify_persisted_slot_v3(
            epoch,
            node_id,
            &persisted.public_anchor,
            sl,
        ) {
            Ok(s) => s,
            Err(e) => {
                r_trap_share.zeroize();
                s_pad.zeroize();
                e_pad.zeroize();
                return Err(e);
            }
        };
        perturbation_pool.insert(sl.slot_id, decoded_slot);
    }

    let anchor_com = match persisted.public_anchor.anchor_commitment(epoch, node_id) {
        Ok(c) => c,
        Err(e) => {
            r_trap_share.zeroize();
            s_pad.zeroize();
            e_pad.zeroize();
            return Err(e);
        }
    };
    Ok((
        r_trap_share,
        s_pad,
        e_pad,
        *persisted.salt_pad,
        persisted.public_anchor.clone(),
        perturbation_pool,
        anchor_com,
        lr_q2_share,
        trap_ntt,
    ))
}

/// Split a fully checked provisioning package. Never accept an already detached
/// package as evidence that the recipient owns the corresponding slot material.
pub fn split_vetkd_provisioning(
    epoch: u64,
    node: NodeId,
    raw: &[u8],
    mut save: impl FnMut(u64, &[u8; 32], &[u8], &[u8]) -> Result<(), String>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    verify_vetkd_vault_bytes_and_anchor_commitment(epoch, node, raw)?;
    let mut header: PersistedReplicaVetKdVaultV3 =
        cbor2::from_slice(raw).map_err(|e| e.to_string())?;
    if header.detached {
        return Err("expected complete vetKD provisioning package".into());
    }
    for slot in header.pool_slots.drain(..) {
        let bytes = Zeroizing::new(cbor2::to_canonical_vec(&slot).map_err(|e| e.to_string())?);
        save(
            slot.slot_id,
            &slot.perturbation_commitment,
            &slot.v_off_packed,
            &bytes,
        )?;
    }
    header.public_anchor.compress_slots()?;
    header.detached = true;
    cbor2::to_canonical_vec(&header)
        .map(Zeroizing::new)
        .map_err(|e| e.to_string())
}

impl ReplicaVetKdShare {
    pub fn open_anchor_slot(&self, id: u64) -> Result<VetKdAnchorSlotOpeningV3, String> {
        let raw = if self
            .public_anchor
            .pool_v_off_packed
            .get(&id)
            .is_some_and(|v| v.len() == 32)
        {
            Some(self.load_slot_clone(id)?.v_off_packed.clone())
        } else {
            None
        };
        self.public_anchor.open_with_value(id, raw)
    }

    pub fn encode_vault_slot(&self, id: u64) -> Result<Zeroizing<Vec<u8>>, String> {
        let slot = encode_persisted_slot_v3(&self.load_slot_clone(id)?);
        decode_and_verify_persisted_slot_v3(self.epoch, self.node_id, &self.public_anchor, &slot)?;
        cbor2::to_canonical_vec(&slot)
            .map(Zeroizing::new)
            .map_err(|e| e.to_string())
    }

    /// Called by the isolated vault only after a durable reservation. The cache
    /// contains just the material needed by active operations and disputes.
    pub fn load_vault_slot(&self, id: u64, bytes: &[u8]) -> Result<(), String> {
        let slot: PersistedPerturbSlotV3 = cbor2::from_slice(bytes).map_err(|e| e.to_string())?;
        if id != slot.slot_id {
            return Err("wrong encrypted slot id".into());
        }
        let opened = decode_and_verify_persisted_slot_v3(
            self.epoch,
            self.node_id,
            &self.public_anchor,
            &slot,
        )?;
        let mut rt = self
            .runtime_slots
            .lock()
            .map_err(|_| "slot cache poisoned")?;
        if !rt.reserved_slots.contains_key(&id) {
            return Err("unreserved slot".into());
        }
        if rt.loaded_spill_cache.len() >= MAX_IN_RAM_PERTURB_SLOTS {
            rt.loaded_spill_cache.pop_first();
        }
        rt.loaded_spill_cache.insert(id, opened);
        Ok(())
    }

    /// Verifies an encrypted-vault slot's opening against `anchor` and returns its public
    /// Both masked public images (`VETKD_SLOT_PUBLIC_BYTES`), zeroizing all secret polynomials.
    pub fn verify_vault_slot_and_extract_public_v_off(
        epoch: u64,
        node_id: NodeId,
        anchor: &VetKdMemberPublicAnchorV3,
        expected_id: u64,
        bytes: &[u8],
    ) -> Result<Vec<u8>, String> {
        let slot: PersistedPerturbSlotV3 = cbor2::from_slice(bytes).map_err(|e| e.to_string())?;
        if expected_id != slot.slot_id {
            return Err("wrong encrypted slot id".into());
        }
        let mut opened = decode_and_verify_persisted_slot_v3(epoch, node_id, anchor, &slot)?;
        let v_off = core::mem::take(&mut opened.v_off_packed);
        opened.perturb_polys.zeroize();
        opened.b_mask_polys.zeroize();
        opened.v_off_share_packed.zeroize();
        opened.salt_perturb.zeroize();
        Ok(v_off)
    }
}

/// Verifies every private secret opening in `raw_cbor` against the embedded `public_anchor` (`V14`)
/// and returns the replica's canonical Poseidon2 active anchor commitment `C_i^(e)`.
pub fn verify_vetkd_vault_bytes_and_anchor_commitment(
    epoch: u64,
    node_id: NodeId,
    raw_cbor: &[u8],
) -> Result<[u8; 32], String> {
    let (mut r_trap, mut s_pad, mut e_pad, mut salt_pad, _, _pool, anchor_com, _, _) =
        decode_and_verify_vetkd_vault_openings(node_id, epoch, raw_cbor, None)?;
    r_trap.zeroize();
    s_pad.zeroize();
    e_pad.zeroize();
    salt_pad.zeroize();
    Ok(anchor_com)
}

/// Reconstructs and algebraically verifies a Module-MP12 [`ReplicaVetKdShare`] from compact vault
/// CBOR bytes. Detached slots are verified on first use after the WAL barrier.
pub fn replica_vetkd_share_from_vault_bytes(
    node_id: NodeId,
    epoch: u64,
    mpk: &VetKdIbeMasterPublicKeyV3,
    raw_cbor: &[u8],
    prf_book: PairwisePrfBook,
) -> Result<ReplicaVetKdShare, String> {
    let (
        r_trap_share,
        s_pad,
        e_pad,
        salt_pad,
        public_anchor,
        perturbation_pool,
        _,
        lr_q2_share,
        trap_ntt,
    ) = decode_and_verify_vetkd_vault_openings(node_id, epoch, raw_cbor, Some(mpk))?;
    Ok(ReplicaVetKdShare {
        node_id,
        epoch,
        mpk: mpk.clone(),
        lr_q2_share,
        r_trap_ntt: std::sync::OnceLock::from(trap_ntt),
        r_trap_share,
        s_pad,
        e_pad,
        salt_pad,
        public_anchor,
        perturbation_pool,
        prf_book,
        runtime_slots: std::sync::Mutex::new(ReplicaSlotRuntime::default()),
    })
}

pub fn replica_vetkd_share_to_vault_u64(rep: &ReplicaVetKdShare) -> Vec<u64> {
    let raw_cbor = replica_vetkd_share_to_vault_bytes(rep);
    let byte_len = raw_cbor.len() as u64;
    let mut words = Vec::with_capacity(1 + raw_cbor.len().div_ceil(8));
    words.push(byte_len);
    for chunk in raw_cbor.chunks(8) {
        let mut b = [0u8; 8];
        b[..chunk.len()].copy_from_slice(chunk);
        words.push(u64::from_le_bytes(b));
        b.zeroize();
    }
    words
}

fn unpack_vault_u64_to_zeroizing_bytes(words: &[u64]) -> Result<Zeroizing<Vec<u8>>, String> {
    let Some(&byte_len_u64) = words.first() else {
        return Err("EMPTY_VETKD_VAULT_WORDS".into());
    };
    let byte_len = usize::try_from(byte_len_u64).map_err(|_| "INVALID_VETKD_VAULT_BYTE_LEN")?;
    if byte_len == 0
        || byte_len > MAX_VETKD_VAULT_BYTES
        || words.len() != 1 + byte_len.div_ceil(8)
    {
        return Err("INVALID_VETKD_VAULT_WORD_COUNT".into());
    }
    let mut raw_cbor = Zeroizing::new(Vec::with_capacity(words.len() * 8));
    for &w in &words[1..] {
        raw_cbor.extend_from_slice(&w.to_le_bytes());
    }
    raw_cbor.truncate(byte_len);
    Ok(raw_cbor)
}

pub fn vetkd_vault_u64_anchor_commitment(
    epoch: u64,
    node_id: NodeId,
    words: &[u64],
) -> Result<[u8; 32], String> {
    let raw_cbor = unpack_vault_u64_to_zeroizing_bytes(words)?;
    verify_vetkd_vault_bytes_and_anchor_commitment(epoch, node_id, &raw_cbor)
}

pub fn replica_vetkd_share_from_vault_u64(
    node_id: NodeId,
    epoch: u64,
    mpk: &VetKdIbeMasterPublicKeyV3,
    words: &[u64],
    prf_book: PairwisePrfBook,
) -> Result<ReplicaVetKdShare, String> {
    let raw_cbor = unpack_vault_u64_to_zeroizing_bytes(words)?;
    replica_vetkd_share_from_vault_bytes(node_id, epoch, mpk, &raw_cbor, prf_book)
}

// ============================================================================
// Zero-Leakage Distributed Secret `SampleG` (`VK-01`) & Optimistic/Dispute Extraction (`VK-06`)
// ============================================================================
