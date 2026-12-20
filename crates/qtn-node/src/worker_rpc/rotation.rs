use super::*;

impl WorkerNetwork {
    /// `P1-3` / `P1-5`: Returns `Ok(true)` when L1's authenticated `GlobalEconomicsState` shows an
    /// active ephemeral `StrongBeacon` round that already has `>= 1` buffered seed (open OR frozen)
    /// encrypted under a batch belonging to `vault_epoch` that includes `node_id` as a share holder.
    /// While true, L1 forbids switching batches mid-round (`BEACON_BATCH_SWITCH_MID_ROUND_FORBIDDEN`),
    /// so outgoing workers defer rotation/erasure across startup, `Sweep`, and `ReconcileRotation`
    /// until L1 settles the round (or clears it via weak-beacon timeout).
    pub(super) fn beacon_batch_locks_outgoing_epoch(
        slot: Slot,
        vault_epoch: u64,
        node_id: u32,
        g: &qtn_core::state_delta::GlobalEconomicsState,
        batch: Option<&qtn_core::beacon_pke::BeaconPkBatchRecord>,
    ) -> Result<bool, String> {
        if slot != Slot::VetKd {
            return Ok(false);
        }
        let Some((batch_id, round)) = g
            .seeded_beacon_round
            .or_else(|| g.frozen_beacon.map(|(b, r, _)| (b, r)))
        else {
            return Ok(false);
        };
        let batch = batch.ok_or("missing active beacon batch proof")?;
        Ok(batch.manifest.epoch == vault_epoch
            && batch.manifest.batch_id == batch_id
            && batch.manifest.contains_round(round)
            && batch.manifest.member_share_roots.contains_key(&node_id))
    }

    pub(super) fn outgoing_beacon_round_in_flight(
        head: &VerifiedHead,
        proofs: &Proofs,
        slot: Slot,
        vault_epoch: u64,
        node_id: u32,
        g: &qtn_core::state_delta::GlobalEconomicsState,
    ) -> Result<bool, String> {
        if slot != Slot::VetKd {
            return Ok(false);
        }
        let Some((batch_id, _)) = g
            .seeded_beacon_round
            .or_else(|| g.frozen_beacon.map(|(b, r, _)| (b, r)))
        else {
            return Ok(false);
        };
        let key = qtn_core::state_delta::beacon_batch_state_key(batch_id);
        let DecodedStateEntry::BeaconEntry(
            qtn_core::state_delta::BeaconNamespaceEntry::EphemeralBatch { batch },
        ) = head.lookup(proofs, key)?
        else {
            return Err("missing active beacon batch proof".into());
        };
        Self::beacon_batch_locks_outgoing_epoch(slot, vault_epoch, node_id, g, Some(&batch))
    }

    async fn retire_superseded_with_summary<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
    ) -> Result<lifecycle::ScopedLifecycleSummary, String> {
        v.flush_pending_dispute_unlinks().await?;
        v.retry_slot_chunk_cleanup().await?;
        let scoped = self.reconcile_scoped_lifecycle(v, pass).await?;
        if !matches!(scoped.outcome, ReconcileOutcome::Unchanged) || scoped.current_epoch_verified {
            return Ok(scoped);
        }
        if v.data.offline.is_none()
            && v.data.vetkd_mp12_payload.is_none()
            && v.data.kem_dk.is_empty()
            && v.data.share_coeffs.is_empty()
            && v.data.blind_coeffs.is_empty()
            && v.data.pairwise_seeds.is_empty()
        {
            return Ok(scoped);
        }
        let (challenge_scope, persist_scope) = match v.verified_checkpoint()? {
            Some((_, _, _, scope))
                if scope != IsolatedSignerVault::<E>::UNBOUND_VAULT_SCOPE =>
            {
                (scope, scope)
            }
            _ => {
                // A never-used spare has no on-chain `AccountId`-bound checkpoint yet. Bind the
                // retirement challenge locally, and persist `UNBOUND_VAULT_SCOPE` in `U64(0, 2)`
                // so the rollback floor advances without blocking a future `Job::StageRotation`
                // rejoin (which promotes `UNBOUND_VAULT_SCOPE` one-way to a canonical 6-tuple).
                let auth = MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed);
                let local_tag = hash(
                    "VaultScope",
                    &(
                        21u8,
                        &self.genesis.chain_id,
                        v.data.key_slot.tag_byte(),
                        v.data.node_id,
                        ByteArray::new(*auth.raw_pk_bytes()),
                    ),
                )?;
                (local_tag, IsolatedSignerVault::<E>::UNBOUND_VAULT_SCOPE)
            }
        };
        if v.data
            .offline
            .as_ref()
            .is_some_and(|local| local.chain != self.genesis.chain_id)
        {
            return Err("foreign chain".into());
        }
        let (head, proofs, mut past) = self.fresh_for_custody(
            v,
            action_digest("RetireEpoch", v.data.node_id, &challenge_scope)?,
        )?;
        let slot = v.data.key_slot;
        let DecodedStateEntry::CommitteeEpoch(state) =
            head.lookup(&proofs, comm_state_key(slot))?
        else {
            return Err("missing committee".into());
        };
        if state.epoch <= v.data.epoch {
            return Ok(lifecycle::ScopedLifecycleSummary {
                outcome: ReconcileOutcome::Unchanged,
                current_epoch_verified: state.epoch == v.data.epoch,
                ready_check: None,
            });
        }
        if v.imported_mode() {
            if let Some(acct) = state.members.get(&v.data.node_id) {
                let DecodedStateEntry::L2Signer(reg) =
                    head.lookup(&proofs, signer_state_key(acct))?
                else {
                    return Err("missing successor L2 registration".into());
                };
                if *reg.auth_pk
                    == *MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed).raw_pk_bytes()
                {
                    // Same member awaits the all-master cutover, not an exit.
                    return Ok(lifecycle::ScopedLifecycleSummary {
                        outcome: ReconcileOutcome::Unchanged,
                        current_epoch_verified: false,
                        ready_check: None,
                    });
                }
            }
        }
        let DecodedStateEntry::Global(g) = head.lookup(&proofs, global_state_key())? else {
            return Err("missing global".into());
        };
        let (h, d) = head.checkpoint();
        if !g.threshold_accounting.signed_genesis || g.height != h {
            return Err("invalid retirement proof".into());
        }
        g.threshold_accounting
            .validate(self.genesis.vetkd_mpk.master_key_id()?)?;
        g.threshold_accounting.require_active(Some(&state), slot)?;
        if Self::outgoing_beacon_round_in_flight(
            &head,
            &proofs,
            slot,
            v.data.epoch,
            v.data.node_id,
            &g,
        )? {
            return Ok(lifecycle::ScopedLifecycleSummary {
                outcome: ReconcileOutcome::DeferredForBeacon,
                current_epoch_verified: false,
                ready_check: None,
            });
        }
        head.still_fresh()?;
        let used = if v.imported_mode() {
            0
        } else {
            g.threshold_accounting.master.used
        };
        let preserved = if v.imported_mode() {
            let mut owned = BTreeMap::new();
            // The directory deliberately omits retired keys. Local headers
            // determine which public keys the finality bundle must also prove.
            for id in v.installed_master_ids()? {
                if id == self.genesis.vetkd_mpk.master_key_id()? {
                    continue;
                }
                if let Some(mpk) = past.remove(&id) {
                    owned.insert(id, mpk);
                    continue;
                }
                let DecodedStateEntry::VetKdMaster(rec) =
                    head.lookup(&proofs, vetkd_master_state_key(&id))?
                else {
                    return Err("missing imported master proof".into());
                };
                owned.insert(id, rec.mpk);
            }
            let mut mpks: BTreeMap<_, _> = owned.iter().map(|(&id, mpk)| (id, mpk)).collect();
            mpks.insert(
                self.genesis.vetkd_mpk.master_key_id()?,
                self.genesis.vetkd_mpk.as_ref(),
            );
            v.preserve_dispute_proofs(&mpks).await?
        } else if v.data.key_slot == Slot::VetKd && v.data.vetkd_mp12_payload.is_some() {
            let k0 = self.genesis.vetkd_mpk.master_key_id()?;
            let mpks = BTreeMap::from([(k0, self.genesis.vetkd_mpk.as_ref())]);
            v.preserve_dispute_proofs(&mpks).await?
        } else {
            Vec::new()
        };
        v.checkpoint(h, d, used, persist_scope).await?;
        let erase_res = v
            .erase_superseded_with_dispute_unlinks(pass, &preserved)
            .await;
        v.flush_pending_dispute_unlinks().await?;
        erase_res?;
        Ok(lifecycle::ScopedLifecycleSummary {
            outcome: ReconcileOutcome::Updated,
            current_epoch_verified: false,
            ready_check: None,
        })
    }

    pub(super) async fn retire_superseded<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
    ) -> Result<ReconcileOutcome, String> {
        Ok(self.retire_superseded_with_summary(v, pass).await?.outcome)
    }

    /// Resolve a staged rotation at worker startup or on demand (`P1-5`, `P2-1`, `P2-6`).
    pub async fn reconcile_rotation<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
    ) -> Result<ReconcileOutcome, String> {
        Ok(self.reconcile_rotation_with_summary(v, pass).await?.outcome)
    }

    pub(super) async fn reconcile_rotation_with_summary<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
    ) -> Result<lifecycle::ScopedLifecycleSummary, String> {
        let Some(rotation) = v.pending_rotation()? else {
            return self.retire_superseded_with_summary(v, pass).await;
        };
        v.flush_pending_dispute_unlinks().await?;
        v.retry_slot_chunk_cleanup().await?;
        let next = v.staged.as_ref().ok_or("no staged key")?;
        let node = next.node_id;
        let action = action_digest("ResolveEpoch", node, &rotation)?;
        let (head, proofs) = self.fresh(v, 0, action)?;
        let slot = v.data.key_slot;
        let DecodedStateEntry::CommitteeEpoch(state) =
            head.lookup(&proofs, comm_state_key(slot))?
        else {
            return Err("missing committee".into());
        };
        let DecodedStateEntry::Global(g) = head.lookup(&proofs, global_state_key())? else {
            return Err("missing accounting".into());
        };
        let usage = &g.threshold_accounting;
        let local = next.offline.as_ref().ok_or("missing DKG context")?;
        usage.validate(self.genesis.vetkd_mpk.master_key_id()?)?;
        usage.require_active(Some(&state), slot)?;
        let (height, digest) = head.checkpoint();
        if !usage.signed_genesis || local.chain != head.chain_id() || g.height != height {
            return Err("wrong rotation chain".into());
        }
        let active = state.epoch == next.epoch;
        if !active && state.epoch.checked_add(1) != Some(next.epoch) {
            return Err("unrelated rotation state".into());
        }
        let testing = !active && candidate(&state, Some(rotation), height).is_ok();
        let (_, _, _, scope) = v
            .verified_checkpoint()?
            .ok_or("missing rotation checkpoint")?;
        let key_output = Id::new(hash(
            "CommitteeKeys",
            &(
                &state.public_key_bytes,
                &state.share_commitments,
                &state.pairwise_seed_commitments,
            ),
        )?);
        let mut roster = BTreeMap::new();
        if active {
            for (i, account) in &state.members {
                let DecodedStateEntry::L2Signer(reg) =
                    head.lookup(&proofs, signer_state_key(account))?
                else {
                    return Err("missing activated member".into());
                };
                let transport = state.transport_keys.get(i).unwrap_or(&reg.kem_ek);
                roster.insert(
                    *i,
                    Id::new(hash("OfflinePeer", &(i, reg.auth_pk, transport))?),
                );
            }
        }
        let activate = active
            && local.output == key_output
            && local.roster == roster
            && state
                .share_commitments
                .get(&node)
                .is_some_and(|c| next.active_share_commitment().ok() == Some(**c))
            && state.transport_keys.get(&node) == Some(&next.kem_ek);
        if activate
            && Self::outgoing_beacon_round_in_flight(
                &head,
                &proofs,
                slot,
                v.data.epoch,
                v.data.node_id,
                &g,
            )?
        {
            return Ok(lifecycle::ScopedLifecycleSummary {
                outcome: ReconcileOutcome::DeferredForBeacon,
                current_epoch_verified: false,
                ready_check: None,
            });
        }
        head.still_fresh()?;
        v.checkpoint(height, digest, usage.master.used, scope)
            .await?;
        if testing {
            return Ok(lifecycle::ScopedLifecycleSummary {
                outcome: ReconcileOutcome::Unchanged,
                current_epoch_verified: false,
                ready_check: None,
            });
        }
        let preserved =
            if activate && v.data.key_slot == Slot::VetKd && v.data.vetkd_mp12_payload.is_some() {
                let k0 = self.genesis.vetkd_mpk.master_key_id()?;
                let mpks = BTreeMap::from([(k0, self.genesis.vetkd_mpk.as_ref())]);
                v.preserve_dispute_proofs(&mpks).await?
            } else {
                Vec::new()
            };
        v.resolve_rotation_with_dispute_unlinks(activate, pass, &preserved)
            .await?;
        v.flush_pending_dispute_unlinks().await?;
        Ok(lifecycle::ScopedLifecycleSummary {
            outcome: if activate {
                ReconcileOutcome::Updated
            } else {
                ReconcileOutcome::Unchanged
            },
            current_epoch_verified: false,
            ready_check: None,
        })
    }

    /// Local resharing caller supplies only its new private material. Obtain
    /// the replacement public roster independently from the validators.
    #[allow(clippy::too_many_arguments)]
    pub async fn rotate_epoch<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        rotation: Id,
        shares: Vec<u64>,
        vetkd_payload: Option<ByteBuf>,
        salt: Hash,
        seeds: BTreeMap<u32, Hash>,
        ek: [u8; fips203::ml_kem_768::EK_LEN],
        dk: Zeroizing<[u8; fips203::ml_kem_768::DK_LEN]>,
        passphrase: &[u8],
    ) -> Result<(), String> {
        let mut shares = Zeroizing::new(shares);
        let mut vetkd_payload = vetkd_payload;
        let mut salt = Zeroizing::new(salt);
        let secrets = Zeroizing::new(seeds.into_iter().collect::<Vec<_>>());
        if v.pending_rotation()?.is_some() {
            let _ = self.reconcile_rotation(v, passphrase).await?;
        }
        let action = action_digest("RotateEpoch", v.data.node_id, &rotation)?;
        let (head, proofs) = self.fresh(v, 0, action)?;
        let verified = head.rotation(&proofs, rotation, &v.data)?;
        let epoch = v.data.epoch.checked_add(1).ok_or("epoch overflow")?;
        let immediate_cutover = verified.pending.is_none();
        if immediate_cutover {
            if let DecodedStateEntry::Global(g) = head.lookup(&proofs, global_state_key())? {
                if Self::outgoing_beacon_round_in_flight(
                    &head,
                    &proofs,
                    v.data.key_slot,
                    v.data.epoch,
                    v.data.node_id,
                    &g,
                )? {
                    return Err("OUTGOING_BEACON_ROUND_IN_FLIGHT".into());
                }
            }
        }
        let preserved = if immediate_cutover
            && v.data.key_slot == Slot::VetKd
            && v.data.vetkd_mp12_payload.is_some()
        {
            let k0 = self.genesis.vetkd_mpk.master_key_id()?;
            let mpks = BTreeMap::from([(k0, self.genesis.vetkd_mpk.as_ref())]);
            v.preserve_dispute_proofs(&mpks).await?
        } else {
            Vec::new()
        };
        let res = v
            .install_rotation_with_dispute_unlinks(
                epoch,
                std::mem::take(&mut *shares),
                vec![],
                vetkd_payload.take(),
                std::mem::take(&mut *salt),
                secrets.iter().copied().collect(),
                ek,
                dk,
                Some(verified),
                passphrase,
                &preserved,
            )
            .await;
        if let Some(mut buf) = vetkd_payload {
            buf.as_mut().zeroize();
        }
        res?;
        if immediate_cutover {
            v.flush_pending_dispute_unlinks().await?;
        }
        Ok(())
    }
}
