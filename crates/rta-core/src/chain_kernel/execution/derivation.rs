use super::*;

pub(super) struct Plan;

impl Chain {
    pub(super) fn plan_derivation(
        &self,
        ctx: &TxContext<'_>,
        tx: &SignedPasskeyTx,
        staged: &mut ExecutionOverlay<'_>,
        tx_dirty: &mut DirtyStateTracker,
    ) -> Result<Plan, String> {
        let BlockContext {
            new_height,
            timestamp_unix_ms,
            simplex,
            witness_free_replay,
            ..
        } = *ctx.block;
        let TxContext {
            pv, registered_key, ..
        } = *ctx;

        let dacme = staged
            .next_dacme
            .as_deref()
            .unwrap_or(&self.dacme_attestor_pks);
        let dacme_pv = if staged.next_dacme.is_some() {
            None
        } else {
            pv
        };
        match &tx.payload {
            SystemPrimitivePayload::CallAppVaultDerive {
                identity_suffix,
                ciphertext,
                tpk,
            } => {
                validate_tkd_identity_suffix(identity_suffix)?;
                let enforced_scope = compute_kernel_tkd_scope("dmsg-vault");
                let bound_id = format!("{}:{}", tx.sender, identity_suffix);
                validate_tkd_request(
                    &self.tkd_mpk,
                    &enforced_scope,
                    &bound_id,
                    ciphertext,
                    tpk,
                )?;
            }
            SystemPrimitivePayload::CallTimelockDerive {
                unlock_height,
                ciphertext,
                tpk,
            } => {
                if new_height < *unlock_height {
                    return Err(format!(
                        "TIMELOCK_LOCKED: current block #{} < required unlock_height #{}",
                        new_height, unlock_height
                    ));
                }
                let enforced_scope = compute_kernel_tkd_scope("timelock-seal");
                let bound_id = format!("unlock_height:{}", unlock_height);
                validate_tkd_request(
                    &self.tkd_mpk,
                    &enforced_scope,
                    &bound_id,
                    ciphertext,
                    tpk,
                )?;
            }
            SystemPrimitivePayload::DeriveTkdIdentityKey {
                app_read_deps,
                scope,
                sub_identity,
                tpk,
                dacme_attestations,
            } => {
                scope.validate_app_deps(app_read_deps)?;
                let norm_sub = crate::pq_tkd::normalize_tkd_sub_identity(scope, sub_identity);
                validate_tkd_identity_suffix(norm_sub)?;
                let _ = self.tkd_mpk.master_key_id()?;
                tpk.validate()
                    .map_err(|e| format!("INVALID_TRANSPORT_PUBLIC_KEY: {e}"))?;
                match scope {
                    TkdIdentityScope::AppStateGuarded { .. } => {
                        if !simplex || !dacme_attestations.is_empty() {
                            return Err(
                                "application extraction requires a Simplex order without dACME"
                                    .into(),
                            );
                        }
                        scope.extraction_input(&self.chain_id, sub_identity)?;
                        let app = crate::records::AppDerivation::new(
                            scope,
                            tx.sender,
                            sub_identity,
                            app_read_deps,
                        )?;
                        let master = registered_key
                            .as_ref()
                            .and_then(|k| staged.maps.masters.get(k));
                        app.check_route(
                            staged.records,
                            new_height,
                            master,
                            staged.accounting.tkd_active(),
                        )?;
                        app.check_overlay(
                            staged.records,
                            master.is_some(),
                            new_height,
                            timestamp_unix_ms,
                            &staged.maps.apps,
                            &staged.maps.identities,
                            &staged.maps.smt.records,
                        )?;
                    }
                    TkdIdentityScope::AccountPrivate { owner } => {
                        if owner.is_system_reserved() || *owner != tx.sender {
                            return Err(format!(
                                "TKD_UNAUTHORIZED_ACCOUNT_SCOPE: sender {} != AccountPrivate owner {}",
                                tx.sender, owner
                            ));
                        }
                        if !dacme_attestations.is_empty() {
                            return Err(
                                "TKD_UNEXPECTED_DACME_EVIDENCE: AccountPrivate scope does not accept dACME attestations"
                                    .into(),
                            );
                        }
                    }
                    TkdIdentityScope::VerifiedDomain { identity_uri } => {
                        if dacme_attestations.len() > MAX_DACME_ATTESTATIONS_PER_TX {
                            return Err(format!(
                                "DACME_REJECTED: at most {} attestations per transaction",
                                MAX_DACME_ATTESTATIONS_PER_TX
                            ));
                        }
                        self.enforce_active_dacme_signatures_valid(
                            dacme,
                            dacme_attestations,
                            dacme_pv,
                            witness_free_replay,
                        )?;
                        let quorum = bft_quorum(dacme.len());
                        let tpk_bytes = cbor2::to_canonical_vec(tpk)
                            .map_err(|e| format!("ENCODE_TPK_FAILED: {e}"))?;
                        let tpk_sha256: Hash256 =
                            <Sha256 as sha2::Digest>::digest(&tpk_bytes).into();
                        let mut consumed_for_tx: Vec<(Hash256, u64)> = Vec::new();
                        let fresh: Vec<_> = dacme_attestations
                            .iter()
                            .filter(|a| {
                                !staged.accounting.signed_genesis
                                    || a.caa_valid_through(timestamp_unix_ms / 1000).is_some()
                            })
                            .cloned()
                            .collect();
                        authorize_tkd_verified_domain_extraction_at_time(
                            &staged.maps.identities,
                            &staged.maps.smt.records,
                            identity_uri,
                            tx.sender,
                            new_height,
                            timestamp_unix_ms / 1_000,
                            !dacme_attestations.is_empty(),
                            |host| {
                                let (ids, used_pairs) = self
                                    .collect_valid_dacme_attestations_preverified(
                                        dacme,
                                        &staged.maps.used_dacme,
                                        host,
                                        &tpk_sha256,
                                        tx.sender,
                                        new_height,
                                        &fresh,
                                        dacme_pv.and_then(|p| p.valid_dacme_digests.as_ref()),
                                        witness_free_replay,
                                    );
                                if ids.len() >= quorum {
                                    consumed_for_tx.extend(used_pairs);
                                    Ok(())
                                } else {
                                    Err(format!(
                                        "DACME_QUORUM_REQUIRED: {}/{} fresh tpk-bound attestations from distinct dACME attestors",
                                        ids.len(),
                                        quorum
                                    ))
                                }
                            },
                        )?;
                        for (d, exp) in consumed_for_tx {
                            staged.maps.used_dacme.insert(d, exp);
                            tx_dirty.dacme_attestations.insert(d);
                        }
                    }
                    TkdIdentityScope::TimeLock { unlock_height } => {
                        if !dacme_attestations.is_empty() {
                            return Err(
                                "TKD_UNEXPECTED_DACME_EVIDENCE: TimeLock scope does not accept dACME attestations"
                                    .into(),
                            );
                        }
                        if new_height < *unlock_height {
                            return Err(format!(
                                "TIMELOCK_LOCKED: current block #{} < required unlock_height #{}",
                                new_height, unlock_height
                            ));
                        }
                    }
                    TkdIdentityScope::TimeLockUnixSec { unlock_unix_secs } => {
                        if !dacme_attestations.is_empty() {
                            return Err(
                                "TKD_UNEXPECTED_DACME_EVIDENCE: TimeLockUnixSec scope does not accept dACME attestations"
                                    .into(),
                            );
                        }
                        let now_secs = timestamp_unix_ms / 1_000;
                        if now_secs < *unlock_unix_secs {
                            return Err(format!(
                                "TIMELOCK_LOCKED: current BFT UTC {} < required unlock_unix_secs {}",
                                now_secs, unlock_unix_secs
                            ));
                        }
                        // `R2-TB-05`, `B18`: Deduplicate public UTC timelock derivations
                        // on-chain so an attacker cannot repeatedly extract the same public
                        // key or drain the epoch perturbation pool.
                        if norm_sub.is_empty()
                            || norm_sub == crate::pq_tkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY
                        {
                            let enforced_scope = scope.canonical_scope_for_chain(&self.chain_id);
                            let (pub_tpk, _) = crate::pq_tkd::derive_public_transport_keypair(
                                &self.chain_id,
                                &enforced_scope,
                                norm_sub,
                            );
                            if *tpk == pub_tpk {
                                let tl_key = registered_key.map_or_else(
                                    || timelock_utc_state_key(*unlock_unix_secs),
                                    |key| {
                                        timelock_utc_key_scoped_state_key(&key, *unlock_unix_secs)
                                    },
                                );
                                if staged
                                    .maps
                                    .beacon_entries
                                    .contains_audited_paged_key_strict(&tl_key)?
                                {
                                    return Err(format!(
                                        "TIMELOCK_ALREADY_ARCHIVED: public UTC timelock {} is already permanently archived in NS_BEACON",
                                        unlock_unix_secs
                                    ));
                                }
                                let dup_pending = self
                                    .pending_syscalls
                                    .iter()
                                    .chain(staged.queued.iter())
                                    .any(|q| {
                                        if q.execution().is_some_and(|e| {
                                            new_height > e.context.expires_at_height
                                        }) {
                                            return false;
                                        }
                                        let q_key = q
                                            .execution()
                                            .and_then(|e| {
                                                e.registered_hold.map(|_| *e.context.key_id)
                                            })
                                            .or_else(|| {
                                                staged
                                                    .keyed_orders
                                                    .get(&q.call_id())
                                                    .map(|&(key, _)| key)
                                            });
                                        q_key == registered_key
                                            && matches!(
                                                q,
                                                QueuedThresholdSyscall::TkdDerive {
                                                    enforced_scope: q_scope,
                                                    identity: q_id,
                                                    tpk: q_tpk,
                                                    ..
                                                } if q_scope == &enforced_scope
                                                    && q_id == norm_sub
                                                    && q_tpk == &pub_tpk
                                            )
                                    });
                                if dup_pending {
                                    return Err(format!(
                                        "TIMELOCK_DERIVATION_ALREADY_PENDING: public UTC timelock {} derivation is already in flight",
                                        unlock_unix_secs
                                    ));
                                }
                            }
                        }
                    }
                    TkdIdentityScope::BeaconRound { .. } => {
                        return Err(
                            "TKD_RESERVED_BEACON_SCOPE: BeaconRound keys are extracted exclusively by L1 StrongBeacon consensus"
                                .into(),
                        );
                    }
                }
            }
            _ => return Err("invalid derivation action".into()),
        }
        Ok(Plan)
    }

    pub(super) fn settle_derivation(
        &self,
        ctx: &TxContext<'_>,
        tx: SignedPasskeyTx,
        staged: &mut ExecutionOverlay<'_>,
        tx_dirty: &mut DirtyStateTracker,
        _plan: Plan,
    ) -> Result<(), String> {
        let BlockContext { new_height, .. } = *ctx.block;
        let TxContext { gas_cost, .. } = *ctx;

        match tx.payload {
            SystemPrimitivePayload::CallAppVaultDerive {
                identity_suffix,
                ciphertext,
                tpk,
            } => {
                let call_id = allocate_call_id(&mut staged.next_call_id)?;
                tx_dirty.syscalls.insert(call_id);
                let enforced_scope = compute_kernel_tkd_scope("dmsg-vault");
                let bound_id = format!("{}:{}", tx.sender, identity_suffix);
                staged.queued.push(QueuedThresholdSyscall::TkdDerive {
                    app_guard_deps: Vec::new(),
                    call_id,
                    enqueued_height: new_height,
                    caller_account: tx.sender,
                    enforced_scope,
                    identity: bound_id,
                    ciphertext: Some(ciphertext),
                    tpk,
                    paid_gas: gas_cost,
                    execution: None,
                });
            }
            SystemPrimitivePayload::CallTimelockDerive {
                unlock_height,
                ciphertext,
                tpk,
            } => {
                let call_id = allocate_call_id(&mut staged.next_call_id)?;
                tx_dirty.syscalls.insert(call_id);
                let enforced_scope = compute_kernel_tkd_scope("timelock-seal");
                let bound_id = format!("unlock_height:{}", unlock_height);
                staged.queued.push(QueuedThresholdSyscall::TkdDerive {
                    app_guard_deps: Vec::new(),
                    call_id,
                    enqueued_height: new_height,
                    caller_account: tx.sender,
                    enforced_scope,
                    identity: bound_id,
                    ciphertext: Some(ciphertext),
                    tpk,
                    paid_gas: gas_cost,
                    execution: None,
                });
            }
            SystemPrimitivePayload::DeriveTkdIdentityKey {
                app_read_deps,
                scope,
                sub_identity,
                tpk,
                ..
            } => {
                let call_id = allocate_call_id(&mut staged.next_call_id)?;
                tx_dirty.syscalls.insert(call_id);
                let enforced_scope = scope.canonical_scope_for_chain(&self.chain_id);
                let normalized_identity =
                    crate::pq_tkd::normalize_tkd_sub_identity(&scope, &sub_identity)
                        .to_string();
                staged.queued.push(QueuedThresholdSyscall::TkdDerive {
                    app_guard_deps: app_read_deps,
                    call_id,
                    enqueued_height: new_height,
                    caller_account: tx.sender,
                    enforced_scope,
                    identity: normalized_identity,
                    ciphertext: None,
                    tpk,
                    paid_gas: gas_cost,
                    execution: None,
                });
            }
            _ => return Err("invalid derivation action".into()),
        }
        Ok(())
    }
}
