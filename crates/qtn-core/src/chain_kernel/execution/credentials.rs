use super::*;

pub(super) struct Plan {
    pending_recovery: Option<Box<crate::qvsp::PendingAccountRecovery>>,
}

impl QuantumTrustChain {
    pub(super) fn plan_credentials(
        &self,
        ctx: &TxContext<'_>,
        tx: &SignedPasskeyTx,
        staged: &ExecutionOverlay<'_>,
    ) -> Result<Plan, String> {
        let BlockContext {
            timestamp_unix_ms,
            witness_free_replay,
            ..
        } = *ctx.block;
        let TxContext {
            q4, pv, sender_alg, ..
        } = *ctx;

        let co_is_pq = |accounts: &OverlayMap<'_, AccountId, PasskeyAccountState>,
                        claim: &crate::qvsp::AccountCoSignerClaim| {
            accounts
                .get(&claim.account)
                .and_then(|a| a.credentials.get(&claim.cred_id))
                .is_some_and(|c| c.alg.is_pq())
        };
        let mut pending_recovery: Option<Box<crate::qvsp::PendingAccountRecovery>> = None;
        match &tx.payload {
            SystemPrimitivePayload::RotateOrAddPasskey {
                new_cred,
                enable_pq_lock,
            } => {
                validate_credential_addition(
                    &staged.maps.accounts[&tx.sender],
                    new_cred,
                    *enable_pq_lock,
                )?;
            }
            SystemPrimitivePayload::RevokePasskey { cred_id } => {
                let acct = &staged.maps.accounts[&tx.sender];
                if !acct.credentials.contains_key(cred_id) {
                    return Err(format!(
                        "credential '{}' does not exist on account",
                        cred_id
                    ));
                }
                if acct.credentials.len() <= 1 {
                    return Err(
                        "LOCKOUT_GUARD: cannot revoke the last remaining Passkey credential".into(),
                    );
                }
                if acct.pq_lock {
                    let remaining_pq = acct
                        .credentials
                        .iter()
                        .filter(|(k, c)| k.as_str() != cred_id.as_str() && c.alg.is_pq())
                        .count();
                    if remaining_pq == 0 {
                        return Err(
                            "LOCKOUT_GUARD: cannot revoke the last COSE -49 ML-DSA-65 credential while pq_lock is enabled"
                                .into(),
                        );
                    }
                }
            }
            SystemPrimitivePayload::StageAccountRecovery { recovery } => {
                let target = staged
                    .maps
                    .accounts
                    .get(&recovery.target)
                    .ok_or("unknown recovery target")?;
                pending_recovery = Some(recovery.stage(
                    tx,
                    sender_alg,
                    &|c| co_is_pq(&staged.maps.accounts, c),
                    target,
                    &staged.maps.apps,
                    timestamp_unix_ms,
                    q4,
                )?);
            }
            SystemPrimitivePayload::VetoAccountRecovery { recovery_id } => {
                staged.maps.accounts[&tx.sender].check_recovery_id(
                    *recovery_id,
                    timestamp_unix_ms,
                    false,
                )?;
            }
            SystemPrimitivePayload::ExecuteAccountRecovery {
                recovery_target,
                recovery_id,
            } => {
                let target = staged
                    .maps
                    .accounts
                    .get(recovery_target)
                    .ok_or("unknown recovery target")?;
                let p = target.check_recovery_id(*recovery_id, timestamp_unix_ms, true)?;
                target.validate_recovery(timestamp_unix_ms, q4)?;
                if let Some(r) = p.policy_ref {
                    r.policy(*recovery_target, &staged.maps.apps)?;
                }
                if p.guardian_account
                    .is_some_and(|g| !staged.maps.accounts.contains_key(&g))
                {
                    return Err("missing guardian".into());
                }
            }
            SystemPrimitivePayload::SetGuardianRecovery {
                guardian_account,
                guardian_policy_ref,
            } => {
                if let Some(r) = guardian_policy_ref {
                    if guardian_account.is_some() {
                        return Err("choose a guardian or a policy".into());
                    }
                    r.policy(tx.sender, &staged.maps.apps)?;
                }
                if let Some(g) = guardian_account {
                    if *g == tx.sender {
                        return Err("guardian_account cannot be self".into());
                    }
                    if g.is_system_reserved() {
                        return Err(
                                    "ACCOUNT_ID_SYSTEM_RESERVED: guardian_account cannot be a system reserved account"
                                        .into(),
                                );
                    }
                    if !staged.maps.accounts.contains_key(g) {
                        return Err(
                            "guardian_account must be an existing registered account".into()
                        );
                    }
                }
            }
            SystemPrimitivePayload::RegisterAccount {
                new_account_id,
                initial_cred,
                derivation_nonce,
                initial_pop,
                pq_lock,
                initial_bond_uqtn,
                initial_liquid_uqtn,
            } => {
                validate_passkey_credential(initial_cred)?;
                verify_user_account_derivation(
                    *new_account_id,
                    initial_cred.alg,
                    &initial_cred.public_key_bytes,
                    *derivation_nonce,
                )
                .map_err(|e| e.to_string())?;
                if staged.maps.accounts.contains_key(new_account_id) {
                    return Err(
                        "ACCOUNT_ID_ALREADY_EXISTS: new_account_id is already registered".into(),
                    );
                }
                if *pq_lock && !initial_cred.alg.is_pq() {
                    return Err(
                        "cannot enable pq_lock on new account without COSE -49 ML-DSA-65 credential"
                            .into(),
                    );
                }
                if !witness_free_replay && !pv.is_some_and(|p| p.reg_pop_ok) {
                    verify_registration_at(
                        &self.chain_id,
                        *new_account_id,
                        *derivation_nonce,
                        initial_cred,
                        *pq_lock,
                        initial_pop,
                        q4,
                    )?;
                }
                initial_bond_uqtn
                    .checked_add(*initial_liquid_uqtn)
                    .ok_or("initial account funding overflow")?;
            }
            _ => return Err("invalid credentials action".into()),
        }
        Ok(Plan { pending_recovery })
    }

    pub(super) fn settle_credentials(
        &self,
        ctx: &TxContext<'_>,
        tx: SignedPasskeyTx,
        staged: &mut ExecutionOverlay<'_>,
        tx_dirty: &mut DirtyStateTracker,
        plan: Plan,
    ) -> Result<(), String> {
        let BlockContext {
            stake_time,
            timestamp_unix_ms,
            ..
        } = *ctx.block;
        let TxContext { q4, .. } = *ctx;

        let Plan { pending_recovery } = plan;
        match tx.payload {
            SystemPrimitivePayload::RotateOrAddPasskey {
                new_cred,
                enable_pq_lock,
            } => {
                let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                // Pre-validated by `validate_credential_addition`: never an overwrite.
                acct.credentials.insert(new_cred.cred_id.clone(), new_cred);
                if enable_pq_lock {
                    acct.pq_lock = true;
                }
                acct.bump_credential_epoch()?;
            }
            SystemPrimitivePayload::RevokePasskey { cred_id } => {
                let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                acct.credentials.remove(&cred_id);
                acct.bump_credential_epoch()?;
            }
            SystemPrimitivePayload::SetGuardianRecovery {
                guardian_account,
                guardian_policy_ref,
            } => {
                let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                acct.guardian_account = guardian_account;
                acct.guardian_policy_ref = guardian_policy_ref;
                if q4.is_some() {
                    acct.recovery_frozen_until_unix_ms = 0;
                    acct.bump_credential_epoch()?;
                }
            }
            SystemPrimitivePayload::StageAccountRecovery { recovery } => {
                tx_dirty.accounts.insert(recovery.target);
                let target = staged
                    .maps
                    .accounts
                    .get_mut(&recovery.target)
                    .ok_or("unknown recovery target")?;
                target.pending_recovery = Some(pending_recovery.ok_or("missing recovery plan")?);
                target.recovery_frozen_until_unix_ms = 0;
            }
            SystemPrimitivePayload::VetoAccountRecovery { .. } => {
                let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                acct.pending_recovery = None;
                acct.recovery_frozen_until_unix_ms = timestamp_unix_ms
                    .checked_add(crate::qvsp::RECOVERY_FREEZE_MS)
                    .ok_or("recovery freeze overflow")?;
            }
            SystemPrimitivePayload::ExecuteAccountRecovery {
                recovery_target, ..
            } => {
                tx_dirty.accounts.insert(recovery_target);
                let target = staged
                    .maps
                    .accounts
                    .get_mut(&recovery_target)
                    .ok_or("unknown recovery target")?;
                let pending = target.pending_recovery.take().ok_or("missing recovery")?;
                target.credentials = pending
                    .proposed_credentials
                    .into_iter()
                    .map(|c| (c.cred_id.clone(), c))
                    .collect();
                target.pq_lock |= pending.enable_pq_lock;
                target.bump_credential_epoch()?;
            }
            SystemPrimitivePayload::RegisterAccount {
                new_account_id,
                initial_cred,
                pq_lock,
                initial_bond_uqtn,
                initial_liquid_uqtn,
                ..
            } => {
                tx_dirty.accounts.insert(new_account_id);
                let total_fund = initial_bond_uqtn + initial_liquid_uqtn;
                staged
                    .maps
                    .accounts
                    .get_mut(&tx.sender)
                    .unwrap()
                    .liquid_uqtn -= total_fund;
                let mut credentials = BTreeMap::new();
                credentials.insert(initial_cred.cred_id.clone(), initial_cred);
                staged.maps.accounts.insert(
                    new_account_id,
                    PasskeyAccountState {
                        account_id: new_account_id,
                        credentials,
                        pq_lock,
                        key_epoch: 1,
                        tx_nonce: 0,
                        locked_bond_uqtn: if staged.maps.rewards.g0.is_some() {
                            0
                        } else {
                            initial_bond_uqtn
                        },
                        delegated_uqtn: 0,
                        unbonding_uqtn: 0,
                        unbond_unlock_height: 0,
                        liquid_uqtn: initial_liquid_uqtn,
                        minted_gas: 0,
                        received_gas: 0,
                        guardian_account: None,
                        guardian_policy_ref: None,
                        pending_recovery: None,
                        recovery_frozen_until_unix_ms: 0,
                        is_l2_signer: false,
                        randao_nonce: 0,
                        randao_commit: ByteArray::new([0u8; 32]),
                        unbond_unlock_unix_ms: 0,
                        stake_sheet: None,
                        locked_governance_gas: 0,
                        locked_storage_gas: 0,
                    },
                );
                if let Some(h) = staged.maps.rewards.g0.as_mut() {
                    let a = staged.maps.accounts.get_mut(&new_account_id).unwrap();
                    a.stake_sheet = Some(Box::default());
                    if initial_bond_uqtn != 0 {
                        h.bond(
                            &mut staged.maps.stake,
                            a,
                            initial_bond_uqtn,
                            false,
                            stake_time,
                        )?;
                    }
                }
            }
            _ => return Err("invalid credentials action".into()),
        }
        Ok(())
    }
}
