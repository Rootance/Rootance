use super::*;

pub(super) struct Plan {
    pending_recovery: Option<Box<crate::records::PendingAccountRecovery>>,
}

impl Chain {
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
                        claim: &crate::records::AccountCoSignerClaim| {
            accounts
                .get(&claim.account)
                .and_then(|a| a.credentials.get(&claim.cred_id))
                .is_some_and(|c| c.alg.is_pq())
        };
        let mut pending_recovery: Option<Box<crate::records::PendingAccountRecovery>> = None;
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
                if acct.pq_lock || acct.inline_pq_auth_anchor.is_some() {
                    let remaining_pq = acct
                        .credentials
                        .iter()
                        .filter(|(k, c)| k.as_str() != cred_id.as_str() && c.alg.is_pq())
                        .count();
                    if remaining_pq == 0 {
                        return Err(
                            "LOCKOUT_GUARD: cannot revoke the last PQ credential while pq_lock or inline_pq_auth_anchor is active"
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
                    .filter(|a| !a.is_unactivated_counterfactual())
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
                    .filter(|a| !a.is_unactivated_counterfactual())
                    .ok_or("unknown recovery target")?;
                let p = target.check_recovery_id(*recovery_id, timestamp_unix_ms, true)?;
                target.validate_recovery(timestamp_unix_ms, q4)?;
                if let Some(r) = p.policy_ref {
                    r.policy(*recovery_target, &staged.maps.apps)?;
                }
                if p.guardian_account.is_some_and(|g| {
                    staged
                        .maps
                        .accounts
                        .get(&g)
                        .is_none_or(|a| a.is_unactivated_counterfactual())
                }) {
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
                    if staged
                        .maps
                        .accounts
                        .get(g)
                        .is_none_or(|a| a.is_unactivated_counterfactual())
                    {
                        return Err(
                            "guardian_account must be an existing registered account".into()
                        );
                    }
                }
            }
            SystemPrimitivePayload::ActivateAccount {
                act_cred,
                act_derivation_nonce,
                act_pq_lock,
                ..
            } => {
                let acct = staged
                    .maps
                    .accounts
                    .get(&tx.sender)
                    .ok_or("unknown counterfactual account")?;
                if !acct.is_unactivated_counterfactual() {
                    return Err(
                        "ACCOUNT_ALREADY_ACTIVATED: sender already holds Passkey credentials"
                            .into(),
                    );
                }
                if tx.cred_id != act_cred.cred_id {
                    return Err("ACTIVATE_ACCOUNT_CRED_MISMATCH: tx.cred_id != act_cred.cred_id".into());
                }
                validate_passkey_credential(act_cred)?;
                verify_user_account_derivation(
                    tx.sender,
                    act_cred.alg,
                    &act_cred.public_key_bytes,
                    *act_derivation_nonce,
                )
                .map_err(|e| e.to_string())?;
                if *act_pq_lock && !act_cred.alg.is_pq() {
                    return Err(
                        "cannot enable pq_lock on ActivateAccount without COSE -49 ML-DSA-65 credential"
                            .into(),
                    );
                }
            }
            SystemPrimitivePayload::RegisterAccount {
                new_account_id,
                initial_cred,
                derivation_nonce,
                initial_pop,
                pq_lock,
                initial_bond_urta,
                initial_liquid_urta,
            } => {
                validate_passkey_credential(initial_cred)?;
                verify_user_account_derivation(
                    *new_account_id,
                    initial_cred.alg,
                    &initial_cred.public_key_bytes,
                    *derivation_nonce,
                )
                .map_err(|e| e.to_string())?;
                if let Some(existing) = staged.maps.accounts.get(new_account_id) {
                    if !existing.is_unactivated_counterfactual() {
                        return Err(
                            "ACCOUNT_ID_ALREADY_EXISTS: new_account_id is already registered"
                                .into(),
                        );
                    }
                    existing
                        .liquid_urta
                        .checked_add(*initial_liquid_urta)
                        .ok_or("counterfactual account liquid balance overflow")?;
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
                initial_bond_urta
                    .checked_add(*initial_liquid_urta)
                    .ok_or("initial account funding overflow")?;
            }
            SystemPrimitivePayload::SetInlinePqAuthAnchor { inline_anchor } => {
                let acct = staged
                    .maps
                    .accounts
                    .get(&tx.sender)
                    .ok_or("unknown sender")?;
                if !acct.pq_lock && !acct.credentials.values().any(|c| c.alg.is_pq()) {
                    return Err(
                        "INLINE_PQ_AUTH_REQUIRES_PQ_CRED: account must hold at least one PQ credential"
                            .into(),
                    );
                }
                inline_anchor.validate_transition_from(acct.inline_pq_auth_anchor.as_ref())?;
                // Setting the first anchor must leave any staged recovery restorable.
                if let Some(pending) = acct.pending_recovery() {
                    crate::records::replacement(
                        &pending.proposed_credentials,
                        acct.pq_lock || pending.enable_pq_lock,
                        true,
                        q4,
                    )?;
                }
            }
            SystemPrimitivePayload::BatchRegisterAccounts {
                reg_items,
                reg_initial_pops,
            } => {
                if !(1..=MAX_BATCH_REGISTER_ACCOUNTS).contains(&reg_items.len())
                    || reg_items.len() != reg_initial_pops.len()
                {
                    return Err(
                        "INVALID_BATCH_REGISTER_ACCOUNTS: count out of 1..=32 or PoP count mismatch"
                            .into(),
                    );
                }
                let mut seen_new = BTreeSet::new();
                let mut total_rta = 0u64;
                let mut total_seed_gas = 0u64;
                for (item, pop) in reg_items.iter().zip(reg_initial_pops) {
                    if item.new_account_id == tx.sender || !seen_new.insert(item.new_account_id) {
                        return Err(
                            "INVALID_BATCH_REGISTER_ACCOUNTS: duplicate or self new_account_id"
                                .into(),
                        );
                    }
                    validate_passkey_credential(&item.initial_cred)?;
                    verify_user_account_derivation(
                        item.new_account_id,
                        item.initial_cred.alg,
                        &item.initial_cred.public_key_bytes,
                        item.derivation_nonce,
                    )
                    .map_err(|e| e.to_string())?;
                    if let Some(existing) = staged.maps.accounts.get(&item.new_account_id) {
                        if !existing.is_unactivated_counterfactual() {
                            return Err(
                                "ACCOUNT_ID_ALREADY_EXISTS: new_account_id is already registered"
                                    .into(),
                            );
                        }
                        existing
                            .liquid_urta
                            .checked_add(item.initial_liquid_urta)
                            .ok_or("counterfactual account liquid balance overflow")?;
                    }
                    if item.pq_lock && !item.initial_cred.alg.is_pq() {
                        return Err(
                            "cannot enable pq_lock on new account without COSE -49 ML-DSA-65 credential"
                                .into(),
                        );
                    }
                    if let Some(ref anchor) = item.inline_pq_auth_anchor {
                        anchor.validate()?;
                        if !item.pq_lock && !item.initial_cred.alg.is_pq() {
                            return Err("inline_pq_auth_anchor requires PQ credential".into());
                        }
                    }
                    if !witness_free_replay && !pv.is_some_and(|p| p.reg_pop_ok) {
                        verify_registration_item_at(
                            &self.chain_id,
                            item.new_account_id,
                            item.derivation_nonce,
                            &item.initial_cred,
                            item.pq_lock,
                            item.initial_received_gas,
                            item.inline_pq_auth_anchor.as_ref(),
                            pop,
                            q4,
                        )?;
                    }
                    let item_rta = item
                        .initial_bond_urta
                        .checked_add(item.initial_liquid_urta)
                        .ok_or("initial account funding overflow")?;
                    total_rta = total_rta
                        .checked_add(item_rta)
                        .ok_or("batch account funding overflow")?;
                    total_seed_gas = total_seed_gas
                        .checked_add(item.initial_received_gas)
                        .ok_or("batch initial_received_gas overflow")?;
                }
                if total_seed_gas > 0 {
                    let sender_acct = staged
                        .maps
                        .accounts
                        .get(&tx.sender)
                        .ok_or("unknown sender")?;
                    let fee_gas = super::fees::FeePlan::quote(&tx.payload, None, staged, ctx.block)?;
                    let fee_from_minted = fee_gas.saturating_sub(sender_acct.received_gas);
                    let required_minted = fee_from_minted
                        .checked_add(total_seed_gas)
                        .ok_or("batch minted_gas requirement overflow")?;
                    if sender_acct.minted_gas < required_minted {
                        return Err(format!(
                            "INSUFFICIENT_MINTED_GAS: need {} 1-hop minted_gas (after fee), have {}",
                            total_seed_gas,
                            sender_acct.minted_gas.saturating_sub(fee_from_minted)
                        ));
                    }
                }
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
                acct.set_guardian_config(guardian_account, guardian_policy_ref, q4.is_some());
                if q4.is_some() {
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
                target.set_pending_recovery(pending_recovery.ok_or("missing recovery plan")?);
            }
            SystemPrimitivePayload::VetoAccountRecovery { .. } => {
                let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                let frozen_until = timestamp_unix_ms
                    .checked_add(crate::records::RECOVERY_FREEZE_MS)
                    .ok_or("recovery freeze overflow")?;
                acct.veto_pending_recovery(frozen_until);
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
                let pending = target.take_pending_recovery().ok_or("missing recovery")?;
                target.credentials = pending
                    .proposed_credentials
                    .into_iter()
                    .map(|c| (c.cred_id.clone(), c))
                    .collect();
                target.pq_lock |= pending.enable_pq_lock;
                target.bump_credential_epoch()?;
            }
            SystemPrimitivePayload::ActivateAccount {
                act_cred,
                act_pq_lock,
                ..
            } => {
                let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                acct.credentials.insert(act_cred.cred_id.clone(), act_cred);
                acct.pq_lock = act_pq_lock;
                acct.bump_credential_epoch()?;
            }
            SystemPrimitivePayload::RegisterAccount {
                new_account_id,
                initial_cred,
                pq_lock,
                initial_bond_urta,
                initial_liquid_urta,
                ..
            } => {
                tx_dirty.accounts.insert(new_account_id);
                let prior_counterfactual_liquid = match staged.maps.accounts.get(&new_account_id) {
                    Some(existing) => Some(existing.liquid_urta),
                    None => {
                        tx_dirty.newly_created_accounts.insert(new_account_id);
                        None
                    }
                };
                let total_fund = initial_bond_urta + initial_liquid_urta;
                staged
                    .maps
                    .accounts
                    .get_mut(&tx.sender)
                    .unwrap()
                    .debit_unlocked_liquid(total_fund, timestamp_unix_ms)?;
                let merged_liquid = prior_counterfactual_liquid
                    .unwrap_or(0)
                    .checked_add(initial_liquid_urta)
                    .ok_or("counterfactual account liquid balance overflow")?;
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
                        inline_pq_auth_anchor: None,
                        liquid_urta: merged_liquid,
                        minted_gas: 0,
                        received_gas: 0,
                        locked_storage_gas: 0,
                        locked_governance_gas: 0,
                        stake: None,
                        vesting: None,
                        recovery: None,
                        validator_consensus: None,
                    },
                );
                if initial_bond_urta != 0 {
                    let active_roster = staged
                        .next_beacon
                        .as_deref()
                        .unwrap_or(&self.beacon_l1_validators);
                    let a = staged.maps.accounts.get_mut(&new_account_id).unwrap();
                    staged.maps.rewards.header.bond(
                        &mut staged.maps.stake,
                        a,
                        initial_bond_urta,
                        false,
                        stake_time,
                        active_roster,
                    )?;
                }
            }
            SystemPrimitivePayload::SetInlinePqAuthAnchor { inline_anchor } => {
                let acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                acct.inline_pq_auth_anchor = Some(inline_anchor);
            }
            SystemPrimitivePayload::BatchRegisterAccounts { reg_items, .. } => {
                let mut total_rta = 0u64;
                let mut total_seed_gas = 0u64;
                for item in &reg_items {
                    total_rta += item.initial_bond_urta + item.initial_liquid_urta;
                    total_seed_gas += item.initial_received_gas;
                }
                {
                    let sender_acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                    sender_acct.debit_unlocked_liquid(total_rta, timestamp_unix_ms)?;
                    if total_seed_gas > 0 {
                        if sender_acct.minted_gas < total_seed_gas {
                            return Err("INSUFFICIENT_MINTED_GAS: batch 1-hop seed underflow".into());
                        }
                        sender_acct.minted_gas -= total_seed_gas;
                    }
                }
                for item in reg_items {
                    tx_dirty.accounts.insert(item.new_account_id);
                    let prior_counterfactual_liquid =
                        match staged.maps.accounts.get(&item.new_account_id) {
                            Some(existing) => Some(existing.liquid_urta),
                            None => {
                                tx_dirty.newly_created_accounts.insert(item.new_account_id);
                                None
                            }
                        };
                    let merged_liquid = prior_counterfactual_liquid
                        .unwrap_or(0)
                        .checked_add(item.initial_liquid_urta)
                        .ok_or("counterfactual account liquid balance overflow")?;
                    let mut credentials = BTreeMap::new();
                    credentials.insert(item.initial_cred.cred_id.clone(), item.initial_cred);
                    staged.maps.accounts.insert(
                        item.new_account_id,
                        PasskeyAccountState {
                            account_id: item.new_account_id,
                            credentials,
                            pq_lock: item.pq_lock,
                            key_epoch: 1,
                            tx_nonce: 0,
                            inline_pq_auth_anchor: item.inline_pq_auth_anchor,
                            liquid_urta: merged_liquid,
                            minted_gas: 0,
                            received_gas: item.initial_received_gas,
                            locked_storage_gas: 0,
                            locked_governance_gas: 0,
                            stake: None,
                            vesting: None,
                            recovery: None,
                            validator_consensus: None,
                        },
                    );
                    if item.initial_bond_urta != 0 {
                        let active_roster = staged
                            .next_beacon
                            .as_deref()
                            .unwrap_or(&self.beacon_l1_validators);
                        let a = staged.maps.accounts.get_mut(&item.new_account_id).unwrap();
                        staged.maps.rewards.header.bond(
                            &mut staged.maps.stake,
                            a,
                            item.initial_bond_urta,
                            false,
                            stake_time,
                            active_roster,
                        )?;
                    }
                }
            }
            _ => return Err("invalid credentials action".into()),
        }
        Ok(())
    }
}
