//! Apply the single fee debit after validation, including the zero-balance burn case.
use super::*;

pub(super) struct FeePlan {
    pub(super) payer: AccountId,
    pub(super) gas_cost: u64,
    pub(super) next_block_gas: u64,
    pub(super) active_rate: u64,
    pub(super) active_tkd_shards: usize,
    pub(super) timestamp_unix_ms: u64,
}

impl FeePlan {
    pub(super) fn quote(
        payload: &SystemPrimitivePayload,
        record_gas: Option<u64>,
        staged: &ExecutionOverlay<'_>,
        block: &BlockContext<'_>,
    ) -> Result<u64, String> {
        let BlockContext {
            simplex,
            new_height,
            ..
        } = *block;
        let gas_cost = match payload {
            SystemPrimitivePayload::Records { .. } => record_gas.ok_or("missing record plan")?,
            SystemPrimitivePayload::DeriveTkdByKey { .. } => {
                return Err("unresolved TKD input".into())
            }
            SystemPrimitivePayload::ReportThresholdFraud { .. } => GAS_COST_LIGHT_STATE,
            SystemPrimitivePayload::AuthorizeThresholdFee { .. } => {
                return Err("detached payer authorization".into())
            }
            SystemPrimitivePayload::StageAccountRecovery { .. } => 2,
            SystemPrimitivePayload::VetoAccountRecovery { .. } => 0,
            SystemPrimitivePayload::RotateOrAddPasskey { .. }
            | SystemPrimitivePayload::RevokePasskey { .. }
            | SystemPrimitivePayload::SetGuardianRecovery { .. }
            | SystemPrimitivePayload::ExecuteAccountRecovery { .. }
            | SystemPrimitivePayload::RegisterAccount { .. }
            | SystemPrimitivePayload::ActivateAccount { .. }
            | SystemPrimitivePayload::TransferRta { .. }
            | SystemPrimitivePayload::BondL2SignerStake { .. }
            | SystemPrimitivePayload::InitiateL2Unbond { .. }
            | SystemPrimitivePayload::RedelegateStake { .. }
            | SystemPrimitivePayload::BondStake { .. }
            | SystemPrimitivePayload::SetValidatorCommission { .. }
            | SystemPrimitivePayload::BurnRtaForGas { .. }
            | SystemPrimitivePayload::TransferGas { .. }
            | SystemPrimitivePayload::SetReserveGasRateVote { .. }
            | SystemPrimitivePayload::DelegateStake { .. }
            | SystemPrimitivePayload::UndelegateStake { .. }
            | SystemPrimitivePayload::InitiateUnbond { .. }
            | SystemPrimitivePayload::ClaimUnbonded
            | SystemPrimitivePayload::ClaimStakingRewards
            | SystemPrimitivePayload::RegisterL2Signer { .. }
            | SystemPrimitivePayload::ProposeCommitteeRotation { .. }
            | SystemPrimitivePayload::SubmitReshareDealing { .. }
            | SystemPrimitivePayload::FileReshareComplaint { .. }
            | SystemPrimitivePayload::RespondReshareComplaint { .. }
            | SystemPrimitivePayload::AdvanceResharePhase { .. }
            | SystemPrimitivePayload::CommitResharedEpoch { .. }
            | SystemPrimitivePayload::ActivateResharedEpoch { .. }
            | SystemPrimitivePayload::SubmitSigningFraudProof { .. }
            | SystemPrimitivePayload::OpenSigningDispute { .. }
            | SystemPrimitivePayload::RespondSigningDispute { .. }
            | SystemPrimitivePayload::FinalizeSigningDispute { .. }
            | SystemPrimitivePayload::ReplenishTkdPerturbationPool { .. }
            | SystemPrimitivePayload::ChallengeDeliveredTkd { .. }
            | SystemPrimitivePayload::SubmitTkdDisputeProof { .. }
            | SystemPrimitivePayload::FinalizeTkdChallenge { .. }
            | SystemPrimitivePayload::AnchorTimestampDigest { .. }
            | SystemPrimitivePayload::SetInlinePqAuthAnchor { .. } => GAS_COST_LIGHT_STATE,
            SystemPrimitivePayload::BatchRegisterAccounts { reg_items, .. } => {
                if !(1..=MAX_BATCH_REGISTER_ACCOUNTS).contains(&reg_items.len()) {
                    return Err("INVALID_BATCH_REGISTER_ACCOUNTS: count out of 1..=32".into());
                }
                let anchor_count = reg_items
                    .iter()
                    .filter(|i| i.inline_pq_auth_anchor.is_some())
                    .count() as u64;
                GAS_COST_LIGHT_STATE
                    + (reg_items.len() as u64) * GAS_COST_LIGHT_STATE
                    + anchor_count * GAS_COST_LIGHT_STATE
            }
            SystemPrimitivePayload::RegisterTkdTransportKey { periods, .. } => {
                if !(1..=crate::pq_tkd::lifecycle::MAX_TPK_PERIODS).contains(periods) {
                    return Err("INVALID_TKD_TPK_PERIODS".into());
                }
                crate::pq_tkd::lifecycle::GAS_PER_TPK_PERIOD * u64::from(*periods)
            }
            SystemPrimitivePayload::ReserveTkdUse { periods, .. } => {
                if !(1..=crate::pq_tkd::lifecycle::MAX_RESERVATION_PERIODS).contains(periods) {
                    return Err("INVALID_TKD_RESERVATION_PERIODS".into());
                }
                crate::pq_tkd::lifecycle::GAS_PER_RESERVATION_PERIOD * u64::from(*periods)
            }
            SystemPrimitivePayload::SubmitBeaconSeed { .. } => GAS_COST_BEACON_SEED,
            SystemPrimitivePayload::RegisterMtcCert { shortlived, .. } => {
                if *shortlived {
                    GAS_COST_MTC_SHORTLIVED
                } else {
                    GAS_COST_MTC_ENTRY
                }
            }
            SystemPrimitivePayload::RevokeCert { .. } => GAS_COST_REVOCATION,
            SystemPrimitivePayload::CallAppVaultDerive { .. }
            | SystemPrimitivePayload::CallTimelockDerive { .. }
            | SystemPrimitivePayload::DeriveTkdIdentityKey { .. } => GAS_COST_PQ_TKD,
            SystemPrimitivePayload::RequestThresholdX509Cert {
                shortlived,
                validity_days_override,
                org_claim_ref,
                profile,
                ..
            } => {
                let days = crate::records::certificate_days(
                    *shortlived,
                    *validity_days_override,
                    org_claim_ref.as_ref(),
                    *profile,
                )?;
                if org_claim_ref.is_some()
                    && (!simplex
                        || !staged.accounting.signed_genesis
                        || !staged.records.is_some_and(|q| q.q3_active(new_height)))
                {
                    return Err("organization issuance requires Q3 signed Simplex genesis".into());
                }
                let base_gas = crate::records::certificate_gas(days)?;
                staged
                    .gas_rate
                    .quote_x509_gas(base_gas, staged.gas_rate.target_gas_per_window)?
            }
        };
        Ok(gas_cost)
    }

    pub(super) fn settle(
        self,
        staged: &mut ExecutionOverlay<'_>,
        tx: &SignedPasskeyTx,
        tx_dirty: &mut DirtyStateTracker,
    ) -> Result<(), String> {
        let Self {
            payer,
            gas_cost,
            next_block_gas,
            active_rate,
            active_tkd_shards,
            timestamp_unix_ms,
        } = self;
        // Pure BME one-hop `Gas` debit (`received_gas` is always spent before `minted_gas`;
        // `BurnRtaForGas` auto-mints its 1 Gas tx fee inline if `sender.total_gas() == 0`
        // so funded `RTA` accounts can never soft-lock).
        let bme_mint_opt = match &tx.payload {
            SystemPrimitivePayload::BurnRtaForGas {
                recipient,
                gas_amount,
                max_burn_urta,
            } => Some((*recipient, *gas_amount, *max_burn_urta)),
            SystemPrimitivePayload::ActivateAccount {
                act_gas_amount,
                act_max_burn_urta,
                ..
            } => Some((tx.sender, *act_gas_amount, *act_max_burn_urta)),
            _ => None,
        };
        if let Some((recipient, gas_amount, max_burn_urta)) = bme_mint_opt {
            let sender_total_gas = staged.maps.accounts[&tx.sender].total_gas();
            let sender_liquid = staged.maps.accounts[&tx.sender].liquid_urta;
            let fee_auto_mint = if sender_total_gas >= gas_cost {
                0
            } else {
                gas_cost
            };
            let total_minted = gas_amount
                .checked_add(fee_auto_mint)
                .ok_or("gas mint amount overflow")?;
            let new_win_minted = staged
                .gas_rate
                .window_gas_minted
                .checked_add(total_minted)
                .ok_or("window gas mint overflow")?;
            if new_win_minted > staged.gas_rate.max_mint_per_window_for_shards(active_tkd_shards) {
                return Err(format!(
                    "GAS_WINDOW_MINT_CAP_EXCEEDED: requested {} Gas (incl. {} auto-fee), remaining window capacity {} Gas",
                    total_minted,
                    fee_auto_mint,
                    staged.gas_rate.remaining_mint_capacity_for_shards(active_tkd_shards)
                ));
            }
            let burn_urta = staged.gas_rate.quote_burn_urta(total_minted)?;
            if burn_urta > max_burn_urta {
                return Err(format!(
                    "GAS_SLIPPAGE_EXCEEDED: required {} uRTA > max_burn_urta {} uRTA (rate {} uRTA/Gas)",
                    burn_urta, max_burn_urta, active_rate
                ));
            }
            if sender_liquid < burn_urta {
                return Err(format!(
                    "INSUFFICIENT_LIQUID_RTA: need {} uRTA to mint {} Gas (rate {} uRTA/Gas), have {}",
                    burn_urta, total_minted, active_rate, sender_liquid
                ));
            }
            staged.maps.accounts[&tx.sender]
                .ensure_unlocked_liquid(burn_urta, timestamp_unix_ms)?;
            let new_win_consumed = staged
                .gas_rate
                .window_gas_consumed
                .checked_add(gas_cost)
                .ok_or("window gas consumed overflow")?;
            let new_total_gas = staged
                .total_gas_supply
                .checked_add(total_minted)
                .and_then(|s| s.checked_sub(gas_cost))
                .ok_or("total gas supply arithmetic error")?;
            let new_block_minted = staged
                .amounts
                .gas_minted
                .checked_add(total_minted)
                .ok_or("block gas minted overflow")?;
            let new_block_burn = staged
                .amounts
                .gas_mint_burned_urta
                .checked_add(burn_urta)
                .ok_or("block gas burn overflow")?;

            let sender_acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
            sender_acct.debit_unlocked_liquid(burn_urta, timestamp_unix_ms)?;
            if fee_auto_mint == 0 {
                sender_acct.consume_gas(gas_cost)?;
            }
            sender_acct.tx_nonce += 1;
            let recip_acct = staged.maps.accounts.get_mut(&recipient).unwrap();
            let new_recip_minted = recip_acct
                .minted_gas
                .checked_add(gas_amount)
                .ok_or("recipient minted_gas overflow")?;
            new_recip_minted
                .checked_add(recip_acct.received_gas)
                .ok_or("recipient total gas overflow")?;
            recip_acct.minted_gas = new_recip_minted;

            staged.gas_rate.window_gas_minted = new_win_minted;
            staged.gas_rate.window_gas_consumed = new_win_consumed;
            staged.total_gas_supply = new_total_gas;
            staged.amounts.gas_minted = new_block_minted;
            staged.amounts.gas_consumed = next_block_gas;
            staged.amounts.gas_mint_burned_urta = new_block_burn;
        } else {
            let acct = staged.maps.accounts.get_mut(&payer).unwrap();
            let (extra_rta_debit, outbound_vesting_checked) = match &tx.payload {
                SystemPrimitivePayload::TransferRta { amount_urta, .. } => (*amount_urta, true),
                SystemPrimitivePayload::BondL2SignerStake { amount_urta }
                | SystemPrimitivePayload::BondStake { amount_urta }
                | SystemPrimitivePayload::DelegateStake { amount_urta, .. } => {
                    (*amount_urta, false)
                }
                SystemPrimitivePayload::RegisterAccount {
                    initial_bond_urta,
                    initial_liquid_urta,
                    ..
                } => (
                    initial_bond_urta
                        .checked_add(*initial_liquid_urta)
                        .ok_or("funding overflow")?,
                    true,
                ),
                SystemPrimitivePayload::BatchRegisterAccounts { reg_items, .. } => (
                    reg_items.iter().try_fold(0u64, |acc, item| {
                        item.initial_bond_urta
                            .checked_add(item.initial_liquid_urta)
                            .and_then(|v| acc.checked_add(v))
                            .ok_or_else(|| "batch funding overflow".to_string())
                    })?,
                    true,
                ),
                _ => (0, false),
            };
            if acct.total_gas() < gas_cost {
                return Err(format!(
                    "INSUFFICIENT_GAS: need {} Gas, have {} Gas (burn RTA via BurnRtaForGas first; current rate {} uRTA/Gas)",
                    gas_cost, acct.total_gas(), active_rate
                ));
            }
            if acct.liquid_urta < extra_rta_debit {
                return Err(format!(
                    "INSUFFICIENT_LIQUID_RTA: need {} uRTA, have {}",
                    extra_rta_debit, acct.liquid_urta
                ));
            }
            if outbound_vesting_checked && extra_rta_debit > 0 {
                acct.ensure_unlocked_liquid(extra_rta_debit, timestamp_unix_ms)?;
            }
            staged.gas_rate.window_gas_consumed = staged
                .gas_rate
                .window_gas_consumed
                .checked_add(gas_cost)
                .ok_or("window gas consumed overflow")?;
            if matches!(tx.payload, SystemPrimitivePayload::RequestThresholdX509Cert { .. }) {
                staged.gas_rate.window_x509_gas_consumed = staged
                    .gas_rate
                    .window_x509_gas_consumed
                    .checked_add(gas_cost)
                    .ok_or("window X.509 gas consumed overflow")?;
            }
            staged.total_gas_supply = staged
                .total_gas_supply
                .checked_sub(gas_cost)
                .ok_or("total gas supply underflow")?;
            acct.consume_gas(gas_cost)?;
            staged.amounts.gas_consumed = next_block_gas;
            acct.tx_nonce += 1;
            if payer != tx.sender {
                tx_dirty.accounts.insert(payer);
                staged.maps.accounts.get_mut(&tx.sender).unwrap().tx_nonce += 1;
            }
        }
        Ok(())
    }
}
