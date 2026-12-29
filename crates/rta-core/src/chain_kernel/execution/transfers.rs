use super::*;

pub(super) struct Plan;

impl Chain {
    pub(super) fn plan_transfers(
        &self,
        tx: &SignedPasskeyTx,
        staged: &ExecutionOverlay<'_>,
    ) -> Result<Plan, String> {
        match &tx.payload {
            SystemPrimitivePayload::BurnRtaForGas {
                recipient,
                gas_amount,
                ..
            } => {
                if *gas_amount == 0 {
                    return Err("INVALID_GAS_AMOUNT: gas_amount must be > 0".into());
                }
                if recipient.is_system_reserved() {
                    return Err(
                        "ACCOUNT_ID_SYSTEM_RESERVED: cannot mint Gas into a system reserved account"
                            .into(),
                    );
                }
                if staged
                    .maps
                    .accounts
                    .get(recipient)
                    .is_none_or(|a| a.is_unactivated_counterfactual())
                {
                    return Err(
                        "recipient account must be registered with a Passkey credential first"
                            .into(),
                    );
                }
            }
            SystemPrimitivePayload::TransferGas { to, amount } => {
                if *amount == 0 {
                    return Err("INVALID_GAS_AMOUNT: transfer amount must be > 0".into());
                }
                if *to == tx.sender {
                    return Err("INVALID_GAS_TRANSFER: cannot transfer Gas to self".into());
                }
                if to.is_system_reserved() {
                    return Err(
                        "ACCOUNT_ID_SYSTEM_RESERVED: cannot transfer Gas to a system reserved account"
                            .into(),
                    );
                }
                if staged
                    .maps
                    .accounts
                    .get(to)
                    .is_none_or(|a| a.is_unactivated_counterfactual())
                {
                    return Err(
                        "recipient account must be registered with a Passkey credential first"
                            .into(),
                    );
                }
            }
            SystemPrimitivePayload::SetReserveGasRateVote { reserve_rate_urta } => {
                if *reserve_rate_urta < MIN_GAS_MINT_RATE_URTA
                    || *reserve_rate_urta > MAX_GAS_MINT_RATE_URTA
                {
                    return Err(format!(
                        "INVALID_RESERVE_RATE_VOTE: reserve_rate_urta {} outside [{}, {}]",
                        reserve_rate_urta, MIN_GAS_MINT_RATE_URTA, MAX_GAS_MINT_RATE_URTA
                    ));
                }
                let active_roster = staged
                    .next_beacon
                    .as_deref()
                    .unwrap_or(&self.beacon_l1_validators);
                if !active_roster.is_empty() && !active_roster.contains(&tx.sender) {
                    return Err(
                        "VALIDATOR_NOT_IN_ACTIVE_L1_ROSTER: sender must be in the active certified L1 validator roster to vote on Gas price"
                            .into(),
                    );
                }
                let eff_stake =
                    Self::effective_validator_stake_on(&staged.maps.accounts, &tx.sender);
                if eff_stake == 0 {
                    return Err(
                        "INSUFFICIENT_VALIDATOR_STAKE: sender must have self-bonded or delegated stake > 0 to vote on reserve gas rate"
                            .into(),
                    );
                }
            }
            SystemPrimitivePayload::TransferRta { to, amount_urta } => {
                if to.is_system_reserved() {
                    return Err(
                        "ACCOUNT_ID_SYSTEM_RESERVED: cannot transfer RTA to ZERO or a system reserved account"
                            .into(),
                    );
                }
                if !staged.maps.accounts.contains_key(to)
                    && *amount_urta < MIN_COUNTERFACTUAL_DEPOSIT_URTA
                {
                    return Err(format!(
                        "COUNTERFACTUAL_DEPOSIT_TOO_SMALL: minimum {} uRTA (1.0 RTA) required to fund an unactivated counterfactual AccountId",
                        MIN_COUNTERFACTUAL_DEPOSIT_URTA
                    ));
                }
            }
            _ => return Err("invalid transfers action".into()),
        }
        Ok(Plan)
    }

    pub(super) fn settle_transfers(
        &self,
        ctx: &TxContext<'_>,
        tx: SignedPasskeyTx,
        staged: &mut ExecutionOverlay<'_>,
        tx_dirty: &mut DirtyStateTracker,
        _plan: Plan,
    ) -> Result<(), String> {
        let TxContext { gas_cost, .. } = *ctx;
        let timestamp_unix_ms = ctx.block.timestamp_unix_ms;

        match tx.payload {
            SystemPrimitivePayload::TransferRta { to, amount_urta } => {
                tx_dirty.accounts.insert(to);
                staged
                    .maps
                    .accounts
                    .get_mut(&tx.sender)
                    .unwrap()
                    .debit_unlocked_liquid(amount_urta, timestamp_unix_ms)?;
                if let Some(dst) = staged.maps.accounts.get_mut(&to) {
                    dst.liquid_urta = dst
                        .liquid_urta
                        .checked_add(amount_urta)
                        .ok_or("recipient balance overflow")?;
                } else {
                    tx_dirty.newly_created_accounts.insert(to);
                    staged.maps.accounts.insert(
                        to,
                        PasskeyAccountState {
                            account_id: to,
                            credentials: BTreeMap::new(),
                            pq_lock: false,
                            key_epoch: 0,
                            tx_nonce: 0,
                            inline_pq_auth_anchor: None,
                            liquid_urta: amount_urta,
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
                }
            }
            SystemPrimitivePayload::BurnRtaForGas { recipient, .. } => {
                // Already applied atomically in the pure-BME Gas accounting phase above.
                tx_dirty.accounts.insert(recipient);
            }
            SystemPrimitivePayload::TransferGas { to, amount } => {
                tx_dirty.accounts.insert(to);
                // Tx fee (1 Gas) was already consumed above (`received_gas` first).
                // Strictly debit transferable `minted_gas` and credit non-transferable `received_gas`!
                let sender_acct = staged.maps.accounts.get_mut(&tx.sender).unwrap();
                if sender_acct.minted_gas < amount {
                    return Err(format!(
                        "INSUFFICIENT_MINTED_GAS: need {} transferable minted_gas (after {} Gas tx fee), have {} (received_gas={} cannot be re-transferred)",
                        amount, gas_cost, sender_acct.minted_gas, sender_acct.received_gas
                    ));
                }
                sender_acct.minted_gas -= amount;
                let dst = staged.maps.accounts.get_mut(&to).unwrap();
                let new_recv = dst
                    .received_gas
                    .checked_add(amount)
                    .ok_or("recipient received_gas overflow")?;
                new_recv
                    .checked_add(dst.minted_gas)
                    .ok_or("recipient total gas overflow")?;
                dst.received_gas = new_recv;
            }
            SystemPrimitivePayload::SetReserveGasRateVote { reserve_rate_urta } => {
                staged
                    .maps
                    .reserve_votes
                    .insert(tx.sender, reserve_rate_urta);
                tx_dirty.reserve_rate_votes.insert(tx.sender);
            }
            _ => return Err("invalid transfers action".into()),
        }
        Ok(())
    }
}
