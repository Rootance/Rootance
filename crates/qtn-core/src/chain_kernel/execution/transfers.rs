use super::*;

pub(super) struct Plan;

impl QuantumTrustChain {
    pub(super) fn plan_transfers(
        &self,
        tx: &SignedPasskeyTx,
        staged: &ExecutionOverlay<'_>,
    ) -> Result<Plan, String> {
        match &tx.payload {
            SystemPrimitivePayload::BurnQtnForGas {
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
                if !staged.maps.accounts.contains_key(recipient) {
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
                if !staged.maps.accounts.contains_key(to) {
                    return Err(
                        "recipient account must be registered with a Passkey credential first"
                            .into(),
                    );
                }
            }
            SystemPrimitivePayload::SetReserveGasRateVote { reserve_rate_uqtn } => {
                if *reserve_rate_uqtn < MIN_GAS_MINT_RATE_UQTN
                    || *reserve_rate_uqtn > MAX_GAS_MINT_RATE_UQTN
                {
                    return Err(format!(
                        "INVALID_RESERVE_RATE_VOTE: reserve_rate_uqtn {} outside [{}, {}]",
                        reserve_rate_uqtn, MIN_GAS_MINT_RATE_UQTN, MAX_GAS_MINT_RATE_UQTN
                    ));
                }
                let eff_stake = Self::effective_validator_stake_on(
                    &staged.maps.accounts,
                    staged.maps.delegations.iter(),
                    &tx.sender,
                );
                if eff_stake == 0 {
                    return Err(
                        "INSUFFICIENT_VALIDATOR_STAKE: sender must have self-bonded or delegated stake > 0 to vote on reserve gas rate"
                            .into(),
                    );
                }
            }
            SystemPrimitivePayload::TransferQtn { to, .. } => {
                if to.is_system_reserved() {
                    return Err(
                        "ACCOUNT_ID_SYSTEM_RESERVED: cannot transfer QTN to ZERO or a system reserved account"
                            .into(),
                    );
                }
                if !staged.maps.accounts.contains_key(to) {
                    return Err(
                        "recipient account must be registered with a Passkey credential first"
                            .into(),
                    );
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

        match tx.payload {
            SystemPrimitivePayload::TransferQtn { to, amount_uqtn } => {
                tx_dirty.accounts.insert(to);
                staged
                    .maps
                    .accounts
                    .get_mut(&tx.sender)
                    .unwrap()
                    .liquid_uqtn -= amount_uqtn;
                let dst = staged.maps.accounts.get_mut(&to).unwrap();
                dst.liquid_uqtn = dst
                    .liquid_uqtn
                    .checked_add(amount_uqtn)
                    .ok_or("recipient balance overflow")?;
            }
            SystemPrimitivePayload::BurnQtnForGas { recipient, .. } => {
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
            SystemPrimitivePayload::SetReserveGasRateVote { reserve_rate_uqtn } => {
                staged
                    .maps
                    .reserve_votes
                    .insert(tx.sender, reserve_rate_uqtn);
                tx_dirty.reserve_rate_votes.insert(tx.sender);
            }
            _ => return Err("invalid transfers action".into()),
        }
        Ok(())
    }
}
